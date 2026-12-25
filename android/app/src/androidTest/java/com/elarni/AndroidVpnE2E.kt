package com.elarni

import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.*
import org.json.JSONArray
import org.json.JSONObject
import org.junit.*
import org.junit.Assert.*
import java.io.DataInputStream
import java.net.*
import java.util.concurrent.Executors

/** Actual VpnService traffic from two distinct app UIDs to disposable local peers. */
class AndroidVpnE2E {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    private lateinit var launchIntent: android.content.Intent
    private val repo get() = ui.activity.repository
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val httpPort get() = InstrumentationRegistry.getArguments().getString("httpPort")!!.toInt()
    private val udpPort get() = InstrumentationRegistry.getArguments().getString("udpPort")!!.toInt()
    private fun call(command: String, args: JSONObject = JSONObject()) = runBlocking { repo.execute(command, args) }
    private fun snapshot() = Catalog(call("read"))
    // A cleartext loopback feed needs destination approval before any request.
    private val reviewFeed = "http://127.0.0.1:9/review-fixture"
    @Before fun prepare() {
        launchIntent = android.content.Intent(ui.activity.intent)
        assertTrue(BuildConfig.DEBUG && android.os.Build.MODEL.contains("sdk_gphone"))
        assertTrue(httpPort in 1024..65535 && udpPort in 1024..65535)
        ui.waitUntil(10_000) { !repo.state.value.loading }
        repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
        call("reject")
        // Remove routes and policy groups before deleting sources so policy references never linger across tests.
        snapshot().routes.forEach { call("deleteRouting", obj("id" to it.getString("id"))) }
        snapshot().policyGroups.forEach { call("deletePolicyGroup", obj("id" to it.getString("id"))) }
        snapshot().sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        // Defaults hold no Custom DNS; a draft one test saved would outlive the merge.
        call("settings", obj("settings" to Settings.defaults().put("customDNS", JSONObject.NULL)))
        // Liveness probes the recovery targets when there are any; an earlier test's would be counted as traffic.
        call("automation", obj("configuration" to Automation.defaults()))
        // The liveness check goes through the selected server; SocksFixture answers it and leaves it out of its count.
        // An address, not a name: resolving a name sends a counted DNS query through the server.
        Automation.livenessTargets = JSONArray(listOf(obj("id" to "fixture", "url" to "http://$LIVENESS_ADDRESS/", "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic")))
        // The transfer check's targets are public CDNs; no test here checks transfers.
        TransferCheck.targets = JSONArray()
    }
    @After fun cleanup() {
        Automation.livenessTargets = Automation.defaultTargets
        TransferCheck.targets = TransferCheck.defaultTargets
        ui.runOnUiThread { ui.activity.intent = launchIntent }
        repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
    }
    private fun connect() {
        ui.runOnUiThread { ui.activity.connect() }
        ui.waitUntil(15_000) {
            val root = instrumentation.uiAutomation.rootInActiveWindow
            for (label in listOf("OK", "Allow")) root?.findAccessibilityNodeInfosByText(label)?.firstOrNull { it.isClickable && it.packageName?.toString() != "com.elarni.debug" }?.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            repo.state.value.connection in listOf("connected", "failed") &&
                runCatching { ui.activityRule.scenario.state == Lifecycle.State.RESUMED }.getOrDefault(false)
        }
        assertEquals("Connection error: ${repo.state.value.error}", "connected", repo.state.value.connection)
    }
    private fun shell(command: String) = ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).bufferedReader().use { it.readText() }
    /** Whether the fixture app's last request had the VPN as its network. */
    private var inTunnel = false
    private var lastTraffic: JSONObject? = null
    private fun traffic(identity: String, mode: String, port: Int, address: String = fixtureHost, proxyAddress: String = "", proxyPort: Int = 0, expectReply: Boolean = true, extras: String = ""): String {
        val token = newId()
        val packageName = "com.elarni.traffic.$identity"
        val proxy = if (proxyPort == 0) "" else " --es proxyAddress $proxyAddress --ei proxyPort $proxyPort"
        // A fast fixture may finish before its first frame; Android 11's -W
        // launch wait can then remain blocked. The token below proves completion.
        shell("am start -n $packageName/com.elarni.traffic.TrafficActivity --es token $token --es mode $mode --es address $address --ei port $port$proxy $extras")
        var result: JSONObject? = null
        // Two direct TCP tries of 4 s connect and 4 s read each fit (TrafficActivity).
        ui.waitUntil(20_000) {
            result = runCatching { JSONObject(shell("run-as $packageName cat files/result.json")) }.getOrNull()
            result?.string("token") == token
        }
        if (expectReply && !result!!.optBoolean("success")) {
            println("VPN failure routes: ${call("routeTable")}")
            println("VPN platform state: ${shell("dumpsys vpn_management")}")
            println("Connectivity state: ${shell("dumpsys connectivity")}")
        }
        if (expectReply) assertTrue("$identity $mode traffic failed: $result; engine=${repo.engine.running}, connection=${repo.state.value.connection}", result!!.optBoolean("success"))
        // The separate UID writes its result before finishing its Activity. Wait for
        // that real transition, including the return from the system permission UI.
        ui.waitUntil(10_000) {
            runCatching { ui.activityRule.scenario.state == Lifecycle.State.RESUMED }.getOrDefault(false)
        }
        inTunnel = result!!.optBoolean("vpn")
        lastTraffic = result
        return result!!.optString("body")
    }

    /** The Wi-Fi network the emulator is on. When none is joined, perhaps after an earlier test's airplane mode or Wi-Fi
     *  toggles, this turns Wi-Fi on and joins the saved network by name: Android may hold back its own join for
     *  minutes (API 30 did, and every later Wi-Fi test of that run failed). */
    private fun joinedWiFi(): String {
        fun joined() = Regex("connected to \"(.+?)\"").find(shell("cmd wifi status"))?.groupValues?.get(1)
        joined()?.let { return it }
        ui.waitUntil(30_000) { shell("cmd wifi set-wifi-enabled enabled"); shell("cmd wifi status").contains("Wifi is enabled") }
        Regex("^\\d+\\s+(\\S+)\\s+open\\s*$", RegexOption.MULTILINE).find(shell("cmd wifi list-networks"))?.let { shell("cmd wifi connect-network ${it.groupValues[1]} open") }
        ui.waitUntil(30_000) { joined() != null }
        return joined()!!
    }

    /** After a test that turned Wi-Fi off and on: waits until Wi-Fi is the network in use and mobile data is gone. Android
     *  keeps mobile data for about 30 s after Wi-Fi returns, and its going changes the networks under the next test. */
    private fun awaitWiFiAlone() {
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        fun has(network: android.net.Network?, transport: Int) = connectivity.getNetworkCapabilities(network)?.hasTransport(transport) == true
        runCatching { ui.waitUntil(45_000) {
            has(repo.engine.physical(), android.net.NetworkCapabilities.TRANSPORT_WIFI) &&
                connectivity.allNetworks.none { has(it, android.net.NetworkCapabilities.TRANSPORT_CELLULAR) }
        } }
    }

    /** Waits until the VPN is connected over a Wi-Fi path that has held for 1.5 s. */
    private fun awaitConnectedOnWiFi() {
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        var stablePath: Long? = null
        var stableSince = android.os.SystemClock.elapsedRealtime()
        ui.waitUntil(30_000) {
            val network = repo.engine.physical()
            val path = network?.networkHandle
            val wifiReady = connectivity.getNetworkCapabilities(network)
                ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) == true
            val time = android.os.SystemClock.elapsedRealtime()
            if (!wifiReady || repo.state.value.connection != "connected" || path != stablePath) {
                stablePath = path; stableSince = time; false
            } else time - stableSince >= 1500
        }
    }

    @Test fun systemInfoLeavesAnotherAppsVpn() {
        val other = "com.elarni.traffic.b"
        fun otherVpn() = java.net.NetworkInterface.getNetworkInterfaces().asSequence().any { it.inetAddresses.asSequence().any { address -> address.hostAddress == "10.111.0.1" } }
        // Both apps hold VPN consent; Android then lets either take the VPN from the other.
        shell("appops set ${ui.activity.packageName} ACTIVATE_VPN allow")
        shell("appops set $other ACTIVATE_VPN allow")
        try {
            shell("am start -n $other/com.elarni.traffic.TrafficActivity --es mode vpn")
            ui.waitUntil(10_000) { otherVpn() }
            ui.waitUntil(10_000) { runCatching { ui.activityRule.scenario.state == Lifecycle.State.RESUMED }.getOrDefault(false) }
            val info = call("systemInfo")
            Thread.sleep(1000)
            assertTrue("Reading system info took the VPN from another app", otherVpn())
            assertTrue("System info no longer reports the VPN consent", info.optBoolean("vpnConsent"))
        } finally {
            shell("am force-stop $other")
            shell("appops set $other ACTIVATE_VPN default")
        }
    }
    /** The tunnel's own network is no change of the network path. Android may report it to this app's default-network
     *  callback although the VPN leaves the app out; each start then told the core of a network change (a probe of the
     *  server in use, downloads stopped, a check measured just before counted as old). Found on a OnePlus 12, Android 16.
     *  The waits give late callbacks time to come: what is asserted is that none counts. Android moving the physical path
     *  meanwhile is a network change, which a round cannot tell from the tunnel's: CI's API 30 emulators saw Wi-Fi lose
     *  validation for a second, and the VPN move to mobile data and back. Such a round runs again. */
    @Test fun theTunnelsOwnNetworkIsNoNetworkChange() {
        // What Android reported meanwhile, so that a failure names the report that counted.
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        val reports = java.util.concurrent.ConcurrentLinkedQueue<String>()
        // The physical networks' validation and links as reported, and how often a known one changed or went.
        val physical = java.util.concurrent.ConcurrentHashMap<String, String>()
        val changes = java.util.concurrent.atomic.AtomicInteger()
        fun saw(key: String, state: String?) {
            val old = if (state == null) physical.remove(key) else physical.put(key, state)
            if (old != null && old != state) changes.incrementAndGet()
        }
        fun callback(kind: String) = object : android.net.ConnectivityManager.NetworkCallback() {
            fun note(report: String) { reports += "${android.os.SystemClock.elapsedRealtime()} $kind $report; physical ${repo.engine.physical()}, generation ${repo.watch.generation}" }
            override fun onAvailable(network: android.net.Network) = note("$network available")
            override fun onLost(network: android.net.Network) {
                note("$network lost")
                if (kind == "any") { saw("$network validated", null); saw("$network link", null) }
            }
            override fun onCapabilitiesChanged(network: android.net.Network, capabilities: android.net.NetworkCapabilities) {
                val validated = capabilities.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                note("$network " + listOf(android.net.NetworkCapabilities.TRANSPORT_WIFI to "Wi-Fi", android.net.NetworkCapabilities.TRANSPORT_CELLULAR to "cellular",
                    android.net.NetworkCapabilities.TRANSPORT_VPN to "VPN").filter { capabilities.hasTransport(it.first) }.joinToString { it.second } + " validated=$validated")
                if (kind == "any" && !capabilities.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) saw("$network validated", "$validated")
            }
            override fun onLinkPropertiesChanged(network: android.net.Network, properties: android.net.LinkProperties) {
                note("$network link ${properties.interfaceName}, ${properties.routes.size} routes")
                if (kind == "any" && physical.containsKey("$network validated")) saw("$network link", "${properties.interfaceName} ${properties.routes}")
            }
        }
        val all = callback("any"); val default = callback("default")
        connectivity.registerNetworkCallback(android.net.NetworkRequest.Builder().removeCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), all)
        connectivity.registerDefaultNetworkCallback(default)
        try { SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Own%20network%20fixture"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            repeat(3) { round ->
                val changed = changes.get(); val before = repo.watch.generation
                reports += "${android.os.SystemClock.elapsedRealtime()} round ${round + 1}; physical ${repo.engine.physical()}, generation $before"
                connect()
                Thread.sleep(3000)
                val connected = repo.watch.generation
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                Thread.sleep(3000)
                if (changes.get() != changed) return@repeat
                assertEquals("Connecting counted as a network change: ${reports.joinToString("\n")}\n", before, connected)
                assertEquals("Disconnecting counted as a network change: ${reports.joinToString("\n")}\n", before, repo.watch.generation)
                return
            }
            fail("Android changed a physical network in each of 3 rounds:\n${reports.joinToString("\n")}")
        } } finally { connectivity.unregisterNetworkCallback(all); connectivity.unregisterNetworkCallback(default) }
    }
    @Test fun assignedRoutingControlsVpnTrafficAndBrandedActivation() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Routing%20fixture"))
            val node = snapshot().nodes.single().getString("id")
            val source = snapshot().sources.single().getString("id")
            call("select", obj("id" to node))
            val profile = obj("Name" to "VPN routing", "DomainStrategy" to "IPIfNonMatch",
                "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8",
                "DirectSites" to JSONArray(listOf("full:fixture.elarni.test")))
            call("saveRouting", obj("text" to profile.toString()))
            val route = snapshot().routes.single().getString("id")
            assertTrue(snapshot().route(route).getBoolean("enabled"))
            assertEquals(0, snapshot().assignments.length())
            connect()
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            call("assignRouting", obj("id" to source, "routeId" to route))
            assertEquals("IPIfNonMatch", snapshot().compile(node, ui.activity).getJSONObject("routing").getString("domainStrategy"))
            assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            call("enableRouting", obj("id" to route, "value" to false))
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            call("enableRouting", obj("id" to route, "value" to true))
            assertTrue(traffic("b", "tcp", httpPort).contains("direct:elarni-synthetic"))
            profile.put("DirectSites", JSONArray()).put("BlockSites", JSONArray(listOf("full:fixture.elarni.test")))
            call("saveRouting", obj("id" to route, "text" to profile.toString()))
            val requests = upstream.requests
            assertEquals("Blocked domain must reach neither peer", "", traffic("a", "tcp", httpPort, expectReply = false))
            assertEquals(requests, upstream.requests)
            assertEquals("connected", repo.state.value.connection)
            profile.put("BlockSites", JSONArray()).put("ProxySites", JSONArray(listOf("full:fixture.elarni.test")))
            call("saveRouting", obj("id" to route, "text" to profile.toString()))
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            call("import", obj("text" to "elarni://routing/off"))
            assertEquals(0, snapshot().assignments.length())
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            profile.put("ProxySites", JSONArray()).put("DirectSites", JSONArray(listOf("full:fixture.elarni.test"))).put("DirectIp", JSONArray(listOf("$fixtureHost/32")))
            val encoded = android.util.Base64.encodeToString(profile.toString().toByteArray(), android.util.Base64.NO_WRAP)
            call("import", obj("text" to "elarni://routing/onadd/$encoded"))
            assertEquals(route, snapshot().assignments.getString(source))
            assertTrue(traffic("b", "tcp", httpPort).contains("direct:elarni-synthetic"))
            assertEquals("direct:elarni-udp-fixture", traffic("b", "udp", udpPort))
            repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            connect()
            assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
        }
    }

    @Test fun connectionRecordingFollowsTheSwitchAndExports() {
        if (!BuildConfig.ELARNI_RECORDING) {
            // A build without the option has no recorder to start, whatever the setting says.
            assertFalse(Native.call("diagnostics", obj("action" to "status")).getBoolean("enabled"))
            assertTrue(Settings.fields.none { it.key == "recordDiagnostics" })
            return
        }
        java.io.File(ui.activity.noBackupFilesDir, "diagnostics").deleteRecursively()
        SocksFixture().use { upstream ->
            val profile = obj("remarks" to "Recorded SOCKS upstream", "outbounds" to JSONArray(listOf(obj("protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to upstream.port))))))))
            call("import", obj("text" to profile.toString()))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            connect()
            assertFalse(Native.call("diagnostics", obj("action" to "status")).getBoolean("collecting"))
            repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            assertEquals("recording_empty", (runCatching { repo.engine.exportRecording() }.exceptionOrNull() as? AppFailure)?.code)
            call("settings", obj("settings" to obj("recordDiagnostics" to true)))
            connect()
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            repo.engine.markRecording()
            repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            val text = StringBuilder()
            java.util.zip.ZipInputStream(repo.engine.exportRecording().inputStream()).use { zip -> while (zip.nextEntry != null) text.append(zip.readBytes().toString(Charsets.UTF_8)) }
            for (event in listOf("collector_started", "core_start", "outbound_done", "user_stall_marker")) assertTrue("missing $event", text.contains(event))
            // Metadata only: neither the peer nor the upstream address may appear.
            for (address in listOf(fixtureHost, "127.0.0.1")) assertFalse("recording names $address", text.contains(address))
        }
    }

    @Test fun tuicProtectedTransportBothRelaysAndRestart() {
        for (mode in listOf("native", "quic")) {
            call("import", obj("text" to tuicFixtureProfile("TUIC $mode fixture", mode).toString()))
            val node = snapshot().nodes.single { it.string("name") == "TUIC $mode fixture" }
            assertEquals(mode, node.getJSONObject("config").objects("outbounds").first().getJSONObject("settings").getString("udpRelayMode"))
            call("select", obj("id" to node.getString("id")))
            call("settings", obj("settings" to obj("monitoringEnabled" to true)))
            repeat(2) { pass ->
                connect()
                // The physical TUIC endpoint is excluded; the controlled payload
                // destinations are different IPs and must traverse VpnService.
                // A TCP reply without the proxy's body came six times in CI, with no cause found: the fixture's result
                // says when the request began and how far it got, to read beside the peer's log that check-android prints.
                traffic("a", "tcp", httpPort, "198.18.0.81").let { assertTrue("TUIC $mode connection ${pass + 1} IPv4 TCP body: $it; fixture $lastTraffic", it.contains("proxy:elarni-synthetic")) }
                assertEquals("proxy:elarni-udp-fixture", traffic("b", "udp", udpPort, "198.18.0.81"))
                traffic("b", "tcp", httpPort, "fdfe:dcba:9876::10").let { assertTrue("TUIC $mode IPv6 TCP body: $it; fixture $lastTraffic", it.contains("proxy:elarni-synthetic")) }
                assertEquals("proxy:elarni-udp-fixture", traffic("a", "udp", udpPort, "fdfe:dcba:9876::10"))
                assertEquals("198.18.0.81", traffic("a", "dns", udpPort, "198.18.0.81"))
                assertTrue(traffic("b", "systemDns", udpPort).contains("198.18.0.81"))
                ui.waitUntil(6000) { repo.state.value.metrics.optLong("uplinkBytes") > 0 && repo.state.value.metrics.optLong("downlinkBytes") > 0 }
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                assertFalse(Native.call("getXrayState").getBoolean("running"))
                assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            }
        }
    }
    /** The ShadowQUIC client runs inside the app's process, loaded by the core when the tunnel starts. */
    @Test fun shadowquicProtectedTransportBothUdpModesAndRestart() {
        for (mode in listOf("stream", "datagram")) {
            call("import", obj("text" to shadowquicFixtureProfile("ShadowQUIC $mode fixture", mode == "stream").toString()))
            val node = snapshot().nodes.single { it.string("name") == "ShadowQUIC $mode fixture" }
            assertEquals(mode == "stream", node.getJSONObject("config").objects("outbounds").first().getJSONObject("settings").getBoolean("udpOverStream"))
            call("select", obj("id" to node.getString("id")))
            call("settings", obj("settings" to obj("monitoringEnabled" to true)))
            repeat(2) { pass ->
                connect()
                // The physical ShadowQUIC endpoint is excluded; the controlled payload
                // destinations are different IPs and must traverse VpnService.
                traffic("a", "tcp", httpPort, "198.18.0.81").let { assertTrue("ShadowQUIC $mode connection ${pass + 1} IPv4 TCP body: $it", it.contains("proxy:elarni-synthetic")) }
                assertEquals("proxy:elarni-udp-fixture", traffic("b", "udp", udpPort, "198.18.0.81"))
                traffic("b", "tcp", httpPort, "fdfe:dcba:9876::10").let { assertTrue("ShadowQUIC $mode IPv6 TCP body: $it", it.contains("proxy:elarni-synthetic")) }
                assertEquals("proxy:elarni-udp-fixture", traffic("a", "udp", udpPort, "fdfe:dcba:9876::10"))
                assertEquals("198.18.0.81", traffic("a", "dns", udpPort, "198.18.0.81"))
                assertTrue(traffic("b", "systemDns", udpPort).contains("198.18.0.81"))
                ui.waitUntil(6000) { repo.state.value.metrics.optLong("uplinkBytes") > 0 && repo.state.value.metrics.optLong("downlinkBytes") > 0 }
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                assertFalse(Native.call("getXrayState").getBoolean("running"))
                assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            }
        }
    }
    /** The tunnel's interface, which every app can name. */
    private fun tunnel() = NetworkInterface.getNetworkInterfaces().asSequence().first { it.inetAddresses.asSequence().any { address -> address.hostAddress == "198.51.100.253" } }
    /** What became of [count] flows of [kind] (udp, tcp, or dns: a question to the tunnel's DNS), each from a socket of its
     *  own: "proxy" or "direct" by the peer that answered, "answer" or "refused" for DNS, else the error. [bind] sends them into the
     *  tunnel's interface: "device" binds the socket to it (Linux 5.7 and later let any app), "hint" names it for unicast. */
    private fun flows(identity: String, kind: String, count: Int, bind: String = "none", source: Int = 0): List<String> {
        val via = tunnel()
        traffic(identity, "flows", if (kind == "tcp") httpPort else udpPort, expectReply = false,
            extras = "--es kind $kind --ei count $count --es bind $bind --es via ${via.name} --ei index ${via.index} --ei source $source")
        return lastTraffic!!.strings("flows").also { assertEquals("$identity $kind $bind: $lastTraffic", count, it.size) }
    }
    /** Puts [name], a global setting of Android, back as [value] had it. */
    private fun restoreGlobal(name: String, value: String) = shell(if (value == "null") "settings delete global $name" else "settings put global $name $value")
    /** Android keeps an app out of the VPN, not its sockets: one bound to the tunnel's interface sends into it, and Android
     *  names no owner for it. Such a flow gets neither the server nor the tunnel's DNS, nor the flow another app had on its
     *  port, while the apps in the VPN lose nothing: neither short flows nor DNS questions, whose socket closes at once. */
    @Test fun anAppOutsideTheVpnCannotSendThroughItsInterface() {
        val policy = shell("settings get global hidden_api_policy").trim()
        // Binding to a device from Java takes a hidden method; a native library needs none.
        shell("settings put global hidden_api_policy 1")
        listOf("a", "b").forEach { shell("am force-stop com.elarni.traffic.$it") }
        try {
            SocksFixture().use { upstream ->
                val profile = obj("remarks" to "Synthetic SOCKS upstream", "outbounds" to JSONArray(listOf(obj("protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to upstream.port))))))))
                call("import", obj("text" to profile.toString()))
                call("select", obj("id" to snapshot().nodes.single().getString("id")))
                call("settings", obj("settings" to obj("monitoringEnabled" to true)))
                for ((mode, inside, outside) in listOf(Triple("bypass", "b", "a"), Triple("proxyOnly", "a", "b"))) {
                    call("settings", obj("settings" to obj("perAppMode" to mode, "perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a")))))
                    if (repo.state.value.connection != "connected") connect()
                    for (kind in listOf("udp", "tcp")) assertEquals("$mode: $kind of an app in the VPN", List(20) { "proxy" }, flows(inside, kind, 20))
                    assertEquals("$mode: DNS of an app in the VPN", List(40) { "answer" }, flows(inside, "dns", 40))
                    assertTrue("$mode: Android's resolver for an app in the VPN", traffic(inside, "systemDns", udpPort).contains("198.18.0.81"))
                    val source = 40_123
                    assertEquals(listOf("proxy"), flows(inside, "udp", 1, source = source))
                    val seen = upstream.requests
                    for (bind in listOf("device", "hint")) {
                        for (kind in listOf("udp", "dns")) flows(outside, kind, 2, bind).forEach {
                            assertFalse("$mode: $kind of an app outside the VPN, bound by $bind: $it", it == "proxy" || it == "answer")
                        }
                        assertNotEquals("$mode: the port of a flow in the VPN, bound by $bind", "proxy", flows(outside, "udp", 1, bind, source).single())
                    }
                    // The hint does not move TCP into the tunnel.
                    flows(outside, "tcp", 2, "device").forEach { assertNotEquals("$mode: TCP of an app outside the VPN", "proxy", it) }
                    assertEquals("$mode: the server got traffic of an app outside the VPN", seen, upstream.requests)
                    assertTrue("$mode: no flow reached the tunnel's interface", Native.call("readConnections", obj("epoch" to 0, "after" to 0))
                        .objects("connections").any { "elarni-per-app-unknown" in it.strings("rules") })
                    assertEquals("$mode: an app in the VPN afterwards", listOf("proxy"), flows(inside, "udp", 1))
                }
            }
        } finally { restoreGlobal("hidden_api_policy", policy) }
    }
    /** "Only listed apps" leaves Android's resolver out of the VPN too. With a Private DNS provider set, the resolver connects
     *  to it for the listed apps, as itself: the tunnel carries that connection, to the provider alone, and only while it is
     *  set, also when the saved catalog builds no tunnel: a refresh took a listed app's server, or the server cannot start. */
    @Test fun onlyListedAppsReachThePrivateDnsProvider() {
        val provider = "dot.elarni.test"
        val specifier = shell("settings get global private_dns_specifier").trim(); val dnsMode = shell("settings get global private_dns_mode").trim()
        SocksFixture().use { upstream -> HTTPFixture().use { feed ->
            val profile = obj("remarks" to "Synthetic SOCKS upstream", "outbounds" to JSONArray(listOf(obj("protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to upstream.port))))))))
            call("import", obj("text" to profile.toString()))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            feed.body = "socks://127.0.0.1:${upstream.port}#App%20server"
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val subscription = snapshot().sources.single { it.string("url") == feed.url }.getString("id")
            val appServer = snapshot().source(subscription).objects("nodes").single().getString("id")
            call("settings", obj("settings" to obj("perAppMode" to "proxyOnly", "perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a")),
                "perAppTargets" to obj("com.elarni.traffic.a" to "node:$appServer"))))
            connect()
            fun secured() = upstream.targets.filter { it.endsWith(":853") }.toSet()
            assertEquals("No provider is set yet", emptySet<String>(), secured())
            try {
                shell("settings put global private_dns_specifier $provider"); shell("settings put global private_dns_mode hostname")
                ui.waitUntil(45_000) { secured().isNotEmpty() }
                assertEquals("Only the provider is reached", setOf("$provider:853"), secured())
                // The resolver may ask the tunnel's DNS for the provider alone, and so may whatever else has no owner.
                assertEquals(List(2) { "refused" }, flows("b", "dns", 2, "hint"))
                assertEquals(List(2) { "answer" }, flows("a", "dns", 2))
                ui.waitUntil(30_000) { repo.state.value.connection == "connected" }
                feed.body = "socks://127.0.0.1:1#Another%20server"
                assertEquals(listOf("com.elarni.traffic.a"), call("refresh", obj("id" to subscription)).strings("perAppTargetsLeft"))
                assertEquals("connected", repo.state.value.connection)
            } finally { restoreGlobal("private_dns_mode", dnsMode); restoreGlobal("private_dns_specifier", specifier) }
            // Without the provider the tunnel is built again and its DNS answers the listed app.
            val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
            ui.waitUntil(30_000) { connectivity.getLinkProperties(connectivity.activeNetwork)?.privateDnsServerName == null }
            ui.waitUntil(30_000) { repo.state.value.connection == "connected" && !repo.engine.privateDnsRouteChanged(snapshot().settings) }
            assertEquals("per_app_target_missing", repo.state.value.error)
            flows("b", "dns", 2, "hint").forEach { assertFalse("A socket without an owner still has its way in: $it", it == "refused" || it == "answer") }
            awaitWiFiAlone()
            assertTrue(traffic("a", "systemDns", udpPort).contains("198.18.0.81"))
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            // A saved server that cannot start says Failed and leaves the old core running just so. The tunnel is then built from
            // what that core runs, or the start is tried again while that builds none either.
            call("settings", obj("settings" to obj("perAppTargets" to JSONObject(), "onDemandEnabled" to true)))
            fun settled() = repo.state.value.connection == "connected" && !repo.engine.privateDnsRouteChanged(snapshot().settings)
            fun outcome() = repo.state.value.run { "$connection $automationStatus $error" }
            // No command saves a server that the running core does not have without a start of its own.
            fun field(owner: Any, name: String) = owner.javaClass.getDeclaredField(name).apply { isAccessible = true }
            fun format(catalog: Catalog, value: String) { catalog.nodes.single { it.getString("id") == catalog.selected }.put("format", value) }
            val saved = field(repo, "catalog"); var startable: Any? = null
            try {
                lateinit var running: Catalog
                try {
                    shell("settings put global private_dns_specifier $provider"); shell("settings put global private_dns_mode hostname")
                    ui.waitUntil(30_000) { connectivity.getLinkProperties(connectivity.activeNetwork)?.privateDnsServerName == provider }
                    ui.waitUntil(30_000) { settled() }
                    running = field(repo.engine, "recoveryContext").get(repo.engine)!!.let { field(it, "catalog").get(it) as Catalog }
                    format(running, "telegram")
                    startable = saved.get(repo)
                    saved.set(repo, (startable as Catalog).copy().also { format(it, "telegram") })
                } finally { restoreGlobal("private_dns_mode", dnsMode); restoreGlobal("private_dns_specifier", specifier) }
                runCatching { ui.waitUntil(30_000) { outcome() == "failed retrying unsupported_profile" } }
                assertEquals("failed retrying unsupported_profile", outcome())
                assertTrue("The old core stopped", repo.engine.running)
                assertTrue(repo.engine.privateDnsRouteChanged(snapshot().settings))
                format(running, "xrayProfile")
                runBlocking { repo.networkChanged() }
                assertEquals("connected healthy unsupported_profile", outcome())
                assertTrue("The rules still name the provider", settled())
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            } finally { startable?.let { saved.set(repo, it) } }
        } }
    }

    @Test fun vpnUidRoutingRollbackAndLocalProxy() {
        val installed = call("apps").objects("apps").map { it.getString("package") }
        assertTrue("Network apps without launcher activities must be selectable", installed.containsAll(listOf("com.elarni.traffic.a", "com.elarni.traffic.b")))
        SocksFixture().use { upstream ->
            val profile = obj("remarks" to "Synthetic SOCKS upstream", "outbounds" to JSONArray(listOf(obj("protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to upstream.port))))))))
            call("import", obj("text" to profile.toString()))
            val id = snapshot().nodes.single().getString("id")
            call("select", obj("id" to id))
            call("settings", obj("settings" to obj("monitoringEnabled" to true)))
            assertTrue("Direct peer must be reachable before VPN startup", traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            connect()
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            assertEquals("proxy:elarni-udp-fixture", traffic("a", "udp", udpPort))
            assertEquals("198.18.0.81", traffic("a", "dns", udpPort))
            assertTrue("Android's resolver must use the tunnel's synthetic DNS answer", traffic("a", "systemDns", udpPort).contains("198.18.0.81"))
            // Automatic Private DNS upgrades a public resolver such as 1.1.1.1 to DNS-over-TLS, which skips the tunnel's port-53 DNS.
            assertEquals(listOf("198.51.100.254", "fdfe:dcba:9876::2").map(InetAddress::getByName),
                call("routeTable").objects("networks").single { it.getBoolean("vpn") }.strings("dns").map(InetAddress::getByName))
            assertTrue(traffic("a", "tcp", httpPort, "fdfe:dcba:9876::10").contains("proxy:elarni-synthetic"))
            assertEquals("proxy:elarni-udp-fixture", traffic("a", "udp", udpPort, "fdfe:dcba:9876::10"))
            assertTrue(traffic("b", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            ui.waitUntil(6000) { repo.state.value.metrics.optLong("uplinkBytes") > 0 && repo.state.value.metrics.optLong("downlinkBytes") > 0 }
            val connectedMetrics = Native.call("getRuntimeMetrics")
            assertTrue(connectedMetrics.getLong("uplinkBytes") > 0)
            // Without saved credentials, VPN mode still refuses other apps on its SOCKS listener.
            Socket("127.0.0.1", snapshot().settings.getInt("socksPort")).use { socket ->
                socket.soTimeout = 2000; socket.getOutputStream().write(byteArrayOf(5, 1, 0))
                val input = DataInputStream(socket.getInputStream()); assertEquals(5, input.readUnsignedByte()); assertEquals(255, input.readUnsignedByte())
            }
            val internal = call("ping", obj("id" to id, "protocol" to "activeProxy", "url" to "http://$fixtureHost:$httpPort/fixture", "method" to "GET", "timeout" to 5, "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic"))
            assertEquals("success", internal.objects("results").single().getString("status"))
            // The removed "Current rules / active tunnel" test type, as an older version saved it, is a proxy test.
            call("settings", obj("settings" to obj("probeMode" to "activeProxy")))
            assertEquals("proxy", snapshot().settings.getString("probeMode"))
            call("settings", obj("settings" to obj("theme" to "dark", "sort" to "alphabet", "probeTimeout" to 7, "probeMode" to "tcp")))
            assertEquals("connected", repo.state.value.connection)
            assertTrue("Preference saves must preserve the running core's traffic counters", Native.call("getRuntimeMetrics").getLong("uplinkBytes") >= connectedMetrics.getLong("uplinkBytes"))
            // The app is outside its own VPN, so a direct TCP test runs while connected and leaves the tunnel alone.
            ui.runOnIdle { ui.activity.testServers(listOf(id)) }
            ui.waitUntil(10_000) { repo.state.value.pings[id]?.string("protocol") == "tcp" }
            assertEquals("success", repo.state.value.pings.getValue(id).string("status"))
            assertEquals("connected", repo.state.value.connection)
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            call("settings", obj("settings" to obj("excludedRoutes" to JSONArray(listOf("$fixtureHost/32")))))
            assertTrue("Excluded route must bypass the tunnel", traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            assertEquals("proxy:elarni-udp-fixture", traffic("a", "udp", udpPort, "fdfe:dcba:9876::10"))
            call("settings", obj("settings" to obj("excludedRoutes" to JSONArray(listOf("172.16.0.0/12", "fc00::/7")))))
            assertTrue("Excluded private ranges must keep the tunnel's resolvers", traffic("a", "systemDns", udpPort).contains("198.18.0.81"))
            // Subtracting these leaves loopback and IPv4-mapped prefixes, which VpnService rejects.
            call("settings", obj("settings" to obj("excludedRoutes" to JSONArray(listOf("126.0.0.0/8", "::/128", "::fffe:0:0/96")))))
            assertEquals("connected", repo.state.value.connection)
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            call("settings", obj("settings" to obj("excludedRoutes" to JSONArray())))
            call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a")))))
            assertTrue("Bypass must reach the direct fixture", traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            assertFalse("A bypassed app must stay out of the tunnel", inTunnel)
            assertTrue("Unlisted app must retain proxy routing", traffic("b", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            assertTrue(inTunnel)
            // A listed app can take its own target instead of the mode's: a server from any subscription, a local proxy, or a block.
            SocksFixture().use { other -> SocksFixture().use { local ->
                val servers = JSONArray(listOf(obj("address" to "127.0.0.1", "port" to other.port)))
                call("import", obj("text" to obj("remarks" to "Second SOCKS upstream", "outbounds" to JSONArray(listOf(obj("protocol" to "socks", "settings" to obj("servers" to servers))))).toString()))
                val secondID = snapshot().nodes.single { it.getString("id") != id }.getString("id")
                fun target(value: String) = call("settings", obj("settings" to obj("perAppTargets" to obj("com.elarni.traffic.a" to value))))
                // The core's recent connection of the app carries its own outbound's tag, by which Recent connections names the
                // saved target as the editor's dialog does: the server's name or the proxy's address.
                val appUid = ui.activity.packageManager.getApplicationInfo("com.elarni.traffic.a", 0).uid.toString()
                fun named(): String? {
                    val row = Native.call("readConnections", obj("epoch" to 0, "after" to 0)).objects("connections")
                        .lastOrNull { it.string("name") == appUid && it.optInt("port") == httpPort }
                    assertNotNull("The core must list the app's connection", row)
                    assertEquals("found", row!!.string("owner"))
                    assertEquals("proxy", row.string("kind"))
                    val outbound = row.string("outbound")
                    assertTrue("An app's own target has its own outbound, not $outbound", Regex("^elarni\\d*-app-").containsMatchIn(outbound))
                    val saved = snapshot()
                    val packages = call("apps").objects("apps").filter { it.optInt("uid").toString() == appUid }.map { it.string("package") }
                    val targets = saved.settings.getJSONObject("perAppTargets").let { map -> map.keys().asSequence().associateWith(map::getString) }
                    // The servers and their names as the editor and its dialog take them.
                    val servers = saved.targetServerList
                    return when (val through = PerAppList.connectionTarget(outbound, packages, saved.settings.strings("perAppProcesses"), targets, servers.mapTo(HashSet()) { it.id })) {
                        is PerAppList.Through.Server -> serverNames(servers).getValue(through.id)
                        is PerAppList.Through.Proxy -> through.address
                        null -> null
                    }
                }
                target("node:$secondID")
                val selectedRequests = upstream.requests
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                assertTrue("An app with its own target must enter the tunnel", inTunnel)
                assertTrue("The app's own server must carry its traffic", other.requests > 0)
                assertEquals("Recent connections names the app's server", "Second SOCKS upstream", named())
                assertEquals("The app's traffic must skip the selected server", selectedRequests, upstream.requests)
                assertTrue(traffic("b", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                assertTrue("Unlisted apps keep the selected server", upstream.requests > selectedRequests)
                target("proxy:socks5://127.0.0.1:${local.port}")
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                assertTrue("The app's local proxy must carry its traffic", local.requests > 0)
                assertEquals("Recent connections names the app's local proxy", "127.0.0.1:${local.port}", named())
                target("block")
                assertFalse("A blocked app must not reach the network", traffic("a", "tcp", httpPort, expectReply = false).contains("elarni-synthetic"))
                call("settings", obj("settings" to obj("perAppTargets" to JSONObject())))
                // A refresh that takes both the selected server and an app's server keeps the running tunnel; the next Connect names the app's rule.
                HTTPFixture().use { feed ->
                    feed.body = "socks://127.0.0.1:${upstream.port}#Feed%20server\nsocks://127.0.0.1:${other.port}#Feed%20app%20server"
                    call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
                    val subscription = snapshot().sources.single { it.string("url") == feed.url }
                    fun fed(name: String) = subscription.objects("nodes").single { it.string("name") == name }.getString("id")
                    call("select", obj("id" to fed("Feed server")))
                    target("node:${fed("Feed app server")}")
                    val session = Engine.fetchProxy
                    feed.body = "socks://127.0.0.1:${local.port}#Feed%20replacement"
                    call("refresh", obj("id" to subscription.getString("id")))
                    assertEquals("connected", repo.state.value.connection)
                    assertEquals("The refresh restarted the tunnel", session, Engine.fetchProxy)
                    val refreshed = snapshot()
                    assertEquals("Feed replacement", refreshed.node(refreshed.selected).getString("name"))
                    assertEquals("ready", refreshed.source(subscription.getString("id")).string("status"))
                    val missing = runCatching { refreshed.compile(refreshed.selected, ui.activity) }.exceptionOrNull() as? AppFailure
                    assertEquals("per_app_target_missing", missing?.code)
                    assertEquals("The failure names the app, which its message keeps", listOf("com.elarni.traffic.a"), missing?.apps)
                    call("settings", obj("settings" to obj("perAppTargets" to JSONObject())))
                    call("select", obj("id" to id))
                    call("deleteSource", obj("id" to subscription.getString("id")))
                }
                // While connected, another server's test runs its own core beside the VPN and leaves the selection alone.
                call("settings", obj("settings" to obj("probeMode" to "proxy", "probeURL" to "http://$fixtureHost:$httpPort/fixture", "probeExpectedStatus" to 200, "probeExpectedBody" to "proxy:elarni-synthetic")))
                val tested = other.requests
                ui.runOnIdle { ui.activity.testServers(listOf(secondID)) }
                ui.waitUntil(15_000) { repo.state.value.pings.containsKey(secondID) }
                assertEquals("success", repo.state.value.pings.getValue(secondID).string("status"))
                assertTrue("The test must reach the other server", other.requests > tested)
                assertEquals(id, snapshot().selected)
                assertEquals("connected", repo.state.value.connection)
                // With Per-app routing off the tunnel uses no target, so a delete that moves one to the routing rules keeps it
                // as it is; the delete restarted it.
                call("settings", obj("settings" to obj("perAppMode" to "off", "perAppTargets" to obj("com.elarni.traffic.a" to "node:$secondID"))))
                val session = Engine.fetchProxy
                call("deleteNode", obj("id" to secondID))
                assertEquals("routing", snapshot().settings.getJSONObject("perAppTargets").getString("com.elarni.traffic.a"))
                assertEquals("The delete restarted the tunnel", session, Engine.fetchProxy)
                assertEquals("connected", repo.state.value.connection)
                call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppTargets" to JSONObject())))
            } }
            call("settings", obj("settings" to obj("perAppMode" to "proxyOnly")))
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            assertTrue(inTunnel)
            // The connections view names the app per-app routing found, by UID, and the rule that took it.
            val listedUid = ui.activity.packageManager.getApplicationInfo("com.elarni.traffic.a", 0).uid.toString()
            val listed = Native.call("readConnections", obj("epoch" to 0, "after" to 0)).objects("connections")
                .lastOrNull { it.string("name") == listedUid && it.optInt("port") == httpPort }
            assertNotNull("The connections view must name the listed app", listed)
            assertEquals("found", listed!!.string("owner"))
            assertTrue(listed.strings("rules").any { it.startsWith("elarni-per-app-listed-") })
            assertEquals("proxy", listed.string("kind"))
            assertTrue("Only-listed mode must send other apps directly", traffic("b", "tcp", httpPort).contains("direct:elarni-synthetic"))
            assertFalse("Only-listed mode must keep other apps out of the tunnel", inTunnel)
            assertEquals("direct:elarni-udp-fixture", traffic("b", "udp", udpPort))
            ui.activityRule.scenario.recreate()
            assertEquals("connected", repo.state.value.connection)
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            val before = snapshot().settings.getInt("socksPort")
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { occupied ->
                try { call("settings", obj("settings" to obj("socksPort" to occupied.localPort))); fail("Occupied port must reject transaction") } catch (_: AppFailure) { }
            }
            assertEquals(before, snapshot().settings.getInt("socksPort"))
            assertEquals("connected", repo.state.value.connection)
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            assertFalse(Native.call("getXrayState").getBoolean("running"))
            assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            call("settings", obj("settings" to obj("perAppMode" to "off", "xrayTunEnabled" to false)))
            call("credentials", obj("username" to "fixture-user", "password" to "fixture-password"))
            call("settings", obj("settings" to obj("inboundAuthEnabled" to true, "allowLAN" to true, "httpInboundEnabled" to true)))
            connect()
            assertTrue("Local proxy must leave system traffic direct", traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
            val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
            val localAddress = connectivity.getLinkProperties(repo.engine.physical())!!.linkAddresses.first { it.address is Inet4Address }.address.hostAddress!!
            assertTrue(traffic("a", "socksProxy", httpPort, proxyAddress = localAddress, proxyPort = before).contains("proxy:elarni-synthetic"))
            assertTrue(traffic("b", "httpProxy", httpPort, proxyAddress = localAddress, proxyPort = snapshot().settings.getInt("httpPort")).contains("proxy:elarni-synthetic"))
            Socket("127.0.0.1", before).use { socket ->
                socket.soTimeout = 2000; socket.getOutputStream().write(byteArrayOf(5, 1, 0))
                val input = DataInputStream(socket.getInputStream()); assertEquals(5, input.readUnsignedByte()); assertEquals(255, input.readUnsignedByte())
            }
            val result = call("ping", obj("id" to id, "protocol" to "activeProxy", "url" to "http://$fixtureHost:$httpPort/fixture", "method" to "GET", "timeout" to 5, "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic"))
            assertEquals("success", result.objects("results").single().getString("status"))
            assertTrue(upstream.requests > 0)
        }
    }

    // The monitor ticked every 2 s for as long as the service existed. With the app in the background and nothing in
    // progress it waits (30 s; much longer here, so that a tick that still came would show), and a wake ends the wait:
    // the core's own report that it stopped, a network change, the app coming to the front.
    @Test fun theMonitorWaitsWhileNothingIsInProgressAndAWakeEndsTheWait() {
        SocksFixture().use { upstream ->
            val profile = obj("remarks" to "Calm fixture", "outbounds" to JSONArray(listOf(obj("protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to upstream.port))))))))
            call("import", obj("text" to profile.toString()))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            connect()
            ui.waitUntil(15_000) { repo.state.value.liveness == "ok" }
            val calm = Repository.calmTick
            try {
                Repository.calmTick = 600.0
                // As MainActivity's onPause does; the activity stays in front for the test's own calls.
                repo.inFront = false
                // The tick in flight and the one after it, which finds the app in the background and takes the long wait.
                Thread.sleep(5_000)
                Native.call("stopXray")
                Thread.sleep(6_000)
                assertEquals("No tick came during the long wait", "connected", repo.state.value.connection)
                assertFalse(Native.call("getXrayState").getBoolean("running"))
                val woken = android.os.SystemClock.elapsedRealtime()
                repo.wake()
                ui.waitUntil(15_000) { Native.call("getXrayState").optBoolean("running") && repo.state.value.connection == "connected" }
                measured("a wake restarted the stopped core in ${(android.os.SystemClock.elapsedRealtime() - woken) / 1000.0} s")
                // The app in front again ticks every 2 s without a wake.
                Thread.sleep(5_000)
                repo.inFront = true
                Thread.sleep(3_000)
                Native.call("stopXray")
                ui.waitUntil(15_000) { Native.call("getXrayState").optBoolean("running") && repo.state.value.connection == "connected" }
            } finally { Repository.calmTick = calm; repo.inFront = true }
        }
    }

    @Test fun vpnLifecycleRecoveryAndRapidRequests() {
        SocksFixture().use { upstream ->
            val profile = obj("remarks" to "Lifecycle fixture", "outbounds" to JSONArray(listOf(obj("protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to upstream.port))))))))
            call("import", obj("text" to profile.toString()))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            call("settings", obj("settings" to obj("onDemandEnabled" to true, "disconnectOnSleep" to true)))
            connect()
            // Crash recovery and resume run on the applied catalog while a destination approval stays open.
            val sources = snapshot().sources.size
            val warning = call("import", obj("text" to reviewFeed)).getJSONObject("warning")
            Native.call("stopXray")
            ui.waitUntil(15_000) { repo.state.value.connection == "connected" && Native.call("getXrayState").optBoolean("running") }
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            try {
                shell("input keyevent 223")
                ui.waitUntil(10_000) { repo.state.value.connection == "paused" }
                assertFalse(Native.call("getXrayState").getBoolean("running"))
            } finally { shell("input keyevent 224"); shell("wm dismiss-keyguard") }
            ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            // A tunnel started while the screen is off, as a tile or an external request starts it, is the one the
            // screen finds when it turns on: the retry that resumes a paused tunnel used to restart it.
            try {
                shell("input keyevent 223")
                ui.waitUntil(10_000) { repo.state.value.connection == "paused" }
                runBlocking { repo.requestConnect() }
                ui.waitUntil(15_000) { repo.state.value.connection == "connected" && Engine.fetchProxy != null }
            } finally { shell("input keyevent 224"); shell("wm dismiss-keyguard") }
            // Each start of the core has its own listener login.
            val session = Engine.fetchProxy
            runBlocking { repo.screenChanged(false) }
            // The first retry is due a second after it is scheduled; a tick that finds the lock taken does nothing.
            repeat(3) { Thread.sleep(600); runBlocking { repo.tick() } }
            assertEquals("Screen-on restarted a running tunnel", session, Engine.fetchProxy)
            assertEquals("connected", repo.state.value.connection)
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            assertEquals(warning.getString("token"), repo.state.value.approval?.string("token"))
            assertEquals(sources, snapshot().sources.size)
            call("reject")
            // A queued connect cannot supersede the user's later Stop. A new
            // Connect after Stop must survive the old service's destruction.
            repeat(8) {
                ui.runOnUiThread { ui.activity.connect(); repo.requestStop() }
                ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                Thread.sleep(600)
                assertFalse(Native.call("getXrayState").getBoolean("running"))
                connect()
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            }
            val owner = repo.engine.service!!
            owner.onRevoke()
            ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" && repo.engine.service == null }
            assertFalse(Native.call("getXrayState").getBoolean("running"))
            assertFalse(snapshot().data.optBoolean("connectionIntent"))
            assertEquals("vpn_revoked", repo.state.value.error)
            assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
        }
    }

    @Test fun routingEditThatCannotStartKeepsTheTunnel() {
        fun tunnel() = NetworkInterface.getNetworkInterfaces().asSequence().first { it.inetAddresses.asSequence().any { address -> address.hostAddress == "198.51.100.253" } }.index
        SocksFixture().use { upstream -> HTTPFixture().use { feed ->
            feed.binary = ip("US", 198)
            val profile = obj("Name" to "Running route", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1", "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8",
                "Geoipurl" to feed.url, "UseChunkFiles" to "true", "ProxyIp" to JSONArray(listOf("geoip:us")))
            call("saveRouting", obj("text" to profile.toString()))
            val route = snapshot().routes.single().getString("id")
            var result = call("refreshGeofiles", obj("id" to route))
            while (result.has("warning")) result = call("approveResource", obj("token" to result.getJSONObject("warning").getString("token")))
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Running%20route"))
            call("assignRouting", obj("id" to snapshot().sources.single().getString("id"), "routeId" to route))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            connect()
            val before = tunnel()
            // The edit needs a code the geofile lacks and fails before the core could change, so the running tunnel stays.
            try { call("saveRouting", obj("id" to route, "text" to profile.put("ProxyIp", JSONArray(listOf("geoip:us", "geoip:missing"))).toString())); fail("A missing code must reject the edit") }
            catch (error: AppFailure) { assertEquals("missing_geodata:geoip:missing", error.code) }
            assertEquals("connected", repo.state.value.connection)
            assertEquals("The failed edit replaced the running tunnel", before, tunnel())
            assertTrue(Native.call("getXrayState").getBoolean("running"))
        } }
    }
    // Android and the per-app rules take a listed app's UID when the tunnel starts; removing or installing it while
    // connected builds the tunnel again, so the app installed meanwhile takes its route at once. With the only listed
    // app removed, every app entered the tunnel and went direct through the core; now none enters, and the state says why.
    @Test fun listedAppRemovedAndInstalledWhileConnectedTakesItsRoute() {
        fun tunnel() = NetworkInterface.getNetworkInterfaces().asSequence().firstOrNull { it.inetAddresses.asSequence().any { address -> address.hostAddress == "198.51.100.253" } }?.index
        fun rebuilt(before: Int?) = ui.waitUntil(15_000) { repo.state.value.connection == "connected" && tunnel().let { it != null && it != before } }
        val listed = "com.elarni.traffic.a"
        val copy = "/data/local/tmp/elarni-listed-app.apk"
        fun installed() = shell("pm list packages $listed").lines().any { it.trim() == "package:$listed" }
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        // For the failure messages: each network's transports and whether it is validated.
        fun networks() = connectivity.allNetworks.joinToString { network -> connectivity.getNetworkCapabilities(network).let { capabilities ->
            "$network " + listOf(android.net.NetworkCapabilities.TRANSPORT_WIFI to "wifi", android.net.NetworkCapabilities.TRANSPORT_CELLULAR to "cellular",
                android.net.NetworkCapabilities.TRANSPORT_VPN to "vpn").filter { capabilities?.hasTransport(it.first) == true }.joinToString("+") { it.second } +
                if (capabilities?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) " validated" else "" } }
        assertTrue(shell("cp ${shell("pm path $listed").trim().removePrefix("package:")} $copy").isBlank())
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Listed%20app"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            call("settings", obj("settings" to obj("perAppMode" to "proxyOnly", "perAppProcesses" to JSONArray(listOf(listed)))))
            try {
                connect()
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                assertTrue(inTunnel)
                // Outside its own tunnel, this app's ping is ICMP; its result names the protocol it used, failed or not.
                val node = snapshot().nodes.single().getString("id")
                fun pinged() = call("ping", obj("id" to node, "protocol" to "icmp", "timeout" to 1)).objects("results").single().getString("protocol")
                assertEquals("icmp", pinged())
                // Started outside its own VPN, the core took the system's default physical network.
                val path = repo.engine.network
                assertNotNull("The core's network (${networks()})", path)
                var before = tunnel()
                assertTrue(shell("pm uninstall $listed").contains("Success"))
                rebuilt(before)
                assertEquals("The connection must stay up without a listed app", "connected", repo.state.value.connection)
                // This app is now inside its own VPN, its default network; lookups and connect checks keep the system's default physical one.
                assertEquals("The rebuilt tunnel's network (${networks()})", path, repo.engine.network)
                assertEquals("The physical network picked inside this app's own VPN (${networks()})", path, repo.engine.physical())
                assertTrue("Another app must leave direct", traffic("b", "tcp", httpPort).contains("direct:elarni-synthetic"))
                assertFalse("With no listed app installed, no other app may enter the tunnel (error ${repo.state.value.error})", inTunnel)
                // The error follows the rebuilt tunnel's Connected under the same lock.
                runCatching { ui.waitUntil(5_000) { repo.state.value.error == "per_app_none_installed" } }
                assertEquals("The state must say that none of the chosen apps is installed", "per_app_none_installed", repo.state.value.error)
                assertTrue(repo.engine.service!!.selfOnly)
                // Inside a tunnel this app alone enters, an ICMP echo would measure the tunnel: the TCP check stands in for it.
                assertEquals("A ping inside this app's own tunnel is the TCP check", "tcp", pinged())
                // A restart that fails keeps no tunnel this app alone enters: no other app's traffic is in it, and without a
                // core this app's own refreshes and checks would go into it. Recovery then restarts the connection as it is,
                // with no listed app, which a Connect refuses; it stopped at "none installed" each time.
                call("settings", obj("settings" to obj("onDemandEnabled" to true)))
                try {
                    ServerSocket().use { blocker ->
                        Native.call("stopXray")
                        blocker.bind(InetSocketAddress("127.0.0.1", snapshot().settings.getInt("socksPort")))
                        ui.waitUntil(15_000) { repo.state.value.connection == "failed" }
                        // Each retry builds the tunnel for its start and drops it with the start; between them there is none.
                        assertTrue("A failed restart kept this app's own tunnel", runCatching { ui.waitUntil(10_000) { tunnel() == null } }.isSuccess)
                    }
                    runCatching { ui.waitUntil(30_000) { repo.state.value.connection == "connected" && Native.call("getXrayState").optBoolean("running") } }
                    assertEquals("Recovery must restart the connection without a listed app (error ${repo.state.value.error})", "connected", repo.state.value.connection)
                    assertTrue(Native.call("getXrayState").getBoolean("running"))
                    assertTrue("Another app still leaves direct", traffic("b", "tcp", httpPort).contains("direct:elarni-synthetic"))
                    assertFalse("Recovery lets no other app into the tunnel", inTunnel)
                } finally {
                    call("settings", obj("settings" to obj("onDemandEnabled" to false)))
                }
                before = tunnel()
                assertTrue(shell("pm install -r $copy").contains("Success"))
                rebuilt(before)
                runCatching { ui.waitUntil(5_000) { repo.state.value.error != "per_app_none_installed" } }
                assertNotEquals("The installed app clears the error", "per_app_none_installed", repo.state.value.error)
                // This start picked its network from inside this app's own VPN.
                assertEquals("The network of the tunnel built for the installed app (${networks()})", path, repo.engine.network)
                assertTrue("The app installed while connected must take its route", traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                assertTrue("Only-listed mode must take the installed app into the tunnel", inTunnel)
                assertTrue("Other apps must stay out", traffic("b", "tcp", httpPort).contains("direct:elarni-synthetic"))
                assertFalse(inTunnel)
                // A refresh that takes a listed app's server keeps the running tunnel. A restart for a listed app removed then
                // cannot build the tunnel, which fails before the old one stops: the old one still carries traffic, and the
                // state said Failed.
                SocksFixture().use { appServer -> HTTPFixture().use { feed ->
                    feed.body = "socks://127.0.0.1:${upstream.port}#Feed%20kept\nsocks://127.0.0.1:${appServer.port}#Feed%20app%20server"
                    call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
                    val subscription = snapshot().sources.single { it.string("url") == feed.url }.getString("id")
                    val appNode = snapshot().source(subscription).objects("nodes").single { it.string("name") == "Feed app server" }.getString("id")
                    call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppTargets" to obj(listed to "node:$appNode"))))
                    assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                    assertTrue("The app's own server must carry its traffic", inTunnel && appServer.requests > 0)
                    feed.body = "socks://127.0.0.1:${upstream.port}#Feed%20kept"
                    val left = call("refresh", obj("id" to subscription)).strings("perAppTargetsLeft")
                    assertEquals("connected", repo.state.value.connection)
                    val kept = tunnel()
                    val reports = repo.state.value.event
                    assertTrue(shell("pm uninstall $listed").contains("Success"))
                    ui.waitUntil(15_000) { repo.state.value.event > reports && repo.state.value.error == "per_app_target_missing" && repo.state.value.connection != "connecting" }
                    val shown = repo.state.value.connection
                    assertEquals("The old tunnel stays", kept, tunnel())
                    assertTrue(Native.call("getXrayState").getBoolean("running"))
                    assertTrue("The old tunnel still carries traffic (state $shown)", traffic("b", "tcp", httpPort).contains("proxy:elarni-synthetic") && inTunnel)
                    assertEquals("The state must say what the tunnel does", "connected", shown)
                    assertEquals("connected", repo.state.value.connection)
                    assertEquals("The refresh names the app it left without its server", listOf(listed), left)
                    assertTrue(shell("pm install -r $copy").contains("Success"))
                    call("settings", obj("settings" to obj("perAppTargets" to JSONObject())))
                    ui.waitUntil(15_000) { repo.state.value.connection == "connected" && !repo.engine.listedAppsChanged() }
                    assertTrue("Without its own target the app bypasses the tunnel", traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
                    assertTrue(traffic("b", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                    call("deleteSource", obj("id" to subscription))
                } }
            } finally {
                if (!installed()) shell("pm install -r $copy")
                shell("rm $copy")
            }
        }
    }
    // Android's Block connections without VPN blocks every app a split tunnel leaves out, so with it on the tunnel takes
    // every app and the core routes each one by its rule. Switched while connected, it is followed within seconds, both
    // ways, and the app says so once. A test cannot switch the setting, so it replaces the service's reading of it.
    @Test fun lockdownSwitchedWhileConnectedIsFollowedBothWays() {
        fun tunnel() = NetworkInterface.getNetworkInterfaces().asSequence().firstOrNull { it.inetAddresses.asSequence().any { address -> address.hostAddress == "198.51.100.253" } }?.index
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        val mdns = java.net.InetAddress.getByName("224.0.0.251")
        // Whether the VPN network on the tunnel's interface routes local discovery, which lockdown would otherwise block.
        fun discoveryRouted() = connectivity.allNetworks.mapNotNull { connectivity.getLinkProperties(it) }
            .filter { properties -> properties.interfaceName == tunnel()?.let { NetworkInterface.getByIndex(it)?.name } }
            .any { properties -> properties.routes.any { it.destination.contains(mdns) } }
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Lockdown"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            call("settings", obj("settings" to obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a")))))
            connect()
            val service = repo.engine.service!!
            val reading = service.readLockdown
            try {
                assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
                assertFalse("A bypassed app stays out of the split tunnel", inTunnel)
                for ((lockdown, notice) in listOf(true to "per_app_lockdown_on", false to "per_app_lockdown_off")) {
                    val before = tunnel(); val events = repo.state.value.event
                    val switched = android.os.SystemClock.elapsedRealtime()
                    service.readLockdown = { lockdown }
                    // Two 2 s ticks and a rebuild; the 30 s maintenance pass would miss it.
                    runCatching { ui.waitUntil(10_000) { repo.state.value.error == notice } }
                    val seconds = (android.os.SystemClock.elapsedRealtime() - switched) / 1000.0
                    measured("lockdown ${if (lockdown) "on" else "off"} followed in $seconds s")
                    assertEquals("The app says that lockdown is ${if (lockdown) "on" else "off"} (after $seconds s)", notice, repo.state.value.error)
                    assertEquals("The connection stays up", "connected", repo.state.value.connection)
                    val rebuilt = tunnel()
                    assertTrue("The tunnel is built again", rebuilt != null && rebuilt != before)
                    assertEquals("The notice comes once", events + 1, repo.state.value.event)
                    assertEquals(if (lockdown) "With lockdown the tunnel has no app lists" else "Without lockdown the split comes back", !lockdown, service.splitsApps)
                    // The routes read Android's own switch, not the reading the lists use: lockdown's tunnel lacked them.
                    runCatching { ui.waitUntil(5_000) { discoveryRouted() == lockdown } }
                    assertEquals(if (lockdown) "With lockdown the tunnel carries local discovery" else "Without lockdown local discovery stays outside", lockdown, discoveryRouted())
                    // Only the notice the app showed leaves the state's error.
                    if (!lockdown) { repo.clearError("per_app_lockdown_on"); assertEquals("Another code clears nothing", notice, repo.state.value.error) }
                    // Home shows the message once. Lockdown on is still true afterwards, so it stays the state's error; off says that
                    // things are back to normal, so once shown it leaves Troubleshooting's error line and the export's error.
                    val text = errorMessage(notice)
                    runCatching { ui.waitUntil(10_000) { ui.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() } }
                    assertTrue("Home shows the message", ui.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty())
                    runCatching { ui.waitUntil(20_000) { ui.onAllNodesWithText(text).fetchSemanticsNodes().isEmpty() } }
                    assertTrue("The message goes away by itself", ui.onAllNodesWithText(text).fetchSemanticsNodes().isEmpty())
                    if (lockdown) assertEquals("The on message stays the state's error", notice, repo.state.value.error)
                    else {
                        runCatching { ui.waitUntil(5_000) { repo.state.value.error == null } }
                        assertNull("Once shown, the off message is no longer the state's error", repo.state.value.error)
                        val export = JSONObject(call("diagnostics").getString("text"))
                        assertTrue("The export has no error: $export", export.isNull("error"))
                        assertEquals("Recent issues keep the message", notice, export.getJSONArray("recentIssues").getJSONObject(0).getString("code"))
                        assertEquals(notice, repo.state.value.issues.first().getString("code"))
                    }
                    // The monitor's 2 s tick decides again on the same reading: no second rebuild and no second notice.
                    assertNull("The rebuilt tunnel fits the reading", Repository.lockdownSwitch(repo.engine.running, service.splitsApps, service.splitDropped, service.readLockdown(), service.keepDiscovery))
                    repeat(3) { runBlocking { repo.tick() } }
                    assertEquals("The tunnel is not built again for the same reading", rebuilt, tunnel())
                    assertEquals("No second notice for the same switch", events + 1, repo.state.value.event)
                    assertTrue("The bypassed app still goes direct", traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
                    assertEquals(if (lockdown) "With lockdown the bypassed app passes through Elarni" else "Without lockdown the bypassed app leaves the tunnel", lockdown, inTunnel)
                    assertTrue("Other apps keep the server", traffic("b", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                    assertTrue(inTunnel)
                }
                // With an app's server gone after a refresh, the rebuild for lockdown cannot compile. It said Connected while
                // lockdown blocked the apps the old split left out, and it was tried and reported again at every tick. It
                // says Failed, once, and is tried again after a change.
                HTTPFixture().use { feed -> SocksFixture().use { replacement ->
                    feed.body = "socks://127.0.0.1:${upstream.port}#Feed%20app%20server"
                    call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
                    val subscription = snapshot().sources.single { it.string("url") == feed.url }.getString("id")
                    val fed = snapshot().source(subscription).objects("nodes").single().getString("id")
                    // App a through a server enters the tunnel; b, listed with no target, keeps it split for lockdown to break.
                    call("settings", obj("settings" to obj("perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a", "com.elarni.traffic.b")),
                        "perAppTargets" to obj("com.elarni.traffic.a" to "node:$fed"))))
                    // Another address, so the refresh pairs no server with the app's: it takes it.
                    feed.body = "socks://127.0.0.1:${replacement.port}#Feed%20other%20server"
                    call("refresh", obj("id" to subscription))
                    assertTrue(snapshot().source(subscription).objects("nodes").none { it.string("id") == fed })
                    assertEquals("connected", repo.state.value.connection)
                    assertTrue("The tunnel leaves b out", service.splitsApps)
                    val events = repo.state.value.event
                    service.readLockdown = { true }
                    // The state says Failed just before the failure is reported.
                    runCatching { ui.waitUntil(10_000) { repo.state.value.connection == "failed" && repo.state.value.error != null } }
                    assertEquals("The old split does not fit lockdown", "failed", repo.state.value.connection)
                    assertEquals("per_app_target_missing", repo.state.value.error)
                    assertEquals("The failure names the app", listOf("com.elarni.traffic.a"), repo.state.value.eventApps)
                    repeat(3) { runBlocking { repo.tick() } }
                    assertEquals("Reported once", events + 1, repo.state.value.event)
                    assertEquals("failed", repo.state.value.connection)
                    // A change that drops the target builds the tunnel for lockdown.
                    call("settings", obj("settings" to obj("perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a")), "perAppTargets" to JSONObject())))
                    ui.waitUntil(10_000) { repo.state.value.connection == "connected" && !service.splitsApps }
                    call("deleteSource", obj("id" to subscription))
                    service.readLockdown = { false }
                    ui.waitUntil(10_000) { repo.state.value.connection == "connected" && service.splitsApps }
                } }
                // A per-app target that resolves on connect and first fails DNS during a lockdown rebuild keeps its
                // one-shot unresolved-target notice alongside the lockdown notice so both display (unresolved once).
                // The section finishes the activity that [repo] reads; its cleanup must not depend on that activity, or a failed
                // check there turns into an NPE that hides it.
                val repository = repo
                val originalLookup = repository.engine.lookupHost
                val failTargetLookup = java.util.concurrent.atomic.AtomicBoolean(false)
                repo.engine.lookupHost = { network, host ->
                    if (host != "target.elarni.test") originalLookup(network, host)
                    else if (failTargetLookup.get()) throw UnknownHostException(host)
                    else listOf(InetAddress.getByName("127.0.0.1"))
                }
                call("import", obj("text" to "socks://target.elarni.test:${upstream.port}#Unresolved%20target"))
                val targetId = snapshot().nodes.single { it.string("name") == "Unresolved target" }.getString("id")
                try {
                    call("settings", obj("settings" to obj("perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a", "com.elarni.traffic.b")),
                        "perAppTargets" to obj("com.elarni.traffic.a" to "node:$targetId"))))
                    ui.waitUntil(10_000) { repo.state.value.connection == "connected" && service.splitsApps }
                    assertFalse("Target resolves before lockdown", repo.engine.perAppTargetUnresolved)
                    assertFalse("No unresolved notice pending before lockdown", repo.state.value.perAppTargetUnresolvedPending)
                    val events = repo.state.value.event; val unresolvedEvents = repo.state.value.perAppTargetUnresolvedEvent
                    failTargetLookup.set(true); service.readLockdown = { true }
                    runCatching { ui.waitUntil(10_000) { repo.state.value.error == "per_app_lockdown_on" && !service.splitsApps } }
                    assertEquals("connected", repo.state.value.connection)
                    assertEquals("per_app_lockdown_on", repo.state.value.error)
                    assertTrue("Target failed DNS during lockdown rebuild", repo.engine.perAppTargetUnresolved)
                    assertEquals("Lockdown notice came once", events + 1, repo.state.value.event)
                    assertEquals("Unresolved-target notice came once", unresolvedEvents + 1, repo.state.value.perAppTargetUnresolvedEvent)
                    val lockdownText = errorMessage("per_app_lockdown_on"); val unresolvedText = errorMessage("per_app_target_unresolved")
                    var sawLockdown = false; var sawUnresolved = false
                    runCatching { ui.waitUntil(30_000) {
                        if (ui.onAllNodesWithText(lockdownText).fetchSemanticsNodes().isNotEmpty()) sawLockdown = true
                        if (ui.onAllNodesWithText(unresolvedText).fetchSemanticsNodes().isNotEmpty()) sawUnresolved = true
                        sawLockdown && sawUnresolved
                    } }
                    assertTrue("Home shows the lockdown notice", sawLockdown)
                    assertTrue("Home shows the unresolved-target notice", sawUnresolved)
                    // Close the activity while the unresolved-target snackbar is visible, then reopen a fresh
                    // activity while the tunnel stays connected: the notice must already be cleared and stay absent.
                    val appContext = ui.activity.applicationContext; val appRepo = repo; val oldActivity = ui.activity
                    ui.runOnUiThread { oldActivity.finish() }
                    val destroyDeadline = android.os.SystemClock.uptimeMillis() + 5_000L
                    while (!oldActivity.isDestroyed && android.os.SystemClock.uptimeMillis() < destroyDeadline) Thread.sleep(50)
                    assertTrue("Old activity destroyed", oldActivity.isDestroyed)
                    // This rule runs effects on its test dispatcher, not the main thread: the disposed notice's effect ends,
                    // and clears the notice, once the test waits for Compose to be idle.
                    ui.waitForIdle()
                    assertFalse("Disposing the activity clears the displayed unresolved-target notice", appRepo.state.value.perAppTargetUnresolvedPending)
                    assertEquals("connected", appRepo.state.value.connection)
                    appContext.startActivity(android.content.Intent(launchIntent).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
                    val reopenDeadline = android.os.SystemClock.uptimeMillis() + 10_000L
                    while (android.os.SystemClock.uptimeMillis() < reopenDeadline &&
                        !runCatching { ui.activityRule.scenario.state == Lifecycle.State.RESUMED && ui.activity !== oldActivity }.getOrDefault(false)) Thread.sleep(50)
                    assertTrue("Reopened fresh MainActivity", runCatching { ui.activityRule.scenario.state == Lifecycle.State.RESUMED && ui.activity !== oldActivity }.getOrDefault(false))
                    assertEquals("Fresh activity starts with lastUnresolvedNoticeEvent == 0", 0L, ui.activity.interaction.lastUnresolvedNoticeEvent)
                    val absenceDeadline = android.os.SystemClock.uptimeMillis() + 2_500L
                    var sawAgain = false
                    while (android.os.SystemClock.uptimeMillis() < absenceDeadline) {
                        if (runCatching { ui.onAllNodesWithText(unresolvedText).fetchSemanticsNodes().isNotEmpty() }.getOrDefault(false)) { sawAgain = true; break }
                        Thread.sleep(100)
                    }
                    assertFalse("Reopening the activity must not display the unresolved-target notice twice", sawAgain)
                    assertFalse("Unresolved-target notice stays consumed after reopen", repo.state.value.perAppTargetUnresolvedPending)
                    assertEquals("Lockdown on stays the state's error", "per_app_lockdown_on", repo.state.value.error)
                    assertTrue("Recent issues keep both notices",
                        repo.state.value.issues.take(2).map { it.string("code") }.containsAll(listOf("per_app_lockdown_on", "per_app_target_unresolved")))
                    repeat(3) { runBlocking { repo.tick() } }
                    assertEquals("No second lockdown notice", events + 1, repo.state.value.event)
                    assertEquals("No second unresolved-target notice", unresolvedEvents + 1, repo.state.value.perAppTargetUnresolvedEvent)
                    assertFalse("Unresolved-target notice stays consumed", repo.state.value.perAppTargetUnresolvedPending)
                    failTargetLookup.set(false); service.readLockdown = { false }
                    ui.waitUntil(10_000) { repo.state.value.connection == "connected" && service.splitsApps }
                    assertFalse("Target resolves again once DNS recovers", repo.engine.perAppTargetUnresolved)
                    assertEquals("No new unresolved-target notice on recovery", unresolvedEvents + 1, repo.state.value.perAppTargetUnresolvedEvent)
                } finally {
                    repository.engine.lookupHost = originalLookup
                    runBlocking { repository.execute("settings", obj("settings" to obj("perAppProcesses" to JSONArray(listOf("com.elarni.traffic.a")), "perAppTargets" to JSONObject()))) }
                    runBlocking { repository.execute("deleteNode", obj("id" to targetId)) }
                }
                // Lockdown's notice speaks of the tunnel, yet it stayed the state's error after Disconnect.
                service.readLockdown = { true }
                runCatching { ui.waitUntil(10_000) { repo.state.value.error == "per_app_lockdown_on" } }
                assertEquals("per_app_lockdown_on", repo.state.value.error)
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                assertNotEquals("Disconnect ends lockdown's notice", "per_app_lockdown_on", repo.state.value.error)
            } finally {
                service.readLockdown = reading
            }
        }
    }
    // A restore clears the connection intent, so it waits for Disconnect instead of leaving the running VPN unrecorded.
    @Test fun restoreWhileConnectedAsksToDisconnectFirst() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Restore%20fixture"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            val backup = call("backup", obj("password" to "synthetic backup password")).getString("text")
            connect()
            try { call("restore", obj("text" to backup, "password" to "synthetic backup password")); fail("A restore ran while connected") }
            catch (error: AppFailure) { assertEquals("disconnect_first", error.code) }
            assertEquals("connected", repo.state.value.connection)
            assertTrue(snapshot().data.optBoolean("connectionIntent"))
        }
    }
    // A start the user did not ask for, like the one after the system killed this process, must leave a VPN another app started meanwhile.
    @Test fun restartLeavesAVpnAnotherAppStarted() {
        val other = "com.elarni.traffic.b"
        fun otherVpn() = NetworkInterface.getNetworkInterfaces().asSequence().any { it.inetAddresses.asSequence().any { address -> address.hostAddress == "10.111.0.1" } }
        shell("appops set ${ui.activity.packageName} ACTIVATE_VPN allow")
        shell("appops set $other ACTIVATE_VPN allow")
        SocksFixture().use { upstream ->
            try {
                call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Restart%20fixture"))
                call("select", obj("id" to snapshot().nodes.single().getString("id")))
                // A failed start leaves the Connect recorded without a service, as a killed process does.
                ServerSocket(snapshot().settings.getInt("socksPort"), 1, InetAddress.getByName("127.0.0.1")).use {
                    runBlocking { repo.requestConnect() }
                    ui.waitUntil(15_000) { repo.state.value.connection == "disconnected" && repo.engine.service == null }
                }
                assertTrue(snapshot().data.optBoolean("connectionIntent"))
                shell("am start -n $other/com.elarni.traffic.TrafficActivity --es mode vpn")
                // The restart looks in ConnectivityManager for another app's VPN, listed a moment after its interface exists.
                val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
                ui.waitUntil(10_000) { otherVpn() && connectivity.allNetworks.any { network ->
                    connectivity.getNetworkCapabilities(network)?.let { it.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) && it.ownerUid != android.os.Process.myUid() } == true
                } }
                ui.waitUntil(10_000) { runCatching { ui.activityRule.scenario.state == Lifecycle.State.RESUMED }.getOrDefault(false) }
                ui.activity.startForegroundService(android.content.Intent(ui.activity, ElarniVpnService::class.java))
                Thread.sleep(3000)
                assertTrue("A restart took the VPN from another app", otherVpn())
                assertNotEquals("connected", repo.state.value.connection)
            } finally {
                shell("am force-stop $other")
                shell("appops set $other ACTIVATE_VPN default")
            }
        }
    }
    // Android starts an always-on VPN before establish(), while isAlwaysOn() still reads false; that start overrides an earlier Disconnect.
    @Test fun alwaysOnStartAfterDisconnectConnects() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Always-on%20fixture"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            connect()
            repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" && repo.engine.service == null }
            assertFalse(snapshot().data.optBoolean("connectionIntent"))
            // The system's always-on start carries the VpnService action.
            ui.activity.startForegroundService(android.content.Intent(VpnService.SERVICE_INTERFACE).setClass(ui.activity, ElarniVpnService::class.java))
            runCatching { ui.waitUntil(15_000) { repo.state.value.connection == "connected" } }
            assertEquals("An always-on start after Disconnect stayed down", "connected", repo.state.value.connection)
            assertTrue(snapshot().data.optBoolean("connectionIntent"))
        }
    }
    @Test fun failClosedTunnelEndsWithItsReason() {
        fun tunnelUp() = NetworkInterface.getNetworkInterfaces().asSequence().any { it.inetAddresses.asSequence().any { address -> address.hostAddress == "198.51.100.253" } }
        SocksFixture().use { upstream ->
            for (reason in listOf("server removed", "recovery turned off")) {
                call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Held"))
                call("select", obj("id" to snapshot().nodes.single().getString("id")))
                call("settings", obj("settings" to obj("onDemandEnabled" to true)))
                connect()
                // A taken SOCKS port fails every restart, so recovery holds the interface and drops traffic.
                ServerSocket().use { blocker ->
                    Native.call("stopXray")
                    blocker.bind(InetSocketAddress("127.0.0.1", snapshot().settings.getInt("socksPort")))
                    ui.waitUntil(15_000) { repo.state.value.connection == "failed" }
                    assertTrue(tunnelUp())
                    if (reason == "server removed") call("deleteSource", obj("id" to snapshot().sources.single().getString("id")))
                    else call("settings", obj("settings" to obj("onDemandEnabled" to false)))
                    runCatching { ui.waitUntil(10_000) { !tunnelUp() } }
                    assertFalse("The fail-closed tunnel outlived its reason: $reason", tunnelUp())
                }
                assertTrue(traffic("a", "tcp", httpPort).contains("direct:elarni-synthetic"))
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                snapshot().sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
            }
        }
    }

    @Test fun busyCancelKeepsAQueuedDisconnect() {
        SocksFixture().use { upstream -> ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { silent ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Primary\nsocks://127.0.0.1:${silent.localPort}#Silent"))
            val nodes = snapshot().nodes
            call("select", obj("id" to nodes.first { it.string("name") == "Primary" }.getString("id")))
            connect()
            // A probe through a server that never answers holds the catalog lock, so Disconnect queues behind it.
            val slow = nodes.first { it.string("name") == "Silent" }.getString("id")
            val probe = Executors.newSingleThreadExecutor().submit {
                runCatching { call("ping", obj("id" to slow, "protocol" to "proxy", "url" to "http://$fixtureHost:$httpPort/", "timeout" to 10, "expectedStatus" to 200, "expectedBody" to "")) }
            }
            ui.waitUntil(5_000) { repo.state.value.busy }
            // Disconnect, then the busy bar's Cancel.
            ui.runOnUiThread { repo.requestStop(); repo.cancel() }
            probe.get(15, java.util.concurrent.TimeUnit.SECONDS)
            runCatching { ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" } }
            assertEquals("Cancel dropped the queued Disconnect", "disconnected", repo.state.value.connection)
            assertFalse(Native.call("getXrayState").getBoolean("running"))
            // A subscription update's Cancel leaves a connection that is starting alone.
            runBlocking { repo.requestConnect() }
            repo.cancelUpdate()
            runCatching { ui.waitUntil(15_000) { repo.state.value.connection == "connected" } }
            assertEquals("The update's Cancel ended the start", "connected", repo.state.value.connection)
            // Nor the routing files a start downloads; the Cancel of a command ends those too.
            ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { stalled ->
                val request = obj("url" to "http://127.0.0.1:${stalled.localPort}/list", "resourceKind" to "domains")
                request.put("approvedChain", Native.cancellable("fetchResource", request).getJSONObject("warning").getJSONArray("chain"))
                val download = Executors.newSingleThreadExecutor().submit<String> {
                    try { Native.cancellable("fetchResource", request); "completed" } catch (error: AppFailure) { error.code }
                }
                stalled.soTimeout = 10_000
                stalled.accept().use {
                    repo.cancelUpdate()
                    assertThrows("The update's Cancel ended a list's download", java.util.concurrent.TimeoutException::class.java) {
                        download.get(1, java.util.concurrent.TimeUnit.SECONDS)
                    }
                    repo.cancel()
                    assertEquals("fetch_cancelled", download.get(10, java.util.concurrent.TimeUnit.SECONDS))
                }
            }
        } }
    }

    @Test fun automaticFallbackUsesRealHealthResponses() {
        // Three failed probes 30 s apart would spend 90 s waiting; the policy is the same at 1 s.
        Automation.healthInterval = 1.0
        try { SocksFixture(503).use { first -> SocksFixture().use { second ->
            call("import", obj("text" to "socks://127.0.0.1:${first.port}#Primary\nsocks://127.0.0.1:${second.port}#Fallback"))
            val catalog = snapshot()
            val primary = catalog.nodes.first { it.string("name") == "Primary" }.getString("id")
            val fallback = catalog.nodes.first { it.string("name") == "Fallback" }.getString("id")
            call("select", obj("id" to primary))
            call("automation", obj("configuration" to obj("schemaVersion" to 1, "enabled" to true, "policy" to "orderedFallback",
                "subscriptionID" to catalog.sources.single().getString("id"), "nodeIDs" to JSONArray(listOf(primary, fallback)),
                "targets" to JSONArray(listOf(obj("id" to "fixture", "url" to "http://$fixtureHost:$httpPort/health", "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic"))))))
            // Health checks and failover run while a destination review stays open; failover applies only its own change.
            call("import", obj("text" to reviewFeed)).getJSONObject("warning")
            connect()
            ui.waitUntil(30_000) { repo.state.value.catalog.string("selectedNodeId") == fallback && repo.state.value.connection == "connected" }
            assertEquals(1, snapshot().sources.size)
            assertTrue(first.requests >= 3)
            assertTrue(second.requests > 0)
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            runBlocking { repo.tick() }
            assertFalse(Native.call("getXrayState").getBoolean("running"))
        } } } finally { Automation.healthInterval = 30.0 }
    }

    // The tunnel's core has recovery's other servers and leaves a dead one by itself: no new start, and the selection follows.
    @Test fun coreLeavesADeadServerWithoutANewStart() {
        SocksFixture().use { first -> SocksFixture().use { second ->
            call("import", obj("text" to "socks://127.0.0.1:${first.port}#Primary\nsocks://127.0.0.1:${second.port}#Fallback"))
            val catalog = snapshot()
            val primary = catalog.nodes.first { it.string("name") == "Primary" }.getString("id")
            val fallback = catalog.nodes.first { it.string("name") == "Fallback" }.getString("id")
            call("select", obj("id" to primary))
            call("automation", obj("configuration" to obj("schemaVersion" to 1, "enabled" to true, "policy" to "orderedFallback",
                "subscriptionID" to catalog.sources.single().getString("id"), "nodeIDs" to JSONArray(listOf(primary, fallback)),
                "targets" to JSONArray(listOf(obj("id" to "fixture", "url" to "http://$fixtureHost:$httpPort/health", "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic"))))))
            connect()
            repeat(8) { assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic")) }
            assertEquals("The server in use carries the traffic", 0, second.requests)
            assertEquals(0, Native.call("readFailover").getJSONObject("status").getInt("switches"))
            first.close()
            // An app's connection that finds the server gone is what the core goes by. This app's own checks are 30 s apart
            // and take three to move, so within the wait only the core can.
            traffic("a", "tcp", httpPort, expectReply = false)
            ui.waitUntil(20_000) { repo.state.value.catalog.string("selectedNodeId") == fallback }
            assertEquals("connected", repo.state.value.connection)
            // A core that starts has moved nowhere yet: the one that ran is the one that moved.
            val moved = Native.call("readFailover")
            assertTrue("The tunnel started again: $moved", moved.optBoolean("running") && moved.getJSONObject("status").getInt("switches") == 1)
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            assertTrue(second.requests > 0)
            // Recovery turned off takes the other server out of the tunnel, which starts again for it.
            call("automation", obj("configuration" to Automation.defaults()))
            assertEquals("connected", repo.state.value.connection)
            assertEquals(fallback, snapshot().selected)
            assertFalse("The tunnel kept a server recovery may not use", Native.call("readFailover").optBoolean("running"))
        } }
    }

    // The core has the servers under other routing profiles too, each as the tunnel its own start would compile: its rules, its
    // DNS and its lists of the geofiles come into use with it, and no tunnel starts for the move.
    @Test fun coreMovesToAServerUnderAnotherRoutingProfileWithItsRules() {
        // The backup answers at its own address only: under the first server's pin of the name they share, nothing would.
        SocksFixture().use { first -> SocksFixture(address = "127.0.0.2").use { second -> HTTPFixture().use { feed -> HTTPFixture().use { lists ->
            // The two addresses the traffic fixture sends to, a list each.
            val host = fixtureHost.split(".").map(String::toInt)
            lists.binary = ip("AA", host[0], host[1], host[2]) + ip("BB", 198, 18, 0)
            // Each profile blocks a list the other carries, both from one link. The first one's files are reduced before the
            // second profile is there. A rule reads the address a connection goes to, not one its name would be looked up as.
            fun profile(name: String, vararg blocked: String) = obj("Name" to name, "DomainStrategy" to "AsIs", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1",
                "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8", "Geoipurl" to lists.url, "UseChunkFiles" to "true", "BlockIp" to JSONArray(blocked.toList())).toString()
            fun route(name: String, blocked: String): String {
                call("saveRouting", obj("text" to profile(name, blocked)))
                val id = snapshot().routes.single { it.string("name") == name }.getString("id")
                var result = call("refreshGeofiles", obj("id" to id))
                while (result.has("warning")) result = call("approveResource", obj("token" to result.getJSONObject("warning").getString("token")))
                assertEquals("ready", snapshot().route(id).getString("geofileStatus"))
                return id
            }
            val own = route("Primary route", "geoip:bb")
            val reduced = snapshot().route(own).getString("assetRevision")
            val other = route("Backup route", "geoip:aa")
            fun server(name: String, port: Int, address: String) = obj("remarks" to name, "dns" to obj("hosts" to obj("node.backup.test" to address)),
                "outbounds" to JSONArray(listOf(obj("tag" to "proxy", "protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "node.backup.test", "port" to port))))))))
            call("import", obj("text" to server("Primary", first.port, "127.0.0.1").toString()))
            feed.body = JSONArray(listOf(server("Backup", second.port, "127.0.0.2"))).toString()
            call("approveSource", obj("token" to call("import", obj("text" to feed.url)).getJSONObject("warning").getString("token")))
            val catalog = snapshot()
            val local = catalog.sources.single { it.string("url") != feed.url }; val provider = catalog.sources.single { it.string("url") == feed.url }
            val primary = local.objects("nodes").single().getString("id"); val backup = provider.objects("nodes").single().getString("id")
            call("assignRouting", obj("id" to local.getString("id"), "routeId" to own))
            call("assignRouting", obj("id" to provider.getString("id"), "routeId" to other))
            call("select", obj("id" to primary))
            // The page a server is checked by is in neither list: each profile sends it through its server.
            call("automation", obj("configuration" to obj("schemaVersion" to 1, "enabled" to true, "policy" to "orderedFallback",
                "subscriptionID" to local.getString("id"), "nodeIDs" to JSONArray(listOf(primary, backup)),
                "targets" to JSONArray(listOf(obj("id" to "fixture", "url" to "http://198.18.77.2:$httpPort/health", "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic"))))))
            connect()
            assertEquals("The core holds no server under other rules", listOf(primary, backup), repo.engine.coreNodes?.values?.toList())
            assertNotEquals("The files still lack the other profile's list", reduced, snapshot().route(own).getString("assetRevision"))
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            assertEquals("The server in use carries the traffic", 0, second.requests)
            // The first server's rules: the list the second blocks passes, its own is blocked.
            assertEquals("proxy:elarni-udp-fixture", traffic("b", "udp", udpPort))
            assertEquals("", traffic("b", "udp", udpPort, "198.18.0.81", expectReply = false))
            assertEquals(0, Native.call("readFailover").getJSONObject("status").getInt("switches"))
            first.close()
            traffic("a", "tcp", httpPort, expectReply = false)
            ui.waitUntil(20_000) { repo.state.value.catalog.string("selectedNodeId") == backup }
            assertEquals("connected", repo.state.value.connection)
            val moved = Native.call("readFailover")
            assertTrue("The tunnel started again: $moved", moved.optBoolean("running") && moved.getJSONObject("status").getInt("switches") == 1)
            // Its rules came with it.
            assertTrue(traffic("a", "tcp", httpPort, "198.18.0.81").contains("proxy:elarni-synthetic"))
            assertTrue(second.requests > 0)
            assertEquals("proxy:elarni-udp-fixture", traffic("b", "udp", udpPort, "198.18.0.81"))
            assertEquals("", traffic("b", "udp", udpPort, expectReply = false))
            // The core still holds the first server as its own tunnel, and reads that one's geofiles: an edit of its rules is
            // one of the tunnel, wherever the selection is. Its files wait for a start under it, so it stands behind nobody.
            call("saveRouting", obj("id" to own, "text" to profile("Primary route", "geoip:bb", "198.18.99.0/24")))
            assertEquals("connected", repo.state.value.connection)
            assertEquals(backup, snapshot().selected)
            assertFalse("The tunnel kept rules its first server no longer has", Native.call("readFailover").optBoolean("running"))
            assertEquals("", traffic("b", "udp", udpPort, expectReply = false))
        } } } }
    }

    @Test fun healthNeedsOnlyOnePassingTarget() {
        Automation.healthInterval = 1.0
        try { SocksFixture().use { first -> SocksFixture().use { second ->
            call("import", obj("text" to "socks://127.0.0.1:${first.port}#Primary\nsocks://127.0.0.1:${second.port}#Fallback"))
            val catalog = snapshot()
            val primary = catalog.nodes.first { it.string("name") == "Primary" }.getString("id")
            val fallback = catalog.nodes.first { it.string("name") == "Fallback" }.getString("id")
            call("select", obj("id" to primary))
            // The second target never serves its expected body; desktop and macOS stay while any target passes.
            call("automation", obj("configuration" to obj("schemaVersion" to 1, "enabled" to true, "policy" to "orderedFallback",
                "subscriptionID" to catalog.sources.single().getString("id"), "nodeIDs" to JSONArray(listOf(primary, fallback)),
                "targets" to JSONArray(listOf(obj("id" to "fixture", "url" to "http://$fixtureHost:$httpPort/health", "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic"),
                    obj("id" to "unreachable", "url" to "http://198.18.0.99/health", "expectedStatus" to 200, "expectedBody" to "never served"))))))
            connect()
            // A server that passed is checked again only once traffic leaves: a SOCKS greeting to the listener counts.
            val socks = snapshot().settings.getInt("socksPort")
            fun send() { runCatching { Socket("127.0.0.1", socks).use { it.soTimeout = 2000; it.getOutputStream().write(byteArrayOf(5, 1, 0)); it.getInputStream().read() } } }
            ui.waitUntil(30_000) { send(); repo.state.value.catalog.string("selectedNodeId") != primary || first.requests >= 6 }
            assertEquals("One failing target switched servers", primary, repo.state.value.catalog.string("selectedNodeId"))
            assertEquals("connected", repo.state.value.connection)
            // With the primary gone, the fallback qualifies on the target that still answers.
            first.close()
            ui.waitUntil(30_000) { send(); repo.state.value.catalog.string("selectedNodeId") == fallback && repo.state.value.connection == "connected" }
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
        } } } finally { Automation.healthInterval = 30.0 }
    }

    @Test fun connectedSaysWhenTheServerPassesNoTraffic() {
        Automation.livenessInterval = 1.0
        Automation.livenessTargets = JSONArray(listOf(obj("id" to "fixture", "url" to "http://$fixtureHost:$httpPort/health", "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic")))
        try {
            val port = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            call("import", obj("text" to "socks://127.0.0.1:$port#Gone"))
            // "connected" means only that the core runs; a server that passes nothing must say so.
            connect()
            ui.waitUntil(20_000) { repo.state.value.liveness == "noTraffic" }
            assertEquals("connected", repo.state.value.connection)
            // Home and the notification say so.
            val manager = ui.activity.getSystemService(android.app.NotificationManager::class.java)
            fun notified(text: String) = manager.activeNotifications.any { it.id == 1 && it.notification.extras.getString(android.app.Notification.EXTRA_TEXT) == text }
            ui.waitUntil(5000) { notified("VPN connected · server passes no traffic") }
            ui.waitUntil(5000) { ui.onAllNodesWithText("Connected · no traffic").fetchSemanticsNodes().isNotEmpty() }
            // A failed check is repeated each interval and clears once traffic passes.
            SocksFixture(port = port).use {
                ui.waitUntil(20_000) { repo.state.value.liveness == "ok" }
                ui.waitUntil(5000) { notified("VPN connected") && ui.onAllNodesWithText("Connected").fetchSemanticsNodes().isNotEmpty() }
            }
            // The server is gone again while traffic still leaves. Listener replies and direct
            // routes keep the downlink moving without it, so they cannot keep it "ok".
            val socks = snapshot().settings.getInt("socksPort")
            ui.waitUntil(20_000) {
                Socket("127.0.0.1", socks).use { it.soTimeout = 2000; it.getOutputStream().write(byteArrayOf(5, 1, 0)); assertEquals(5, it.getInputStream().read()) }
                repo.state.value.liveness == "noTraffic"
            }
        } finally { Automation.livenessInterval = 60.0; Automation.livenessTargets = Automation.defaultTargets }
    }

    // A server whose own configuration sends everything Direct: Home and the notification say that it is not used, whatever the
    // checks find, and the Routing page's last step shows where its traffic goes. A server that is used takes the words back.
    @Test fun connectedSaysWhenTheServerIsNotUsed() {
        SocksFixture().use { upstream ->
            val direct = obj("tag" to "direct", "protocol" to "freedom")
            val server = obj("tag" to "proxy", "protocol" to "socks", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "127.0.0.1", "port" to upstream.port)))))
            fun select(name: String, vararg outbounds: JSONObject) {
                call("import", obj("text" to obj("remarks" to name, "outbounds" to JSONArray(outbounds.toList())).toString()))
                call("select", obj("id" to snapshot().nodes.single { it.string("name") == name }.getString("id")))
            }
            val manager = ui.activity.getSystemService(android.app.NotificationManager::class.java)
            fun notified(text: String) = manager.activeNotifications.any { it.id == 1 && it.notification.extras.getString(android.app.Notification.EXTRA_TEXT) == text }
            fun shows(text: String) = ui.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
            select("Direct first", direct, server)
            connect()
            ui.waitUntil(5000) { notified("VPN connected · server not used") }
            ui.waitUntil(5000) { shows("Connected · server not used") && shows("Sites see your real address") }
            ui.onNode(hasText("Routing") and hasClickAction()).performClick()
            ui.waitUntil(10_000) {
                runCatching { ui.onNode(hasScrollToNodeAction()).performScrollToNode(hasTestTag("routing-step-other")) }
                shows("By the server configuration's rules")
            }
            ui.onNode(hasText("Home") and hasClickAction()).performClick()
            select("Server first", server, direct)
            ui.waitUntil(15_000) { repo.state.value.connection == "connected" && notified("VPN connected") && shows("Connected") }
            assertFalse(shows("Connected · server not used"))
        }
    }

    @Test fun connectedReviewsPreferencesAndServerRemoval() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Removal%20fixture"))
            val node = snapshot().nodes.single().getString("id")
            call("select", obj("id" to node))
            // A resource approval built before Connect holds the pre-Connect catalog snapshot and expires cleanly on Connect...
            call("saveRouting", obj("text" to obj("Name" to "Review", "RemoteDNSType" to "DoU", "RemoteDNSIP" to "1.1.1.1",
                "DomesticDNSType" to "DoU", "DomesticDNSIP" to "8.8.8.8", "Geositeurl" to reviewFeed).toString()))
            val reviewRoute = snapshot().routes.single().getString("id")
            val resourceWarning = call("refreshGeofiles", obj("id" to reviewRoute)).getJSONObject("warning")
            connect()
            val refused = try { call("approveResource", obj("token" to resourceWarning.getString("token"))); "approved" } catch (error: AppFailure) { error.code }
            assertEquals("approval_expired", refused)
            assertTrue(snapshot().data.optBoolean("connectionIntent"))
            call("deleteRouting", obj("id" to reviewRoute))
            // ...while a subscription approval built before Connect stays open and rebases onto the connected catalog.
            repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            HTTPFixture().use { feed ->
                feed.body = "socks://127.0.0.1:${upstream.port}#Approved%20after%20connect"
                val subWarning = call("import", obj("text" to feed.url)).getJSONObject("warning")
                connect()
                assertEquals(subWarning.getString("token"), repo.state.value.approval?.string("token"))
                call("approveSource", obj("token" to subWarning.getString("token")))
                assertTrue(snapshot().data.optBoolean("connectionIntent"))
                assertEquals("connected", repo.state.value.connection)
                val addedSource = snapshot().sources.single { it.string("url") == feed.url }.getString("id")
                call("deleteSource", obj("id" to addedSource))
            }
            // Settings the running core does not read keep it, and with it every connection and counter.
            assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
            ui.waitUntil(6000) { Native.call("getRuntimeMetrics").optLong("uplinkBytes") > 0 }
            for (value in listOf(true, false)) {
                val counted = Native.call("getRuntimeMetrics").getLong("uplinkBytes")
                call("settings", obj("settings" to obj("onDemandEnabled" to value, "disconnectOnSleep" to value, "monitoringEnabled" to value, "launchAtBoot" to value,
                    "logLevel" to if (value) "debug" else "warning")))
                assertEquals("connected", repo.state.value.connection)
                assertEquals(if (value) "debug" else "warning", Native.call("readLogs").getString("level"))
                assertTrue("Preference saves must keep the running core", Native.call("getRuntimeMetrics").getLong("uplinkBytes") >= counted)
            }
            // Deleting the connected server's source stops the service, and its notification goes with it.
            val manager = ui.activity.getSystemService(android.app.NotificationManager::class.java)
            ui.waitUntil(5000) { manager.activeNotifications.any { it.id == 1 } }
            call("deleteSource", obj("id" to snapshot().sources.single().getString("id")))
            ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" && repo.engine.service == null }
            try { ui.waitUntil(5000) { manager.activeNotifications.none { it.id == 1 } } }
            catch (error: androidx.compose.ui.test.ComposeTimeoutException) {
                throw AssertionError("The notification stayed without its service: " + manager.activeNotifications.filter { it.id == 1 }
                    .map { it.notification.extras.getString(android.app.Notification.EXTRA_TEXT) }, error)
            }
            assertFalse(snapshot().data.optBoolean("connectionIntent"))
        }
    }

    @Test fun homeWidgetShowsSpeedAndControlsTheConnection() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Widget%20fixture"))
            val node = snapshot().nodes.single().getString("id")
            call("select", obj("id" to node))
            val context = ui.activity.applicationContext
            shell("appops set ${context.packageName} ACTIVATE_VPN allow")
            // A launcher holds this grant; the test's own host binds the widget as a launcher would.
            // The user is uid / 100000; "--user current" gets the command killed on API 30 and 36.
            shell("appwidget grantbind --package ${context.packageName} --user ${android.os.Process.myUid() / 100_000}")
            val manager = android.appwidget.AppWidgetManager.getInstance(context)
            val host = android.appwidget.AppWidgetHost(context, 4242)
            ui.runOnUiThread { host.startListening() }
            try {
                val id = host.allocateAppWidgetId()
                assertTrue("Widget not bound", manager.bindAppWidgetIdIfAllowed(id, android.content.ComponentName(context, ConnectionWidget::class.java)))
                val view = ui.runOnUiThread { host.createView(context, id, manager.getAppWidgetInfo(id)) }
                // The host applies each update the app sends; null is a hidden line.
                fun text(viewId: Int) = ui.runOnUiThread { view.findViewById<android.widget.TextView>(viewId)?.takeIf { it.visibility == android.view.View.VISIBLE }?.text?.toString() }
                fun press() = ui.runOnUiThread { assertTrue(view.findViewById<android.view.View>(R.id.widget_button).performClick()) }
                ui.waitUntil(10_000) { text(R.id.widget_status) == "Disconnected" && text(R.id.widget_button) == "Connect" }
                assertEquals("Widget fixture", text(R.id.widget_server))
                assertNull(text(R.id.widget_speed))
                press()
                ui.waitUntil(15_000) { repo.state.value.connection == "connected" && text(R.id.widget_status) == "Connected" && text(R.id.widget_button) == "Disconnect" }
                assertTrue(snapshot().data.optBoolean("connectionIntent"))
                // Live traffic monitoring stays off: a widget on screen is reason enough to read the counters.
                assertFalse(snapshot().settings.optBoolean("monitoringEnabled"))
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                ui.waitUntil(10_000) { text(R.id.widget_speed)?.matches(Regex("^↓ (?!0 B/s).+/s · ↑ .+/s$")) == true }
                press()
                ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" && text(R.id.widget_status) == "Disconnected" && text(R.id.widget_speed) == null }
                assertFalse(snapshot().data.optBoolean("connectionIntent"))
                // Without a server, the button opens the app to choose one.
                call("deleteSource", obj("id" to snapshot().sources.single().getString("id")))
                ui.waitUntil(10_000) { text(R.id.widget_status) == "Choose a server in Elarni" && text(R.id.widget_server) == null && text(R.id.widget_button) == "Open" }
                press()
                ui.waitUntil(10_000) { ui.activity.intent.action == "com.elarni.OPEN_CONNECT" }
            } finally {
                // Deleting first: API 30's stopListening throws on a widget id that was never bound.
                host.deleteHost()
                ui.runOnUiThread { host.stopListening() }
            }
        }
    }

    /** Sends [size] bytes up through the running core's SOCKS listener to the server, as an app's upload does. */
    private fun upload(size: Int) {
        val proxy = URI(Engine.fetchProxy!!)
        val (user, password) = proxy.userInfo.split(":").map { it.toByteArray() }
        Socket(proxy.host, proxy.port).use { socket ->
            socket.soTimeout = 5000
            val input = DataInputStream(socket.getInputStream()); val output = socket.getOutputStream()
            fun read(count: Int) = ByteArray(count).also(input::readFully)
            output.write(byteArrayOf(5, 1, 2)); assertEquals("SOCKS method", 2, read(2)[1].toInt())
            output.write(byteArrayOf(1, user.size.toByte()) + user + byteArrayOf(password.size.toByte()) + password)
            assertEquals("SOCKS login", 0, read(2)[1].toInt())
            output.write(byteArrayOf(5, 1, 0, 1) + java.net.InetAddress.getByName(fixtureHost).address + byteArrayOf((httpPort ushr 8).toByte(), httpPort.toByte()))
            val reply = read(4); assertEquals("SOCKS connect", 0, reply[1].toInt())
            read(when (reply[3].toInt()) { 1 -> 4; 4 -> 16; else -> input.readUnsignedByte() } + 2)
            // SocksFixture reads the request's lines before it answers and closes.
            output.write("GET / HTTP/1.1\r\nX-Fill: ${"x".repeat(size)}\r\n\r\n".toByteArray())
            while (input.read() != -1) { }
        }
    }

    // A recovery round holds the repository lock for up to a minute (inside the service tick itself), and a server test
    // holds it for its timeout. Traffic sampling runs on its own 2 s job so Home's and the widget's speed keep updating
    // in both cases.
    @Test fun speedKeepsUpdatingWhileACommandHoldsTheLock() {
        Automation.healthInterval = 1.0
        Automation.roundProbeTimeout = 2
        try { SocksFixture().use { upstream -> ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { silent ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Primary\nsocks://127.0.0.1:${silent.localPort}#Silent1\nsocks://127.0.0.1:${silent.localPort}#Silent2\nsocks://127.0.0.1:${silent.localPort}#Silent3"))
            val catalog = snapshot()
            val nodes = catalog.nodes
            val primary = nodes.first { it.string("name") == "Primary" }.getString("id")
            val silents = nodes.filter { it.string("name").startsWith("Silent") }.map { it.getString("id") }
            call("select", obj("id" to primary))
            connect()
            // Monitoring stays off: Home in front is reason enough to read the counters.
            assertFalse(snapshot().settings.optBoolean("monitoringEnabled"))
            val fast = 100_000L
            ui.waitUntil(10_000) { repo.state.value.rate.let { it != null && it.up < fast } }
            // 1. A command holding the repository lock (injected wait, as in e_systemPagesAnswerWhileACommandHoldsTheLock).
            val held = java.util.concurrent.CountDownLatch(1)
            val release = java.util.concurrent.CountDownLatch(1)
            val executor = Executors.newSingleThreadExecutor()
            val holder = executor.submit {
                runCatching { runBlocking { repo.execute("read", unless = { held.countDown(); release.await(); true }) } }
            }
            try {
                assertTrue("The command never took the lock", held.await(10, java.util.concurrent.TimeUnit.SECONDS))
                try { ui.waitUntil(10_000) { upload(256 * 1024); repo.state.value.rate.let { it != null && it.up >= fast } } }
                catch (_: androidx.compose.ui.test.ComposeTimeoutException) { }
                val rate = repo.state.value.rate
                assertTrue("The speed stood still while the command held the lock: $rate", rate != null && rate.up >= fast)
                assertTrue("The speed moved only once the command ended", !holder.isDone)
            } finally {
                release.countDown()
                holder.get(10, java.util.concurrent.TimeUnit.SECONDS)
                executor.shutdown()
            }
            // 2. The service's own monitor tick probes 3 silent candidates (short injected 2 s timeout each) while holding the lock.
            ui.waitUntil(10_000) { repo.state.value.rate.let { it != null && it.up < fast } }
            call("automation", obj("configuration" to obj("schemaVersion" to 1, "enabled" to true, "policy" to "lowestLatency",
                "subscriptionID" to catalog.sources.single().getString("id"), "nodeIDs" to JSONArray(listOf(primary) + silents),
                "targets" to JSONArray(listOf(obj("id" to "fixture", "url" to "http://$fixtureHost:$httpPort/health", "expectedStatus" to 200, "expectedBody" to "proxy:elarni-synthetic"))))))
            // Any uplink makes the health check due on the service's own tick, which then enters the optimization round.
            fun tickHoldsLock() = !repo.state.value.working &&
                runBlocking { kotlinx.coroutines.withTimeoutOrNull(150) { repo.execute("read") } } == null
            ui.waitUntil(15_000) { upload(1024); tickHoldsLock() }
            try { ui.waitUntil(10_000) { upload(256 * 1024); repo.state.value.rate.let { it != null && it.up >= fast } } }
            catch (_: androidx.compose.ui.test.ComposeTimeoutException) { }
            val roundRate = repo.state.value.rate
            assertTrue("The speed stood still while the service tick probed candidates: $roundRate", roundRate != null && roundRate.up >= fast)
            assertTrue("The speed moved only once the service tick's round ended", tickHoldsLock())
        } } } finally {
            // Cancel any in-flight round and wait for disconnect so it never holds the lock into the next test.
            repo.requestStop()
            ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            Automation.healthInterval = 30.0
            Automation.roundProbeTimeout = 5
        }
    }

    @Test fun untrustedWiFiConnectsOncePerJoin() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Wi-Fi%20fixture"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            val context = ui.activity.applicationContext
            shell("appops set ${context.packageName} ACTIVATE_VPN allow")
            listOf("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION").forEach { shell("pm grant ${context.packageName} android.permission.$it") }
            shell("cmd location set-location-enabled true")
            assertTrue(WiFiRule.namesAllowed(context))
            // The emulator's access point; Wi-Fi coming back joins it again as a new network.
            fun network() = Regex("connected to \"(.+?)\"").find(shell("cmd wifi status"))?.groupValues?.get(1)
            val ssid = joinedWiFi()
            val seen = context.getSharedPreferences("wifi-rule", android.content.Context.MODE_PRIVATE)
            seen.edit().clear().commit()
            fun join() = seen.getString("join", null)
            // After a few quick toggles Android may hold back autojoin (API 30 did); joining by name does not wait for it.
            fun wifiOn() {
                // In CI Wi-Fi was still off 10 s after one command, four times; the command is safe to repeat.
                ui.waitUntil(30_000) { shell("cmd wifi set-wifi-enabled enabled"); shell("cmd wifi status").contains("Wifi is enabled") }
                shell("cmd wifi connect-network $ssid open"); ui.waitUntil(30_000) { network() != null }
            }
            fun rejoin(): String? {
                val before = join()
                shell("cmd wifi set-wifi-enabled disabled"); ui.waitUntil(15_000) { network() == null }
                wifiOn()
                return before
            }
            // The watch is set once mobile data is in the background, and it stays foreground while any app asks for it:
            // a timeout names who did.
            fun leaveWatch() = try { ui.waitUntil(125_000) { WiFiRule.watching == "leave" } } catch (error: androidx.compose.ui.test.ComposeTimeoutException) {
                val asking = shell("dumpsys connectivity").lineSequence().filter { " REQUEST id=" in it && "Transports: CELLULAR" in it }.joinToString("\n") { it.trim() }
                throw AssertionError("The leave watch was not set (watching=${WiFiRule.watching}); mobile data is asked for by:\n$asking", error)
            }
            fun rule(on: Boolean, trusted: List<String>) = call("settings", obj("settings" to obj("connectOnUntrustedWiFi" to on, "trustedWiFiNetworks" to JSONArray(trusted))))
            // The emulator's Google app asks for mobile data of its own, at times for minutes after Wi-Fi changes; that
            // keeps mobile data foreground, and the rule cannot ask to be told of leaving Wi-Fi until it is not.
            val google = "com.google.android.googlequicksearchbox"
            // This test is about the reports that reach a killed process; a callback hears of every change before them.
            WiFiRule.reports = emptySet()
            try {
                shell("pm disable-user --user 0 $google")
                // Turning it on counts the network already joined; a trusted one stays as it is.
                rule(true, listOf(ssid))
                ui.waitUntil(15_000) { join() != null }
                assertEquals("disconnected", repo.state.value.connection)
                // On Wi-Fi, Android reports leaving it; that report asks for the next join. Both reach a killed process.
                // Mobile data stays foreground for a while after Wi-Fi comes back, as after an earlier run's last join;
                // WiFiRule.arm looks again every 5 s for up to 2 minutes, so wait as long as it does.
                leaveWatch()
                rule(true, emptyList())
                var before = rejoin()
                ui.waitUntil(15_000) { join() != before }
                ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
                assertTrue(snapshot().data.optBoolean("connectionIntent"))
                // The join connects while the default network still moves from mobile data to Wi-Fi.
                awaitConnectedOnWiFi()
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                // A Disconnect holds on this network, even when the rule reads the network again.
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                runBlocking { WiFiRule.arm(context as ElarniApplication) }
                assertEquals("disconnected", repo.state.value.connection)
                // In the background, the next join connects: VPN consent allows the service to start. Mobile data
                // stays foreground for a while after a join, and leaving is watched once it drops back.
                leaveWatch()
                shell("input keyevent KEYCODE_HOME")
                before = rejoin()
                ui.waitUntil(15_000) { join() != before }
                ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                rule(true, listOf(ssid))
                // As before the joins above: the next join is asked for when Android reports leaving this one.
                leaveWatch()
                before = rejoin()
                ui.waitUntil(15_000) { join() != before }
                Thread.sleep(2000)
                assertEquals("A trusted join stays disconnected", "disconnected", repo.state.value.connection)
                // Turning the rule on counts the network already joined as a new join.
                rule(false, emptyList()); rule(true, emptyList())
                ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                rule(false, emptyList())
                ui.waitUntil(5000) { WiFiRule.watching == null }
                before = rejoin()
                Thread.sleep(3000)
                assertEquals("Off, joins go unread", before, join())
                assertEquals("disconnected", repo.state.value.connection)
            } finally {
                // Later tests need Wi-Fi joined; the test's own failure, if any, stays the one reported.
                runCatching { wifiOn() }
                shell("pm enable --user 0 $google")
                rule(false, emptyList())
                awaitWiFiAlone()
                WiFiRule.reports = setOf("process", "service")
                // ActivityScenario tracks lifecycle by its MAIN/LAUNCHER launch Intent.
                shell("am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n ${context.packageName}/com.elarni.MainActivity")
                ui.runOnUiThread { ui.activity.intent = launchIntent }
                ui.waitUntil(5000) { ui.activityRule.scenario.state == Lifecycle.State.RESUMED }
            }
        }
    }

    /** Without mobile data Android reports neither leaving Wi-Fi nor the next join to a process that is not running:
     *  a callback hears of both, in the watch service's process whenever the VPN service is not running. */
    @Test fun untrustedWiFiConnectsAtOnceWithoutMobileData() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Wi-Fi%20fixture"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            val context = ui.activity.applicationContext
            shell("appops set ${context.packageName} ACTIVATE_VPN allow")
            listOf("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION").forEach { shell("pm grant ${context.packageName} android.permission.$it") }
            shell("cmd location set-location-enabled true")
            assertTrue(WiFiRule.namesAllowed(context))
            fun network() = Regex("connected to \"(.+?)\"").find(shell("cmd wifi status"))?.groupValues?.get(1)
            val ssid = joinedWiFi()
            val seen = context.getSharedPreferences("wifi-rule", android.content.Context.MODE_PRIVATE)
            seen.edit().clear().commit()
            fun join() = seen.getString("join", null)
            fun wifiOn() {
                ui.waitUntil(30_000) { shell("cmd wifi set-wifi-enabled enabled"); shell("cmd wifi status").contains("Wifi is enabled") }
                shell("cmd wifi connect-network $ssid open"); ui.waitUntil(30_000) { network() != null }
            }
            val connectivity = context.getSystemService(android.net.ConnectivityManager::class.java)
            @Suppress("DEPRECATION") fun mobileData() = connectivity.allNetworks.any { connectivity.getNetworkCapabilities(it)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) == true }
            @Suppress("DEPRECATION") fun held() = context.getSystemService(android.app.ActivityManager::class.java).getRunningServices(Int.MAX_VALUE)
                .any { it.service.className == WiFiWatchService::class.java.name && it.foreground }
            fun rule(on: Boolean, trusted: List<String>) = call("settings", obj("settings" to obj("connectOnUntrustedWiFi" to on, "trustedWiFiNetworks" to JSONArray(trusted))))
            try {
                shell("svc data disable"); ui.waitUntil(30_000) { !mobileData() }
                rule(true, listOf(ssid))
                ui.waitUntil(15_000) { join() != null }
                assertEquals("disconnected", repo.state.value.connection)
                rule(true, emptyList())
                val before = join()
                shell("cmd wifi set-wifi-enabled disabled"); ui.waitUntil(15_000) { network() == null }
                wifiOn()
                ui.waitUntil(15_000) { join() != before }
                ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
                // Connected, the VPN service keeps the app's process and shows the one notification.
                ui.waitUntil(10_000) { !held() }
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                ui.waitUntil(10_000) { held() }
                // The watch service's report alone connects: it is all a stopped app has.
                WiFiRule.reports = setOf("service")
                runBlocking { WiFiRule.arm(context as ElarniApplication) }
                assertEquals("disconnected", repo.state.value.connection)
                val second = join()
                shell("cmd wifi set-wifi-enabled disabled"); ui.waitUntil(15_000) { network() == null }
                wifiOn()
                ui.waitUntil(15_000) { join() != second }
                ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                rule(false, emptyList())
                ui.waitUntil(10_000) { !held() }
            } finally {
                WiFiRule.reports = setOf("process", "service")
                shell("svc data enable")
                // Later tests need Wi-Fi joined; the test's own failure, if any, stays the one reported.
                runCatching { wifiOn() }
                rule(false, emptyList())
                awaitWiFiAlone()
            }
        }
    }

    @Test fun launcherShortcutsAndOtherAppsControlTheConnection() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Shortcut%20fixture"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            val context = ui.activity.applicationContext
            shell("appops set ${context.packageName} ACTIVATE_VPN allow")
            // A long press on the launcher icon offers these; the launcher starts them as Elarni, without a link confirmation.
            val shortcuts = context.getSystemService(android.content.pm.ShortcutManager::class.java).dynamicShortcuts.associateBy { it.id }
            assertEquals(setOf("connect", "disconnect"), shortcuts.keys)
            context.startActivity(android.content.Intent(shortcuts.getValue("connect").intent).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
            ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
            context.startActivity(android.content.Intent(shortcuts.getValue("disconnect").intent).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
            ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
            assertFalse(snapshot().data.optBoolean("connectionIntent"))
            // Automation apps send explicit broadcasts while Elarni is in the background. am broadcast returns once the receiver finishes.
            fun send(action: String, key: String = snapshot().data.string("externalControlKey")) = assertTrue(shell("am broadcast -a com.elarni.action.$action -n ${context.packageName}/com.elarni.RemoteControl" +
                (if (key.isEmpty()) "" else " --es key $key")).contains("Broadcast completed"))
            shell("input keyevent KEYCODE_HOME")
            try {
                send("CONNECT")
                assertEquals("Other apps control the connection only once allowed", "disconnected", repo.state.value.connection)
                assertFalse(snapshot().data.optBoolean("connectionIntent"))
                call("settings", obj("settings" to obj("allowExternalControl" to true)))
                val first = snapshot().data.string("externalControlKey")
                assertTrue("Allowing other apps makes their key", first.length >= 22)
                call("newControlKey")
                val second = snapshot().data.string("externalControlKey")
                assertNotEquals(first, second)
                val events = repo.state.value.event
                // Broadcasts without the current key are ignored, and quietly: the user did nothing wrong.
                for (key in listOf("", "wrong", first)) {
                    send("CONNECT", key)
                    assertEquals("A broadcast with the key \"$key\" connected", "disconnected", repo.state.value.connection)
                }
                assertEquals(events, repo.state.value.event)
                call("settings", obj("settings" to obj("allowExternalControl" to false)))
                call("settings", obj("settings" to obj("allowExternalControl" to true)))
                assertEquals("Turning the setting off and on keeps the key", second, snapshot().data.string("externalControlKey"))
                send("CONNECT"); ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
                send("TOGGLE"); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                send("TOGGLE"); ui.waitUntil(15_000) { repo.state.value.connection == "connected" }
                send("DISCONNECT"); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                assertFalse(snapshot().data.optBoolean("connectionIntent"))
            } finally {
                // ActivityScenario tracks lifecycle by its MAIN/LAUNCHER launch Intent.
                shell("am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n ${context.packageName}/com.elarni.MainActivity")
                ui.runOnUiThread { ui.activity.intent = launchIntent }
                ui.waitUntil(5000) { ui.activityRule.scenario.state == Lifecycle.State.RESUMED }
            }
        }
    }

    @Test fun platformTileNotificationAndNetworkRecovery() {
        SocksFixture().use { upstream ->
            call("import", obj("text" to "socks://127.0.0.1:${upstream.port}#Platform%20fixture"))
            call("select", obj("id" to snapshot().nodes.single().getString("id")))
            call("settings", obj("settings" to obj("onDemandEnabled" to true)))
            connect()
            val tile = "com.elarni.debug/com.elarni.ElarniTileService"
            // The tile's updates since the last click, oldest first, as (state, label): SystemUI's QS log shows
            // Tile.STATE_INACTIVE as 1 and STATE_ACTIVE as 2. The log keeps earlier runs, hence the click.
            fun tileUpdates(): List<Pair<String, String>> = Regex("custom\\(${Regex.escape(tile)}\\)\\] Tile updated\\. Label=(.*?)\\. State=(\\d)")
                .findAll(shell("dumpsys activity service com.android.systemui").substringAfterLast("custom($tile)] Tile clicked"))
                .map { it.groupValues[2] to it.groupValues[1] }.toList()
            // The tile names the server in use only while SystemUI listens to it: when listening stops, it puts
            // the generic name back, so the lock screen never shows a server. Look for [label] since the tile
            // last showed another state.
            fun awaitTile(connection: String, state: String, label: String, timeout: Long) = try {
                ui.waitUntil(timeout) { repo.state.value.connection == connection &&
                    tileUpdates().let { updates -> (state to label) in updates.drop(updates.indexOfLast { it.first != state } + 1) } }
            } catch (error: androidx.compose.ui.test.ComposeTimeoutException) {
                throw AssertionError("Wanted $connection with tile state $state and label $label: connection=${repo.state.value.connection} " +
                    "tile=${tileUpdates()} error=${repo.state.value.error}", error)
            }
            shell("cmd statusbar add-tile $tile")
            try {
                // From the home screen, Android 14+ limits background foreground-service starts.
                shell("input keyevent KEYCODE_HOME")
                shell("cmd statusbar expand-settings")
                Thread.sleep(800)
                shell("cmd statusbar click-tile $tile")
                awaitTile("disconnected", "1", "Elarni", 10_000)
                shell("cmd statusbar click-tile $tile")
                awaitTile("connected", "2", "Platform fixture", 15_000)
                // With consent granted, the tile connects in place instead of opening the app.
                assertTrue(ui.activity.intent.action != "com.elarni.OPEN_CONNECT")
                shell("cmd statusbar collapse")
                // Not listened to, the tile keeps no server name.
                ui.waitUntil(5000) { tileUpdates().lastOrNull() == ("2" to "Elarni") }
                // ActivityScenario tracks lifecycle by its MAIN/LAUNCHER launch Intent.
                shell("am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n ${ui.activity.packageName}/com.elarni.MainActivity")
                ui.runOnUiThread { ui.activity.intent = launchIntent }
                ui.waitUntil(5000) { ui.activityRule.scenario.state == Lifecycle.State.RESUMED }
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                val manager = ui.activity.getSystemService(android.app.NotificationManager::class.java)
                ui.waitUntil(5000) { manager.activeNotifications.any {
                    it.id == 1 && it.notification.extras.getString(android.app.Notification.EXTRA_TEXT) == "VPN connected"
                } }
                val notification = manager.activeNotifications.single { it.id == 1 }.notification
                assertEquals("VPN connected", notification.extras.getString(android.app.Notification.EXTRA_TEXT))
                val disconnect = notification.actions?.singleOrNull { it.title.toString() == "Disconnect" }
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
                    assertNotNull("The notification offers Disconnect", disconnect)
                    disconnect!!.actionIntent.send()
                } else {
                    // Before Android 12 an action cannot require unlocking, so the notification offers none: the
                    // lock screen must not disconnect. The service still takes the request from the unlocked app.
                    assertNull("The notification offers Disconnect on the lock screen", disconnect)
                    ui.activity.startService(android.content.Intent(ui.activity, ElarniVpnService::class.java).setAction(ElarniVpnService.DISCONNECT))
                }
                ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                ui.waitUntil(5000) { manager.activeNotifications.none { it.id == 1 } }
                assertFalse(snapshot().data.optBoolean("connectionIntent"))
                connect()
                // The core follows the network while a destination approval stays open.
                val warning = call("import", obj("text" to reviewFeed)).getJSONObject("warning")
                val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
                fun online() = connectivity.allNetworks.any { network -> connectivity.getNetworkCapabilities(network)?.let {
                    it.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) && it.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                } == true }
                try {
                    shell("cmd connectivity airplane-mode enable")
                    shell("svc wifi disable")
                    ui.waitUntil(20_000) { !online() }
                    assertTrue(snapshot().data.optBoolean("connectionIntent"))
                } finally {
                    shell("cmd connectivity airplane-mode disable")
                    shell("svc wifi enable")
                }
                joinedWiFi()
                // Cellular can recover seconds before Wi-Fi associates, and the core then starts there. Require the
                // default network on the Wi-Fi path we just restored, which the core's new sockets follow without
                // a restart while cellular stays, then verify uninterrupted traffic.
                awaitConnectedOnWiFi()
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                assertEquals(warning.getString("token"), repo.state.value.approval?.string("token"))
                assertEquals(1, snapshot().sources.size)
                call("reject")
                try {
                    assertTrue(shell("cmd deviceidle force-idle").contains("idle", ignoreCase = true))
                    assertTrue(Native.call("getXrayState").getBoolean("running"))
                } finally { shell("cmd deviceidle unforce") }
                assertTrue(traffic("a", "tcp", httpPort).contains("proxy:elarni-synthetic"))
                // A local server has nothing to refresh, so no background job starts the app (AndroidE2E checks one that does).
                val scheduler = ui.activity.getSystemService(android.app.job.JobScheduler::class.java)
                assertNull(scheduler.getPendingJob(ElarniApplication.REFRESH_JOB))
            } finally {
                shell("cmd statusbar collapse")
                shell("cmd statusbar remove-tile $tile")
                awaitWiFiAlone()
            }
        }
    }

    /** Through the host's TUIC peer, so the core's own connection rides the physical network. Returns the
     *  milliseconds until a proxied reply once [ready] holds, failing after a minute. */
    private fun recoveryMillis(ready: () -> Boolean = { true }): Long {
        val start = android.os.SystemClock.elapsedRealtime()
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        while (true) {
            val path = ready(); val connection = repo.state.value.connection
            val reply = if (!path || connection != "connected") "" else
                runCatching { traffic("a", "tcp", httpPort, address = "198.18.0.81", expectReply = false) }.getOrElse { "failed: $it" }
            if (reply.contains("proxy:elarni-synthetic")) return android.os.SystemClock.elapsedRealtime() - start
            assertTrue("No proxied reply a minute after the change: path=$path connection=$connection reply=$reply " +
                "device network=${connectivity.getNetworkCapabilities(repo.engine.physical())} core network=${connectivity.getNetworkCapabilities(repo.engine.network)} " +
                "error=${repo.state.value.error}",
                android.os.SystemClock.elapsedRealtime() - start < 60_000)
            Thread.sleep(250)
        }
    }
    /** CPU milliseconds of this process: the app with its VPN service and core, and this test's own little loop. */
    private fun cpuMillis(): Long {
        // utime and stime are fields 14 and 15; the name in parentheses may hold spaces.
        val fields = java.io.File("/proc/self/stat").readText().substringAfterLast(')').trim().split(' ')
        return (fields[11].toLong() + fields[12].toLong()) * 1000 / android.system.Os.sysconf(android.system.OsConstants._SC_CLK_TCK)
    }
    private fun measured(text: String) {
        println("elarni measurement: $text")
        instrumentation.sendStatus(0, android.os.Bundle().apply { putString("elarni-measurement", text) })
    }

    /** The running core's sockets follow the new default network; with "Reconnect automatically" on, the
     *  repository also restarts the core when its network is gone. Either way traffic must come back within 30 s. */
    @Test fun wifiToMobileDataHandoverCarriesTraffic() {
        call("import", obj("text" to tuicFixtureProfile("Handover fixture", "native").toString()))
        call("select", obj("id" to snapshot().nodes.single().getString("id")))
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        fun on(network: android.net.Network?, transport: Int) = connectivity.getNetworkCapabilities(network)?.hasTransport(transport) == true
        val wifi = android.net.NetworkCapabilities.TRANSPORT_WIFI; val cellular = android.net.NetworkCapabilities.TRANSPORT_CELLULAR
        fun ssid() = Regex("connected to \"(.+?)\"").find(shell("cmd wifi status"))?.groupValues?.get(1)
        val ssid = joinedWiFi()
        connect()
        recoveryMillis { on(repo.engine.physical(), wifi) }
        try {
            val results = mutableListOf<String>()
            for (reconnect in listOf(false, true)) {
                call("settings", obj("settings" to obj("onDemandEnabled" to reconnect)))
                shell("cmd wifi set-wifi-enabled disabled")
                val toMobile = recoveryMillis { on(repo.engine.physical(), cellular) && (!reconnect || on(repo.engine.network, cellular)) }
                shell("cmd wifi set-wifi-enabled enabled"); shell("cmd wifi connect-network $ssid open")
                val toWiFi = recoveryMillis { on(repo.engine.physical(), wifi) }
                results += "reconnect ${if (reconnect) "on" else "off"}: to mobile data $toMobile ms, back to Wi-Fi $toWiFi ms"
                assertTrue("Wi-Fi to mobile data took $toMobile ms with reconnect $reconnect", toMobile < 30_000)
            }
            measured("handover (API ${android.os.Build.VERSION.SDK_INT}) " + results.joinToString("; "))
        } finally {
            // Later tests need Wi-Fi joined; the test's own failure, if any, stays the one reported.
            runCatching { shell("cmd wifi set-wifi-enabled enabled"); shell("cmd wifi connect-network $ssid open"); ui.waitUntil(30_000) { ssid() != null } }
            awaitWiFiAlone()
        }
    }

    /** A request held open through the running core's SOCKS listener, which this app may use although the VPN leaves it out:
     *  its session credentials are those of [Engine.fetchProxy]. The TUIC peer sends each TCP flow to the host's HTTP
     *  fixture, which answers once the request is complete. */
    private class HeldStream(proxy: String, port: Int) : AutoCloseable {
        private val socket = Socket()
        init {
            val uri = URI(proxy)
            val (user, password) = uri.userInfo.split(":", limit = 2).map { it.toByteArray(Charsets.US_ASCII) }
            socket.soTimeout = 20_000
            socket.connect(InetSocketAddress(uri.host, uri.port), 5000)
            val output = socket.getOutputStream(); val input = DataInputStream(socket.getInputStream())
            output.write(byteArrayOf(5, 1, 2))
            assertEquals("SOCKS version", 5, input.readUnsignedByte()); assertEquals("SOCKS login method", 2, input.readUnsignedByte())
            output.write(byteArrayOf(1, user.size.toByte()) + user + byteArrayOf(password.size.toByte()) + password)
            assertEquals(1, input.readUnsignedByte()); assertEquals("SOCKS login", 0, input.readUnsignedByte())
            output.write(byteArrayOf(5, 1, 0, 1) + InetAddress.getByName("198.18.0.81").address + byteArrayOf((port shr 8).toByte(), port.toByte()))
            assertEquals(5, input.readUnsignedByte()); assertEquals("SOCKS connect", 0, input.readUnsignedByte())
            input.readUnsignedByte()
            val length = when (input.readUnsignedByte()) { 1 -> 4; 4 -> 16; else -> input.readUnsignedByte() }
            input.readFully(ByteArray(length + 2))
        }
        fun send(text: String) { socket.getOutputStream().write(text.toByteArray(Charsets.US_ASCII)); socket.getOutputStream().flush() }
        fun reply(): String = socket.getInputStream().readBytes().toString(Charsets.UTF_8)
        override fun close() = socket.close()
    }

    /** The network the core started on leaving no longer restarts it (PLAN-2 PR-8): a TUIC stream opened on Wi-Fi carries the
     *  rest of its request and the whole reply after Wi-Fi went, the core now on mobile data is the same one, and a fresh
     *  request through the tunnel works there. The same with "Reconnect automatically" off and on. */
    @Test fun heldTuicStreamContinuesFromWiFiToMobileData() {
        call("import", obj("text" to tuicFixtureProfile("Held stream fixture", "native").toString()))
        call("select", obj("id" to snapshot().nodes.single().getString("id")))
        val connectivity = ui.activity.getSystemService(android.net.ConnectivityManager::class.java)
        fun on(network: android.net.Network?, transport: Int) = connectivity.getNetworkCapabilities(network)?.hasTransport(transport) == true
        val wifi = android.net.NetworkCapabilities.TRANSPORT_WIFI; val cellular = android.net.NetworkCapabilities.TRANSPORT_CELLULAR
        fun ssid() = Regex("connected to \"(.+?)\"").find(shell("cmd wifi status"))?.groupValues?.get(1)
        val ssid = joinedWiFi()
        try {
            val results = mutableListOf<String>()
            for (reconnect in listOf(false, true)) {
                call("settings", obj("settings" to obj("onDemandEnabled" to reconnect)))
                // Each round's core starts on Wi-Fi: a core that followed mobile data stays there when Wi-Fi returns.
                repo.requestStop(); ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                ui.waitUntil(30_000) { on(repo.engine.physical(), wifi) }
                connect()
                recoveryMillis { on(repo.engine.physical(), wifi) && on(repo.engine.network, wifi) }
                val core = repo.engine.endpoints
                assertNotNull("A running core keeps the endpoints its start applied", core)
                HeldStream(Engine.fetchProxy!!, httpPort).use { stream ->
                    stream.send("GET /fixture HTTP/1.1\r\nHost: fixture.elarni.test\r\n")
                    val left = android.os.SystemClock.elapsedRealtime()
                    shell("cmd wifi set-wifi-enabled disabled")
                    ui.waitUntil(30_000) { on(repo.engine.physical(), cellular) }
                    // The repository has followed the move: the core it runs uses mobile data now.
                    ui.waitUntil(30_000) { on(repo.engine.network, cellular) }
                    assertSame("Reconnect $reconnect: the move restarted the core", core, repo.engine.endpoints)
                    assertEquals("connected", repo.state.value.connection)
                    stream.send("Connection: close\r\n\r\n")
                    val reply = stream.reply()
                    results += "reconnect ${if (reconnect) "on" else "off"}: held stream answered ${android.os.SystemClock.elapsedRealtime() - left} ms after Wi-Fi went"
                    assertTrue("Reconnect $reconnect: the held stream's reply after the move: $reply", reply.contains("proxy:elarni-synthetic"))
                }
                val fresh = recoveryMillis { on(repo.engine.physical(), cellular) }
                assertTrue("Reconnect $reconnect: a fresh request on mobile data took $fresh ms", fresh < 30_000)
                assertSame("Reconnect $reconnect: no restart after the move either", core, repo.engine.endpoints)
                shell("cmd wifi set-wifi-enabled enabled"); shell("cmd wifi connect-network $ssid open")
                ui.waitUntil(30_000) { ssid() != null }
            }
            measured("held TUIC stream (API ${android.os.Build.VERSION.SDK_INT}) " + results.joinToString("; "))
        } finally {
            // Later tests need Wi-Fi joined; the test's own failure, if any, stays the one reported.
            runCatching { shell("cmd wifi set-wifi-enabled enabled"); shell("cmd wifi connect-network $ssid open"); ui.waitUntil(30_000) { ssid() != null } }
            awaitWiFiAlone()
        }
    }

    /** A phone left on a table: screen off and Doze with the VPN up for sleepMinutes (10 unless the runner
     *  passes another; fractions allowed), then the time from waking to a proxied reply. The VPN must not go down meanwhile. */
    @Test fun screenOffInDozeThenWakeCarriesTraffic() {
        val minutes = InstrumentationRegistry.getArguments().getString("sleepMinutes")?.toDouble() ?: 10.0
        call("import", obj("text" to tuicFixtureProfile("Sleep fixture", "native").toString()))
        call("select", obj("id" to snapshot().nodes.single().getString("id")))
        connect()
        recoveryMillis()
        // 20 connected seconds with the app on screen and no traffic, scaled to a minute: the cost of the UI, the service and the core idling.
        val idleStart = cpuMillis(); Thread.sleep(20_000)
        val idle = (cpuMillis() - idleStart) * 3; val idlePss = android.os.Debug.getPss() / 1024
        val states = mutableSetOf<String>()
        var asleep = 0L; var asleepPss = 0L
        try {
            shell("dumpsys battery unplug")
            shell("input keyevent KEYCODE_SLEEP")
            assertTrue(shell("cmd deviceidle force-idle").contains("idle", ignoreCase = true))
            val sleepStart = cpuMillis()
            val until = android.os.SystemClock.elapsedRealtime() + (minutes * 60_000).toLong()
            while (android.os.SystemClock.elapsedRealtime() < until) { states += repo.state.value.connection; Thread.sleep(1000) }
            asleep = cpuMillis() - sleepStart; asleepPss = android.os.Debug.getPss() / 1024
        } finally {
            shell("cmd deviceidle unforce"); shell("dumpsys battery reset")
            shell("input keyevent KEYCODE_WAKEUP"); shell("wm dismiss-keyguard")
        }
        val wake = recoveryMillis()
        measured("wake to traffic after $minutes min in Doze: $wake ms; states while asleep $states; app CPU $idle ms in an idle minute on screen, " +
            "${(asleep / minutes).toLong()} ms per minute asleep; PSS $idlePss MiB idle, $asleepPss MiB asleep (API ${android.os.Build.VERSION.SDK_INT})")
        assertFalse("The VPN went down while the screen was off: $states", "disconnected" in states)
        assertTrue("Waking took $wake ms to carry traffic", wake < 30_000)
    }

    private fun tunInterfaces(): Set<String> =
        NetworkInterface.getNetworkInterfaces().asSequence().map { it.name }.filter { it.startsWith("tun") }.toSet()

    @Test fun livePolicySwitchPreservesHistoricalExitAndRedactsDiagnostics() {
        if (!PolicyRouting.RELEASE_POLICY_GROUPS_ENABLED) return
        SocksFixture().use { exitA ->
            SocksFixture().use { exitB ->
                try {
                    call("import", obj("text" to "socks://127.0.0.1:${exitA.port}#SENTINEL_EXIT_A\nsocks://127.0.0.1:${exitB.port}#SENTINEL_EXIT_B"))
                    val cat0 = snapshot()
                    val subId = cat0.sources.single().getString("id")
                    val nodeA = cat0.nodes.first { it.string("name") == "SENTINEL_EXIT_A" }.getString("id")
                    val nodeB = cat0.nodes.first { it.string("name") == "SENTINEL_EXIT_B" }.getString("id")
                    call("select", obj("id" to nodeA))
                    call("upsertPolicyGroup", obj("group" to obj(
                        "id" to "g-hist", "name" to "SENTINEL_HIST_GROUP", "strategy" to "select", "selectedMemberId" to "m-a",
                        "members" to JSONArray(listOf(
                            obj("id" to "m-a", "server" to obj("subscriptionId" to subId, "nodeId" to nodeA)),
                            obj("id" to "m-b", "server" to obj("subscriptionId" to subId, "nodeId" to nodeB)),
                        )),
                    )))
                    call("saveRouting", obj("text" to obj("Name" to "PolicyHistE2E", "RouteOrder" to "block-proxy-direct", "GlobalProxy" to "true").toString()))
                    val routeId = snapshot().routes.single().getString("id")
                    call("assignRouting", obj("id" to subId, "routeId" to routeId, "enable" to true))
                    call("updateRoutingPolicy", obj("id" to routeId, "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                        obj("kind" to "builtin", "action" to "block"),
                        obj("kind" to "custom", "id" to "r-hist", "domains" to JSONArray(listOf("domain:hist.test")), "ips" to JSONArray(),
                            "target" to obj("kind" to "group", "groupId" to "g-hist")),
                        obj("kind" to "builtin", "action" to "proxy"),
                        obj("kind" to "builtin", "action" to "direct"),
                    )))))

                    shell("appops set ${instrumentation.targetContext.packageName} ACTIVATE_VPN allow")
                    connect()
                    val tunBefore = tunInterfaces()

                    val snapBefore = PolicyLiveSnapshot.parse(
                        repo.state.value.policyGroupsSnapshot,
                        connected = true,
                        expectPolicySession = repo.state.value.isPolicySession,
                        catalogRevision = snapshot().revision,
                        runningCatalogRevision = repo.state.value.runningCatalogRevision,
                        installedPolicyRevision = repo.state.value.installedPolicyRevision,
                        usingPreviousConfig = repo.state.value.usingPreviousConfig,
                    )!!
                    assertFalse(snapBefore.unknown); assertFalse(snapBefore.stale)
                    assertEquals("m-a", snapBefore.group("g-hist")?.activeMemberId)

                    // Unguarded live switch (missing session/expectedRevision/expectedGroupGeneration) MUST be rejected!
                    val unguardedErr = runCatching {
                        call("selectPolicyMember", obj("groupId" to "g-hist", "memberId" to "m-b"))
                    }.exceptionOrNull()
                    assertEquals(PolicyRouting.ERR_REVISION_CONFLICT, (unguardedErr as? AppFailure)?.code)

                    // Guarded live switch A -> B without recreating VPN TUN.
                    val selectArgs = snapBefore.selectArgs("g-hist", "m-b", requestId = "e2e-hist-switch-1")!!
                    call("selectPolicyMember", selectArgs)
                    assertEquals(tunBefore, tunInterfaces())
                    val snapAfter = PolicyLiveSnapshot.parse(
                        repo.state.value.policyGroupsSnapshot,
                        connected = true,
                        expectPolicySession = repo.state.value.isPolicySession,
                        catalogRevision = snapshot().revision,
                        runningCatalogRevision = repo.state.value.runningCatalogRevision,
                        installedPolicyRevision = repo.state.value.installedPolicyRevision,
                        usingPreviousConfig = repo.state.value.usingPreviousConfig,
                    )!!
                    assertFalse(snapAfter.unknown); assertFalse(snapAfter.stale)
                    assertEquals("m-b", snapAfter.group("g-hist")?.activeMemberId)

                    // Verify historical connection exit recorded on the initial revision stays pinned to Exit A even after switch to Exit B.
                    val revLabels = repo.revisionLabelsSnapshot()
                    val syntheticBefore = obj("epoch" to 1L, "seq" to 1L, "connections" to JSONArray(listOf(
                        obj("key" to 10L, "host" to "a.hist.test", "port" to 443, "network" to "tcp", "kind" to "proxy", "time" to 1000L,
                            "policyRevision" to snapBefore.revision, "policyGroupSlot" to 0, "policyMemberSlot" to 0,
                            "policyGroupId" to "g-hist", "policyMemberId" to "m-a",
                            "policyServer" to obj("subscriptionId" to subId, "nodeId" to nodeA)),
                    )))
                    val (_, _, exits) = ConnectionHistoryResolver.mergePage(0L, emptyMap(), emptyMap(), syntheticBefore, revLabels, snapshot())
                    assertEquals("SENTINEL_HIST_GROUP", exits[10L]?.groupName)
                    assertEquals("SENTINEL_EXIT_A", exits[10L]?.serverLabel)

                    // Exported diagnostics MUST leak ZERO private server/group labels, IDs, or historical labels.
                    val diagText = call("diagnostics").getString("text")
                    assertTrue(PolicyRedactionGuard.leakedSentinels(diagText, snapshot(), listOf("SENTINEL_HIST_GROUP", "SENTINEL_EXIT_A", "SENTINEL_EXIT_B")).isEmpty())
                } finally {
                    repo.requestStop()
                    ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }
                    snapshot().routes.forEach { call("deleteRouting", obj("id" to it.getString("id"))) }
                    snapshot().policyGroups.forEach { call("deletePolicyGroup", obj("id" to it.getString("id"))) }
                    snapshot().sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
                }
            }
        }
    }

    @Test fun policySelectSwitchesLiveWithoutVpnInterfaceRecreationAndDeniedProtectFailsProbe() {
        val application = ui.activity.application as ElarniApplication
        SocksFixture().use { exitA ->
            SocksFixture().use { exitB ->
                try {
                    val checkpoint = PolicyRouting.RELEASE_CHECKPOINT
                    val caps = call("policyCapabilities")
                    assertEquals(if (checkpoint.fixedTargetsEnabled) 1 else 0, caps.getInt("manifest"))
                    assertEquals(if (checkpoint.policyGroupsEnabled) 1 else 0, caps.getInt("selection"))
                    assertEquals(if (checkpoint.fixedTargetsEnabled) 1 else 0, caps.getInt("reload"))
                    assertEquals(checkpoint.groupImportCapability, caps.getInt("clashGroupImport"))
                    if (!checkpoint.policyGroupsEnabled) return

                    call("import", obj("text" to "socks://127.0.0.1:${exitA.port}#ExitA\nsocks://127.0.0.1:${exitB.port}#ExitB"))
                    val cat0 = snapshot()
                    val subId = cat0.sources.single().getString("id")
                    val nodeA = cat0.nodes.first { it.string("name") == "ExitA" }.getString("id")
                    val nodeB = cat0.nodes.first { it.string("name") == "ExitB" }.getString("id")
                    call("select", obj("id" to nodeA))
                    call("upsertPolicyGroup", obj("group" to obj(
                        "id" to "g-live", "name" to "Live", "strategy" to "select", "selectedMemberId" to "m-a",
                        "members" to JSONArray(listOf(
                            obj("id" to "m-a", "server" to obj("subscriptionId" to subId, "nodeId" to nodeA)),
                            obj("id" to "m-b", "server" to obj("subscriptionId" to subId, "nodeId" to nodeB)),
                        )),
                    )))
                    call("saveRouting", obj("text" to obj("Name" to "PolicyE2E", "RouteOrder" to "block-proxy-direct", "GlobalProxy" to "true").toString()))
                    val routeId = snapshot().routes.single().getString("id")
                    call("assignRouting", obj("id" to subId, "routeId" to routeId, "enable" to true))
                    call("updateRoutingPolicy", obj("id" to routeId, "policy" to obj("version" to 1, "rules" to JSONArray(listOf(
                        obj("kind" to "builtin", "action" to "block"),
                        obj("kind" to "custom", "id" to "r-live", "domains" to JSONArray(listOf("domain:policy.test")), "ips" to JSONArray(),
                            "target" to obj("kind" to "group", "groupId" to "g-live")),
                        obj("kind" to "builtin", "action" to "proxy"),
                        obj("kind" to "builtin", "action" to "direct"),
                    )))))

                    connect()
                    val tunBefore = tunInterfaces()
                    val groupsBefore = call("readPolicyGroups")
                    assertEquals("m-a", groupsBefore.objects("groups").single().string("activeMemberId"))

                    // Live manual switch MUST NOT recreate the VPN TUN interface.
                    val switched = call("selectPolicyMember", obj(
                        "groupId" to "g-live", "memberId" to "m-b", "requestId" to "e2e-req-1",
                        "session" to groupsBefore.getString("session"),
                        "expectedRevision" to groupsBefore.getLong("revision"),
                        "expectedGroupGeneration" to groupsBefore.objects("groups").single().getLong("generation"),
                    ))
                    assertEquals("m-b", switched.getJSONObject("snapshot").objects("groups").single().string("activeMemberId"))
                    assertEquals("VPN TUN interface must stay identical on manual group switch", tunBefore, tunInterfaces())

                    // Denied VpnService.protect fails direct TCP probe immediately with zero unprotected dials.
                    application.protectSocketHook = { false }
                    val failed = runCatching { repo.engine.probe(snapshot(), nodeA, obj("protocol" to "tcp", "timeout" to 2)) }.exceptionOrNull()
                    assertEquals("socket_protection_denied", (failed as? AppFailure)?.code)
                } finally {
                    application.protectSocketHook = null
                }
            }
        }
    }

    /** The release checkpoint gates, a rule with a fixed server on the real VPN engine, and the way back to a v1 backup. */
    @Test fun policyRoutingReleaseCheckpointAndRollbackQualification() {
        val compiled = PolicyRouting.RELEASE_CHECKPOINT
        assertEquals(compiled.groupImportCapability, PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY)
        val caps = PolicyRouting.queryCapabilities()
        assertTrue(caps.clashGroupImport <= PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY)
        val fixedCaps = PolicyRouting.intersectCapabilities(
            obj("manifest" to 1, "selection" to 1, "reload" to 1, "dns" to 1, "clashGroupImport" to 1),
            checkpoint = PolicyRouting.PolicyReleaseCheckpoint.FIXED,
        )
        assertEquals(1, fixedCaps.manifest)
        assertEquals(0, fixedCaps.selection)
        assertEquals(0, fixedCaps.clashGroupImport)

        SocksFixture().use { exitA ->
            SocksFixture().use { exitB ->
                val pw = "android-e2e-rollback-pw"
                val subText = "socks://127.0.0.1:${exitA.port}#ExitA\nsocks://127.0.0.1:${exitB.port}#ExitB"
                call("import", obj("text" to subText))
                val v1BackupText = call("backup", obj("password" to pw)).getString("text")
                // An earlier test's group leaves the catalog at version 2 for good; restoring a v1 backup starts it over.
                call("restore", obj("text" to v1BackupText, "password" to pw))
                val v1Catalog = snapshot()
                assertEquals(1, v1Catalog.version)

                val subId = v1Catalog.sources.single().getString("id")
                val nodeA = v1Catalog.nodes.first { it.string("name") == "ExitA" }.getString("id")
                val nodeB = v1Catalog.nodes.first { it.string("name") == "ExitB" }.getString("id")
                call("select", obj("id" to nodeA))
                call("saveRouting", obj("text" to obj(
                    "Name" to "QualFixed", "RouteOrder" to "block-proxy-direct",
                    "RemoteDNSType" to "DoU", "RemoteDNSIP" to "192.0.2.53",
                    "DomesticDNSType" to "DoU", "DomesticDNSIP" to "198.51.100.53",
                ).toString()))
                val routeId = snapshot().routes.single().getString("id")
                call("assignRouting", obj("id" to subId, "routeId" to routeId, "enable" to true))

                val fixedRulePolicy = obj("version" to 1, "rules" to JSONArray(listOf(
                    obj("kind" to "builtin", "action" to "block"),
                    obj("kind" to "custom", "id" to "r-fixed-b", "domains" to JSONArray(listOf("domain:fixed-b.test")), "ips" to JSONArray(),
                        "target" to obj("kind" to "server", "server" to obj("subscriptionId" to subId, "nodeId" to nodeB))),
                    obj("kind" to "builtin", "action" to "proxy"),
                    obj("kind" to "builtin", "action" to "direct"),
                )))
                if (!PolicyRouting.RELEASE_FIXED_TARGETS_ENABLED) {
                    val err = runCatching { call("updateRoutingPolicy", obj("id" to routeId, "policy" to fixedRulePolicy)) }.exceptionOrNull()
                    assertEquals(PolicyRouting.ERR_RUNTIME_UNSUPPORTED, (err as? AppFailure)?.code)
                    assertEquals(1, snapshot().version)
                    return
                }

                // Fixed-target checkpoint rule targeting ExitB directly (zero groups) upgrades v1 -> v2.
                call("updateRoutingPolicy", obj("id" to routeId, "policy" to fixedRulePolicy))
                assertEquals(2, snapshot().version)

                connect()
                repo.requestStop()
                ui.waitUntil(10_000) { repo.state.value.connection == "disconnected" }

                // Roll back explicitly to v1 encrypted backup and verify version == 1 with preserved servers.
                call("restore", obj("text" to v1BackupText, "password" to pw))
                val rolledBack = snapshot()
                assertEquals(1, rolledBack.version)
                assertTrue(rolledBack.policyGroups.isEmpty())
                assertEquals(2, rolledBack.nodes.size)
            }
        }
    }
}

/** Where the host's fixtures answer: the emulator's name for its host, or the address scripts/check-android passes when the
 *  fixtures listen elsewhere (emulators on a Windows host, fixtures in WSL). */
private val fixtureHost get() = InstrumentationRegistry.getArguments().getString("hostAddress") ?: "10.0.2.2"

/** The host's disposable TUIC peer; unlike an in-process fixture, it outlives the app process. */
private fun tuicFixtureProfile(name: String, mode: String): JSONObject {
    val arguments = InstrumentationRegistry.getArguments()
    val certificate = String(android.util.Base64.decode(arguments.getString("tuicCertificate"), android.util.Base64.DEFAULT))
    return obj("remarks" to name, "outbounds" to JSONArray(listOf(obj("protocol" to "tuic", "tag" to "proxy",
        "settings" to obj("address" to fixtureHost, "port" to arguments.getString("tuicPort")!!.toInt(), "uuid" to "00000000-0000-4000-8000-000000000001", "password" to "synthetic-tuic-only", "udpRelayMode" to mode),
        "streamSettings" to obj("security" to "tls", "tlsSettings" to obj("serverName" to "tuic-fixture.example", "alpn" to JSONArray(listOf("h3")), "disableSystemRoot" to true,
            "certificates" to JSONArray(listOf(obj("usage" to "verify", "certificate" to JSONArray(certificate.lines()))))))))))
}

/** The host's disposable ShadowQUIC peer: the test server's one user, under the server name it serves. */
private fun shadowquicFixtureProfile(name: String, udpOverStream: Boolean): JSONObject =
    obj("remarks" to name, "outbounds" to JSONArray(listOf(obj("protocol" to "shadowquic", "tag" to "proxy",
        "settings" to obj("address" to fixtureHost, "port" to InstrumentationRegistry.getArguments().getString("shadowquicPort")!!.toInt(),
            "username" to "user", "password" to "pass", "serverName" to "localhost", "alpn" to JSONArray(listOf("h3")),
            "zeroRtt" to false, "udpOverStream" to udpOverStream)))))

/** Pairs of processes. The system kills the first with the VPN up, as battery managers do in sleep, and the next process start restores it
 *  without the user; a process that dies after its service ended leaves the VPN down. A crash is restored too, but not a second one soon after. */
class AndroidProcessDeathE2E {
    private val instrumentation get() = InstrumentationRegistry.getInstrumentation()
    private val repo get() = (instrumentation.targetContext.applicationContext as ElarniApplication).repository
    private fun call(command: String, args: JSONObject = JSONObject()) = runBlocking { repo.execute(command, args) }
    private fun shell(command: String) = ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).bufferedReader().use { it.readText() }
    private fun waitFor(millis: Long, condition: () -> Boolean): Boolean {
        val deadline = android.os.SystemClock.elapsedRealtime() + millis
        while (!condition()) { if (android.os.SystemClock.elapsedRealtime() > deadline) return false; Thread.sleep(100) }
        return true
    }
    /** Only the tunnel reaches the payload destination, through the TUIC peer. */
    private fun proxied(): Boolean {
        val token = newId(); val fixture = "com.elarni.traffic.a"
        shell("am start -n $fixture/com.elarni.traffic.TrafficActivity --es token $token --es mode tcp --es address 198.18.0.81 --ei port ${InstrumentationRegistry.getArguments().getString("httpPort")}")
        var result: JSONObject? = null
        waitFor(10_000) { result = runCatching { JSONObject(shell("run-as $fixture cat files/result.json")) }.getOrNull(); result?.string("token") == token }
        return result?.optString("body")?.contains("proxy:elarni-synthetic") == true
    }
    @Test fun a_connectedProcessIsKilled() {
        assertTrue(BuildConfig.DEBUG && android.os.Build.MODEL.contains("sdk_gphone"))
        runBlocking { repo.awaitReady() }
        Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        call("settings", obj("settings" to Settings.defaults()))
        call("import", obj("text" to tuicFixtureProfile("Process death fixture", "native").toString()))
        call("select", obj("id" to Catalog(call("read")).nodes.single().getString("id")))
        shell("appops set ${instrumentation.targetContext.packageName} ACTIVATE_VPN allow")
        runBlocking { repo.requestConnect() }
        assertTrue("Connection error: ${repo.state.value.error}", waitFor(15_000) { repo.state.value.connection == "connected" })
        assertTrue(proxied())
        // The runner requires this marker before the crash it reports.
        instrumentation.sendStatus(0, android.os.Bundle().apply { putString("elarni", "killed-while-connected") })
        android.os.Process.killProcess(android.os.Process.myPid())
    }
    @Test fun b_vpnReturnsWithoutTheUser() {
        try {
            waitFor(20_000) { repo.state.value.connection == "connected" }
            assertEquals("The VPN stayed down after the system killed its process", "connected", repo.state.value.connection)
            assertTrue(proxied())
        } finally {
            repo.requestStop(); waitFor(10_000) { repo.state.value.connection == "disconnected" }
            Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        }
    }
    @Test fun c_processWithoutTheServiceIsKilled() {
        assertTrue(BuildConfig.DEBUG && android.os.Build.MODEL.contains("sdk_gphone"))
        runBlocking { repo.awaitReady() }
        Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        call("settings", obj("settings" to Settings.defaults()))
        call("import", obj("text" to tuicFixtureProfile("Failed connect fixture", "native").toString()))
        call("select", obj("id" to Catalog(call("read")).nodes.single().getString("id")))
        shell("appops set ${instrumentation.targetContext.packageName} ACTIVATE_VPN allow")
        // A taken SOCKS port fails the start; without recovery the service ends and the Connect stays recorded.
        ServerSocket(Catalog(call("read")).settings.getInt("socksPort"), 1, InetAddress.getByName("127.0.0.1")).use {
            runBlocking { repo.requestConnect() }
            assertTrue(waitFor(15_000) { repo.state.value.connection == "disconnected" && repo.engine.service == null })
        }
        assertTrue(Catalog(call("read")).data.optBoolean("connectionIntent"))
        instrumentation.sendStatus(0, android.os.Bundle().apply { putString("elarni", "killed-without-service") })
        android.os.Process.killProcess(android.os.Process.myPid())
    }
    @Test fun d_vpnStaysDownWithoutItsService() {
        try {
            runBlocking { repo.awaitReady() }
            assertTrue(Catalog(call("read")).data.optBoolean("connectionIntent"))
            assertFalse("A process that ended without the VPN service brought the VPN back",
                waitFor(15_000) { repo.state.value.connection != "disconnected" || repo.engine.service != null })
        } finally {
            repo.requestStop(); waitFor(10_000) { repo.state.value.connection == "disconnected" }
            Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        }
    }
    @Test fun e_processPausedForSleepIsKilled() {
        assertTrue(BuildConfig.DEBUG && android.os.Build.MODEL.contains("sdk_gphone"))
        runBlocking { repo.awaitReady() }
        Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        call("settings", obj("settings" to Settings.defaults().put("disconnectOnSleep", true)))
        call("import", obj("text" to tuicFixtureProfile("Sleep fixture", "native").toString()))
        call("select", obj("id" to Catalog(call("read")).nodes.single().getString("id")))
        shell("appops set ${instrumentation.targetContext.packageName} ACTIVATE_VPN allow")
        shell("input keyevent KEYCODE_WAKEUP")
        runBlocking { repo.requestConnect() }
        assertTrue("Connection error: ${repo.state.value.error}", waitFor(15_000) { repo.state.value.connection == "connected" })
        shell("input keyevent KEYCODE_SLEEP")
        assertTrue("The VPN did not pause when the screen turned off", waitFor(10_000) { repo.state.value.connection == "paused" })
        instrumentation.sendStatus(0, android.os.Bundle().apply { putString("elarni", "killed-while-paused") })
        android.os.Process.killProcess(android.os.Process.myPid())
    }
    @Test fun f_vpnStaysPausedUntilTheScreenTurnsOn() {
        try {
            runBlocking { repo.awaitReady() }
            assertFalse("The next process start reconnected while the screen was off",
                waitFor(15_000) { repo.state.value.connection == "connected" || repo.engine.running })
            shell("input keyevent KEYCODE_WAKEUP"); shell("wm dismiss-keyguard")
            assertTrue("The VPN did not resume when the screen turned on", waitFor(20_000) { repo.state.value.connection == "connected" })
            assertTrue(proxied())
        } finally {
            shell("input keyevent KEYCODE_WAKEUP"); shell("wm dismiss-keyguard")
            repo.requestStop(); waitFor(10_000) { repo.state.value.connection == "disconnected" }
            Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
            call("settings", obj("settings" to Settings.defaults()))
        }
    }
    private fun connectFixture(name: String) {
        assertTrue(BuildConfig.DEBUG && android.os.Build.MODEL.contains("sdk_gphone"))
        runBlocking { repo.awaitReady() }
        Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
        call("settings", obj("settings" to Settings.defaults()))
        call("import", obj("text" to tuicFixtureProfile(name, "native").toString()))
        call("select", obj("id" to Catalog(call("read")).nodes.single().getString("id")))
        shell("appops set ${instrumentation.targetContext.packageName} ACTIVATE_VPN allow")
        runBlocking { repo.requestConnect() }
        assertTrue("Connection error: ${repo.state.value.error}", waitFor(15_000) { repo.state.value.connection == "connected" })
        assertTrue(proxied())
    }
    // As an uncaught error does; a Go panic exits the process itself, which is restored the same way.
    private fun crash(marker: String) {
        instrumentation.sendStatus(0, android.os.Bundle().apply { putString("elarni", marker) })
        Thread { throw IllegalStateException("synthetic crash") }.start()
        Thread.sleep(10_000)
    }
    @Test fun g_connectedProcessCrashes() {
        // An earlier run's restore must not count against this one.
        instrumentation.targetContext.getSharedPreferences("watch", android.content.Context.MODE_PRIVATE).edit().clear().commit()
        connectFixture("Crash fixture")
        crash("crashed-while-connected")
    }
    @Test fun h_vpnReturnsAfterACrash() {
        try {
            waitFor(20_000) { repo.state.value.connection == "connected" }
            assertEquals("The VPN stayed down after its process crashed", "connected", repo.state.value.connection)
            assertTrue(proxied())
        } finally {
            repo.requestStop(); waitFor(10_000) { repo.state.value.connection == "disconnected" }
        }
    }
    @Test fun i_restoredProcessCrashesAgain() {
        connectFixture("Crash fixture")
        crash("crashed-again")
    }
    @Test fun j_secondCrashSoonStaysDown() {
        try {
            runBlocking { repo.awaitReady() }
            assertTrue(Catalog(call("read")).data.optBoolean("connectionIntent"))
            assertFalse("A crash within 10 minutes of the last restored one brought the VPN back, so a crash could loop",
                waitFor(15_000) { repo.state.value.connection != "disconnected" || repo.engine.service != null })
        } finally {
            repo.requestStop(); waitFor(10_000) { repo.state.value.connection == "disconnected" }
            Catalog(call("read")).sources.forEach { call("deleteSource", obj("id" to it.getString("id"))) }
            instrumentation.targetContext.getSharedPreferences("watch", android.content.Context.MODE_PRIVATE).edit().clear().commit()
        }
    }
}

// TEST-NET-1 (RFC 5737): nothing answers it but SocksFixture. Sniffing may name it as a domain.
private const val LIVENESS_ADDRESS = "192.0.2.1"
/** Whether a SOCKS target is one the tests send to: private, benchmark (198.18.0.0/15) or .test, not the liveness
 *  address. Other apps on the emulator (Google Play services) send through the VPN too, to public addresses. */
private fun testDestination(target: ByteArray): Boolean {
    val host = if (target[0].toInt() == 3) String(target, 2, target.size - 2) else null
    if (host != null && !android.net.InetAddresses.isNumericAddress(host)) return host.endsWith(".test")
    val bytes = host?.let { android.net.InetAddresses.parseNumericAddress(it).address } ?: target.copyOfRange(1, target.size)
    val address = InetAddress.getByAddress(bytes)
    return address.isSiteLocalAddress || address.isLoopbackAddress || (bytes.size == 16 && bytes[0].toInt() and 0xfe == 0xfc) ||
        (bytes.size == 4 && bytes[0] == 198.toByte() && bytes[1].toInt() and 0xfe == 18)
}

/** Synthetic SOCKS peer never opens an outbound connection; it answers only local test payloads. */
private class SocksFixture(private val status: Int = 200, port: Int = 0, address: String = "127.0.0.1") : AutoCloseable {
    private val listener = ServerSocket(port, 32, InetAddress.getByName(address))
    private val executor = Executors.newCachedThreadPool()
    private val sockets = java.util.concurrent.ConcurrentLinkedQueue<AutoCloseable>()
    @Volatile var requests = 0
    /** The host and port of every CONNECT. */
    val targets = java.util.concurrent.ConcurrentLinkedQueue<String>()
    val port get() = listener.localPort
    init { executor.submit { while (!listener.isClosed) { val socket = runCatching { listener.accept() }.getOrNull() ?: break; sockets.add(socket); executor.submit { runCatching { handle(socket) }; socket.close(); sockets.remove(socket) } } } }
    private fun address(input: DataInputStream): ByteArray {
        val type = input.readUnsignedByte()
        val bytes = ByteArray(when(type) { 1 -> 4; 4 -> 16; 3 -> input.readUnsignedByte(); else -> throw java.io.IOException("address") })
        input.readFully(bytes)
        return byteArrayOf(type.toByte()) + (if (type == 3) byteArrayOf(bytes.size.toByte()) else byteArrayOf()) + bytes
    }
    private fun handle(socket: Socket): Unit = socket.use {
        socket.soTimeout = 10000
        val input = DataInputStream(socket.getInputStream()); val output = socket.getOutputStream()
        if (input.readUnsignedByte() != 5) return
        repeat(input.readUnsignedByte()) { input.readByte() }
        output.write(byteArrayOf(5, 0))
        if (input.readUnsignedByte() != 5) return
        val command = input.readUnsignedByte(); input.readByte(); val target = address(input); val targetPort = input.readUnsignedShort()
        if (command == 1) {
            targets += "${if (target[0].toInt() == 3) String(target, 2, target.size - 2) else InetAddress.getByAddress(target.copyOfRange(1, target.size)).hostAddress}:$targetPort"
            output.write(byteArrayOf(5,0,0,1,127,0,0,1,0,0))
            val reader = input.bufferedReader()
            while (!reader.readLine().isNullOrEmpty()) { }
            if (testDestination(target)) requests++
            val body = "proxy:elarni-synthetic"
            output.write("HTTP/1.1 $status Fixture\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body".toByteArray())
        } else if (command == 3) {
            DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { relay ->
                sockets.add(relay)
                output.write(byteArrayOf(5,0,0,1,127,0,0,1,(relay.localPort ushr 8).toByte(),relay.localPort.toByte()))
                relay.soTimeout = 1000
                executor.submit {
                    while (!relay.isClosed) {
                        try {
                            val packet = DatagramPacket(ByteArray(65535), 65535); relay.receive(packet)
                            val buffer = packet.data.copyOf(packet.length); val data = DataInputStream(buffer.inputStream())
                            data.readUnsignedShort(); if (data.readUnsignedByte() != 0) continue
                            val address = address(data); val port = data.readUnsignedShort(); val payload = ByteArray(data.available()); data.readFully(payload)
                            val reply = if (payload.size >= 12 && payload[2].toInt() and 0x80 == 0 && payload[5].toInt() == 1) dnsReply(payload) else "proxy:".toByteArray() + payload
                            val encoded = byteArrayOf(0,0,0) + address + byteArrayOf((port ushr 8).toByte(), port.toByte()) + reply
                            relay.send(DatagramPacket(encoded, encoded.size, packet.socketAddress)); if (testDestination(address)) requests++
                        } catch (_: SocketTimeoutException) { } catch (_: Exception) { break }
                    }
                }
                // The relay lives as long as this connection (RFC 1928, section 7), which stays silent.
                socket.soTimeout = 0
                while (input.read() != -1) { }
                sockets.remove(relay)
            }
        }
    }
    private fun dnsReply(query: ByteArray): ByteArray {
        var end = 12; var top = ""
        while (query[end].toInt() != 0) { val size = query[end].toInt() and 255; top = String(query, end + 1, size); end += 1 + size }
        end += 5
        val type = query[end - 3].toInt() and 255
        val answer = if (type == 28) InetAddress.getByName("2001:db8::51").address else byteArrayOf(198.toByte(),18,0,81)
        val reply = query.copyOf(end); reply[2] = 0x81.toByte(); reply[3] = 0x80.toByte(); reply[7] = 1; reply[9] = 0; reply[11] = 0
        // Only the tests' names exist. Another app on the emulator (Google Play services) given the answer would send to
        // it through the VPN, and the address is one whose traffic the tests count ([testDestination]).
        if (!top.equals("test", ignoreCase = true)) { reply[3] = 0x83.toByte(); reply[7] = 0; return reply }
        return reply + byteArrayOf(0xc0.toByte(),12,0,type.toByte(),0,1,0,0,0,60,0,answer.size.toByte()) + answer
    }
    override fun close() { listener.close(); sockets.forEach { runCatching { it.close() } }; executor.shutdownNow() }
}
