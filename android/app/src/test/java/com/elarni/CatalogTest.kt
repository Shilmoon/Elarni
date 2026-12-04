package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class CatalogTest {
    private fun read(vararg headers: Pair<String, String>): Pair<JSONObject, JSONObject> {
        val metadata = JSONObject(); val links = JSONObject()
        Catalog.readHeaders(obj(*headers), metadata, links)
        return metadata to links
    }

    @Test fun subscriptionUserinfoKeepsOnlyUnambiguousCounters() {
        val (metadata, _) = read("subscription-userinfo" to "upload=1; download = 2;total=30000000000; expire=1700000000; plan=9")
        assertEquals(1L, metadata.getLong("upload"))
        assertEquals(2L, metadata.getLong("download"))
        assertEquals("Counters beyond 32 bits", 30000000000L, metadata.getLong("total"))
        assertEquals(1700000000L, metadata.getLong("expire"))
        assertFalse(metadata.has("plan"))
        val (odd, _) = read("subscription-userinfo" to "upload=5; upload=6; download=-1; total=many; expire=1=2")
        assertFalse("A repeated field is ambiguous", odd.has("upload"))
        assertFalse(odd.has("download"))
        assertFalse(odd.has("total"))
        assertFalse(odd.has("expire"))
        assertEquals(0, read().first.length())
    }

    @Test fun providerTextDropsControlCharactersAndBlanks() {
        val (metadata, _) = read("announce" to "  Maintenance\u0007 tonight\n ", "banner-text" to " \t ", "banner-button-text" to "Renew")
        assertEquals("Maintenance tonight", metadata.getString("announcement"))
        assertFalse(metadata.has("bannerText"))
        assertEquals("Renew", metadata.getString("bannerButtonText"))
        assertNull(Catalog.display("x".repeat(16385)))
        assertEquals("Plain title", Catalog.display(" Plain title "))
    }

    @Test fun providerLinksMustBePlainWebAddresses() {
        val (_, links) = read("support-url" to "https://support.example/help", "profile-web-page-url" to "javascript:alert(1)", "banner-button-url" to "https://a.example/old")
        assertEquals("https://support.example/help", links.getString("support"))
        assertFalse(links.has("account"))
        assertEquals("https://a.example/old", links.getString("banner"))
        assertEquals("https://b.example/premium", read("banner-button-url" to "https://a.example/old", "premium-url" to "https://b.example/premium").second.getString("banner"))
        for (unsafe in listOf("intent://scan/#Intent;scheme=zxing;end", "tg://resolve?domain=x", "file:///sdcard/a", "https://user:pass@example.com/", "https://example.com/#top", "https:///path", ""))
            assertFalse(unsafe, read("support-url" to unsafe).second.has("support"))
    }

    @Test fun flagsAndUpdateIntervalAcceptOnlyClearValues() {
        val (metadata, _) = read("routing-enable" to "0", "hide-settings" to "TRUE", "x-hwid-active" to "maybe", "profile-update-interval" to " 12 ")
        assertEquals(false, metadata.get("routingEnabled"))
        assertEquals(true, metadata.get("hideSettings"))
        assertFalse(metadata.has("deviceRegistered"))
        assertEquals(12, metadata.getInt("updateIntervalHours"))
        assertEquals("A week at most", 168, read("profile-update-interval" to "500").first.getInt("updateIntervalHours"))
        for (ignored in listOf("0", "1.5", "-3", "1234567", "twelve")) assertFalse(ignored, read("profile-update-interval" to ignored).first.has("updateIntervalHours"))
    }

    @Test fun safeURLAdmitsOnlyHttpAndHttpsWithAHost() {
        assertEquals("https://example.com/a?b=c", Catalog.safeURL("https://example.com/a?b=c"))
        assertEquals("http://127.0.0.1:8080/", Catalog.safeURL("http://127.0.0.1:8080/"))
        for (unsafe in listOf("", "ftp://example.com/", "javascript:alert(1)", "data:text/html,x", "https://", "https://u@example.com/",
            "https://example.com/#f", "https://example.com/\u0000", "https://example.com/ a", "https://example.com/" + "a".repeat(16384)))
            assertNull(unsafe.take(40), Catalog.safeURL(unsafe))
    }

    @Test fun elarniRoutingLinksWinOverOtherApps() {
        assertEquals(listOf("elarni://routing/add/b"), Catalog.addressedRouting(listOf("happ://routing/add/a", "elarni://routing/add/b")))
        assertEquals(listOf("happ://routing/add/a"), Catalog.addressedRouting(listOf("happ://routing/add/a")))
        assertTrue(Catalog.isRoutingLink("incy://routing/off"))
        assertFalse(Catalog.isRoutingLink("https://routing/"))
    }

    @Test fun onlyAPublishedCopyKeepsWhatItRead() {
        fun data() = obj("subscriptions" to JSONArray(listOf(obj("id" to "s", "nodes" to JSONArray(listOf(obj("id" to "a")))))))
        val working = Catalog(data()); val published = Catalog(data(), snapshot = true)
        working.putSource(obj("id" to "t", "nodes" to JSONArray(listOf(obj("id" to "b")))))
        assertEquals("An editor's copy shows each edit", listOf("a", "b"), working.nodes.map { it.getString("id") })
        assertEquals("b", working.node("b").getString("id"))
        assertSame("A published copy reads its servers once", published.nodes, published.nodes)
        assertEquals("a", published.node("a").getString("id"))
        assertNull(published.nodeOrNull("b"))
    }

    // The app says the server changed only when a refresh replaced the one that is gone.
    @Test fun aReplacedSelectionIsOneThatIsGone() {
        fun catalog(selected: String?, vararg ids: String) = Catalog(obj("selectedNodeId" to (selected ?: JSONObject.NULL),
            "subscriptions" to JSONArray(listOf(obj("id" to "s", "nodes" to JSONArray(ids.map { obj("id" to it) }))))))
        assertTrue(catalog("b", "b", "c").replacedSelection("a"))
        assertFalse("The server is still there", catalog("b", "a", "b").replacedSelection("a"))
        assertFalse("The selection did not move", catalog("a", "a", "b").replacedSelection("a"))
        assertFalse("No server took over", catalog(null, "b").replacedSelection("a"))
        assertFalse("Nothing was selected before", catalog("b", "b").replacedSelection(""))
    }

    // A refresh's servers still unmatched after the exact identity pair with the stored ones by the
    // identity without the REALITY values 3x-ui rotates, when it occurs as often on both sides.
    @Test fun stableIdentityPairsOnlyEqualCountsInFeedOrder() {
        fun fresh(vararg items: Triple<Int, String, String>) = items.map { Catalog.Pairing(it.first, it.second, it.third) }
        fun stale(vararg items: Triple<String, String, String>) = items.mapIndexed { order, it -> Catalog.Pairing(it.first, it.second, it.third, order) }
        assertEquals("A unique identity on both sides", mapOf(0 to "a", 2 to "c"),
            Catalog.pairByStableIdentity(fresh(Triple(0, "A", "a"), Triple(2, "C", "c")), stale(Triple("a", "A", "a"), Triple("c", "C", "c"))))
        assertEquals("One host listed three times pairs in order", mapOf(1 to "x1", 3 to "x2", 4 to "x3"),
            Catalog.pairByStableIdentity(fresh(Triple(1, "X", "X 9GB"), Triple(3, "X", "X 9GB"), Triple(4, "X", "X 9GB")),
                stale(Triple("x1", "X", "X 8GB"), Triple("x2", "X", "X 8GB"), Triple("x3", "X", "X 8GB"))))
        assertEquals("Fewer in the refresh is left to the name stages", emptyMap<Int, String>(),
            Catalog.pairByStableIdentity(fresh(Triple(0, "X", "X")), stale(Triple("x1", "X", "X"), Triple("x2", "X", "X"))))
        assertEquals("More in the refresh too; other identities still pair", mapOf(3 to "b"),
            Catalog.pairByStableIdentity(fresh(Triple(0, "X", "X"), Triple(1, "X", "X"), Triple(2, "X", "X"), Triple(3, "B", "B")),
                stale(Triple("x1", "X", "X"), Triple("x2", "X", "X"), Triple("b", "B", "B"))))
        assertEquals("A key on one side only", emptyMap<Int, String>(),
            Catalog.pairByStableIdentity(fresh(Triple(0, "xrayProfile\nX", "X")), stale(Triple("t", "telegram\nX", "X"))))
        assertEquals(emptyMap<Int, String>(), Catalog.pairByStableIdentity(emptyList(), stale(Triple("a", "A", "A"))))
    }

    // A provider lists one inbound twice, names the copies apart and swaps them (156.2); the user hid one DE-1 and
    // favorited the other, so the stored lists hold them out of feed order (156.1).
    @Test fun stableIdentityPairsANameOnceOnEachSideFirstAndTheRestInThePreviousFeedOrder() {
        fun pairing(value: String, key: String, name: String, order: Int) = Catalog.Pairing(value, key, name, order)
        assertEquals("Swapped servers with their own names pair by name", mapOf(0 to "wa", 1 to "yt"),
            Catalog.pairByStableIdentity(listOf(Catalog.Pairing(0, "X", "WhatsApp"), Catalog.Pairing(1, "X", "YouTube")),
                listOf(pairing("yt", "X", "YouTube", 0), pairing("wa", "X", "WhatsApp", 1))))
        assertEquals("A repeated name is no name to pair by; the rest keep their order", mapOf(0 to "d1", 1 to "d2", 2 to "solo"),
            Catalog.pairByStableIdentity(listOf(Catalog.Pairing(0, "X", "DE"), Catalog.Pairing(1, "X", "DE"), Catalog.Pairing(2, "X", "Solo")),
                listOf(pairing("solo", "X", "Solo", 0), pairing("d1", "X", "DE", 1), pairing("d2", "X", "DE", 2))))
        assertEquals("Stored servers pair in the order of their feed", mapOf(0 to "id0", 1 to "id1", 2 to "nl"),
            Catalog.pairByStableIdentity(listOf(Catalog.Pairing(0, "X", "DE-1"), Catalog.Pairing(1, "X", "DE-1"), Catalog.Pairing(2, "N", "NL-1")),
                listOf(pairing("id1", "X", "DE-1", 1), pairing("nl", "N", "NL-1", 2), pairing("id0", "X", "DE-1", 0))))
        assertEquals("The same place keeps the list order", mapOf(0 to "second", 1 to "first"),
            Catalog.pairByStableIdentity(listOf(Catalog.Pairing(0, "X", "A"), Catalog.Pairing(1, "X", "A")),
                listOf(pairing("second", "X", "A", 5), pairing("first", "X", "A", 5))))
    }

    // profileEndpoints, as the Rust domain answers it: one endpoint per client outbound (physical when nothing but a
    // direct outbound dials it) and one per WireGuard peer.
    private fun endpoint(index: Int, host: String, physical: Boolean = true, streamPath: String? = "/outbounds/$index/streamSettings", addresses: List<String> = emptyList()) =
        obj("host" to host, "port" to 443, "addressPath" to "/outbounds/$index/settings/address", "physical" to physical, "addresses" to JSONArray(addresses)).apply {
            if (streamPath != null) put("streamPath", streamPath)
        }
    private fun keys(outbounds: List<JSONObject>, vararg endpoints: JSONObject) =
        Catalog.probeKeys(obj("config" to obj("outbounds" to JSONArray(outbounds)))) { endpoints.toList() }

    @Test fun probeKeysNameTheHandshakeSNIAndTheDialedHost() {
        fun outbound(security: String, serverName: String? = null, address: String = "1.2.3.4") = obj(
            "protocol" to "vless", "settings" to obj("vnext" to JSONArray(listOf(obj("address" to address, "port" to 443)))),
            "streamSettings" to obj("security" to security, "realitySettings" to serverName?.let { obj("serverName" to it) }))
        assertEquals(setOf("www.example.com", "1.2.3.4"), keys(listOf(outbound("reality", "WWW.Example.com")), endpoint(0, "1.2.3.4")))
        assertEquals("TLS without a name sends the address", setOf("edge.example"),
            keys(listOf(outbound("tls", address = "Edge.Example")), endpoint(0, "Edge.Example")))
        assertEquals("A plain server sends no SNI", setOf("1.2.3.4"), keys(listOf(outbound("none")), endpoint(0, "1.2.3.4")))
        assertEquals("ShadowQUIC keeps its name in its own settings", setOf("cover.example", "1.2.3.4"), keys(listOf(obj(
            "protocol" to "shadowquic", "settings" to obj("address" to "1.2.3.4", "port" to 443, "serverName" to "Cover.Example"))),
            endpoint(0, "1.2.3.4", streamPath = null)))
        assertEquals("A profile the domain rejects has no lanes", emptySet<String>(),
            Catalog.probeKeys(obj("config" to obj("outbounds" to JSONArray()))) { throw AppFailure("invalid_input") })
    }

    @Test fun probeKeysNameAChainsFirstHopAndEachWireGuardPeer() {
        val inner = obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("address" to "inner.example", "port" to 443),
            "streamSettings" to obj("security" to "reality", "realitySettings" to obj("serverName" to "inner-sni.example"),
                "sockopt" to obj("dialerProxy" to "hop")))
        val hop = obj("tag" to "hop", "protocol" to "trojan", "settings" to obj("servers" to JSONArray(listOf(obj("address" to "Hop.Example", "port" to 443)))),
            "streamSettings" to obj("security" to "tls", "tlsSettings" to obj("serverName" to "Hop-SNI.example")))
        assertEquals("The proxy's own name and address travel inside the hop's connection", setOf("hop-sni.example", "hop.example"),
            keys(listOf(inner, hop), endpoint(0, "inner.example", physical = false), endpoint(1, "Hop.Example")))
        val wireguard = obj("protocol" to "wireguard", "settings" to obj("address" to JSONArray(listOf("10.0.0.2/32")),
            "peers" to JSONArray(listOf(obj("endpoint" to "[2001:DB8::1]:51820"), obj("endpoint" to "Peer.Example:443")))))
        assertEquals("Each peer, never the interface address", setOf("2001:db8::1", "peer.example"),
            keys(listOf(wireguard), endpoint(0, "2001:DB8::1", streamPath = null), endpoint(0, "Peer.Example", streamPath = null)))
    }

    @Test fun probeKeysReadXhttpDownloadStreamAndStaticAddresses() {
        val xhttp = obj("protocol" to "vless", "settings" to obj("address" to "up.example", "port" to 443),
            "streamSettings" to obj("network" to "xhttp", "security" to "reality", "realitySettings" to obj("serverName" to "Up-SNI.example"),
                "xhttpSettings" to obj("extra" to obj("downloadSettings" to obj(
                    "address" to "down.example", "port" to 443, "security" to "tls",
                    "tlsSettings" to obj("serverName" to "Down-SNI.example"))))))
        assertEquals(
            setOf("up.example", "up-sni.example", "192.0.2.10", "2001:db8::10", "down.example", "down-sni.example", "192.0.2.20"),
            keys(
                listOf(xhttp),
                endpoint(0, "up.example", streamPath = "/outbounds/0/streamSettings", addresses = listOf("192.0.2.10", "2001:DB8::10")),
                endpoint(0, "down.example", streamPath = "/outbounds/0/streamSettings/xhttpSettings/extra/downloadSettings", addresses = listOf("192.0.2.20")),
            ),
        )
    }

    @Test fun perAppModesKeepAppsThatNeedNoTunnelOutOfIt() {
        val uids = mapOf("com.a" to 10001, "com.b" to 10002, "com.c" to 10003, "com.shared.one" to 10009, "com.shared.two" to 10009, "com.elarni" to 10000)
        fun apps(mode: String, listed: List<String>, targets: JSONObject = JSONObject()) =
            Catalog.tunnelApps(obj("perAppMode" to mode, "perAppProcesses" to JSONArray(listed), "perAppTargets" to targets), "com.elarni") { uids[it] }
        assertNull("Off: every app enters", apps("off", listOf("com.a")))
        assertEquals("Only listed: just the listed apps enter, whatever their target", true to listOf("com.a", "com.b"),
            apps("proxyOnly", listOf("com.a", "com.gone", "com.b", "com.elarni"), obj("com.b" to "direct")))
        // Every app entered and went direct through the core after the only listed app was uninstalled while connected.
        assertEquals("With no listed app installed, an allowed list with none keeps every app out", true to emptyList<String>(),
            apps("proxyOnly", listOf("com.gone", "com.elarni")))
        assertEquals("Only listed whose one app is not installed", true to emptyList<String>(), apps("proxyOnly", listOf("com.gone")))
        assertEquals("Only listed with no app listed lets none in, as with none installed", true to emptyList<String>(), apps("proxyOnly", emptyList()))
        assertEquals("Only listed with one listed app installed takes just that app", true to listOf("com.a"), apps("proxyOnly", listOf("com.gone", "com.a")))
        assertEquals("Bypass with no listed app installed leaves no app out", false to emptyList<String>(), apps("bypass", listOf("com.gone", "com.elarni")))
        assertEquals("Bypass: only apps going direct stay out", false to listOf("com.a", "com.b"),
            apps("bypass", listOf("com.a", "com.b", "com.c", "com.gone", "com.elarni"), obj("com.b" to "direct", "com.c" to "routing")))
        for (target in listOf("routing", "block", "node:server", "proxy:socks5://127.0.0.1:1080"))
            assertEquals("A $target target keeps its app in the tunnel", false to emptyList<String>(), apps("bypass", listOf("com.a"), obj("com.a" to target)))
        assertEquals("An app sharing a UID follows the target of an app listed with one", false to emptyList<String>(),
            apps("bypass", listOf("com.shared.one", "com.shared.two"), obj("com.shared.two" to "routing")))
        assertEquals("The first listed target wins for a shared UID", false to listOf("com.shared.one", "com.shared.two"),
            apps("bypass", listOf("com.shared.one", "com.shared.two"), obj("com.shared.one" to "direct", "com.shared.two" to "routing")))
    }

    // Bypass whose apps all take the tunnel builds the tunnel lockdown needs, yet it counted as a split: lockdown's notice
    // stayed up and the tunnel was built again for nothing.
    @Test fun onlyAListThatKeepsAnAppOutSplitsTheTunnel() {
        assertFalse("Every app enters", Catalog.keepsAppsOut(null))
        assertFalse("Bypass that leaves no app out", Catalog.keepsAppsOut(false to emptyList()))
        assertTrue("Bypass that leaves an app out", Catalog.keepsAppsOut(false to listOf("com.a")))
        assertTrue("Only listed apps", Catalog.keepsAppsOut(true to listOf("com.a")))
        assertTrue("Only listed apps with none installed: this app alone enters", Catalog.keepsAppsOut(true to emptyList()))
    }

    // Only listed apps with none of them installed took every app into the tunnel, all going direct, and showed Connected.
    @Test fun onlyListedAppsWithNoneInstalledIsRefused() {
        val uids = mapOf("com.a" to 10001, "com.elarni" to 10000)
        fun refused(mode: String, listed: List<String>) =
            Catalog.noListedAppInstalled(obj("perAppMode" to mode, "perAppProcesses" to JSONArray(listed)), "com.elarni") { uids[it] }
        assertTrue("No listed app installed", refused("proxyOnly", listOf("com.gone", "com.also.gone")))
        assertTrue("This app never enters its own tunnel", refused("proxyOnly", listOf("com.gone", "com.elarni")))
        assertFalse("One listed app installed", refused("proxyOnly", listOf("com.gone", "com.a")))
        // Its tunnel lets no app in either, and the connection said nothing of it.
        assertTrue("An empty list has no app to let in", refused("proxyOnly", emptyList()))
        assertTrue("A list of this app alone", refused("proxyOnly", listOf("com.elarni")))
        assertFalse("Bypass with an empty list keeps every app in the tunnel", refused("bypass", emptyList()))
        assertFalse("Bypass with no listed app installed keeps every app in the tunnel", refused("bypass", listOf("com.gone")))
        assertFalse("Off", refused("off", listOf("com.gone")))
    }

    @Test fun listedAppUidsChangeOnlyWhenAListedAppIsInstalledRemovedOrReinstalled() {
        val settings = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.a", "com.later")))
        val started = mutableMapOf("com.a" to 10001, "com.other" to 10002)
        val taken = Catalog.listedUids(settings) { started[it] }
        assertEquals("An app not installed yet has no UID", mapOf("com.a" to 10001, "com.later" to null), taken)
        assertNull("Without per-app routing no UID matters", Catalog.listedUids(JSONObject(settings.toString()).put("perAppMode", "off")) { started[it] })
        fun now(vararg uids: Pair<String, Int>) = Catalog.listedUids(settings) { (started + uids)[it] }
        assertEquals("An update keeps the UID", taken, now("com.a" to 10001))
        assertEquals("An app nobody listed changes nothing", taken, now("com.new" to 10003))
        assertNotEquals("A listed app installed meanwhile", taken, now("com.later" to 10004))
        assertNotEquals("A listed app reinstalled with another UID", taken, now("com.a" to 10005))
        started.remove("com.a")
        assertNotEquals("A listed app removed, whose UID another app may get", taken, Catalog.listedUids(settings) { started[it] })
    }

    private fun targets(settings: JSONObject) = settings.getJSONObject("perAppTargets").let { map -> map.keys().asSequence().associateWith(map::getString) }

    // Deleting or hiding a server that an app was routed through, or deleting its subscription, left the app's target
    // naming nothing, and every later Connect failed with a message that named no app.
    @Test fun appsRoutedThroughServersThatGoFollowTheRoutingRules() {
        val settings = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.c", "com.a", "com.b", "com.d", "com.e", "com.c")),
            "perAppTargets" to obj("com.a" to "node:s1", "com.b" to "node:s2", "com.c" to "node:s1", "com.d" to "direct", "com.e" to "proxy:socks5://127.0.0.1:1080"))
        assertEquals("The listed apps through the server, in list order and once", listOf("com.c", "com.a"), Catalog.appsRoutedThrough(settings, listOf("s1")))
        assertEquals(listOf("com.c", "com.a", "com.b"), Catalog.appsRoutedThrough(settings, setOf("s2", "s1")))
        assertEquals("A server no app is routed through", emptyList<String>(), Catalog.appsRoutedThrough(settings, listOf("s3")))
        assertEquals("Off keeps the targets, which a later mode uses", listOf("com.c", "com.a"),
            Catalog.appsRoutedThrough(JSONObject(settings.toString()).put("perAppMode", "off"), listOf("s1")))
        val saved = settings.toString()
        val moved = Catalog.routeInstead(settings, listOf("s1"))
        // In Bypass an app without an entry would leave the VPN, so the entry stays and follows the routing rules.
        assertEquals(mapOf("com.a" to "routing", "com.b" to "node:s2", "com.c" to "routing", "com.d" to "direct", "com.e" to "proxy:socks5://127.0.0.1:1080"), targets(moved))
        assertEquals("The settings it was given stay as they were", saved, settings.toString())
        assertEquals("The rest of the settings stay", settings.getJSONArray("perAppProcesses").toString(), moved.getJSONArray("perAppProcesses").toString())
        assertSame("Nothing to move leaves the settings themselves", settings, Catalog.routeInstead(settings, listOf("s3")))
        val bare = obj("perAppMode" to "off")
        assertSame("Settings without targets", bare, Catalog.routeInstead(bare, listOf("s1")))
    }

    // A target whose server is not among the shown servers fails the tunnel's compile (per_app_target_missing).
    @Test fun aTargetDanglesWhenItsServerIsNotAShownServerThatCanCarryIt() {
        val catalog = Catalog(obj("subscriptions" to JSONArray(listOf(
            obj("id" to "local", "nodes" to JSONArray(listOf(obj("id" to "shown", "format" to "xrayProfile"), obj("id" to "telegram", "format" to "telegram")))),
            obj("id" to "feed", "url" to "https://feed.example/", "nodes" to JSONArray(listOf(obj("id" to "fed", "format" to "xrayProfile"))),
                "hiddenNodes" to JSONArray(listOf(obj("id" to "hidden", "format" to "xrayProfile"))))))))
        assertEquals("A hidden server and one of another kind carry no app", setOf("shown", "fed"), catalog.targetServers)
        val settings = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.hidden", "com.gone", "com.shown", "com.fed", "com.telegram", "com.direct", "com.proxy")),
            "perAppTargets" to obj("com.gone" to "node:gone", "com.hidden" to "node:hidden", "com.shown" to "node:shown", "com.fed" to "node:fed", "com.telegram" to "node:telegram",
                "com.direct" to "direct", "com.proxy" to "proxy:socks5://127.0.0.1:1080"))
        assertEquals("In list order", listOf("com.hidden", "com.gone", "com.telegram"), Catalog.danglingTargets(settings, catalog.targetServers))
        assertEquals(listOf("com.hidden", "com.gone", "com.telegram"), Catalog.danglingTargets(JSONObject(settings.toString()).put("perAppMode", "proxyOnly"), catalog.targetServers))
        assertEquals("Off sends no target, so none dangles", emptyList<String>(), Catalog.danglingTargets(JSONObject(settings.toString()).put("perAppMode", "off"), catalog.targetServers))
        assertEquals(emptyList<String>(), Catalog.danglingTargets(settings, setOf("gone", "hidden", "shown", "fed", "telegram")))
    }
    // Apps that share a UID share one rule, the first of them listed with a target gives it, and compiling sends no other's
    // target. A later one's gone server failed nothing, yet the message and the hint named it.
    @Test fun aTargetASharedUidLeavesUnsentDanglesNot() {
        val settings = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.plain", "com.first", "com.second", "com.third", "com.alone", "com.first")),
            "perAppTargets" to obj("com.first" to "direct", "com.second" to "node:gone", "com.third" to "node:gone", "com.alone" to "node:gone"))
        val uids = mapOf("com.plain" to 10100, "com.first" to 10200, "com.second" to 10200, "com.third" to 10300)
        assertEquals("com.second takes com.first's rule; com.alone is not installed", listOf("com.third", "com.alone"),
            Catalog.danglingTargets(settings, setOf("shown"), uids::get))
        assertEquals("The first with a target gives the rule, a gone one too", listOf("com.second", "com.third", "com.alone"),
            Catalog.danglingTargets(JSONObject(settings.toString()).put("perAppTargets", obj("com.second" to "node:gone", "com.third" to "node:gone", "com.alone" to "node:gone")), setOf("shown"), uids::get))
        assertEquals("Without UIDs each app is its own", listOf("com.second", "com.third", "com.alone"), Catalog.danglingTargets(settings, setOf("shown")))
    }

    // A save took a server target that named no server, and only the next Connect failed (V7).
    @Test fun aSaveRefusesANewOrChangedServerTargetWithoutItsServerOnly() {
        val saved = obj("perAppTargets" to obj("com.a" to "node:gone", "com.b" to "node:s1", "com.c" to "block"))
        fun refused(targets: JSONObject) = Catalog.newDanglingTargets(saved, obj("perAppTargets" to targets), setOf("s1", "s2"))
        assertEquals("A target a refresh took meanwhile blocks a save of anything else", emptyList<String>(),
            refused(obj("com.a" to "node:gone", "com.b" to "node:s1", "com.c" to "direct")))
        assertEquals("A new one", listOf("com.d"), refused(obj("com.a" to "node:gone", "com.d" to "node:nothing")))
        assertEquals("A changed one", listOf("com.b"), refused(obj("com.a" to "node:gone", "com.b" to "node:also-gone")))
        assertEquals("One that moved from a gone server to another gone one", listOf("com.a"), refused(obj("com.a" to "node:other")))
        assertEquals("A shown server", emptyList<String>(), refused(obj("com.a" to "node:s2", "com.c" to "node:s1")))
        assertEquals("Removed or replaced by another kind", emptyList<String>(), refused(obj("com.b" to "routing")))
        assertEquals("Settings saved before targets existed", listOf("com.a"), Catalog.newDanglingTargets(JSONObject(), obj("perAppTargets" to obj("com.a" to "node:gone")), setOf("s1")))
    }

    // A restore gives every server a new ID. A target followed only the backup's own IDs, so with a backup made on
    // another device every Connect failed; a server the backup lacks left the target naming nothing.
    @Test fun aRestoredTargetFollowsTheBackupsIdThenTheSameConfigurationElseTheRoutingRules() {
        fun node(id: String, config: String) = obj("id" to id, "format" to "xrayProfile", "config" to obj("c" to config))
        val previous = listOf(node("old-a", "A"), node("old-b", "B"), node("old-h", "H"), node("old-x", "X"), node("old-bad", "unreadable"))
        val shown = listOf(node("new-a", "A"), node("new-b", "B"), node("new-bad", "unreadable"))
        val read = mutableListOf<String>()
        fun identity(node: JSONObject): String? { read += node.getString("id"); return node.mapObject("config").string("c").takeIf { it != "unreadable" } }
        val targets = obj("com.id" to "node:backup-a", "com.both" to "node:old-a", "com.same" to "node:old-b", "com.hidden" to "node:old-h", "com.gone" to "node:old-x",
            "com.bad" to "node:old-bad", "com.unknown" to "node:nowhere", "com.direct" to "direct")
        val moved = Catalog.restoreTargets(targets, mapOf("backup-a" to "new-a", "old-a" to "new-b"), previous, shown, ::identity)
        assertEquals("The backup's own ID first", "node:new-a", targets.getString("com.id"))
        assertEquals("The backup's own ID before the same configuration", "node:new-b", targets.getString("com.both"))
        assertEquals("Else the shown server with the same configuration", "node:new-b", targets.getString("com.same"))
        assertEquals("A server the backup hides carries no app", "routing", targets.getString("com.hidden"))
        assertEquals("A configuration the backup lacks", "routing", targets.getString("com.gone"))
        assertEquals("A configuration that cannot be read matches none", "routing", targets.getString("com.bad"))
        assertEquals("A server this device did not have either", "routing", targets.getString("com.unknown"))
        assertEquals("direct", targets.getString("com.direct"))
        assertEquals(setOf("com.hidden", "com.gone", "com.bad", "com.unknown"), moved.toSet())
        read.clear()
        val byID = obj("com.id" to "node:backup-a", "com.direct" to "direct")
        assertEquals(emptyList<String>(), Catalog.restoreTargets(byID, mapOf("backup-a" to "new-a"), previous, shown, ::identity))
        assertEquals("node:new-a", byID.getString("com.id"))
        assertEquals("Targets the backup's IDs place read no configuration", emptyList<String>(), read)
    }

    // A restored target could name a server the backup holds as hidden, which carries no app: the app's Connect failed
    // after the restore, and the restore's message did not name it.
    private fun restoredServer(id: String, config: String) = obj("id" to id, "format" to "xrayProfile", "config" to obj("c" to config))
    private fun restoredConfiguration(node: JSONObject): String? = node.mapObject("config").string("c")

    @Test fun aRestoredTargetWhoseIdNamesAServerTheBackupHidesFollowsTheRoutingRules() {
        val targets = obj("com.hidden" to "node:dev-h", "com.shown" to "node:dev-s")
        val moved = Catalog.restoreTargets(targets, mapOf("dev-h" to "hidden-h", "dev-s" to "new-s"),
            listOf(restoredServer("dev-h", "H"), restoredServer("dev-s", "S")), listOf(restoredServer("new-s", "S")), ::restoredConfiguration)
        assertEquals("routing", targets.getString("com.hidden"))
        assertEquals("node:new-s", targets.getString("com.shown"))
        assertEquals("The restore's message names it", listOf("com.hidden"), moved)
    }

    @Test fun aRestoredTargetWhoseOnlyServerOfTheSameConfigurationIsHiddenFollowsTheRoutingRules() {
        val targets = obj("com.app" to "node:dev-h")
        val moved = Catalog.restoreTargets(targets, mapOf("backup-h" to "hidden-h"), listOf(restoredServer("dev-h", "H")),
            listOf(restoredServer("new-s", "S")), ::restoredConfiguration)
        assertEquals("routing", targets.getString("com.app"))
        assertEquals(listOf("com.app"), moved)
    }

    @Test fun aRestoredTargetTakesTheShownServerOfTheSameConfigurationOverAHiddenOne() {
        val targets = obj("com.config" to "node:dev-b", "com.id" to "node:dev-h")
        val moved = Catalog.restoreTargets(targets, mapOf("dev-h" to "hidden-h"), listOf(restoredServer("dev-b", "B"), restoredServer("dev-h", "H")),
            listOf(restoredServer("new-b", "B"), restoredServer("new-h", "H")), ::restoredConfiguration)
        assertEquals("The same configuration, shown and hidden", "node:new-b", targets.getString("com.config"))
        assertEquals("An ID that names a hidden server, then the shown server of its configuration", "node:new-h", targets.getString("com.id"))
        assertEquals(emptyList<String>(), moved)
    }

    @Test fun refreshWrittenUnderAClockThatWasAheadIsDue() {
        val time = 1_800_000_000.0; val interval = 4 * 3600.0; val longest = interval * 1.1
        assertTrue("A time that has passed", Catalog.refreshDue(time - 1, time, longest))
        assertTrue(Catalog.refreshDue(time, time, longest))
        assertFalse("The furthest time the schedule writes", Catalog.refreshDue(time + longest, time, longest))
        assertFalse("A clock corrected by minutes", Catalog.refreshDue(time + longest + 3600, time, longest))
        assertTrue("Written under a clock a year ahead", Catalog.refreshDue(time + 365 * 86400, time, longest))
    }

    @Test fun lastSuccessfulServerIsTheLatestCurrentSuccess() {
        fun node(id: String, at: Double?, revision: String = "r-$id", success: String? = revision, format: String = "xrayProfile") = obj("id" to id, "format" to format,
            "configurationRevision" to revision, "lastSuccessAt" to at, "lastSuccessRevision" to success)
        val older = node("older", 100.0); val latest = node("latest", 300.0)
        assertEquals("The latest success wins", "latest", Catalog.lastSuccessful(listOf(older, latest, node("never", null)), "")?.getString("id"))
        assertNull("The selected server is not offered, nor another in its place", Catalog.lastSuccessful(listOf(older, latest), "latest"))
        assertEquals("A Telegram proxy is not a server to connect to", "older", Catalog.lastSuccessful(listOf(older, node("telegram", 900.0, format = "telegram")), "")?.getString("id"))
        assertEquals("A success with an older configuration", "older", Catalog.lastSuccessful(listOf(older, node("edited", 900.0, revision = "new", success = "old")), "")?.getString("id"))
        assertEquals("A server without a revision of its own goes by its id", "plain",
            Catalog.lastSuccessful(listOf(obj("id" to "plain", "format" to "xrayProfile", "lastSuccessAt" to 50.0, "lastSuccessRevision" to "plain")), "")?.getString("id"))
        assertNull("Nothing worked yet", Catalog.lastSuccessful(listOf(node("never", null), node("unrecorded", 400.0, success = null)), ""))
    }

    @Test fun closedServerGroupsToggleAndForgetRemovedSubscriptions() {
        assertEquals(setOf("s:NL"), Catalog.toggledGroup("s:NL", emptySet(), listOf("s")))
        assertEquals(setOf("s", "s:NL"), Catalog.toggledGroup("s", setOf("s:NL"), listOf("s")))
        assertEquals("Opening removes the group; a removed subscription's groups go with it, the list by country's stay",
            setOf(":DE"), Catalog.toggledGroup("s:NL", setOf("s:NL", ":DE", "gone", "gone:NL"), listOf("s")))
    }

    // Home's update line. Failure modes: one provider that stays unreachable pins the line at its old fetch although the
    // rest just updated; a subscription whose update failed goes uncounted; a subscription never fetched reads as updated.
    @Test fun homeFreshnessCountsTheSubscriptionsThatUpdated() {
        fun source(status: String, fetched: Double?) = obj("url" to "https://provider.example/s", "status" to status).apply { if (fetched != null) put("lastSuccessfulFetch", fetched) }
        assertEquals("The oldest updated list decides", 100.0 to 0, Catalog.freshness(listOf(source("ready", 500.0), source("ready", 100.0))))
        assertEquals("A failed update does not hold the time back; it is counted", 500.0 to 1, Catalog.freshness(listOf(source("ready", 500.0), source("failed", 100.0))))
        assertEquals("Nor does one that stopped at a review", 500.0 to 1, Catalog.freshness(listOf(source("ready", 500.0), source("needsApproval", 100.0))))
        assertEquals("A first download that failed is counted as well", 500.0 to 1, Catalog.freshness(listOf(source("ready", 500.0), source("failed", null))))
        assertEquals("With no list updated, the oldest of them all decides", 100.0 to 2, Catalog.freshness(listOf(source("failed", 500.0), source("failed", 100.0))))
        assertEquals("A subscription still waiting for its first download is not updated yet", null to 0, Catalog.freshness(listOf(source("ready", 500.0), source("pending", null))))
        assertEquals(null to 1, Catalog.freshness(listOf(source("failed", null))))
        assertEquals(null to 0, Catalog.freshness(emptyList()))
    }

    // A provider that wants this device registered, or has too many, is asked again at the regular interval: the
    // user may free a slot on its site or reset the device ID. Ordinary failures keep their short retries.
    @Test fun deviceReplyIsAskedAgainOneIntervalLater() {
        val catalog = Catalog(obj("subscriptions" to JSONArray()))
        for (code in listOf("hwid_required", "hwid_limit")) {
            catalog.putSource(obj("id" to "s", "url" to "https://provider.example/feed", "status" to "ready",
                "fetchOptions" to obj("refreshHours" to "6"), "nextRefreshAt" to 1.0))
            for (attempt in 1..3) {
                val before = now()
                catalog.refreshFailed("s", code)
                val after = now()
                val source = catalog.source("s")
                assertEquals(code, source.getString("refreshError"))
                assertEquals(attempt, source.getInt("failures"))
                val at = source.getDouble("nextRefreshAt")
                assertTrue("$code, attempt $attempt", at >= before + 6 * 3600 && at <= after + 6 * 3600)
                assertEquals(at, catalog.nextRefresh(source)!!, 0.0)
            }
        }
        val before = now()
        catalog.refreshFailed("s", "fetch_failed")
        assertTrue("Other failures keep the short retries", catalog.source("s").getDouble("nextRefreshAt") in before + 1800..now() + 1800)
    }

    @Test fun deviceReplySavedWithNoTimeByAnOlderVersionIsDue() {
        val catalog = Catalog(JSONObject())
        fun parked(code: String) = obj("id" to "s", "url" to "https://provider.example/feed", "status" to "failed", "refreshError" to code,
            "failures" to 1, "fetchOptions" to obj("refreshHours" to "6"), "nextRefreshAt" to JSONObject.NULL)
        for (code in listOf("hwid_required", "hwid_limit")) {
            val time = now()
            assertTrue("$code, never refreshed", catalog.nextRefresh(parked(code))!! <= now())
            assertTrue(catalog.nextRefresh(parked(code))!! >= time)
            assertEquals("An interval after the last success", time - 3600 + 6 * 3600,
                catalog.nextRefresh(parked(code).put("lastSuccessfulFetch", time - 3600))!!, 0.0)
        }
        assertNull("Only the device replies were saved with no time", catalog.nextRefresh(parked("fetch_failed")))
    }

    private fun backupNode(id: String, address: String, hideURL: Boolean = false) = obj("id" to id, "name" to id, "format" to "xrayProfile",
        "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless", "settings" to obj("address" to address, "port" to 443)))))).apply { if (hideURL) put("hideURL", true) }
    private fun backupSource(id: String, name: String, nodes: List<JSONObject>, url: String? = null, hideURL: Boolean? = null) =
        obj("id" to id, "name" to name, "nodes" to JSONArray(nodes), "metadata" to JSONObject().apply { if (hideURL != null) put("hideURL", hideURL) })
            .apply { if (url != null) put("url", url) }
    private fun backupRoute(id: String, provider: String? = null) = obj("id" to id, "profile" to obj("Name" to id), "original" to obj("Name" to id), "enabled" to true, "edited" to false)
        .apply { if (provider != null) put("providerSubscriptionId", provider) }
    private fun backupCatalog(selected: String?, sources: List<JSONObject>, routes: List<JSONObject> = emptyList(), assignments: JSONObject = JSONObject()) =
        Catalog(obj("subscriptions" to JSONArray(sources), "profiles" to JSONArray(routes), "assignments" to assignments).apply { if (selected != null) put("selectedNodeId", selected) })

    // One subscription whose provider forbids backups, or that was never updated, used to refuse the backup of everything else.
    @Test fun aBackupLeavesOutAndNamesWhatItMayNotHold() {
        val catalog = backupCatalog("forbidden-1", listOf(
            backupSource("local", "My servers", listOf(backupNode("local-1", "local.example")), hideURL = false),
            backupSource("provider", "Allowed provider", listOf(backupNode("provider-1", "allowed.example")), "https://allowed.example/sub", false),
            backupSource("forbidden", "No backups", listOf(backupNode("forbidden-1", "forbidden.example")), "https://forbidden.example/sub", true),
            // A hidden import keeps its own local group, flagged per server.
            backupSource("hidden", "Hidden import", listOf(backupNode("hidden-1", "hidden.example", hideURL = true))),
            // Never updated: whether its provider allows backups is unknown.
            backupSource("fresh", "Never updated", listOf(backupNode("fresh-1", "fresh.example")), "https://fresh.example/sub"),
        ), listOf(backupRoute("route-local"), backupRoute("route-provider", "provider"), backupRoute("route-forbidden", "forbidden"), backupRoute("route-fresh", "fresh")),
            obj("local" to "route-forbidden", "provider" to "route-provider", "forbidden" to "route-forbidden", "fresh" to "route-local"))
        val (document, excluded) = catalog.backup()
        assertEquals(listOf("No backups" to "sharing_disabled", "Hidden import" to "sharing_disabled", "Never updated" to "sharing_refresh_required"),
            excluded.map { it.getString("name") to it.getString("reason") })
        assertEquals(listOf("local", "provider"), document.objects("subscriptions").map { it.getString("id") })
        // Nothing of a left-out subscription is in the file: no server, no link, no routing profile of its provider.
        val text = document.toString()
        for (private in listOf("forbidden.example", "hidden.example", "fresh.example", "route-forbidden", "route-fresh")) assertFalse(private, text.contains(private))
        assertTrue("The selection was a left-out server", document.string("selectedNodeId").isEmpty())
        assertEquals(listOf("route-local", "route-provider"), document.objects("routes").map { it.getString("id") })
        assertEquals("provider", document.objects("routes")[1].getString("providerSubscriptionId"))
        assertEquals(mapOf("provider" to "route-provider"), document.mapObject("assignments").let { a -> a.keys().asSequence().associateWith { a.getString(it) } })
        assertEquals("The catalog itself is unchanged", 5, catalog.sources.size)
        assertEquals("forbidden-1", catalog.selected)
        val kept = backupCatalog("local-1", listOf(backupSource("local", "My servers", listOf(backupNode("local-1", "local.example"))),
            backupSource("forbidden", "No backups", listOf(backupNode("forbidden-1", "forbidden.example")), hideURL = true))).backup()
        assertEquals("A selection the backup holds stays", "local-1", kept.document.string("selectedNodeId"))
    }

    @Test fun aBackupWithNothingLeftToSaveFailsWithTheFirstRefusal() {
        val forbidden = backupSource("forbidden", "No backups", listOf(backupNode("forbidden-1", "forbidden.example")), "https://forbidden.example/sub", true)
        val fresh = backupSource("fresh", "Never updated", listOf(backupNode("fresh-1", "fresh.example")), "https://fresh.example/sub")
        fun refusal(catalog: Catalog) = (runCatching { catalog.backup() }.exceptionOrNull() as? AppFailure)?.code
        // A left-out provider's routing profile is not left to save.
        assertEquals("sharing_disabled", refusal(backupCatalog(null, listOf(forbidden, fresh), listOf(backupRoute("route-forbidden", "forbidden")), obj("forbidden" to "route-forbidden"))))
        assertEquals("sharing_refresh_required", refusal(backupCatalog(null, listOf(fresh, forbidden))))
        // A routing profile of the user's own is worth saving alone.
        val (document, excluded) = backupCatalog(null, listOf(fresh), listOf(backupRoute("route-local")), obj("fresh" to "route-local")).backup()
        assertEquals(0, document.objects("subscriptions").size)
        assertEquals(listOf("route-local"), document.objects("routes").map { it.getString("id") })
        assertEquals(0, document.mapObject("assignments").length())
        assertEquals(listOf("sharing_refresh_required"), excluded.map { it.getString("reason") })
        assertTrue("An empty catalog leaves out nothing", backupCatalog(null, emptyList()).backup().excluded.isEmpty())
    }

    @Test fun retryDelayAndCanonicalForm() {
        assertEquals(listOf(60, 60, 300, 1800, 1800), listOf(0, 1, 2, 3, 9).map(Catalog::retryDelay))
        assertEquals(Catalog.canonical(JSONObject("""{"b":[1,{"y":2,"x":"s"}],"a":null}""")), Catalog.canonical(JSONObject("""{"a":null,"b":[1,{"x":"s","y":2}]}""")))
        assertNotEquals(Catalog.canonical(JSONArray("[1,2]")), Catalog.canonical(JSONArray("[2,1]")))
    }
}
