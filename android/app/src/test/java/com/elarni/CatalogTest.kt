package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** The Rust-pinned cases of `native/elarni-domain/tests/fixtures/per_app_target_eligibility.json`. */
internal object PerAppEligibilityFixture {
    val cases: List<JSONObject> by lazy {
        fixtureCases("per_app_target_eligibility.json")
    }

    fun server(caseName: String, serverId: String): JSONObject =
        cases.single { it.getString("name") == caseName }.getJSONObject("payload").getJSONObject("servers").getJSONObject(serverId)
}

class CatalogTest {
    // A provider's reply (headers, title, links, flags, interval) is read by the core: Vendor/libXray/share/testdata/provider_reply_cases.json.
    // display() stays for routing profile names.
    @Test fun displayTextDropsBlanksAndOversizedText() {
        assertNull(Catalog.display("x".repeat(16385)))
        assertNull(Catalog.display(" \t "))
        assertEquals("Plain title", Catalog.display(" Plain title "))
    }

    @Test fun safeURLAdmitsOnlyHttpAndHttpsWithAHost() {
        assertEquals("https://example.com/a?b=c", Catalog.safeURL("https://example.com/a?b=c"))
        assertEquals("http://127.0.0.1:8080/", Catalog.safeURL("http://127.0.0.1:8080/"))
        for (unsafe in listOf("", "ftp://example.com/", "javascript:alert(1)", "data:text/html,x", "https://", "https://u@example.com/",
            "https://example.com/#f", "https://example.com/\u0000", "https://example.com/ a", "https://example.com/" + "a".repeat(16384)))
            assertNull(unsafe.take(40), Catalog.safeURL(unsafe))
        // A provider's support, account or banner link only opens, so it may have a fragment (D-9c); the other rules hold.
        assertEquals("https://provider.example/#/support", Catalog.safeURL("https://provider.example/#/support", fragment = true))
        assertNull(Catalog.safeURL("https://u@provider.example/#/support", fragment = true))
        assertNull(Catalog.safeURL("javascript:alert(1)#x", fragment = true))
    }

    // A new subscription whose first download failed keeps what the import stored, nothing the download or a review brought,
    // and never replaces a stored subscription.
    @Test fun aFailedFirstDownloadKeepsOnlyTheLinkAndNames() {
        val url = "https://provider.example/sub/new"
        val importing = Catalog(obj("subscriptions" to JSONArray()))
        val id = importing.addSource(url, obj("name" to "Typed name", "shareLink" to url))
        // What a review or half a refresh leaves in the import's candidate.
        val added = importing.source(id).put("status", "needsApproval").put("riskCodes", JSONArray(listOf("cleartext_http")))
            .put("approvedChain", JSONArray(listOf("fingerprint"))).put("nextRefreshAt", 1.0).put("fetchOptions", obj("userAgent" to "x"))
            .put("nodes", JSONArray(listOf(obj("id" to "half")))).put("hiddenNodes", JSONArray(listOf(obj("id" to "hidden"))))
            .put("metadata", obj("hideURL" to true)).put("links", obj("source" to url, "raw" to "https://redirect.example/raw"))
        val record = Catalog(obj("subscriptions" to JSONArray())).failedImport(added)!!
        assertEquals(setOf("id", "url", "name", "importedName", "shareLink", "format", "status", "nodes", "links"), record.keys().asSequence().toSet())
        assertEquals(listOf(id, url, "Typed name", "Typed name", url, "source", "pending"),
            listOf("id", "url", "name", "importedName", "shareLink", "format", "status").map { record.string(it) })
        assertEquals(0, record.getJSONArray("nodes").length())
        assertEquals(Catalog.canonical(obj("source" to url)), Catalog.canonical(record.getJSONObject("links")))
        // Without a name the import gave, the link's host names it.
        assertEquals("provider.example", Catalog(obj("subscriptions" to JSONArray())).failedImport(added.copy().apply { remove("name") })!!.string("name"))
        // A subscription stored meanwhile, by its id or its link, stays as it is.
        assertNull(Catalog(obj("subscriptions" to JSONArray(listOf(obj("id" to "other", "url" to url))))).failedImport(added))
        assertNull(Catalog(obj("subscriptions" to JSONArray(listOf(obj("id" to id, "url" to "https://provider.example/other"))))).failedImport(added))
        // A link addSource refuses, one whose port the download always refuses, or no id, keeps nothing.
        for (bad in listOf(added.copy().put("url", "ftp://provider.example/sub"), added.copy().put("url", "https://u@provider.example/sub"),
            added.copy().put("url", "https://provider.example:0/sub"), added.copy().put("url", "https://provider.example:65536/sub"), added.copy().put("id", "")))
            assertNull(Catalog(obj("subscriptions" to JSONArray())).failedImport(bad))
    }

    // D-4: what an account page says of the subscription is stored; the account's own state is not.
    @Test fun anAccountPageStoresItsFormatsAndSharingRestrictionOnly() {
        fun catalog() = Catalog(obj("subscriptions" to JSONArray(listOf(obj("id" to "s", "url" to "https://provider.example/sub/a", "format" to "json",
            "links" to obj("source" to "https://provider.example/sub/a", "raw" to "https://provider.example/raw/a", "json" to "https://provider.example/json/a"),
            "metadata" to obj("hideURL" to false))))))
        val answer = obj("enabled" to true, "online" to false, "lastOnline" to 1700000000, "usage" to obj("upload" to 1, "download" to 2, "total" to 3, "expire" to 4),
            "formatLinks" to obj("raw" to "https://provider.example/raw/b", "clash" to "https://provider.example/clash/b"), "hideURL" to true)
        val learned = catalog()
        assertTrue(learned.learnAccount("s", "https://provider.example/sub/a", answer))
        val source = learned.source("s")
        // The named formats replace the stored ones (N-1), but the link of the format in use stays until a refresh in another one.
        assertEquals(Catalog.canonical(obj("source" to "https://provider.example/sub/a", "raw" to "https://provider.example/raw/b", "json" to "https://provider.example/json/a",
            "clash" to "https://provider.example/clash/b")), Catalog.canonical(source.mapObject("links")))
        assertTrue(source.mapObject("metadata").getBoolean("hideURL"))
        for (key in listOf("enabled", "online", "lastOnline", "usage", "upload", "download", "total", "expire"))
            assertFalse(key, source.has(key) || source.mapObject("metadata").has(key))
        // The same answer again changes nothing; a page asked at a link the subscription no longer has stores nothing.
        assertFalse(learned.learnAccount("s", "https://provider.example/sub/a", answer))
        val moved = catalog()
        assertFalse(moved.learnAccount("s", "https://provider.example/sub/old", answer))
        assertFalse(moved.learnAccount("gone", "https://provider.example/sub/a", answer))
        assertEquals(Catalog.canonical(catalog().data), Catalog.canonical(moved.data))
        // A page that names no format and no restriction leaves the subscription as it is; none lifts a restriction.
        assertFalse(learned.learnAccount("s", "https://provider.example/sub/a", obj("enabled" to true, "formatLinks" to JSONObject())))
        assertTrue(learned.source("s").mapObject("metadata").getBoolean("hideURL"))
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

    // A test of every server looks each of them up several times: at 3,000 servers a walk through the list for each took 0.4 s.
    @Test fun aSnapshotFindsServersWithoutWalkingTheList() {
        var walks = 0
        class Source(id: String, vararg nodes: String) : JSONObject(obj("id" to id, "nodes" to JSONArray(nodes.map { obj("id" to it, "name" to "$id $it") })).toString()) {
            override fun optJSONArray(name: String?) = super.optJSONArray(name).also { if (name == "nodes") walks++ }
        }
        // "b" is in two subscriptions, as no catalog should have it: both ways name the first one.
        val data = obj("subscriptions" to JSONArray(listOf(Source("s", "a", "b"), Source("t", "b", "c"))), "settings" to tunnelSettings("socksPort" to 1),
            "profiles" to JSONArray(listOf(obj("id" to "off", "enabled" to false), obj("id" to "on"))), "assignments" to obj("s" to "off", "t" to "on"))
        val plain = Catalog(data); val snapshot = Catalog(data, snapshot = true)
        val settings = tunnelSettings("socksPort" to 2); val test = snapshot.withSettings(settings)
        for (id in listOf("a", "b", "c")) {
            for (indexed in listOf(snapshot, test)) {
                assertSame(id, plain.sourceFor(id), indexed.sourceFor(id))
                assertSame(id, plain.routeFor(id), indexed.routeFor(id))
            }
            assertEquals(id, plain.node(id).getString("id"), test.node(id).getString("id"))
        }
        assertEquals("not_found", assertThrows(AppFailure::class.java) { test.sourceFor("d") }.code)
        assertNull(test.nodeOrNull("d"))
        assertSame(settings, test.data.get("settings")); assertEquals(1, data.getJSONObject("settings").getInt("socksPort"))
        walks = 0
        repeat(100) { snapshot.withSettings(settings).run { node("c"); sourceFor("c"); routeFor("c") }; snapshot.sourceFor("c") }
        assertEquals(0, walks)
        // An editor's copy keeps nothing it read.
        val editor = Catalog(data).withSettings(settings)
        editor.sources.first().getJSONArray("nodes").put(obj("id" to "d"))
        assertEquals("s", editor.sourceFor("d").getString("id"))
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

    // Probe lane extraction itself (chains, WireGuard peers, XHTTP downloadSettings, SNI, static dns.hosts,
    // and normalization) lives in native/elarni-domain (profileEndpoints / profile_tests.rs).
    @Test fun probeKeysReadProbeLanesFromDomainAndHandleErrors() {
        val config = obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless"))))
        var seen: JSONObject? = null
        assertEquals(
            setOf("192.0.2.1", "www.example.com"),
            Catalog.probeKeys(obj("config" to config)) { received ->
                seen = received
                listOf("www.example.com", "", "192.0.2.1", "www.example.com")
            },
        )
        assertSame(config, seen)
        assertEquals("A node without a config has no lanes", emptySet<String>(), Catalog.probeKeys(obj("id" to "missing")) { listOf("unused") })
        assertEquals(
            "A profile the domain rejects has no lanes",
            emptySet<String>(),
            Catalog.probeKeys(obj("config" to obj("outbounds" to JSONArray()))) { throw AppFailure("invalid_input") },
        )
    }

    // TSPU counts the names of handshakes. A TCP or an ICMP test sends none, so servers of one name are no reason to wait.
    @Test fun aTestWithoutAHandshakeSharesOnlyTheAddress() {
        val node = obj("config" to obj("outbounds" to JSONArray(listOf(obj(
            "protocol" to "vless",
            "settings" to obj("address" to "192.0.2.1", "port" to 443),
            "streamSettings" to obj("security" to "tls", "tlsSettings" to obj("serverName" to "one.example")),
        )))))
        assertEquals(setOf("192.0.2.1", "one.example"), Catalog.probeKeys(node))
        assertEquals(setOf("192.0.2.1"), Catalog.probeKeys(node, handshake = false))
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
        assertEquals(mapOf("com.a" to "routing", "com.b" to "node:s2", "com.c" to "routing", "com.d" to "direct", "com.e" to "proxy:socks5://127.0.0.1:1080"), moved.strictStringMap("perAppTargets"))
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

    private fun backupNode(id: String, address: String, hideURL: Boolean = false) = obj("id" to id, "name" to id, "format" to "xrayProfile",
        "config" to obj("outbounds" to JSONArray(listOf(obj("protocol" to "vless", "settings" to obj("address" to address, "port" to 443)))))).apply { if (hideURL) put("hideURL", true) }
    private fun backupSource(id: String, name: String, nodes: List<JSONObject>, url: String? = null, hideURL: Boolean? = null) =
        obj("id" to id, "name" to name, "nodes" to JSONArray(nodes), "metadata" to JSONObject().apply { if (hideURL != null) put("hideURL", hideURL) })
            .apply { if (url != null) put("url", url) }
    private fun backupRoute(id: String, provider: String? = null) = obj("id" to id, "profile" to obj("Name" to id), "original" to obj("Name" to id), "enabled" to true, "edited" to false)
        .apply { if (provider != null) put("providerSubscriptionId", provider) }
    private fun backupCatalog(selected: String?, sources: List<JSONObject>, routes: List<JSONObject> = emptyList(), assignments: JSONObject = JSONObject()) =
        Catalog(
            obj("subscriptions" to JSONArray(sources), "profiles" to JSONArray(routes), "assignments" to assignments).apply { if (selected != null) put("selectedNodeId", selected) },
        )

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
        val bridge = CatalogBackup()
        val (document, excluded) = catalog.backup(bridge)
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
            backupSource("forbidden", "No backups", listOf(backupNode("forbidden-1", "forbidden.example")), hideURL = true))).backup(bridge)
        assertEquals("A selection the backup holds stays", "local-1", kept.document.string("selectedNodeId"))
    }

    @Test fun aBackupWithNothingLeftToSaveFailsWithTheFirstRefusal() {
        val forbidden = backupSource("forbidden", "No backups", listOf(backupNode("forbidden-1", "forbidden.example")), "https://forbidden.example/sub", true)
        val fresh = backupSource("fresh", "Never updated", listOf(backupNode("fresh-1", "fresh.example")), "https://fresh.example/sub")
        val bridge = CatalogBackup()
        fun refusal(catalog: Catalog) = (runCatching { catalog.backup(bridge) }.exceptionOrNull() as? AppFailure)?.code
        // A left-out provider's routing profile is not left to save.
        assertEquals("sharing_disabled", refusal(backupCatalog(null, listOf(forbidden, fresh), listOf(backupRoute("route-forbidden", "forbidden")), obj("forbidden" to "route-forbidden"))))
        assertEquals("sharing_refresh_required", refusal(backupCatalog(null, listOf(fresh, forbidden))))
        // A routing profile of the user's own is worth saving alone.
        val (document, excluded) = backupCatalog(null, listOf(fresh), listOf(backupRoute("route-local")), obj("fresh" to "route-local")).backup(bridge)
        assertEquals(0, document.objects("subscriptions").size)
        assertEquals(listOf("route-local"), document.objects("routes").map { it.getString("id") })
        assertEquals(0, document.mapObject("assignments").length())
        assertEquals(listOf("sharing_refresh_required"), excluded.map { it.getString("reason") })
        assertTrue("An empty catalog leaves out nothing", backupCatalog(null, emptyList()).backup(bridge).excluded.isEmpty())
    }

    @Test fun retryDelayAndCanonicalForm() {
        assertEquals(Catalog.canonical(JSONObject("""{"b":[1,{"y":2,"x":"s"}],"a":null}""")), Catalog.canonical(JSONObject("""{"a":null,"b":[1,{"x":"s","y":2}]}""")))
        assertNotEquals(Catalog.canonical(JSONArray("[1,2]")), Catalog.canonical(JSONArray("[2,1]")))
    }

    @Test fun replaceNodeConfigEnforcesConfigRefusal() {
        val unrefreshed = backupCatalog(
            "fresh-1",
            listOf(backupSource("fresh", "Never updated", listOf(backupNode("fresh-1", "fresh.example")), "https://fresh.example/sub")),
        )
        assertEquals("sharing_refresh_required", unrefreshed.configRefusal("fresh-1"))
        val refreshErr = runCatching { unrefreshed.replaceNodeConfig("fresh-1", "{}") }.exceptionOrNull() as? AppFailure
        assertEquals("sharing_refresh_required", refreshErr?.code)

        val forbidden = backupCatalog(
            "hidden-1",
            listOf(backupSource("forbidden", "No sharing", listOf(backupNode("hidden-1", "hidden.example")), "https://forbidden.example/sub", hideURL = true)),
        )
        val disabledErr = runCatching { forbidden.replaceNodeConfig("hidden-1", "{}") }.exceptionOrNull() as? AppFailure
        assertEquals("sharing_disabled", disabledErr?.code)
    }

    @Test fun serversOfOneSubscriptionAreCompiledTogetherAndRefusedAsAlone() {
        val route = backupRoute("route").put("routeModel", obj("rules" to JSONArray(listOf(obj("action" to "direct", "domains" to JSONArray(listOf("domain:example.org")), "ips" to JSONArray()))),
            "dnsServers" to JSONArray(listOf("1.1.1.1")), "fallbackAction" to "proxy"))
        // A server that compiled once is not compiled again: each case has servers of its own.
        fun catalog(case: String, broken: Set<Int> = setOf(5, 257)) = backupCatalog(null, listOf(backupSource("s", "S", (0 until 300).map { index ->
            val server = obj("protocol" to if (index in broken) "nope" else "vless", "settings" to obj("address" to "$case$index.example", "port" to 443,
                "id" to "00000000-0000-4000-8000-000000000001", "encryption" to "none"))
            obj("id" to "n$index", "name" to "n$index", "format" to "xrayProfile", "config" to obj("outbounds" to JSONArray(listOf(server))))
                .apply { if (index == 9) put("ipPreference", "ipv6") }
        })), listOf(route), obj("s" to "route"))
        val operations = mutableListOf<String>()
        val counted = { operation: String, payload: JSONObject -> operations += operation; Native.domain(operation, payload) }
        fun count(operation: String) = operations.count { it == operation }.also { operations.clear() }
        fun compiles() = operations.count { it == "compileDigests" } to operations.count { it == "compileProfile" }

        val refused = mutableListOf<JSONObject>()
        val together = catalog("together")
        together.validateNodes(only = "s", refused = refused, settingsOverride = tunnelSettings(), domain = counted)
        assertEquals(listOf("n5", "n257"), refused.map { it.string("id") })
        // Alone: the two refused ones and the one with an IP preference of its own.
        assertEquals(3 to 3, compiles())
        operations.clear(); refused.clear()
        together.validateNodes(only = "s", refused = refused, settingsOverride = tunnelSettings(), domain = counted)
        assertEquals("The accepted ones are not compiled again", listOf("n5", "n257"), refused.map { it.string("id") })
        assertEquals(0 to 2, compiles())

        // A call that fails as a whole says nothing about its servers.
        operations.clear(); refused.clear()
        catalog("alone").validateNodes(only = "s", refused = refused, settingsOverride = tunnelSettings(), domain = { operation, payload ->
            if (operation == "compileDigests") throw AppFailure("invalid_input") else counted(operation, payload)
        })
        assertEquals(listOf("n5", "n257"), refused.map { it.string("id") })
        assertEquals(300, count("compileProfile"))

        assertEquals("unsupported_profile", assertThrows(AppFailure::class.java) { catalog("thrown").validateNodes(settingsOverride = tunnelSettings(), domain = counted) }.code)
        assertEquals(1 to 1, compiles())

        operations.clear()
        var calls = 0
        assertEquals("fetch_cancelled", assertThrows(AppFailure::class.java) {
            catalog("cancelled", emptySet()).validateNodes(settingsOverride = tunnelSettings(), domain = counted) { if (compiles().first == 1 && calls++ == 1) throw AppFailure("fetch_cancelled") }
        }.code)
        assertEquals(1, count("compileDigests"))
    }

    @Test fun hidingTheResetNoticeChangesNothingElse() {
        // Neither of these passes the checks of a configuration change, which would turn recovery off or refuse to save.
        val catalog = backupCatalog("one", listOf(backupSource("source", "Provider", listOf(backupNode("one", "fixture.example"),
            backupNode("empty", "fixture.example").put("config", JSONObject())))))
        catalog.data.put("automation", obj("enabled" to true, "targets" to JSONArray(listOf(obj("url" to "not a link")))))
            .put("inboundCredentials", obj("username" to "user", "password" to "fixture")).put("resetSettings", JSONArray(listOf("customDNS")))
        assertThrows(Exception::class.java) { catalog.copy().validateNodes {} }
        assertThrows(Exception::class.java) { Automation.validate(catalog.data.getJSONObject("automation"), catalog) }
        val before = catalog.data.copy(); val saved = mutableListOf<Catalog>()
        Repository.hideResetSettings(catalog) { saved += it }
        assertEquals(Catalog.canonical(before.copy().apply { remove("resetSettings") }), Catalog.canonical(saved.single().data))
        // A save that fails leaves the notice.
        assertThrows(AppFailure::class.java) { Repository.hideResetSettings(catalog) { throw AppFailure("storage_unavailable") } }
        assertEquals(Catalog.canonical(before), Catalog.canonical(catalog.data))
    }

    @Test fun chainedTargetsReplaysSharedGoldenFixtureAndNamesAffectedApps() {
        val fixture = PerAppEligibilityFixture
        assertTrue("Expected comprehensive golden fixture", fixture.cases.size >= 14)

        // Replay every Rust-pinned golden fixture case through Catalog.perAppTargetEligibility.
        for (entry in fixture.cases) {
            val name = entry.getString("name")
            val payload = entry.getJSONObject("payload")
            val serversJson = payload.getJSONObject("servers")
            val serversMap = LinkedHashMap<String, Any?>()
            serversJson.keys().forEach { key -> serversMap[key] = serversJson.get(key) }
            val rulesList = payload.objects("rules").map { it.getString("id") to it.getString("serverId") }
            val expected = entry.getJSONObject("response")
            var calls = 0
            val actual = Catalog.perAppTargetEligibility(serversMap, rulesList) { sent ->
                calls++
                assertEquals(name, Catalog.canonical(payload), Catalog.canonical(sent))
                expected
            }
            assertEquals(name, if (rulesList.isEmpty()) 0 else 1, calls)
            assertEquals(name, expected.strings("chained"), actual.chained)

            // Also verify Catalog.chainedTargets batches JSONObject server nodes in one call.
            val nodes = serversMap.entries.mapNotNull { (id, config) ->
                (config as? JSONObject)?.let { obj("id" to id, "format" to "xrayProfile", "config" to it) }
            }
            val objectIds = nodes.map { it.getString("id") }.toSet()
            val processes = rulesList.map { it.first }
            val targets = JSONObject().apply { rulesList.forEach { (id, serverId) -> put(id, "node:$serverId") } }
            val settings = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(processes), "perAppTargets" to targets)
            val expectedCalls = if (rulesList.any { it.second in objectIds }) 1 else 0
            var batchCalls = 0
            val chained = Catalog.chainedTargets(settings, nodes, domain = { sent ->
                batchCalls++
                // The batch sends the case's server configs as the fixture holds them.
                sent.getJSONObject("servers").let { servers -> servers.keys().forEach { assertEquals(name, Catalog.canonical(serversJson.get(it)), Catalog.canonical(servers.get(it))) } }
                Native.domain("perAppTargetEligibility", sent)
            })
            assertEquals(name, expectedCalls, batchCalls)
            assertEquals(name, expected.strings("chained"), chained)
            assertEquals(
                name,
                emptyList<String>(),
                Catalog.chainedTargets(JSONObject(settings.toString()).put("perAppMode", "off"), nodes, domain = { error("off must not invoke domain") }),
            )
        }

        // decodePerAppTargetEligibility rejects missing/wrong schemaVersion and non-string entries.
        for (bad in listOf(
            obj("chained" to JSONArray(), "missing" to JSONArray(), "chainedServers" to JSONArray()),
            obj("schemaVersion" to 2, "chained" to JSONArray(), "missing" to JSONArray(), "chainedServers" to JSONArray()),
            obj("schemaVersion" to "1", "chained" to JSONArray(), "missing" to JSONArray(), "chainedServers" to JSONArray()),
            obj("schemaVersion" to true, "chained" to JSONArray(), "missing" to JSONArray(), "chainedServers" to JSONArray()),
            obj("schemaVersion" to 1, "chained" to "bad", "missing" to JSONArray(), "chainedServers" to JSONArray()),
            obj("schemaVersion" to 1, "chained" to JSONArray(listOf(1)), "missing" to JSONArray(), "chainedServers" to JSONArray()),
        )) {
            val err = runCatching { Catalog.decodePerAppTargetEligibility(bad) }.exceptionOrNull() as? AppFailure
            assertEquals("invalid_input", err?.code)
        }

        // UID sharing, perAppTargets refusal precedence, and newChainedTargets using fixture configs.
        val path1Case = "path 1: streamSettings.sockopt.dialerProxy wrapped and bare"
        val path2Case = "path 2: streamSettings.tlsSettings.echSockopt.dialerProxy"
        val path4Case = "path 4: downloadSettings.tlsSettings.echSockopt with and without penetrate"
        val nodes = listOf(
            obj("id" to "plain", "format" to "xrayProfile", "config" to fixture.server(path1Case, "wrapped-plain")),
            obj("id" to "direct-c", "format" to "xrayProfile", "config" to fixture.server(path1Case, "wrapped-chained")),
            obj("id" to "ech-c", "format" to "xrayProfile", "config" to fixture.server(path2Case, "wrapped-ech")),
            obj("id" to "dl-ech-c", "format" to "xrayProfile", "config" to fixture.server(path4Case, "xhttp-ech-pen")),
        )
        val processes = listOf("com.plain", "com.direct", "com.ech", "com.dl-ech")
        val targets = obj(
            "com.plain" to "node:plain",
            "com.direct" to "node:direct-c",
            "com.ech" to "node:ech-c",
            "com.dl-ech" to "node:dl-ech-c",
        )
        val settings = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(processes), "perAppTargets" to targets)
        val expected = listOf("com.direct", "com.ech", "com.dl-ech")
        assertEquals(expected, Catalog.chainedTargets(settings, nodes))
        // UID sharing: second app on same UID inherits first app's unchained rule.
        val uids = mapOf("com.plain" to 10100, "com.direct" to 10100)
        assertEquals(listOf("com.ech", "com.dl-ech"), Catalog.chainedTargets(settings, nodes, uids::get))
        // perAppTargets throws per_app_target_chained naming affected apps; missing still wins when present (without calling domain).
        val catalog = Catalog(obj("subscriptions" to JSONArray(listOf(obj("id" to "s", "nodes" to JSONArray(nodes))))))
        val err = runCatching { catalog.perAppTargets(settings, { it }) }.exceptionOrNull() as? AppFailure
        assertEquals("per_app_target_chained", err?.code)
        assertEquals(expected, err?.apps)
        val withMissing = JSONObject(settings.toString())
            .put("perAppProcesses", JSONArray(processes + "com.gone"))
            .put("perAppTargets", JSONObject(targets.toString()).put("com.gone", "node:gone"))
        val missErr = runCatching { catalog.perAppTargets(withMissing, { it }) { error("missing must short-circuit before domain") } }.exceptionOrNull() as? AppFailure
        assertEquals("per_app_target_missing", missErr?.code)
        assertEquals(listOf("com.gone"), missErr?.apps)
        // newChainedTargets allows unchanged saves but rejects switching an app from chained A to chained B.
        val onA = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.a")), "perAppTargets" to obj("com.a" to "node:direct-c"))
        val onB = obj("perAppMode" to "bypass", "perAppProcesses" to JSONArray(listOf("com.a")), "perAppTargets" to obj("com.a" to "node:ech-c"))
        assertEquals(emptyList<String>(), Catalog.newChainedTargets(onA, onA, nodes))
        assertEquals(listOf("com.a"), Catalog.newChainedTargets(onA, onB, nodes))
        // importText distinguishes re-importing an existing saved subscription URL from adding a new one.
        val existingCatalog = Catalog(obj("subscriptions" to JSONArray(listOf(obj("id" to "sub-1", "url" to "https://example.com/sub", "nodes" to JSONArray())))))
        val calls = mutableListOf<Pair<String, Boolean>>()
        existingCatalog.importText("https://example.com/sub", normalize = { obj("kind" to "subscription", "text" to it) }, decodeRouting = { null }) { id, existing -> calls += id to existing; null }
        existingCatalog.importText("https://example.com/new", normalize = { obj("kind" to "subscription", "text" to it) }, decodeRouting = { null }) { id, existing -> calls += id to existing; null }
        assertEquals(listOf("sub-1" to true, calls[1].first to false), calls)
    }

    @Test fun managedListAwaitingApprovalIsSkippedOnStartAndClearedOnSourceChange() {
        fun source(url: String, id: String = "m1") = obj("id" to id, "url" to url, "destination" to "proxy", "matchMode" to "exact")
        val route = obj(
            "id" to "r1",
            "profile" to obj("ManagedSources" to JSONArray(listOf(source("https://a.example/list")))),
            "lists" to JSONObject(),
            "nextManagedRefreshAt" to 100.0,
        )
        assertTrue("Missing managed list fetches on start", Catalog.needsManagedFetchOnStart(route))
        Catalog.markManagedApprovalRequired(route, "https://a.example/list", time = 1000.0)
        assertEquals("approval_required", route.string("managedError"))
        assertEquals(8200.0, route.getDouble("nextManagedRefreshAt"), 0.0)
        assertFalse("Approval-required route is skipped on start", Catalog.needsManagedFetchOnStart(route))

        // Unchanged managed sources keep approval_required; editing the URL clears it so start fetches again.
        Catalog.reconcileManagedApproval(route, listOf(source("https://a.example/list")), listOf(source("https://a.example/list")))
        assertEquals("approval_required", route.string("managedError"))
        Catalog.reconcileManagedApproval(route, listOf(source("https://a.example/list")), listOf(source("https://b.example/list")))
        assertTrue(route.isNull("managedError"))
        assertEquals(0, route.optInt("managedFailures"))
        assertTrue(Catalog.needsManagedFetchOnStart(route))

        // Manual refresh / approval clearing approval wait and populating lists leaves nothing to fetch on start.
        Catalog.markManagedApprovalRequired(route, "https://b.example/list", time = 1000.0)
        Catalog.clearManagedApprovalRequired(route, "https://b.example/list")
        route.getJSONObject("lists").put("m1", JSONArray(listOf("full:a.example")))
        assertFalse(Catalog.needsManagedFetchOnStart(route))
    }

    @Test fun rejectingOneManagedListStillLetsConnectFetchSiblingAndPreservesBackoff() {
        fun source(id: String, url: String) = obj("id" to id, "url" to url, "destination" to "proxy", "matchMode" to "exact")
        val route = obj("id" to "r1", "profile" to obj("ManagedSources" to JSONArray(listOf(source("a", "https://a.example/list"), source("b", "https://b.example/list")))), "lists" to JSONObject(), "nextManagedRefreshAt" to 100.0)
        val catalog = Catalog(obj("profiles" to JSONArray(listOf(route))))
        Catalog.markManagedApprovalRequired(route, "https://a.example/list", time = 1000.0)
        assertEquals(listOf("b"), Catalog.missingManagedSourcesOnStart(route))
        val fetched = mutableListOf<String>()
        catalog.refreshManaged("r1", onlyMissing = true, time = 1010.0, fetch = { _, u -> fetched += u; throw AppFailure("fetch_failed") }, parse = { t, _ -> JSONArray(listOf("full:$t")) }, merge = { _, l -> obj("lists" to l) })
        assertEquals(listOf("https://b.example/list"), fetched)
        assertEquals(8200.0, route.getDouble("nextManagedRefreshAt"), 0.0)
        // A sibling failure just before the approval retry deadline must not postpone it.
        fetched.clear()
        catalog.refreshManaged("r1", onlyMissing = true, time = 8190.0, fetch = { _, u -> fetched += u; throw AppFailure("fetch_failed") }, parse = { t, _ -> JSONArray(listOf("full:$t")) }, merge = { _, l -> obj("lists" to l) })
        assertEquals(listOf("https://b.example/list"), fetched)
        assertEquals(8200.0, route.getDouble("nextManagedRefreshAt"), 0.0)
        fetched.clear()
        catalog.refreshManaged("r1", onlyMissing = true, time = 8195.0, fetch = { _, u -> fetched += u; "b.example" }, parse = { t, _ -> JSONArray(listOf("full:$t")) }, merge = { _, l -> obj("lists" to l) })
        assertEquals(listOf("https://b.example/list"), fetched)
        assertEquals(listOf("full:b.example"), route.mapObject("lists").strings("b"))
        assertFalse(route.mapObject("lists").has("a"))
        assertEquals("approval_required", route.string("managedError"))
        assertEquals(8200.0, route.getDouble("nextManagedRefreshAt"), 0.0)
        assertFalse(Catalog.needsManagedFetchOnStart(route))
    }

    @Test fun refreshingOneListKeepsTheErrorOfAnother() {
        fun source(id: String) = obj("id" to id, "url" to "https://$id.example/list", "destination" to "proxy", "matchMode" to "exact")
        val route = obj("id" to "r1", "profile" to obj("ManagedSources" to JSONArray(listOf(source("a"), source("b"), source("c")))), "nextManagedRefreshAt" to 100.0)
        val catalog = Catalog(obj("profiles" to JSONArray(listOf(route))))
        fun refresh(sourceId: String, down: Set<String> = emptySet()) = catalog.refreshManaged("r1", sourceId, time = 1000.0,
            fetch = { _, url -> if (url.substringAfter("//").substringBefore(".") in down) throw AppFailure("fetch_failed") else "x.example" },
            parse = { text, _ -> JSONArray(listOf("full:$text")) }, merge = { _, lists -> obj("lists" to lists) })
        refresh("", down = setOf("a", "b"))
        for (id in listOf("c", "a")) { refresh(id); assertEquals("fetch_failed", route.string("managedError")) }
        refresh("b")
        assertTrue("No list is left that failed", route.isNull("managedError"))
    }

    @Test fun aStartThatFetchesTheMissingListKeepsTheErrorOfACachedOne() {
        fun source(id: String) = obj("id" to id, "url" to "https://$id.example/list", "destination" to "proxy", "matchMode" to "exact")
        val route = obj("id" to "r1", "profile" to obj("ManagedSources" to JSONArray(listOf(source("a"), source("b")))),
            "lists" to obj("a" to JSONArray(listOf("full:cached.example"))), "nextManagedRefreshAt" to 100.0)
        val catalog = Catalog(obj("profiles" to JSONArray(listOf(route))))
        val fetched = mutableListOf<String>()
        fun refresh(time: Double, down: Boolean, onlyMissing: Boolean) = catalog.refreshManaged("r1", onlyMissing = onlyMissing, time = time,
            fetch = { _, url -> fetched += url; if (down) throw AppFailure("fetch_failed") else "x.example" },
            parse = { text, _ -> JSONArray(listOf("full:$text")) }, merge = { _, lists -> obj("lists" to lists) })
        refresh(1000.0, down = true, onlyMissing = false)
        val next = route.getDouble("nextManagedRefreshAt")
        assertEquals(1, route.getInt("managedFailures"))
        fetched.clear()
        refresh(1010.0, down = false, onlyMissing = true)
        assertEquals(listOf("https://b.example/list"), fetched)
        assertEquals("fetch_failed", route.string("managedError"))
        assertEquals(listOf("a"), route.strings("managedFailedLists"))
        assertEquals("The retry of the other list stays due", next, route.getDouble("nextManagedRefreshAt"), 0.0)
        assertEquals(1, route.getInt("managedFailures"))
        refresh(1020.0, down = false, onlyMissing = false)
        assertTrue("Both lists are fresh", route.isNull("managedError"))
        assertEquals(emptyList<String>(), route.strings("managedFailedLists"))
    }

    @Test fun managedListRevisionsReuseOnTargetOnlyChangeAndSameNameImportProtectsLocalPolicy() {
        val cat = Catalog(obj("version" to 1, "installationID" to "b".repeat(64),
            "subscriptions" to JSONArray(listOf(obj("id" to "sub-1", "name" to "Sub", "nodes" to JSONArray(listOf(backupNode("n1", "n1.example")))))),
            "profiles" to JSONArray(), "assignments" to JSONObject()))
        val m1 = obj("id" to "m1", "url" to "https://lists.example/a.txt", "destination" to "proxy", "matchMode" to "exact")
        val initialProfile = storedProfile("Name" to "Work", "RouteOrder" to "block-proxy-direct", "ManagedSources" to JSONArray(listOf(m1)))
        val rid = cat.importRouting(initialProfile.toString(), own = true)!!

        // refreshManaged records digest, count, url, matchMode, status="ready" vs "empty".
        cat.refreshManaged(rid, time = 100.0, fetch = { _, _ -> "a.example" },
            parse = { t, _ -> if (t.isEmpty()) JSONArray() else JSONArray(listOf("full:$t")) },
            merge = { _, _ -> obj("rules" to JSONArray()) })
        val rev1 = cat.route(rid).mapObject("listRevisions").getJSONObject("m1")
        assertEquals("ready", rev1.getString("status"))
        assertEquals(1, rev1.getInt("count"))
        assertEquals(PolicyRouting.managedListDigest(JSONArray(listOf("full:a.example"))), rev1.getString("digest"))

        // A new target for the list's rule (proxy -> direct) keeps the list and its revision.
        val targetOnly = storedProfile("Name" to "Work", "RouteOrder" to "block-proxy-direct",
            "ManagedSources" to JSONArray(listOf(m1.copy().put("destination", "direct"))))
        cat.importRouting(targetOnly.toString(), update = rid, own = true, policy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"), obj("kind" to "managed", "sourceId" to "m1", "target" to obj("kind" to "direct")),
            obj("kind" to "builtin", "action" to "proxy"), obj("kind" to "builtin", "action" to "direct")))))
        assertEquals(listOf("full:a.example"), cat.route(rid).mapObject("lists").strings("m1"))
        assertEquals(rev1.getString("digest"), cat.route(rid).mapObject("listRevisions").getJSONObject("m1").getString("digest"))

        // A new URL keeps both until the new download arrives; a new match mode drops them.
        val urlChanged = m1.copy().put("destination", "direct").put("url", "https://lists.example/b.txt")
        cat.importRouting(storedProfile("Name" to "Work", "RouteOrder" to "block-proxy-direct",
            "ManagedSources" to JSONArray(listOf(urlChanged))).toString(), update = rid, own = true)
        assertEquals(listOf("full:a.example"), cat.route(rid).mapObject("lists").strings("m1"))
        assertEquals(rev1.getString("digest"), cat.route(rid).mapObject("listRevisions").getJSONObject("m1").getString("digest"))
        cat.importRouting(storedProfile("Name" to "Work", "RouteOrder" to "block-proxy-direct",
            "ManagedSources" to JSONArray(listOf(urlChanged.copy().put("matchMode", "subdomains")))).toString(), update = rid, own = true)
        assertFalse(cat.route(rid).mapObject("lists").has("m1"))
        assertFalse(cat.route(rid).mapObject("listRevisions").has("m1"))

        // Valid empty list distinguishes status="empty" from missing.
        cat.refreshManaged(rid, time = 200.0, fetch = { _, _ -> "" }, parse = { _, _ -> JSONArray() }, merge = { _, _ -> obj("rules" to JSONArray()) })
        assertEquals("empty", cat.route(rid).mapObject("listRevisions").getJSONObject("m1").getString("status"))
        assertTrue(cat.route(rid).mapObject("lists").has("m1"))

        // Attach local policy -> same-name external import MUST allocate fresh name instead of overwriting!
        val policy = obj("version" to 1, "rules" to JSONArray(listOf(
            obj("kind" to "builtin", "action" to "block"),
            obj("kind" to "managed", "sourceId" to "m1", "target" to obj("kind" to "server", "server" to obj("subscriptionId" to "sub-1", "nodeId" to "n1"))),
            obj("kind" to "builtin", "action" to "proxy"),
            obj("kind" to "builtin", "action" to "direct"),
        )))
        cat.updateRoutingPolicy(rid, policy, releaseCheckpoint = PolicyRouting.PolicyReleaseCheckpoint.GROUPS)
        val importedId = cat.importRouting(obj("Name" to "Work", "RouteOrder" to "block-proxy-direct").toString())!!
        assertNotEquals("Same-name import must not overwrite route with local policy", rid, importedId)
        assertEquals("Work 2", cat.route(importedId).getString("name"))
        assertTrue(cat.route(rid).has("policy"))

        // Duplicate assigns fresh custom rule IDs and reset clears policy bindings.
        val dupId = cat.duplicateRouting(rid)
        assertNotEquals(rid, dupId)
        assertTrue(cat.route(dupId).has("policy"))
        assertEquals(1, cat.resetRouting(rid).getInt("removedPolicyBindings"))
        assertFalse(cat.route(rid).has("policy"))
    }

    @Test fun resetToOriginalKeepsTheSystemDnsNamesOfTheUsersOwnProfile() {
        val cat = Catalog(obj("version" to 1, "installationID" to "b".repeat(64),
            "subscriptions" to JSONArray(), "profiles" to JSONArray(), "assignments" to JSONObject()))
        fun profile(vararg fields: Pair<String, Any?>) = storedProfile("Name" to "Work", "RouteOrder" to "block-proxy-direct",
            "DnsLookups" to obj("Version" to 1, "SystemDomains" to JSONArray(listOf("corp.example")),
                "Resolvers" to JSONArray(List(2) { obj("Type" to "DoU", "IP" to "1.1.1.1") })), *fields).toString()
        val id = cat.importRouting(profile(), own = true)!!
        cat.importRouting(profile("BlockSites" to JSONArray(listOf("domain:ads.example"))), update = id, own = true)
        cat.resetRouting(id)
        assertEquals(listOf("corp.example"), cat.route(id).getJSONObject("profile").mapObject("DnsLookups").strings("SystemDomains"))
    }

    @Test fun aSubscriptionLinkMayHaveACyrillicHost() {
        val url = "https://пример.рф:8443/sub"
        val cat = Catalog(obj("subscriptions" to JSONArray()))
        cat.addSource(url)
        assertEquals(url to "xn--e1afmkfd.xn--p1ai", cat.sources.single().let { it.string("url") to it.string("name") })
        // A backup from another platform holds the link as typed too.
        val restored = Catalog(obj("version" to 1, "installationID" to "b".repeat(64), "profiles" to JSONArray(), "assignments" to JSONObject(),
            "subscriptions" to JSONArray(listOf(backupSource("sub-1", "Sub", listOf(backupNode("n1", "n1.example")), url = url)))))
        // After the links, the settings' check needs the running app, which a JVM test has not.
        assertNotEquals("storage_corrupt", (runCatching { restored.validate() }.exceptionOrNull() as? AppFailure)?.code)
        for (refused in listOf("https://user@пример.рф/sub", "https://user:word@пример.рф/sub", "https://пример.рф:0/sub", "https://пример.рф:65536/sub",
            "https://пример.рф:port/sub", "https://при_мер.рф/sub", "https://пример..рф/sub", "https:///пример", "ftp://пример.рф/sub", "https://пример.рф/sub#a"))
            assertNull(refused, Catalog.safeURL(refused))
    }

    @Test fun mergeNodesPolicyEvidenceOmitsEmptySelectedAndSelectGroupRejectsAutomaticStrategies() {
        val autoNode = backupNode("n1", "n1.example").apply {
            getJSONObject("config").put("elarniGroups", JSONArray(listOf(
                obj("name" to "Auto", "type" to "url-test", "options" to JSONArray(listOf("a", "b")), "selected" to "a"),
            )))
        }
        val cat = Catalog(obj("version" to 2, "revision" to 1L, "installationID" to "c".repeat(64),
            "subscriptions" to JSONArray(listOf(obj("id" to "sub-1", "name" to "S", "nodes" to JSONArray(listOf(autoNode))))),
            "profiles" to JSONArray(), "assignments" to JSONObject()))
        assertEquals(PolicyRouting.ERR_STRATEGY_UNSUPPORTED, assertThrows(AppFailure::class.java) {
            cat.selectGroup("n1", "Auto", "b")
        }.code)

        var seenReq: JSONObject? = null
        val merged = cat.mergeNodes(
            imported = obj("profiles" to JSONArray(listOf(obj("name" to "n1", "format" to "xrayProfile", "config" to autoNode.getJSONObject("config"))))),
            previous = listOf(autoNode),
            hidden = emptySet(),
            refused = emptySet(),
            explicitImport = false,
            policyEvidence = true,
            domain = { op, req -> if (op == "catalogMutation") Native.domain(op, req) else {
                assertEquals("subscriptionMerge", op)
                seenReq = req
                obj("policyVersion" to 1, "nodes" to JSONArray(listOf(obj(
                    "position" to 0, "previousId" to "n1", "unchanged" to false, "hidden" to false,
                    "matchQuality" to "nameOnly", "ambiguous" to true,
                ))), "selection" to obj("action" to "keep", "candidates" to JSONArray()), "skipped" to obj("count" to 0, "kinds" to JSONArray()))
            } },
        )
        val req = seenReq!!
        assertFalse("StrictMergeRequest must omit empty selected instead of sending JSONObject.NULL", req.has("selected"))
        assertEquals(1, req.getInt("policyVersion"))
        assertEquals(PolicyRouting.RELEASE_GROUP_IMPORT_CAPABILITY, req.getInt("policyGroupImportVersion"))
        val ev = merged.evidenceByNodeId["n1"]!!
        assertEquals("nameOnly", ev.getString("matchQuality"))
        assertTrue(ev.getBoolean("ambiguous"))
    }

    @Test fun v1BackupExcludesUnconfirmedSubscriptionsInOrderAndFailsWhenNothingRemains() {
        val bridge = CatalogBackup()
        fun unconfirmedSource(id: String, name: String, status: String) =
            backupSource(id, name, listOf(backupNode("$id-1", "$id.example")), "https://$id.example/sub", hideURL = false)
                .put("status", status)

        val local = backupSource("local", "My servers", listOf(backupNode("local-1", "local.example")), hideURL = false)
        val needsApproval = unconfirmedSource("review", "Needs review", "needsApproval")
        val forbidden = backupSource("forbidden", "No backups", listOf(backupNode("forbidden-1", "forbidden.example")), "https://forbidden.example/sub", hideURL = true)
        val pending = unconfirmedSource("pending", "Pending import", "pending")

        val mixed = backupCatalog(
            selected = "review-1",
            sources = listOf(local, needsApproval, forbidden, pending),
            routes = listOf(
                backupRoute("route-local"),
                backupRoute("route-review", "review"),
                backupRoute("route-pending", "pending"),
            ),
            assignments = obj("local" to "route-local", "review" to "route-review", "pending" to "route-pending"),
        )
        val (document, excluded) = mixed.backup(bridge)
        assertEquals(listOf("local"), document.objects("subscriptions").map { it.getString("id") })
        assertEquals(listOf("route-local"), document.objects("routes").map { it.getString("id") })
        assertTrue("Selection on unconfirmed source must be cleared", document.string("selectedNodeId").isEmpty())
        assertEquals(
            listOf("Needs review" to "unconfirmed", "No backups" to "sharing_disabled", "Pending import" to "unconfirmed"),
            excluded.map { it.getString("name") to it.getString("reason") },
        )
        val text = document.toString()
        for (secret in listOf("review.example", "pending.example", "forbidden.example", "route-review", "route-pending")) {
            assertFalse("Must not leak $secret", text.contains(secret))
        }

        // Only unconfirmed source present (even with hideURL == false) -> throws AppFailure("unconfirmed").
        assertEquals("unconfirmed", assertThrows(AppFailure::class.java) {
            backupCatalog("review-1", listOf(needsApproval), listOf(backupRoute("route-review", "review"))).backup(bridge)
        }.code)
        assertEquals("unconfirmed", assertThrows(AppFailure::class.java) {
            backupCatalog("pending-1", listOf(pending)).backup(bridge)
        }.code)

        // Ordering of first refusal when nothing remains: unconfirmed before forbidden -> "unconfirmed"; forbidden before unconfirmed -> "sharing_disabled".
        assertEquals("unconfirmed", assertThrows(AppFailure::class.java) {
            backupCatalog(null, listOf(needsApproval, forbidden)).backup(bridge)
        }.code)
        assertEquals("sharing_disabled", assertThrows(AppFailure::class.java) {
            backupCatalog(null, listOf(forbidden, needsApproval)).backup(bridge)
        }.code)

        // Unconfirmed source alongside an eligible local route still backs up the local route and reports "unconfirmed".
        val (localOnlyDoc, localOnlyExcluded) = backupCatalog(
            null,
            listOf(needsApproval),
            listOf(backupRoute("route-local")),
            obj("review" to "route-local"),
        ).backup(bridge)
        assertEquals(0, localOnlyDoc.objects("subscriptions").size)
        assertEquals(listOf("route-local"), localOnlyDoc.objects("routes").map { it.getString("id") })
        assertEquals(listOf("Needs review" to "unconfirmed"), localOnlyExcluded.map { it.getString("name") to it.getString("reason") })
    }
}
