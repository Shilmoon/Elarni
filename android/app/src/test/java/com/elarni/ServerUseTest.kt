package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** What the app says of a tunnel that uses no server, and of a subscription its provider moved. */
class ServerUseTest {
    private fun freedom(tag: String) = obj("tag" to tag, "protocol" to "freedom", "settings" to JSONObject())
    private fun server(tag: String) = obj("tag" to tag, "protocol" to "vless", "settings" to obj("address" to "$tag.example.com", "port" to 443,
        "id" to "11111111-1111-4111-8111-111111111111", "encryption" to "none"))
    private fun config(vararg outbounds: JSONObject) = obj("outbounds" to JSONArray(outbounds.toList()))
    private fun node(config: JSONObject) = obj("id" to "n1", "name" to "Netherlands", "format" to "xrayProfile", "config" to config, "configurationRevision" to "r1")
    private fun catalog(node: JSONObject) = Catalog(obj("version" to 1, "installationID" to "fixture", "selectedNodeId" to "n1", "profiles" to JSONArray(), "assignments" to JSONObject(),
        "subscriptions" to JSONArray(listOf(obj("id" to "s", "name" to "Example VPN", "url" to "https://old.example/feed?key=1", "nodes" to JSONArray(listOf(node)))))))
    /** A profile that sends everything Direct, brought by the provider or the user. */
    private fun Catalog.allDirect(own: Boolean) = apply {
        val id = importRouting("""{"Name":"All Direct","GlobalProxy":"false"}""", provider = if (own) null else "s", own = own)
        assignRouting("s", id, byUser = own)
    }
    private val settings = obj("socksPort" to 10808, "httpInboundEnabled" to false, "httpPort" to 10809, "allowLAN" to false,
        "fragmentationEnabled" to false, "fragmentPackets" to "tlshello", "fragmentLength" to "100-200", "fragmentInterval" to "10-20",
        "muxEnabled" to false, "tlsFingerprint" to "chrome", "preferredIP" to "automatic", "profilePreferredIP" to "inherit",
        "idleTimeoutSeconds" to 300, "sniffingEnabled" to true, "useDNSFromJSON" to true, "profileDNSMode" to "routing",
        "perAppMode" to "off", "perAppProcesses" to JSONArray(), "xrayTunEnabled" to true, "inboundAuthEnabled" to false)
    private fun unused(catalog: Catalog) = catalog.compileTunnelWithPolicy("n1", emptyList(), null, settingsOverride = settings).serverUnused

    @Test fun aServerThatSendsEverythingDirectIsNotUsed() {
        assertTrue("Direct is its first outbound", unused(catalog(node(config(freedom("direct"), server("proxy"))))))
        assertFalse("An ordinary server", unused(catalog(node(config(server("proxy"), freedom("direct"))))))
        val partly = config(freedom("direct"), server("proxy"))
            .put("routing", obj("rules" to JSONArray(listOf(obj("domain" to JSONArray(listOf("domain:example.org")), "outboundTag" to "proxy")))))
        assertFalse("One site goes through it", unused(catalog(node(partly))))
    }

    @Test fun whatTheUserChoseIsNoWarning() {
        val config = config(server("proxy"), freedom("direct"))
        assertTrue("The provider's profile", unused(catalog(node(config)).allDirect(own = false)))
        assertFalse("The user's own profile", unused(catalog(node(config)).allDirect(own = true)))

        // The provider's group stands at Direct: a warning while that is its own default, none once the user picked it.
        fun grouped() = node(config(server("proxy"), freedom("direct"))
            .put("routing", obj("rules" to JSONArray(listOf(obj("network" to "tcp,udp", "outboundTag" to "direct")))))
            .put("elarniGroups", JSONArray(listOf(obj("name" to "Main", "type" to "select", "selected" to "direct", "options" to JSONArray(listOf("proxy", "direct")))))))
        var asked: JSONObject? = null
        fun choices(catalog: Catalog): JSONObject {
            catalog.compileTunnelWithPolicy("n1", emptyList(), null, settingsOverride = settings) { _, request ->
                asked = request.getJSONObject("choices"); obj("configUtf8" to "{}") }
            return asked!!
        }
        assertEquals("{}", choices(catalog(grouped())).getJSONObject("groups").toString())
        val picked = catalog(grouped()).also { it.selectGroup("n1", "Main", "direct") }
        assertEquals("""{"Main":"direct"}""", choices(picked).getJSONObject("groups").toString())
        assertFalse(choices(picked).getBoolean("routing"))
        val own = catalog(grouped()).allDirect(own = true)
        assertTrue(choices(own).getBoolean("routing"))
        own.routes.single().put("enabled", false)
        assertFalse("A profile that is off routes nothing, whoever assigned it", choices(own).getBoolean("routing"))
    }

    @Test fun aProvidersProfileThatTurnsDirectIsAWarningThoughTheUserAssignedIt() {
        val catalog = catalog(node(config(server("proxy"), freedom("direct"))))
        fun profile(proxy: Boolean) = """{"Name":"Theirs","GlobalProxy":"$proxy"}"""
        val id = catalog.importRouting(profile(proxy = true), provider = "s")!!
        catalog.assignRouting("s", id)
        assertFalse("It goes through the server", unused(catalog))
        // A refresh brings the provider's new version.
        catalog.importRouting(profile(proxy = false), provider = "s")
        assertTrue("The provider turned it Direct", unused(catalog))
        catalog.importRouting(profile(proxy = false), update = id, own = true)
        assertFalse("The user's own edit", unused(catalog))
    }

    // Home, the tile, the widget and the notification all show the traffic state.
    @Test fun aTunnelThatUsesNoServerSaysSoBeforeAnyCheckOfTheServer() {
        val connected = AppState(catalog = JSONObject(), connection = "connected", liveness = "ok")
        assertEquals("ok", connected.trafficState)
        val unused = connected.copy(serverUnused = true)
        assertEquals("serverUnused", unused.trafficState)
        assertEquals("serverUnused", unused.copy(liveness = null).trafficState)
        assertEquals("serverUnused", unused.copy(liveness = "noTraffic", stalled = true).trafficState)
        assertEquals("serverUnused", unused.copy(uncheckable = true).trafficState)
        fun signature(state: AppState) = Repository.publishSignature(false, 1L, null, "disabled", false, state.connection, state.trafficState, null, serverUnused = state.serverUnused)
        assertNotEquals("A change is published", signature(connected), signature(unused))
    }

    private fun Catalog.refreshed(newURL: String = ""): JSONObject? {
        val warning = refresh("s", fetchFeed = { request -> obj("url" to request.getString("url"), "body" to "feed", "headers" to JSONObject()) },
            importProfiles = { _, _, _ -> obj("profiles" to JSONArray(listOf(obj("name" to "Netherlands", "format" to "xrayProfile", "config" to config(server("proxy"))))))
                .apply { if (newURL.isNotEmpty()) put("newSourceURL", newURL) } },
            validateRefused = { _, _, _ -> })
        assertNull(warning)
        return source("s").optJSONObject("moved")
    }

    @Test fun aMoveToAnotherHostIsRecordedUntilTheNextAndStaysHiddenOnceHidden() {
        var catalog = catalog(node(config(server("proxy"))))
        assertNull("A subscription that stays", catalog.refreshed())
        assertNull("Another key on the same host", catalog.refreshed("https://old.example/feed?key=2"))
        val first = catalog.refreshed("https://sub.new.example/feed?key=2")!!
        assertEquals("old.example", first.getString("from")); assertEquals("sub.new.example", first.getString("to"))
        assertFalse(first.getBoolean("hidden"))
        assertTrue(first.getDouble("at") > 0)
        assertEquals("Only the hosts are kept", setOf("from", "to", "at", "hidden"), first.keys().asSequence().toSet())
        assertEquals(listOf("s"), subscriptionMoves(catalog).map { it.string("id") })
        assertEquals("A later refresh keeps it", first.toString(), catalog.refreshed().toString())

        catalog.hideMove("s")
        catalog = Catalog(JSONObject(catalog.data.toString()))
        assertTrue("Hidden after a restart", catalog.source("s").getJSONObject("moved").getBoolean("hidden"))
        assertTrue("Hidden after a refresh", catalog.refreshed()!!.getBoolean("hidden"))
        assertEquals(emptyList<JSONObject>(), subscriptionMoves(catalog))

        val second = catalog.refreshed("https://third.example/feed")!!
        assertEquals("sub.new.example", second.getString("from")); assertEquals("third.example", second.getString("to"))
        assertEquals("A second move shows again", listOf("s"), subscriptionMoves(catalog).map { it.string("id") })
    }
}
