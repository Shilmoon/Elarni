package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** The app routing a provider suggests (Happ's per-app-proxy parameters): an offer until the user saves it in the per-app editor. */
class PerAppOfferTest {
    private fun offer(mode: String, vararg packages: String, replace: Boolean = false) = PerAppOffer(mode, packages.toList(), replace)
    private fun settings(mode: String, vararg packages: String) = obj("perAppMode" to mode, "perAppProcesses" to JSONArray(packages.toList()))

    @Test fun theListJoinsTheUsersOnlyUnderTheSameMode() {
        val saved = listOf("com.a.bank", "com.b.game")
        assertEquals(listOf("com.a.bank", "com.b.game", "com.c.chat"), offer("bypass", "com.a.bank", "com.c.chat").packages("bypass", saved, "com.elarni"))
        assertEquals("Bypassed apps must not become the only ones that use the VPN",
            listOf("com.c.chat"), offer("proxyOnly", "com.c.chat").packages("bypass", saved, "com.elarni"))
        assertEquals("Off kept a list for a mode that is not known", listOf("com.c.chat"), offer("bypass", "com.c.chat").packages("off", saved, "com.elarni"))
        assertEquals(listOf("com.c.chat"), offer("bypass", "com.c.chat", replace = true).packages("bypass", saved, "com.elarni"))
        assertEquals("Elarni cannot be listed", listOf("com.c.chat"), offer("bypass", "com.elarni", "com.c.chat").packages("off", emptyList(), "com.elarni"))
    }

    @Test fun anOfferThatChangesNothingIsNotShown() {
        assertTrue(offer("bypass", "com.a.bank").changes(settings("off"), "com.elarni"))
        assertTrue(offer("bypass", "com.a.bank").changes(settings("proxyOnly", "com.a.bank"), "com.elarni"))
        assertFalse(offer("bypass", "com.a.bank").changes(settings("bypass", "com.b.game", "com.a.bank"), "com.elarni"))
        assertTrue(offer("bypass", "com.a.bank", replace = true).changes(settings("bypass", "com.b.game", "com.a.bank"), "com.elarni"))
        assertFalse("Elarni alone", offer("bypass", "com.elarni").changes(settings("off"), "com.elarni"))
    }

    @Test fun aRefreshKeepsTheOfferHiddenUntilItIsAnother() {
        val server = obj("tag" to "proxy", "protocol" to "vless", "settings" to obj("address" to "a.example.com", "port" to 443,
            "id" to "11111111-1111-4111-8111-111111111111", "encryption" to "none"))
        val config = obj("outbounds" to JSONArray(listOf(server)))
        var catalog = Catalog(obj("version" to 1, "installationID" to "fixture", "selectedNodeId" to "n1", "profiles" to JSONArray(), "assignments" to JSONObject(),
            "subscriptions" to JSONArray(listOf(obj("id" to "s", "name" to "Example VPN", "url" to "https://old.example/feed",
                "nodes" to JSONArray(listOf(obj("id" to "n1", "name" to "Netherlands", "format" to "xrayProfile", "config" to config, "configurationRevision" to "r1"))))))))
        fun refresh(vararg packages: String): PerAppOffer? {
            catalog.refresh("s", fetchFeed = { request -> obj("url" to request.getString("url"), "body" to "feed", "headers" to JSONObject()) },
                importProfiles = { _, _, _ ->
                    val provider = JSONObject()
                    if (packages.isNotEmpty()) provider.put("perApp", obj("mode" to "bypass", "processes" to JSONArray(packages.toList()), "replace" to false))
                    obj("profiles" to JSONArray(listOf(obj("name" to "Netherlands", "format" to "xrayProfile", "config" to config))), "provider" to provider)
                }, validateRefused = { _, _, _ -> })
            return PerAppOffer.of(catalog.source("s").optJSONObject("perApp"))
        }
        fun shown() = perAppOffers(catalog, settings("off"), "com.elarni").map { (source, _) -> source.string("id") }
        assertNull(refresh())
        assertEquals(offer("bypass", "com.a.bank"), refresh("com.a.bank"))
        assertEquals(listOf("s"), shown())
        catalog.hidePerApp("s", offer("bypass", "com.b.old"))
        assertEquals("Answering an older offer hid the one that replaced it", listOf("s"), shown())
        catalog.hidePerApp("s", offer("bypass", "com.a.bank"))
        catalog = Catalog(JSONObject(catalog.data.toString()))
        assertTrue("Hidden after a restart and a refresh", refresh("com.a.bank")!!.hidden)
        assertEquals(emptyList<String>(), shown())
        assertFalse("Another offer", refresh("com.a.bank", "com.c.chat")!!.hidden)
        assertEquals(listOf("s"), shown())
        assertNull("Withdrawn", refresh())
    }
}
