package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class UiLabelsTest {
    @Test fun connectionStatusMapsKnownStates() {
        assertEquals(R.string.connected, connectionStatusRes("connected"))
        assertEquals(R.string.connecting_2, connectionStatusRes("connecting"))
        assertEquals(R.string.paused, connectionStatusRes("paused"))
        assertEquals(R.string.disconnecting_2, connectionStatusRes("disconnecting"))
        assertEquals(R.string.connection_failed, connectionStatusRes("failed"))
        assertEquals(R.string.disconnected, connectionStatusRes("disconnected"))
        assertNull(connectionStatusRes("unknown_state"))
    }

    @Test fun recoveryStatusMapsKnownStates() {
        assertEquals(R.string.off, recoveryStatusRes("disabled"))
        assertEquals(R.string.recovery_stopped, recoveryStatusRes("stopped"))
        assertEquals(R.string.recovery_healthy, recoveryStatusRes("healthy"))
        assertEquals(R.string.recovery_retrying, recoveryStatusRes("retrying"))
        assertEquals(R.string.recovery_exhausted, recoveryStatusRes("exhausted"))
        assertNull(recoveryStatusRes("unknown_recovery"))
    }

    @Test fun geofileStatusMapsKnownStates() {
        assertEquals(R.string.not_downloaded, geofileStatusRes(""))
        assertEquals(R.string.geofile_status_ready, geofileStatusRes("ready"))
        assertEquals(R.string.geofile_status_pending, geofileStatusRes("pending"))
        assertEquals(R.string.failed, geofileStatusRes("failed"))
        assertNull(geofileStatusRes("custom_status"))
    }

    @Test fun approvalRiskMapsCoreCodesAndLeavesUnknownNull() {
        assertEquals(R.string.risk_cleartext_http, approvalRiskRes("cleartext_http"))
        assertEquals(R.string.risk_loopback_target, approvalRiskRes("loopback_target"))
        assertEquals(R.string.risk_private_target, approvalRiskRes("private_target"))
        assertNull(approvalRiskRes("future_risk_code"))
    }

    @Test fun pingScopeMapsProtocolsAndDefaultProxy() {
        assertEquals(R.string.direct_tcp, pingScopeRes("tcp"))
        assertEquals(R.string.direct_icmp, pingScopeRes("icmp"))
        assertEquals(R.string.active_proxy, pingScopeRes("activeProxy"))
        assertEquals(R.string.proxy_scope, pingScopeRes("proxy"))
        assertEquals(R.string.proxy_scope, pingScopeRes(""))
    }

    @Test fun serverListEmptyDistinguishesFavoritesEmptyAndFiltered() {
        assertEquals(R.string.no_favorites_yet, serverListEmptyRes("favorites", "", "", hasServers = true, hasFavorites = false))
        assertEquals(R.string.no_favorites_yet, serverListEmptyRes("favorites", "", "", hasServers = false, hasFavorites = false))
        assertEquals(R.string.no_servers_match_this_filter, serverListEmptyRes("favorites", "de", "", hasServers = true, hasFavorites = true))
        assertEquals(R.string.no_servers_match_this_filter, serverListEmptyRes("favorites", "", "NL", hasServers = true, hasFavorites = true))
        assertEquals(R.string.no_servers, serverListEmptyRes("all", "", "", hasServers = false, hasFavorites = false))
        assertEquals(R.string.no_servers, serverListEmptyRes("country", "", "", hasServers = false, hasFavorites = false))
        assertEquals(R.string.no_servers_match_this_filter, serverListEmptyRes("all", "ams", "", hasServers = true, hasFavorites = false))
        assertEquals(R.string.no_servers_match_this_filter, serverListEmptyRes("all", "ams", "", hasServers = false, hasFavorites = false))
        assertEquals(R.string.no_servers_match_this_filter, serverListEmptyRes("all", "", "DE", hasServers = true, hasFavorites = false))
    }

    @Test fun resetConnectionWaitsUntilTheConnectionIsDown() {
        for (state in listOf("connected", "connecting", "paused", "disconnecting")) assertFalse(state, resetConnectionAllowed(state, busy = false))
        for (state in listOf("disconnected", "failed", "")) assertTrue(state, resetConnectionAllowed(state, busy = false))
        assertFalse(resetConnectionAllowed("disconnected", busy = true))
    }

    @Test fun noticeParagraphsUnwrapsProseAndPreservesStructuredBlocks() {
        val text = "First line of prose, as long as a wrapped line is\nsecond line of prose.\n\n    indented line one\n    indented line two\n\n- bullet one\n- bullet two\n\n* star item\n* second star\n\n| col | val |\n| --- | --- |\n\n# Heading\nSubtitle\n\ncol1  col2\nval1  val2\n"
        assertEquals(
            listOf(
                "First line of prose, as long as a wrapped line is second line of prose.",
                "    indented line one\n    indented line two",
                "- bullet one\n- bullet two",
                "* star item\n* second star",
                "| col | val |\n| --- | --- |",
                "# Heading\nSubtitle",
                "col1  col2\nval1  val2",
            ),
            noticeParagraphs(text),
        )
    }

    @Test fun noticeParagraphsUnwrapsLicenceTextAndKeepsWhatIsLaidOutByHand() {
        // The GPL indents a paragraph's first line and puts two spaces after a sentence.
        assertEquals(
            listOf("The licenses for most software and other practical works are designed to take away your freedom to share and change the works.  By contrast, the GNU General Public License is intended."),
            noticeParagraphs("  The licenses for most software and other practical works are designed\nto take away your freedom to share and change the works.  By contrast,\nthe GNU General Public License is intended."),
        )
        // One list item with its later lines hanging under the text.
        assertEquals(
            listOf("2. Grant of Copyright License. Subject to the terms and conditions of this License, each Contributor grants a license."),
            noticeParagraphs("   2. Grant of Copyright License. Subject to the terms and conditions of\n      this License, each Contributor grants a license."),
        )
        for (kept in listOf(
            "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007",
            "Elarni\nCopyright 2026 Elarni contributors",
            "Module: example.com/some/module\nCopyright (c) 2016 the authors of the module. Licensed under MIT.\nSource snapshot with changes.",
            "    <program>  Copyright (C) <year>  <name of author>\n    This program comes with ABSOLUTELY NO WARRANTY; for details type it.",
        )) assertEquals(listOf(kept), noticeParagraphs(kept))
    }

    @Test fun prettyJsonUnescapesSlashesAndRoundTripsBackslashSlash() {
        val withSlash = JSONObject().put("url", "https://example.com/a/b").put("htmlTag", "</script>")
        val renderedSlash = prettyJson(withSlash)
        assertFalse(renderedSlash.contains("\\/"))
        assertTrue(renderedSlash.contains("https://example.com/a/b"))
        assertTrue(renderedSlash.contains("</script>"))

        val withBackslashSlash = JSONObject().put("escaped", "a\\/b").put("double", "a\\\\/b").put("tag", "<\\/script>")
        val parsed = JSONObject(prettyJson(withBackslashSlash))
        assertEquals("a\\/b", parsed.getString("escaped"))
        assertEquals("a\\\\/b", parsed.getString("double"))
        assertEquals("<\\/script>", parsed.getString("tag"))
    }

    @Test fun settingUnitSummaryFormatsSecondsAndMemoryLimit() {
        assertEquals("Automatic", settingUnitSummary("memoryLimitMB", "0"))
        assertEquals("64 MB", settingUnitSummary("memoryLimitMB", "64"))
        assertEquals("5 s", settingUnitSummary("probeTimeout", "5"))
        assertEquals("1800 s", settingUnitSummary("idleTimeoutSeconds", "1800"))
        assertEquals("Автоматически", settingUnitSummary("memoryLimitMB", "0", { "$it с" }, { "$it МБ" }, "Автоматически"))
        assertEquals("64 МБ", settingUnitSummary("memoryLimitMB", "64", { "$it с" }, { "$it МБ" }, "Автоматически"))
        assertEquals("5 с", settingUnitSummary("probeTimeout", "5", { "$it с" }, { "$it МБ" }, "Автоматически"))
        assertEquals("", settingUnitSummary("probeTimeout", ""))
        assertEquals("abc", settingUnitSummary("memoryLimitMB", "abc"))
        assertNull(settingUnitSummary("socksPort", "10890"))
    }

    @Test fun protocolPartsOmitsRawAndTcpTransport() {
        fun node(protocol: String, network: String, security: String = "none") = obj(
            "config" to obj("outbounds" to org.json.JSONArray(listOf(obj(
                "protocol" to protocol,
                "streamSettings" to obj("network" to network, "security" to security),
            )))),
        )
        assertEquals(listOf("socks", "", ""), protocolParts(node("socks", "raw")))
        assertEquals(listOf("vless", "", "tls"), protocolParts(node("vless", "tcp", "tls")))
        assertEquals(listOf("vless", "ws", "tls"), protocolParts(node("vless", "ws", "tls")))
        assertEquals(listOf("tuic", "QUIC", "TLS"), protocolParts(node("tuic", "raw")))
    }

    @Test fun errorMessageResSeparatesInvalidInputFromUnsupportedProfileAndMapsInvalidTarget() {
        assertEquals(R.string.this_profile_could_not_be_imported, errorMessageRes("unsupported_profile"))
        assertEquals(R.string.check_the_entered_value_and_try_again, errorMessageRes("invalid_input"))
        assertNotEquals(errorMessageRes("unsupported_profile"), errorMessageRes("invalid_input"))
        assertEquals(R.string.check_the_entered_host_or_address, errorMessageRes("invalid_target"))
        assertEquals(R.string.this_approval_expired_or_the_catalog, errorMessageRes("approval_expired"))
        assertNull(errorMessageRes("unknown_future_error"))
    }

    @Test fun nameValidationErrorResMapsBlankControlAndOversizedNames() {
        assertEquals(R.string.enter_a_name, nameValidationErrorRes(""))
        assertEquals(R.string.enter_a_name, nameValidationErrorRes("   "))
        assertEquals(R.string.name_contains_invalid_characters, nameValidationErrorRes("Server\t1"))
        assertEquals(R.string.name_too_long, nameValidationErrorRes("a".repeat(1025)))
        assertNull(nameValidationErrorRes("My Server"))
    }

    @Test fun toggledRouteAssignmentUnassignsWhenAlreadyAssignedAndRoutingShownTracksSubscriptionId() {
        assertEquals("", toggledRouteAssignment("route-1", "route-1"))
        assertEquals("route-1", toggledRouteAssignment("route-2", "route-1"))
        assertEquals("route-1", toggledRouteAssignment("", "route-1"))

        val catalog = Catalog(obj(
            "selectedNodeId" to "n1",
            "subscriptions" to org.json.JSONArray(listOf(obj("id" to "s1", "name" to "Main", "nodes" to org.json.JSONArray(listOf(obj("id" to "n1", "name" to "DE")))))),
            "profiles" to org.json.JSONArray(listOf(obj("id" to "r1", "name" to "Custom", "enabled" to true))),
            "assignments" to obj("s1" to "r1"),
        ))
        val before = RoutingShown(catalog, "")
        assertEquals("s1", before.subscriptionId)
        assertEquals("r1", before.assignedId)
        assertEquals("r1", before.shown?.string("id"))

        catalog.assignRouting("s1", null)
        val after = RoutingShown(catalog, "")
        assertEquals("s1", after.subscriptionId)
        assertNull(after.assignedId)
        assertNull(after.shown)
    }

    @Test fun deviceIDCacheKeyTracksFormatLinksAndFetchAndRetriesTransientFailures() {
        fun source(format: String = "json", jsonLink: String = "https://a.example/sub.json", fetch: Any? = 1000.0) = obj(
            "url" to "https://a.example/sub", "format" to format, "deviceSalt" to "s1",
            "links" to obj("source" to "https://a.example/sub", "json" to jsonLink),
            "fetchOptions" to obj("httpHost" to "cdn.example"), "lastSuccessfulFetch" to fetch,
        )
        val base = deviceIDCacheKey("sub-1", "inst-1", source())
        assertNotEquals(base, deviceIDCacheKey("sub-1", "inst-1", source(jsonLink = "https://b.example/sub.json")))
        assertNotEquals(base, deviceIDCacheKey("sub-1", "inst-1", source(fetch = 2000.0)))
        assertNotEquals(base, deviceIDCacheKey("sub-1", "inst-1", source(format = "source")))
        assertEquals(base, deviceIDCacheKey("sub-1", "inst-1", source()))

        val cache = DeviceIDCache()
        var calls = 0
        var failing = true
        var current = "aaaa00001111"
        fun resolve(key: DeviceIDCacheKey) = cache.resolve(key) {
            calls++
            if (failing) throw IllegalStateException("transient")
            current
        }
        assertNull(resolve(base))
        failing = false
        assertEquals("aaaa00001111", resolve(base))
        assertEquals(2, calls)
        assertEquals("aaaa00001111", resolve(base))
        assertEquals(2, calls)
        current = "bbbb00002222"
        val moved = deviceIDCacheKey("sub-1", "inst-1", source(jsonLink = "https://b.example/sub.json"))
        assertEquals("bbbb00002222", resolve(moved))
        assertEquals(3, calls)
    }

    // "DNS tunnel" follows the transport and security of the summary only where the caller passes it (a server whose own
    // profile is one, [DnsTunnels]); the summary never shows a resolver, its URL or the logical server.
    @Test fun theDnsTunnelQualifierFollowsTheTransportSummary() {
        val mask = JSONObject().put("udp", JSONArray().put(JSONObject().put("type", "xdns").put("settings", JSONObject()
            .put("domain", "t.example.net").put("resolvers", JSONArray().put(JSONObject().put("addrs", JSONArray(listOf("udp://192.0.2.53:53"))))))))
        val xdns = JSONObject().put("config", JSONObject().put("outbounds", JSONArray()
            .put(JSONObject().put("protocol", "vless").put("settings", JSONObject().put("address", "logical.example.org"))
                .put("streamSettings", JSONObject().put("network", "kcp").put("security", "tls").put("finalmask", mask)))
            .put(JSONObject().put("protocol", "freedom"))))
        assertEquals(listOf("kcp", "tls"), transportParts(xdns, null))
        val labelled = transportParts(xdns, "DNS tunnel")
        assertEquals(listOf("kcp", "tls", "DNS tunnel"), labelled)
        for (secret in listOf("192.0.2.53", "udp://", "t.example.net", "logical.example.org")) assertFalse(secret, labelled.any { secret in it })
        // Raw TCP and no security leave only the qualifier, and a summary without it is the one before.
        val plain = JSONObject().put("config", JSONObject().put("outbounds", JSONArray().put(JSONObject().put("protocol", "vless")
            .put("streamSettings", JSONObject().put("network", "raw").put("security", "none")))))
        assertEquals(listOf("DNS tunnel"), transportParts(plain, "DNS tunnel"))
        assertEquals(emptyList<String>(), transportParts(plain, null))
        assertEquals(listOf("vless", "kcp", "tls"), protocolParts(xdns))
    }

    // The VPN's own status stays "Connected"; the line that says the server cannot be checked shows only while the running
    // core carries the selected server over XDNS, and a test refused for that reason is not shown as a failure.
    @Test fun anUncheckableServerIsNeitherVerifiedNorFailed() {
        assertTrue(connectionUncheckable("connected", uncheckable = true))
        assertFalse(connectionUncheckable("connected", uncheckable = false))
        for (state in listOf("connecting", "paused", "disconnecting", "failed", "disconnected")) assertFalse(state, connectionUncheckable(state, uncheckable = true))
        assertEquals(R.string.connected, connectionStatusRes("connected"))
        assertTrue(pingUncheckable(JSONObject().put("status", "failed").put("error", "unsupported_ping_method").put("uncheckable", true)))
        assertFalse(pingUncheckable(JSONObject().put("status", "failed").put("error", "unsupported_ping_method")))
        assertFalse(pingUncheckable(JSONObject().put("status", "success").put("latencyMs", 40).put("uncheckable", true)))
    }

    // A start or a switch sets recovery "healthy", which vouches for nothing while no check can verify the selected server:
    // troubleshooting then says it cannot be checked, as Home does, and every other recovery state reads as before.
    @Test fun anUncheckableSessionIsNotShownHealthy() {
        val session = AppState(catalog = JSONObject(), connection = "connected", automationStatus = "healthy", uncheckable = true)
        assertTrue(connectionUncheckable(session.connection, session.uncheckable))
        assertEquals(R.string.cannot_check, recoveryStatusRes(session.automationStatus, session.uncheckable))
        val checked = session.copy(uncheckable = false)
        assertFalse(connectionUncheckable(checked.connection, checked.uncheckable))
        assertEquals(R.string.recovery_healthy, recoveryStatusRes(checked.automationStatus, checked.uncheckable))
        for ((status, res) in listOf("disabled" to R.string.off, "stopped" to R.string.recovery_stopped, "retrying" to R.string.recovery_retrying,
            "exhausted" to R.string.recovery_exhausted)) assertEquals(status, res, recoveryStatusRes(status, uncheckable = true))
    }

    // An exit check refused because no check can verify the server carries the same mark as a refused test: its line says the
    // server cannot be checked, not that the check failed. Any other failure still says so.
    @Test fun aRefusedExitCheckIsNotShownAsFailed() {
        val refused = Repository.pingFailure("a", AppFailure("unsupported_ping_method", Engine.XdnsCheckRefused()), 7.0)
        assertEquals(R.string.cannot_check, exitFailureRes(refused))
        assertEquals(R.string.exit_check_failed, exitFailureRes(Repository.pingFailure("a", AppFailure("unsupported_ping_method"), 7.0)))
        assertEquals(R.string.exit_check_failed, exitFailureRes(Repository.pingFailure("a", AppFailure("ping_failed"), 7.0)))
    }
}
