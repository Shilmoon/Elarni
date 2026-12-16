package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PerAppListTest {
    private val self = "com.elarni.debug"
    private fun stored(processes: List<String>, targets: Map<String, String>) =
        settings("perAppMode" to "bypass", "perAppProcesses" to JSONArray(processes), "perAppTargets" to JSONObject(targets))
    private fun targets(value: JSONObject) = value.getJSONObject("perAppTargets").let { map -> map.keys().asSequence().associateWith(map::getString) }

    // A package listed twice gave the editor two rows with one key, and the list crashed the app each time it opened.
    @Test fun aStoredListKeepsEachPackageOnceWhereItWasFirstListed() {
        val value = stored(listOf("com.x.gone", "org.b.app", "com.x.gone", "com.c.app", "org.b.app"), mapOf("com.x.gone" to "block", "com.c.app" to "direct"))
        assertNull(PerAppList.refusal(value, self, ::perAppTestDomain))
        assertEquals(listOf("com.x.gone", "org.b.app", "com.c.app"), value.strings("perAppProcesses"))
        assertEquals("A repeated app keeps its target", mapOf("com.x.gone" to "block", "com.c.app" to "direct"), targets(value))
        assertEquals("bypass", value.getString("perAppMode"))
    }

    // Elarni never routes itself by app; a stored list that names it opens without it.
    @Test fun aStoredListDropsElarniItselfWithItsTarget() {
        val value = stored(listOf(self, "org.b.app", self), mapOf(self to "direct", "org.b.app" to "block"))
        assertNull(PerAppList.refusal(value, self, ::perAppTestDomain))
        assertEquals(listOf("org.b.app"), value.strings("perAppProcesses"))
        assertEquals(mapOf("org.b.app" to "block"), targets(value))
        val release = stored(listOf("com.elarni"), emptyMap())
        assertNull(PerAppList.refusal(release, self, ::perAppTestDomain))
        assertEquals("The release build is another app to the debug build", listOf("com.elarni"), release.strings("perAppProcesses"))
    }

    // Earlier versions stored a list of Elarni alone. Dropping it left an active mode with no app, which normalization
    // refused, so the settings, and with them every server, failed to load after an update.
    @Test fun aStoredListOfElarniAloneTurnsPerAppRoutingOff() {
        for (mode in listOf("bypass", "proxyOnly")) {
            val value = settings("perAppMode" to mode, "perAppProcesses" to JSONArray(listOf(self, self)), "perAppTargets" to JSONObject().put(self, "block"))
            assertNull(mode, PerAppList.refusal(value, self, ::perAppTestDomain))
            assertEquals(mode, "off", value.getString("perAppMode"))
            assertEquals(mode, emptyList<String>(), value.strings("perAppProcesses"))
            assertEquals(mode, emptyMap<String, String>(), targets(value))
        }
        val off = stored(listOf(self), emptyMap()).put("perAppMode", "off")
        assertNull(PerAppList.refusal(off, self, ::perAppTestDomain))
        assertEquals("off", off.getString("perAppMode"))
        val repeated = stored(listOf("org.b.app", "org.b.app"), emptyMap())
        assertNull(PerAppList.refusal(repeated, self, ::perAppTestDomain))
        assertEquals("Another app keeps the mode", "bypass", repeated.getString("perAppMode"))
        // A list that was empty before cleaning is still refused: the user turned a mode on with no app.
        assertEquals("per_app_needs_app", PerAppList.refusal(settings("perAppProcesses" to JSONArray()), self, ::perAppTestDomain))
    }

    // "Use package list" took any text, which export then wrote and load refused.
    @Test fun aTypedListIsRefusedAtItsFirstEntryThatIsNoPackageName() {
        assertNull(PerAppList.problem(listOf("com.a.app", "org.b_c.d1", "com.elarni"), self, ::perAppTestDomain))
        assertEquals(PerAppList.NotAPackage("bad name"), PerAppList.problem(listOf("com.a.app", "bad name", "also bad"), self, ::perAppTestDomain))
        for (entry in listOf("nodot", "1com.a", "com..a", "com.a-b", "com.a.", ".com.a", "com.é.app"))
            assertEquals(entry, PerAppList.NotAPackage(entry), PerAppList.problem(listOf("com.a.app", entry), self, ::perAppTestDomain))
        val longest = "a." + "b".repeat(1022)
        assertNull("1024 bytes", PerAppList.problem(listOf(longest), self, ::perAppTestDomain))
        assertEquals("1025 bytes", PerAppList.NotAPackage(longest + "b"), PerAppList.problem(listOf(longest + "b"), self, ::perAppTestDomain))
    }

    @Test fun aTypedListCannotNameElarniItself() {
        assertEquals(PerAppList.OwnApp, PerAppList.problem(listOf("com.a.app", self), self, ::perAppTestDomain))
        assertEquals("The first bad entry is named", PerAppList.NotAPackage("bad name"), PerAppList.problem(listOf("bad name", self), self, ::perAppTestDomain))
    }

    @Test fun aTypedListHoldsUpTo256Apps() {
        val apps = (1..257).map { "com.example.app$it" }
        assertNull(PerAppList.problem(apps.take(256), self, ::perAppTestDomain))
        assertEquals(PerAppList.TooMany, PerAppList.problem(apps, self, ::perAppTestDomain))
        assertEquals("A bad entry is named before the count", PerAppList.NotAPackage("bad name"), PerAppList.problem(apps + "bad name", self, ::perAppTestDomain))
    }

    // A search ending in a space found nothing.
    @Test fun searchIgnoresSpacesAroundTheQuery() {
        assertTrue(PerAppList.matches("Chrome", "com.android.chrome", "chrome "))
        assertTrue(PerAppList.matches("Chrome", "com.android.chrome", "  com.android.chrome\n"))
        assertTrue(PerAppList.matches("Chrome", "com.android.chrome", " "))
        assertFalse(PerAppList.matches("Chrome", "com.android.chrome", "firefox "))
    }

    // Elarni in the owner user (user 0), as Process.myUid() names it.
    private val ownerUser = 10123

    // An app cloner's second copy (user 999) and an app's SDK sandbox entered the tunnel with the app, but their UIDs
    // matched none of its rules: the clone of a blocked app was not blocked, and Recent connections named it "99910285".
    @Test fun aSecondCopyAndAnSdkSandboxFollowTheAppsRule() {
        assertEquals("An app of Elarni's own user", 10285L, PerAppList.ruleUid(10285, ownerUser))
        assertEquals("A second copy in user 999", 10285L, PerAppList.ruleUid(99910285, ownerUser))
        assertEquals("The app's SDK sandbox", 10285L, PerAppList.ruleUid(20285, ownerUser))
        assertEquals("The second copy's SDK sandbox", 10285L, PerAppList.ruleUid(99920285, ownerUser))
        assertEquals("The first SDK sandbox", 10000L, PerAppList.ruleUid(20000, ownerUser))
        assertEquals("The last SDK sandbox", 19999L, PerAppList.ruleUid(29999, ownerUser))
        assertEquals("The first and last app IDs are apps", 10000L, PerAppList.ruleUid(10000, ownerUser))
        assertEquals(19999L, PerAppList.ruleUid(99919999, ownerUser))
        assertEquals("Past the sandboxes, an isolated process", 99123L, PerAppList.ruleUid(99123, ownerUser))
    }

    @Test fun systemUidsAndFailedLookupsKeepTheirValue() {
        assertEquals("The system", 1000L, PerAppList.ruleUid(1000, ownerUser))
        assertEquals("The system of user 999", 1000L, PerAppList.ruleUid(99901000, ownerUser))
        assertEquals("Root", 0L, PerAppList.ruleUid(0, ownerUser))
        assertEquals("The last system UID", 9999L, PerAppList.ruleUid(9999, ownerUser))
        assertEquals("No owner found", -1L, PerAppList.ruleUid(-1, ownerUser))
        assertEquals(Int.MIN_VALUE.toLong(), PerAppList.ruleUid(Int.MIN_VALUE, ownerUser))
    }

    // getApplicationInfo names a listed app by its UID in Elarni's own user, which the rules then hold: Elarni installed
    // in a secondary user (10) kept its rules matching.
    @Test fun elarniInASecondaryUserKeepsItsUsersUids() {
        val self = 1010123
        assertEquals(1010285L, PerAppList.ruleUid(1010285, self))
        assertEquals("The app's SDK sandbox", 1010285L, PerAppList.ruleUid(1020285, self))
        assertEquals("The user's system", 1001000L, PerAppList.ruleUid(1001000, self))
        assertEquals(-1L, PerAppList.ruleUid(-1, self))
    }

    @Test fun theLargestUidsDoNotOverflow() {
        assertEquals("2147483647 is app ID 83647 of user 21474", 83647L, PerAppList.ruleUid(Int.MAX_VALUE, ownerUser))
        assertEquals("A sandbox of the last user", 19999L, PerAppList.ruleUid(2147429999, ownerUser))
        assertEquals(Int.MAX_VALUE.toLong(), PerAppList.ruleUid(Int.MAX_VALUE, Int.MAX_VALUE))
        assertEquals("Past Int.MAX_VALUE", 2147499999L, PerAppList.ruleUid(99999, Int.MAX_VALUE))
    }

    private fun app(packageName: String, name: String, uid: Int) = JSONObject().put("package", packageName).put("name", name).put("uid", uid)

    // Packages that share a UID share one rule, and the editor showed each as an app of its own.
    @Test fun aListedAppNamesTheOtherAppsWithItsUid() {
        val apps = listOf(app("com.a.files", "Files", 10100), app("com.b.maps", "Maps", 10200), app("com.c.phone", "Phone", 1001),
            app("com.d.photos", "Photos", 10100), app("com.e.sms", "Messages", 1001), app("com.f.settings", "Settings", 10100))
        val sharing = PerAppList.sharingUid(apps)
        assertEquals("In the list's order", listOf("Photos", "Settings"), sharing["com.a.files"])
        assertEquals(listOf("Files", "Settings"), sharing["com.d.photos"])
        assertEquals(listOf("Files", "Photos"), sharing["com.f.settings"])
        assertEquals("A system UID", listOf("Messages"), sharing["com.c.phone"])
        assertEquals(listOf("Phone"), sharing["com.e.sms"])
        assertNull("An app with a UID of its own", sharing["com.b.maps"])
        assertEquals(setOf("com.a.files", "com.d.photos", "com.f.settings", "com.c.phone", "com.e.sms"), sharing.keys)
    }

    @Test fun aSharedUidNamesEachOtherNameOnce() {
        val apps = listOf(app("android", "Android System", 1000), app("com.android.settings", "Settings", 1000),
            app("com.android.providers.settings", "Settings Storage", 1000), app("com.android.keychain", "Android System", 1000),
            app("com.android.location.fused", "Fused Location", 1000))
        assertEquals("The other app with its name is not named twice", listOf("Android System", "Settings Storage", "Fused Location"),
            PerAppList.sharingUid(apps)["com.android.settings"])
        assertEquals("An app's own name stays when another app has it", listOf("Settings", "Settings Storage", "Android System", "Fused Location"),
            PerAppList.sharingUid(apps)["android"])
        assertEquals(emptyMap<String, List<String>>(), PerAppList.sharingUid(listOf(app("com.a.files", "Files", 10100))))
        assertEquals(emptyMap<String, List<String>>(), PerAppList.sharingUid(emptyList()))
    }

    // A listed app's row offered a target picker whose choice did nothing while an app of its UID listed before it had a
    // target: compiling takes that one for both.
    @Test fun aListedAppNamesTheAppWhoseTargetItsSharedRuleTakes() {
        val uids = mapOf("com.a.files" to 10100, "com.d.photos" to 10100, "com.f.settings" to 10100, "com.b.maps" to 10200, "com.c.phone" to 1001, "com.e.sms" to 1001)
        fun from(listed: List<String>, targets: Set<String>) = PerAppList.targetFrom(listed, targets, uids::get)
        val listed = listOf("com.a.files", "com.d.photos", "com.b.maps", "com.f.settings")
        assertEquals("The first of the UID with a target, in the list's order", mapOf("com.a.files" to "com.d.photos", "com.f.settings" to "com.d.photos"),
            from(listed, setOf("com.d.photos", "com.f.settings")))
        assertEquals(mapOf("com.d.photos" to "com.a.files", "com.f.settings" to "com.a.files"), from(listed, setOf("com.a.files", "com.d.photos")))
        assertEquals("No target of the UID: each follows the mode", emptyMap<String, String>(), from(listed, setOf("com.b.maps")))
        assertEquals("An app with a UID of its own", emptyMap<String, String>(), from(listOf("com.b.maps"), setOf("com.b.maps")))
        assertEquals("A system UID", mapOf("com.c.phone" to "com.e.sms"), from(listOf("com.c.phone", "com.e.sms"), setOf("com.e.sms")))
        assertEquals("An app that is not installed matches nothing", emptyMap<String, String>(), from(listOf("com.x.gone", "com.a.files"), setOf("com.x.gone")))
        assertEquals("A target of an app that is not listed", emptyMap<String, String>(), from(listOf("com.a.files", "com.d.photos"), setOf("com.f.settings")))
    }

    // The editor's rows and the delete question built "first three, then how many more" each its own way.
    @Test fun aFewNamesShowTheFirstThreeThenHowManyMore() {
        val more: (String, Int) -> String = { shown, count -> "$shown and $count more" }
        assertEquals("", PerAppList.fewNames(emptyList(), more = more))
        assertEquals("Files", PerAppList.fewNames(listOf("Files"), more = more))
        assertEquals("Files, Photos, Maps", PerAppList.fewNames(listOf("Files", "Photos", "Maps"), more = more))
        assertEquals("Files, Photos, Maps and 1 more", PerAppList.fewNames(listOf("Files", "Photos", "Maps", "Phone"), more = more))
        assertEquals("Each once, where first named", "Files, Photos, Maps", PerAppList.fewNames(listOf("Files", "Photos", "Files", "Maps", "Photos"), more = more))
        assertEquals("Files, Photos, Maps and 2 more", PerAppList.fewNames(listOf("Files", "Photos", "Maps", "Files", "Phone", "Notes"), more = more))
        val asked = mutableListOf<String>()
        assertEquals("Label a, Label b, Label c and 2 more", PerAppList.fewNames(listOf("a", "b", "c", "d", "e"), { asked += it; "Label $it" }, more))
        assertEquals("Only the names shown are looked up", listOf("a", "b", "c"), asked)
    }

    private fun settings(vararg changes: Pair<String, Any>) = JSONObject().put("perAppMode", "bypass").put("perAppProcesses", JSONArray(listOf("com.a.app", "org.b.app")))
        .put("perAppTargets", JSONObject()).put("xrayTunEnabled", true).put("socksPort", 10890).put("httpPort", 10891).put("httpInboundEnabled", false)
        .apply { changes.forEach { (key, value) -> put(key, value) } }
    private fun proxied(target: String) = "perAppTargets" to JSONObject().put("com.a.app", target)

    // Every refusal said "Select installed Android apps and a valid routing mode", also when the user had turned System VPN
    // off or moved Elarni's own port onto an app's proxy: the states the app lets the user reach have codes of their own.
    @Test fun eachStateTheUserReachesHasItsOwnRefusal() {
        val table = listOf(
            settings() to null,
            settings("perAppMode" to "off", "xrayTunEnabled" to false) to null,
            settings("perAppMode" to "off", "perAppProcesses" to JSONArray()) to null,
            settings("xrayTunEnabled" to false) to "per_app_needs_vpn",
            settings("perAppMode" to "proxyOnly", "xrayTunEnabled" to false) to "per_app_needs_vpn",
            settings("perAppProcesses" to JSONArray()) to "per_app_needs_app",
            settings("perAppMode" to "proxyOnly", "perAppProcesses" to JSONArray()) to "per_app_needs_app",
            // Elarni itself is dropped, not refused: a list of only Elarni turns the mode off.
            settings("perAppProcesses" to JSONArray(listOf(self))) to null,
            settings(proxied("proxy:socks5://127.0.0.1:10890")) to "per_app_proxy_own_port",
            // Elarni's SOCKS port moved onto the app's proxy.
            settings(proxied("proxy:socks5://127.0.0.1:1080"), "socksPort" to 1080) to "per_app_proxy_own_port",
            settings(proxied("proxy:http://127.0.0.1:10891")) to null,
            settings(proxied("proxy:http://127.0.0.1:10891"), "httpInboundEnabled" to true) to "per_app_proxy_own_port",
            settings(proxied("proxy:http://127.0.0.1"), "httpPort" to 80, "httpInboundEnabled" to true) to "per_app_proxy_own_port",
            // A target is kept while the mode is off, and still may not use Elarni's own port.
            settings(proxied("proxy:socks5://127.0.0.1:10890"), "perAppMode" to "off") to "per_app_proxy_own_port",
            settings(proxied("proxy:socks5://127.0.0.1:1080")) to null,
            settings("perAppTargets" to JSONObject().put("com.a.app", "node:server-1").put("org.b.app", "block")) to null,
            settings("perAppProcesses" to JSONArray((1..256).map { "com.example.app$it" })) to null,
            settings("perAppProcesses" to JSONArray((1..257).map { "com.example.app$it" })) to "per_app_too_many",
        )
        for ((value, code) in table) assertEquals("$value", code, PerAppList.refusal(value, self, ::perAppTestDomain))
    }

    @Test fun malformedPerAppInputKeepsItsGeneralRefusal() {
        val malformed = listOf(
            settings("perAppMode" to 7), settings("perAppMode" to "all"), settings("perAppProcesses" to "com.a.app"),
            settings("perAppProcesses" to JSONArray(listOf(42))), settings("perAppProcesses" to JSONArray(listOf("com.a.app", "bad name"))),
            settings("perAppTargets" to "com.a.app"), settings("perAppTargets" to JSONObject().put("com.unlisted.app", "block")),
            settings().apply { remove("perAppMode") }, settings().apply { remove("perAppProcesses") }, settings().apply { remove("perAppTargets") },
            settings(proxied("server")), settings(proxied("node:")), settings(proxied("node:" + "x".repeat(129))), settings("perAppTargets" to JSONObject().put("com.a.app", 7)),
            settings(proxied("proxy:socks5://10.0.2.2:1080")), settings(proxied("proxy:socks5://127.0.0.1")), settings(proxied("proxy:https://127.0.0.1:1080")),
            settings(proxied("proxy:socks5://user:secret@127.0.0.1:1080")), settings(proxied("proxy:socks5://127.0.0.1:1080/path")),
            // Malformed input is named before a state the user reached.
            settings("xrayTunEnabled" to false, "perAppProcesses" to JSONArray(listOf("bad name"))),
            settings("xrayTunEnabled" to false, "perAppMode" to "all"),
            settings("xrayTunEnabled" to false, proxied("proxy:socks5://10.0.2.2:1080")),
            settings("perAppTargets" to JSONObject().put("com.a.app", "proxy:socks5://127.0.0.1:10890").put("org.b.app", "server")),
            settings("perAppProcesses" to JSONArray((1..257).map { "com.example.app$it" } + "bad name")),
        )
        for (value in malformed) assertEquals("$value", "invalid_per_app", PerAppList.refusal(value, self, ::perAppTestDomain))
        assertNull("The longest server target", PerAppList.refusal(settings(proxied("node:" + "x".repeat(128))), self, ::perAppTestDomain))
    }

    @Test fun theSystemVpnRefusalComesBeforeTheListAndThePort() {
        assertEquals("per_app_needs_vpn", PerAppList.refusal(settings("xrayTunEnabled" to false, "perAppProcesses" to JSONArray()), self, ::perAppTestDomain))
        assertEquals("per_app_needs_vpn", PerAppList.refusal(settings("xrayTunEnabled" to false, proxied("proxy:socks5://127.0.0.1:10890")), self, ::perAppTestDomain))
        assertEquals("per_app_needs_app", PerAppList.refusal(settings("perAppProcesses" to JSONArray(), "perAppTargets" to JSONObject()), self, ::perAppTestDomain))
    }

    @Test fun aProxyTargetIsRefusedForOneReason() {
        fun problem(text: String, vararg changes: Pair<String, Any>) = PerAppList.proxyProblem(text, settings(*changes), ::perAppTestDomain)
        assertNull(problem("socks5://127.0.0.1:1080"))
        assertNull(problem(" socks://localhost:1080 "))
        assertNull(problem("http://[::1]:8080"))
        assertNull("Any loopback address", problem("socks5://127.8.9.10:1080"))
        assertNull("HTTP without a port is port 80", problem("http://127.0.0.1"))
        assertEquals(PerAppList.ProxyProblem.Scheme, problem("https://127.0.0.1:1080"))
        assertEquals(PerAppList.ProxyProblem.Scheme, problem("127.0.0.1:1080"))
        assertEquals(PerAppList.ProxyProblem.Scheme, problem("socks5://127.0.0.1:1080 x"))
        assertEquals(PerAppList.ProxyProblem.NotOnDevice, problem("socks5://10.0.2.2:1080"))
        assertEquals(PerAppList.ProxyProblem.NotOnDevice, problem("socks5://proxy.example:1080"))
        assertEquals(PerAppList.ProxyProblem.NoPort, problem("socks5://127.0.0.1"))
        assertEquals(PerAppList.ProxyProblem.NotOnlyAddress, problem("socks5://user:secret@127.0.0.1:1080"))
        assertEquals(PerAppList.ProxyProblem.NotOnlyAddress, problem("http://127.0.0.1:8080/path"))
        assertEquals(PerAppList.ProxyProblem.NotOnlyAddress, problem("http://127.0.0.1:8080?x=1"))
        assertEquals(PerAppList.ProxyProblem.OwnPort, problem("socks5://127.0.0.1:10890"))
        assertEquals(PerAppList.ProxyProblem.OwnPort, problem("socks5://127.0.0.1:1080", "socksPort" to 1080))
        assertNull("The HTTP listener is off", problem("socks5://127.0.0.1:10891"))
        assertEquals(PerAppList.ProxyProblem.OwnPort, problem("socks5://127.0.0.1:10891", "httpInboundEnabled" to true))
    }

    private fun profile(processes: List<String>, targets: Map<String, String>? = null, mode: String = "bypass") =
        JSONObject().put("format", "elarni-per-app").put("version", if (targets == null) 1 else 2).put("platform", "android").put("mode", mode)
            .put("processes", JSONArray(processes)).apply { targets?.let { put("targets", JSONObject(it)) } }.toString()
    private fun loadFailure(text: String, into: JSONObject) = (runCatching { PerAppList.profile(text, into, self, ::perAppTestDomain) }.exceptionOrNull() as? AppFailure)?.code

    // A loaded profile was checked against the default ports: a target on the user's own SOCKS port loaded and only Save
    // refused it, and one on 10890 was refused although that port was free.
    @Test fun aProfileIsCheckedAgainstThePortsOfTheSettingsItIsLoadedInto() {
        val moved = settings("socksPort" to 10950)
        assertEquals("per_app_proxy_own_port", loadFailure(profile(listOf("com.a.app"), mapOf("com.a.app" to "proxy:socks5://127.0.0.1:10950")), moved))
        val free = PerAppList.profile(profile(listOf("com.a.app"), mapOf("com.a.app" to "proxy:socks5://127.0.0.1:10890")), moved, self, ::perAppTestDomain)
        assertEquals("proxy:socks5://127.0.0.1:10890", free.getJSONObject("targets").getString("com.a.app"))
        assertEquals("per_app_proxy_own_port", loadFailure(profile(listOf("com.a.app"), mapOf("com.a.app" to "proxy:socks5://127.0.0.1:10890")), settings()))
        assertNull("The HTTP listener is off", loadFailure(profile(listOf("com.a.app"), mapOf("com.a.app" to "proxy:http://127.0.0.1:10891")), settings()))
        assertEquals("per_app_proxy_own_port", loadFailure(profile(listOf("com.a.app"), mapOf("com.a.app" to "proxy:http://127.0.0.1:10891")), settings("httpInboundEnabled" to true)))
        // The load fills the editor's draft: System VPN off is said there and at Save, not by the load.
        assertNull(loadFailure(profile(listOf("com.a.app")), settings("xrayTunEnabled" to false, "perAppMode" to "off")))
    }

    @Test fun aProfileThatCannotBeLoadedKeepsItsGeneralRefusal() {
        for (text in listOf("{", profile(listOf("bad name")), profile(listOf("com.a.app"), mode = "all"), profile(emptyList()),
            profile((1..257).map { "com.example.app$it" }), profile(listOf("com.a.app"), mapOf("com.unlisted.app" to "block")),
            profile(listOf("com.a.app"), mapOf("com.a.app" to "node:server-1")), profile(listOf("com.a.app"), mapOf("com.a.app" to "proxy:socks5://10.0.2.2:1080")),
            JSONObject(profile(listOf("com.a.app"))).put("platform", "windows").toString(), JSONObject(profile(listOf("com.a.app"))).put("extra", true).toString()))
            assertEquals(text, "invalid_per_app", loadFailure(text, settings()))
        assertEquals("input_too_large", loadFailure(" ".repeat(2 * 1024 * 1024 + 1), settings()))
        assertEquals("Counted in UTF-8 bytes", "input_too_large", loadFailure("{\"a\": \"" + "é".repeat(1024 * 1024) + "\"}", settings()))
    }

    // The editor's export of 256 long package names, each with a target, passed 512 KB, the most Android read, while
    // desktop reads 2 MB: a full list exported here could not be loaded again.
    @Test fun aFullProfileOfLongPackageNamesLoads() {
        val names = (0 until 256).map { "a%03d.".format(it) + "b".repeat(1019) }
        val text = JSONObject().put("format", "elarni-per-app").put("version", 2).put("platform", "android").put("mode", "bypass")
            .put("processes", JSONArray(names)).put("targets", JSONObject(names.associateWith { "proxy:socks5://127.0.0.1:1080" })).toString(2)
        assertTrue("Past the old 512 KB", text.toByteArray().size > 512 * 1024)
        assertEquals(names, PerAppList.profile(text, settings(), self, ::perAppTestDomain).strings("processes"))
        assertNull("Up to 2 MB", loadFailure(text + " ".repeat(2 * 1024 * 1024 - text.toByteArray().size), settings()))
    }

    // A profile of Elarni alone failed its load with the generic message; the draft says Elarni cannot be listed.
    @Test fun aProfileOfElarniAloneLoadsForTheEditorToRefuse() {
        val loaded = PerAppList.profile(profile(listOf(self), mapOf(self to "block")), settings(), self, ::perAppTestDomain)
        assertEquals(listOf(self), loaded.strings("processes"))
        assertEquals(PerAppList.OwnApp, PerAppList.problem(loaded.strings("processes").distinct(), self, ::perAppTestDomain))
        assertEquals("invalid_per_app", loadFailure(profile(emptyList()), settings()))
    }

    // Two subscriptions' "Germany 1" read the same in the target menu.
    @Test fun aRepeatedServerNameNamesItsSubscription() {
        val servers = listOf(PerAppList.TargetServer("a", "Germany 1", "Northwind"), PerAppList.TargetServer("b", "Paris", "Northwind"),
            PerAppList.TargetServer("c", "Germany 1", "Southwind"), PerAppList.TargetServer("d", "germany 1", "Southwind"))
        assertEquals(mapOf("a" to "Server · Germany 1 (Northwind)", "b" to "Server · Paris", "c" to "Server · Germany 1 (Southwind)", "d" to "Server · germany 1"),
            PerAppList.serverLabels(servers, { "Server · $it" }) { name, subscription -> "Server · $name ($subscription)" })
        assertEquals(mapOf("a" to "Germany 1"), PerAppList.serverLabels(servers.take(1), { it }) { name, subscription -> "$name ($subscription)" })
        assertEquals(emptyMap<String, String>(), PerAppList.serverLabels(emptyList(), { it }) { name, _ -> name })
    }
    // A feed that lists "Germany 1" twice, or two subscriptions of one name, still gave two same labels: the server's protocol
    // and address tell them apart, and its place among them when those are the same too.
    @Test fun aServerWhoseNameAndSubscriptionRepeatNamesItsAddressThenItsPlace() {
        val servers = listOf(PerAppList.TargetServer("a", "Germany 1", "Northwind", "VLESS 127.0.0.1:443"),
            PerAppList.TargetServer("b", "Germany 1", "Northwind", "TROJAN 127.0.0.1:8443"),
            PerAppList.TargetServer("c", "Germany 1", "Northwind", "VLESS 127.0.0.1:443"),
            PerAppList.TargetServer("d", "Germany 1", "Southwind", "VLESS 127.0.0.1:443"),
            PerAppList.TargetServer("e", "Paris", "Northwind", "VLESS 127.0.0.1:443"),
            PerAppList.TargetServer("f", "Lisbon", "Westwind"), PerAppList.TargetServer("g", "Lisbon", "Westwind"))
        val labels = PerAppList.serverLabels(servers, { it }) { name, detail -> "$name ($detail)" }
        assertEquals(mapOf("a" to "Germany 1 (Northwind, VLESS 127.0.0.1:443, #1)", "b" to "Germany 1 (Northwind, TROJAN 127.0.0.1:8443)",
            "c" to "Germany 1 (Northwind, VLESS 127.0.0.1:443, #2)", "d" to "Germany 1 (Southwind)", "e" to "Paris",
            "f" to "Lisbon (Westwind, #1)", "g" to "Lisbon (Westwind, #2)"), labels)
        assertEquals("Every label is its own", labels.size, labels.values.toSet().size)
    }
    // A server's protocol and address, from the outbound shapes the catalog holds.
    @Test fun aServersEndpointIsItsProtocolAndAddress() {
        fun node(outbound: JSONObject) = JSONObject().put("config", JSONObject().put("outbounds", JSONArray(listOf(outbound, JSONObject().put("protocol", "freedom")))))
        fun outbound(protocol: String, settings: JSONObject) = JSONObject().put("protocol", protocol).put("settings", settings)
        val vnext = JSONObject().put("vnext", JSONArray(listOf(JSONObject().put("address", "127.0.0.1").put("port", 443))))
        assertEquals("VLESS 127.0.0.1:443", Catalog.endpoint(node(outbound("vless", vnext))))
        val servers = JSONObject().put("servers", JSONArray(listOf(JSONObject().put("address", "::1").put("port", 1080))))
        assertEquals("SOCKS [::1]:1080", Catalog.endpoint(node(outbound("socks", servers))))
        assertEquals("HYSTERIA 127.0.0.1:8443", Catalog.endpoint(node(outbound("hysteria", JSONObject().put("address", "127.0.0.1").put("port", 8443)))))
        val peers = JSONObject().put("peers", JSONArray(listOf(JSONObject().put("endpoint", "127.0.0.1:51820"))))
        assertEquals("WIREGUARD 127.0.0.1:51820", Catalog.endpoint(node(outbound("wireguard", peers))))
        assertEquals("", Catalog.endpoint(JSONObject()))
    }

    // Recent connections said "Through a server" for the selected server, an app's own server and an app's local proxy alike.
    @Test fun aConnectionThroughAnAppsOwnTargetNamesIt() {
        val listed = listOf("com.a.app", "com.b.app", "com.c.app")
        val targets = mapOf("com.a.app" to "proxy:socks5://127.0.0.1:1080", "com.b.app" to "node:server-1", "com.c.app" to "node:gone")
        val servers = setOf("server-1", "server-2")
        fun through(outbound: String, packages: List<String>, order: List<String> = listed, saved: Map<String, String> = targets) =
            PerAppList.connectionTarget(outbound, packages, order, saved, servers)
        assertEquals(PerAppList.Through.Proxy("127.0.0.1:1080"), through("elarni-app-0", listOf("com.a.app")))
        assertEquals(PerAppList.Through.Server("server-1"), through("elarni-app-1", listOf("com.b.app")))
        assertEquals("Another instance's prefix", PerAppList.Through.Server("server-1"), through("elarni2-app-0", listOf("com.b.app")))
        // Apps sharing a UID share the rule of the first of them, in the saved list's order, that has a target.
        assertEquals(PerAppList.Through.Proxy("127.0.0.1:1080"), through("elarni-app-0", listOf("com.b.app", "com.a.app")))
        assertEquals(PerAppList.Through.Server("server-1"), through("elarni-app-0", listOf("com.a.app", "com.b.app"), order = listOf("com.b.app", "com.a.app")))
        assertEquals(PerAppList.Through.Server("server-1"), through("elarni-app-0", listOf("com.x.app", "com.b.app")))
        assertEquals("IPv6 keeps its brackets", PerAppList.Through.Proxy("[::1]:1080"), through("elarni-app-0", listOf("com.a.app"), saved = mapOf("com.a.app" to "proxy:socks5://[::1]:1080")))
        assertNull("A server that is not shown", through("elarni-app-2", listOf("com.c.app")))
        assertNull("The selected server", through("elarni-proxy", listOf("com.a.app")))
        assertNull("The routing re-entry", through("elarni-apps-0", listOf("com.a.app")))
        assertNull(through("proxy", listOf("com.a.app")))
        assertNull("No app found", through("elarni-app-0", emptyList()))
        assertNull("An app without a target", through("elarni-app-0", listOf("com.x.app")))
        assertNull("Not listed", through("elarni-app-0", listOf("com.a.app"), order = listOf("com.b.app")))
        assertNull(through("elarni-app-0", listOf("com.a.app"), saved = mapOf("com.a.app" to "direct")))
    }
}
