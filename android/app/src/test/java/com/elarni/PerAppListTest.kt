package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PerAppListTest {
    private val self = "com.elarni.debug"
    private fun stored(processes: List<String>, targets: Map<String, String>) =
        JSONObject().put("perAppMode", "bypass").put("perAppProcesses", JSONArray(processes)).put("perAppTargets", JSONObject(targets))
    private fun targets(value: JSONObject) = value.getJSONObject("perAppTargets").let { map -> map.keys().asSequence().associateWith(map::getString) }

    // A package listed twice gave the editor two rows with one key, and the list crashed the app each time it opened.
    @Test fun aStoredListKeepsEachPackageOnceWhereItWasFirstListed() {
        val value = stored(listOf("com.x.gone", "org.b.app", "com.x.gone", "com.c.app", "org.b.app"), mapOf("com.x.gone" to "block", "com.c.app" to "direct"))
        PerAppList.clean(value, self)
        assertEquals(listOf("com.x.gone", "org.b.app", "com.c.app"), value.strings("perAppProcesses"))
        assertEquals("A repeated app keeps its target", mapOf("com.x.gone" to "block", "com.c.app" to "direct"), targets(value))
        assertEquals("bypass", value.getString("perAppMode"))
    }

    // Elarni never routes itself by app; a stored list that names it opens without it.
    @Test fun aStoredListDropsElarniItselfWithItsTarget() {
        val value = stored(listOf(self, "org.b.app", self), mapOf(self to "direct", "org.b.app" to "block"))
        PerAppList.clean(value, self)
        assertEquals(listOf("org.b.app"), value.strings("perAppProcesses"))
        assertEquals(mapOf("org.b.app" to "block"), targets(value))
        val release = stored(listOf("com.elarni"), emptyMap())
        PerAppList.clean(release, self)
        assertEquals("The release build is another app to the debug build", listOf("com.elarni"), release.strings("perAppProcesses"))
    }

    // "Use package list" took any text, which export then wrote and load refused.
    @Test fun aTypedListIsRefusedAtItsFirstEntryThatIsNoPackageName() {
        assertNull(PerAppList.problem(listOf("com.a.app", "org.b_c.d1", "com.elarni"), self))
        assertEquals(PerAppList.NotAPackage("bad name"), PerAppList.problem(listOf("com.a.app", "bad name", "also bad"), self))
        for (entry in listOf("nodot", "1com.a", "com..a", "com.a-b", "com.a.", ".com.a", "com.é.app"))
            assertEquals(entry, PerAppList.NotAPackage(entry), PerAppList.problem(listOf("com.a.app", entry), self))
        val longest = "a." + "b".repeat(1022)
        assertNull("1024 bytes", PerAppList.problem(listOf(longest), self))
        assertEquals("1025 bytes", PerAppList.NotAPackage(longest + "b"), PerAppList.problem(listOf(longest + "b"), self))
    }

    @Test fun aTypedListCannotNameElarniItself() {
        assertEquals(PerAppList.OwnApp, PerAppList.problem(listOf("com.a.app", self), self))
        assertEquals("The first bad entry is named", PerAppList.NotAPackage("bad name"), PerAppList.problem(listOf("bad name", self), self))
    }

    @Test fun aTypedListHoldsUpTo256Apps() {
        val apps = (1..257).map { "com.example.app$it" }
        assertNull(PerAppList.problem(apps.take(256), self))
        assertEquals(PerAppList.TooMany, PerAppList.problem(apps, self))
        assertEquals("A bad entry is named before the count", PerAppList.NotAPackage("bad name"), PerAppList.problem(apps + "bad name", self))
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
}
