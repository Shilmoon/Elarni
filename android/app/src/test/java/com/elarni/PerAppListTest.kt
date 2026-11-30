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
}
