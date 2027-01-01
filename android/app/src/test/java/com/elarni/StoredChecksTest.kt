package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/** The next process compiles only the servers whose check the saved file does not hold ([Catalog.passed], [Catalog.recall]). */
class StoredChecksTest {
    private val compiler = "1.0\n1\n100\n26.1"
    private var compiled = 0
    private val counted = { operation: String, payload: JSONObject ->
        when (operation) { "compileProfile" -> compiled++; "compileDigests" -> compiled += payload.getJSONArray("profiles").length() }
        Native.domain(operation, payload)
    }
    /** What a new process knows: nothing. */
    private fun restart() = listOf("validated", "checked").forEach { name ->
        (Catalog::class.java.getDeclaredField(name).apply { isAccessible = true }.get(null) as MutableMap<*, *>).clear()
    }
    @Before fun start() { restart(); Catalog.compiler = compiler }
    @After fun end() { restart(); Catalog.compiler = "" }

    private fun config(host: String, protocol: String = "vless") = obj("outbounds" to JSONArray(listOf(obj("protocol" to protocol,
        "settings" to obj("address" to host, "port" to 443, "id" to "00000000-0000-4000-8000-000000000001", "encryption" to "none")))))
    private fun catalog(prefix: String = "a") = Catalog(obj("version" to 1, "installationID" to "0".repeat(64), "selectedNodeId" to "", "settings" to tunnelSettings(),
        "subscriptions" to JSONArray(listOf(obj("id" to "s", "name" to "S", "nodes" to JSONArray((0 until 6).map {
            obj("id" to "n$it", "name" to "N $it", "format" to "xrayProfile", "config" to config("$prefix$it.example")) })))),
        "profiles" to JSONArray(listOf(obj("id" to "r", "enabled" to true, "routeModel" to rules("one.example")))), "assignments" to obj("s" to "r")), domain = counted)
    private fun rules(domain: String) = obj("rules" to JSONArray(listOf(obj("action" to "direct", "domains" to JSONArray(listOf("domain:$domain")), "ips" to JSONArray()))),
        "dnsServers" to JSONArray(listOf("1.1.1.1")), "fallbackAction" to "proxy")
    private fun Catalog.check(refused: MutableList<JSONObject>? = null): Int { compiled = 0; validateNodes(settingsOverride = data.getJSONObject("settings"), refused = refused); return compiled }
    private val Catalog.config get() = nodes.first().getJSONObject("config")
    /** The file as a process saves it once it has checked [catalog]. */
    private fun saved(catalog: Catalog = catalog()): JSONObject {
        catalog.check()
        var file: JSONObject? = null
        Repository.persistCatalog({ file = JSONObject(it.toString()) }, { error("staged") }, {}, catalog, checked = Catalog.passed(catalog)!!)
        return file!!
    }
    /** What the next process compiles of [file]. */
    private fun reopened(file: JSONObject, refused: MutableList<JSONObject>? = null, change: (Catalog) -> Unit = {}): Int {
        restart()
        val text = JSONObject(file.toString())
        Catalog.recall(text.string(PolicyRouting.CHECKED))
        val (catalog, pending) = PolicyRouting.recoverJournal(text)
        assertFalse(pending)
        return Catalog(catalog.data, domain = counted).also(change).check(refused)
    }

    @Test fun aSavedCheckHoldsInTheNextProcess() {
        val file = saved()
        assertEquals(0, reopened(file))
        assertEquals("A change that compiles to the same", 0, reopened(file) { it.nodes.first().put("favorite", true).put("name", "Renamed") })
        assertFalse("Not in the catalog, which backups are made of", file.getJSONObject("committed").has(PolicyRouting.CHECKED))
    }
    @Test fun anotherVersionChecksEveryServer() {
        val file = saved()
        // The app's version name and code, its installation and the core.
        for (other in listOf("1.1\n1\n100\n26.1", "1.0\n2\n100\n26.1", "1.0\n1\n101\n26.1", "1.0\n1\n100\n26.2")) {
            Catalog.compiler = other
            assertEquals(other, 6, reopened(file))
        }
        // What the version before accepted and this one refuses is refused.
        Catalog.compiler = compiler
        val broken = catalog().apply { nodes[2].put("config", config("a2.example", "nope")) }
        Catalog.compiler = "older"
        val accepting = Catalog(broken.data) { operation, payload -> if (operation == "compileDigests") obj("servers" to JSONArray(List(payload.getJSONArray("profiles").length()) { obj("digest" to "d") })) else JSONObject() }
        accepting.validateNodes(settingsOverride = accepting.data.getJSONObject("settings"))
        val older = PolicyRouting.journalEnvelope(accepting.data, Catalog.passed(accepting)!!)
        assertEquals("The version that accepted it", 0, reopened(older))
        Catalog.compiler = compiler
        assertEquals("unsupported_profile", assertThrows(AppFailure::class.java) { reopened(older) }.code)
    }
    @Test fun otherRulesOrSettingsCheckEveryServer() {
        val file = saved()
        assertEquals(6, reopened(file) { it.routes.first().put("routeModel", rules("two.example")) })
        assertEquals(6, reopened(file) { it.data.put("assignments", JSONObject()) })
        assertEquals(6, reopened(file) { it.data.getJSONObject("settings").put("socksPort", 20808) })
        assertEquals("One server's own setting", 1, reopened(file) { it.nodes.first().put("ipPreference", "ipv6") })
    }
    @Test fun anEditedServerIsCheckedAndABrokenOneRefused() {
        val file = saved()
        assertEquals(1, reopened(file) { it.config.getJSONArray("outbounds").getJSONObject(0).getJSONObject("settings").put("port", 444) })
        // Whichever place the keys have: they are no list of names or positions that a server could take over.
        val keys = file.getString(PolicyRouting.CHECKED).chunked(43)
        for (order in listOf(keys, keys.reversed(), List(6) { keys[0] }, keys + keys)) {
            val swapped = JSONObject(file.toString()).put(PolicyRouting.CHECKED, order.joinToString(""))
            val refused = mutableListOf<JSONObject>()
            reopened(swapped, refused) { it.nodes[3].put("config", config("a3.example", "nope")) }
            assertEquals(listOf("n3"), refused.map { it.string("id") })
        }
    }
    @Test fun aDamagedMissingOrForeignCheckIsNone() {
        val file = saved(); val keys = file.getString(PolicyRouting.CHECKED)
        assertEquals(6 * 43, keys.length)
        val foreign = saved(catalog("b")).getString(PolicyRouting.CHECKED)
        fun with(value: Any?) = JSONObject(file.toString()).apply { if (value == null) remove(PolicyRouting.CHECKED) else put(PolicyRouting.CHECKED, value) }
        for (value in listOf(null, "", keys.dropLast(1), keys.drop(1), "A" + keys, foreign, "A".repeat(43 * 6), 7, true, JSONArray(keys.chunked(43)), obj("keys" to keys)))
            assertEquals("$value", 6, reopened(with(value)))
        assertEquals("One key changed", 1, reopened(with((if (keys[0] == 'A') "B" else "A") + keys.drop(1))))
        assertEquals("One cut off", 1, reopened(with(keys.dropLast(43))))
    }
    @Test fun onlyServersThatPassedAreSaved() {
        val catalog = catalog()
        assertNull("Not checked yet", Catalog.passed(catalog))
        catalog.check()
        assertEquals(6 * 43, Catalog.passed(catalog)!!.length)
        assertEquals("Copies share the servers", Catalog.passed(catalog), Catalog.passed(catalog.copy()))
        val broken = catalog.copy().apply { nodes[1].put("config", config("a1.example", "nope")) }
        broken.check(mutableListOf())
        assertNull("One was refused", Catalog.passed(broken))
    }
}
