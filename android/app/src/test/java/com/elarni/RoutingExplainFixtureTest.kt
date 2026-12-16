package com.elarni

import kotlinx.coroutines.CancellationException
import org.json.JSONException
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class RoutingExplainFixtureTest {
    private fun fixtureFile(): File =
        generateSequence(File(System.getProperty("user.dir") ?: ".").absoluteFile) { it.parentFile }
            .map { File(it, "native/elarni-domain/tests/fixtures/routing_explain.json") }
            .firstOrNull { it.isFile }
            ?: error("routing_explain.json not found above ${System.getProperty("user.dir")}")

    private fun JSONObject.optText(key: String): String? = if (isNull(key)) null else getString(key)

    private fun expectedRule(o: JSONObject): PathRule {
        val label = o.getJSONObject("label")
        val list = o.optJSONObject("list")
        return PathRule(
            o.getString("text"), o.getString("field"), PathLabel(label.getString("kind"), label.optText("value").orEmpty()),
            list?.getString("kind"), list?.takeUnless { it.isNull("count") }?.getInt("count"),
            o.getBoolean("inverted"), o.getBoolean("plain"),
        )
    }

    private fun expectedHost(o: JSONObject) = PathHost(o.getString("name"), o.getString("address"), o.getBoolean("wildcard"))

    private fun expectedOverview(o: JSONObject): PathOverview {
        val dns = o.getJSONObject("dns")
        val overlaps = o.optJSONArray("overlaps")?.objects()?.associate { eo ->
            (PathAction.of(eo.getString("action"))!! to eo.getString("rule")) to PathOverlap(
                eo.getBoolean("never"), eo.getInt("taken"), eo.getBoolean("sites"),
                eo.getJSONArray("examples").objects().map { PathOverlapExample(it.getString("item"), PathAction.of(it.getString("action"))!!, it.getString("rule")) },
            )
        } ?: emptyMap()
        return PathOverview(
            groups = o.getJSONArray("groups").objects().map { g -> PathGroup(PathAction.of(g.getString("action"))!!, g.getJSONArray("rules").objects().map(::expectedRule)) },
            managed = o.getJSONArray("managed").objects().map { PathList(PathAction.of(it.getString("action"))!!, it.getString("url")) },
            proxyFallback = o.getBoolean("proxyFallback"),
            networkNote = o.optText("networkNote"),
            dns = PathDns(
                resolvers = dns.getJSONArray("resolvers").objects().map { r ->
                    PathResolver(r.getString("type"), r.getString("host"), PathAction.of(r.opt("route")), r.getString("answers"),
                        r.getJSONArray("sites").objects().map(::expectedRule), r.getJSONArray("lists").strings())
                },
                system = dns.optJSONObject("system")?.getJSONArray("names")?.strings(),
                hosts = dns.getJSONArray("hosts").objects().map(::expectedHost),
                fakeDns = dns.getBoolean("fakeDns"),
            ),
            overlaps = overlaps,
        )
    }

    private fun expectedCheck(o: JSONObject): PathCheck {
        val target = o.optJSONObject("target")
        val dns = o.optJSONObject("dns")
        return PathCheck(
            name = target?.optText("name"),
            address = target?.optText("address"),
            outsideVpn = o.getBoolean("outsideVpn"),
            action = PathAction.of(o.opt("action")),
            hit = o.optJSONObject("hit")?.let { PathAction.of(it.getString("action"))!! to it.getString("rule") },
            unchecked = o.getJSONArray("unchecked").strings(),
            note = o.optText("note"),
            also = o.getJSONArray("alsoMatch").objects().map { PathAction.of(it.getString("action"))!! to it.getString("rule") },
            uncertain = o.getBoolean("uncertain"),
            dns = dns?.let { d ->
                PathDnsCheck(
                    d.optJSONObject("fixed")?.let(::expectedHost), d.optText("system"), d.getBoolean("fake"),
                    d.getJSONArray("resolvers").let { arr -> (0 until arr.length()).map(arr::getInt) }, d.getBoolean("uncertain"),
                )
            },
        )
    }

    private fun expectedLists(o: JSONObject): PathLists {
        fun items(k: String) = o.optJSONArray(k)?.objects()?.map {
            val l = it.getJSONObject("label")
            PathListItem(it.getString("rule"), it.getString("code"), PathLabel(l.getString("kind"), l.optText("value").orEmpty()), it.getInt("count"))
        }
        return PathLists(items("sites"), items("networks"))
    }

    private fun expectedEntries(o: JSONObject): PathEntries =
        if (o.optBoolean("unread")) PathEntries(unread = true)
        else PathEntries(false, o.optText("kind"), o.getBoolean("inverted"), o.getBoolean("missing"), o.getInt("count"), o.getJSONArray("examples").strings())

    private fun expectedMeaning(name: String, o: JSONObject): PathMeaning {
        val form = o.getString("form")
        val key = when (form) {
            "managedList" -> "url"; "list" -> "code"; "extFile" -> "file"
            "notNetwork", "network" -> "network"; "address" -> "address"; "regexp" -> "pattern"
            "tld" -> "tld"; "domain" -> "domain"; "full" -> "name"; "keyword" -> "keyword"
            "dotless" -> "value"; "plain" -> "text"
            else -> fail("$name unexpected describe form: $form").let { throw AssertionError() }
        }
        return PathMeaning(
            form, o.getString(key), o.optText("kind"), o.optBoolean("inverted"), o.optText("state"),
            o.takeUnless { it.isNull("count") }?.getInt("count"), o.optJSONArray("examples")?.strings() ?: emptyList(),
            if (o.has("valid")) o.getBoolean("valid") else null, o.optText("matchMode"), o.optText("suggestion"),
        )
    }

    @Test fun replaysAllGoldenFixtureCasesAcrossAllFiveOperations() {
        val cases = JSONObject(fixtureFile().readText()).getJSONArray("cases")
        assertTrue("Fixture must contain cases", cases.length() > 0)
        val counts = linkedMapOf<String, Int>()
        val describeForms = mutableSetOf<String>()

        for (i in 0 until cases.length()) {
            val item = cases.getJSONObject(i)
            val name = item.getString("name")
            val op = item.getString("operation")
            val resp = item.getJSONObject("response")
            counts[op] = (counts[op] ?: 0) + 1
            when (op) {
                "routingOverview" -> {
                    val expected = expectedOverview(resp)
                    val actual = RoutingExplain.overview(resp)
                    assertEquals(name, expected, actual)
                    assertEquals(name, expected.ruleCount, actual.ruleCount)
                }
                "routingCheck" -> {
                    val expected = expectedCheck(resp)
                    val actual = RoutingExplain.check(resp)
                    assertEquals(name, expected, actual)
                    assertEquals(name, !resp.isNull("target"), actual.valid)
                }
                "routingLists" -> assertEquals(name, expectedLists(resp), RoutingExplain.lists(resp))
                "routingEntries" -> assertEquals(name, expectedEntries(resp), RoutingExplain.entries(resp))
                "routingDescribe" -> {
                    val expected = expectedMeaning(name, resp)
                    val actual = RoutingExplain.meaning(resp)
                    describeForms.add(actual.form)
                    assertEquals(name, expected, actual)
                    val isNet = actual.form in setOf("notNetwork", "network", "address") ||
                        (actual.form in setOf("list", "extFile") && actual.kind == "networks")
                    assertEquals("$name network", isNet, actual.network)
                    assertEquals("$name invalidAddress", resp.has("valid") && !resp.getBoolean("valid"), actual.invalidAddress)
                }
                else -> fail("Unknown operation in routing_explain.json: $op ($name)")
            }
        }

        val expectedOps = setOf("routingOverview", "routingCheck", "routingLists", "routingEntries", "routingDescribe")
        assertEquals(expectedOps, counts.keys)
        expectedOps.forEach { op -> assertTrue("$op must have >0 cases", (counts[op] ?: 0) > 0) }
        assertEquals(cases.length(), counts.values.sum())
        assertEquals(
            setOf("managedList", "list", "extFile", "notNetwork", "network", "address", "regexp", "tld", "domain", "full", "keyword", "dotless", "plain"),
            describeForms,
        )
    }

    @Test fun boundaryMissingOptionalNullAndRequiredFields() {
        val minOverview = RoutingExplain.overview(JSONObject("""{"groups":[{"action":"direct","rules":[{"text":"a.com","field":"sites","label":{"kind":"raw","value":null}}]}],"dns":{}}"""))
        assertEquals(PathOverview(listOf(PathGroup(PathAction.Direct, listOf(PathRule("a.com", "sites", PathLabel("raw", ""), null, null, false, false)))),
            emptyList(), true, null, PathDns(emptyList(), null, emptyList(), false), emptyMap()), minOverview)
        assertEquals(PathCheck(null, null, false, null, null, emptyList(), null, emptyList(), false, null), RoutingExplain.check(JSONObject("{}")))
        assertEquals(PathLists(null, null), RoutingExplain.lists(JSONObject("{}")))
        assertEquals(PathEntries(false, null, false, false, 0, emptyList()), RoutingExplain.entries(JSONObject("{}")))
        assertEquals(PathMeaning("plain", ""), RoutingExplain.meaning(JSONObject("""{"form":"plain"}""")))

        assertThrows(JSONException::class.java) { RoutingExplain.overview(JSONObject("{}")) }
        assertThrows(JSONException::class.java) { RoutingExplain.overview(JSONObject("""{"dns":{}}""")) }
        assertThrows(JSONException::class.java) { RoutingExplain.meaning(JSONObject("{}")) }
        assertThrows(JSONException::class.java) { RoutingExplain.lists(JSONObject("""{"sites":[{}]}""")) }
    }

    @Test fun unknownActionAndFormValuesDegradeCleanly() {
        assertNull(PathAction.of("future"))
        val overview = RoutingExplain.overview(JSONObject("""{
            "groups":[{"action":"future","rules":[{"text":"x","field":"sites","label":{"kind":"raw","value":"x"}}]},{"action":"proxy","rules":[]}],
            "managed":[{"action":"future","url":"https://a.test/1"},{"action":"block","url":"https://a.test/2"}],
            "dns":{"resolvers":[{"type":"DoH","host":"dns.test","route":"future"}],"hosts":[],"fakeDns":false},
            "overlaps":[{"action":"future","rule":"r1","taken":1,"never":false,"examples":[]},
                        {"action":"proxy","rule":"r2","taken":1,"never":false,"examples":[{"item":"i","action":"future","rule":"r0"}]}]
        }"""))
        assertEquals(listOf(PathAction.Proxy), overview.groups.map { it.action })
        assertEquals(listOf(PathList(PathAction.Block, "https://a.test/2")), overview.managed)
        assertNull(overview.dns.resolvers.single().route)
        assertEquals(mapOf((PathAction.Proxy to "r2") to PathOverlap(false, 1, true, emptyList())), overview.overlaps)

        val check = RoutingExplain.check(JSONObject("""{"target":{"name":"example.com"},"action":"future","hit":{"action":"future","rule":"domain:com"},
            "alsoMatch":[{"action":"future","rule":"r1"},{"action":"direct","rule":"r2"}]}"""))
        assertNull(check.action); assertNull(check.hit); assertEquals(listOf(PathAction.Direct to "r2"), check.also)

        val futureMeaning = RoutingExplain.meaning(JSONObject("""{"form":"futureForm","text":"fallback"}"""))
        assertEquals(PathMeaning("futureForm", "fallback"), futureMeaning)
        assertFalse(futureMeaning.network || futureMeaning.invalidAddress)
    }

    @Test fun refusedInputAndCancellationContractsInCacheHelpers() {
        val minOverviewJson = JSONObject("""{"groups":[],"dns":{}}""")
        val refusedReq = RoutingExplain.overviewRequest("{\"fixtureContractRefused\":true}", JSONObject(), true)
        var refusedReads = 0
        assertNull(RoutingExplain.overview(refusedReq) { refusedReads++; throw AppFailure("invalid_input") })
        assertEquals(Result.success<PathOverview?>(null), RoutingExplain.cached(refusedReq))
        assertNull(RoutingExplain.overview(refusedReq) { refusedReads++; minOverviewJson })
        assertEquals("Refused overview must be cached and not retried", 1, refusedReads)

        val cancelReq = RoutingExplain.overviewRequest("{\"fixtureContractCancel\":true}", JSONObject(), true)
        var cancelReads = 0
        assertThrows(CancellationException::class.java) { RoutingExplain.overview(cancelReq) { cancelReads++; throw CancellationException("cancelled") } }
        assertNull("Cancelled overview must not populate cache", RoutingExplain.cached(cancelReq))
        assertNotNull(RoutingExplain.overview(cancelReq) { cancelReads++; minOverviewJson })
        assertEquals(2, cancelReads)

        val listsReq = RoutingExplain.listsRequest(obj("sites" to "/fixture-contract-refused-lists"))
        var listReads = 0
        assertNull(RoutingExplain.lists(listsReq) { listReads++; throw AppFailure("invalid_input") })
        assertThrows(CancellationException::class.java) { RoutingExplain.lists(listsReq) { listReads++; throw CancellationException("cancelled") } }
        assertEquals(PathLists(null, null), RoutingExplain.lists(listsReq) { listReads++; JSONObject("""{"sites":null,"networks":null}""") })
        assertEquals(PathLists(null, null), RoutingExplain.lists(listsReq) { listReads++; error("should hit cache") })
        assertEquals(3, listReads)

        assertNull(RoutingExplain.check(RoutingExplain.checkRequest(null, JSONObject(), "a.com", null)) { throw AppFailure("invalid_input") })
        assertNull(RoutingExplain.entries(RoutingExplain.entriesRequest(JSONObject(), "domain:ru")) { throw AppFailure("invalid_input") })
        assertNull(RoutingExplain.meaning(RoutingExplain.describeRequest("domain:ru", JSONObject())) { throw AppFailure("invalid_input") })
    }
}
