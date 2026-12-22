package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Base64

/** Replays routing_import.json through [Catalog]; Flutter (routing_import_contract_test.dart) and the Mac
 *  (SubscriptionChecks.swift) replay the same cases. */
class RoutingImportContractTest {
    @Test fun aRepeatedImportKeepsTheSwitchAndTheDownloadedLists() {
        val profile = fixture("routing_import.json").getJSONObject("profile")
        val downloads = fixture("routing_import.json").getJSONObject("downloads")
        val cases = fixtureCases("routing_import.json")
        assertEquals(6, cases.size)
        for (case in cases) {
            val name = case.getString("name")
            val catalog = Catalog(JSONObject())
            fun import(lists: String) = catalog.importRouting(
                JSONObject(profile.toString()).put("ManagedSources", case.getJSONArray(lists)).toString(),
                provider = if (case.getBoolean("provider")) "sub-1" else null)!!

            val id = import("before")
            val lists = JSONObject()
            for (list in case.objects("before")) lists.put(list.string("id"), downloads.getJSONArray(list.string("id")))
            catalog.route(id).put("enabled", case.getBoolean("enabled")).put("lists", lists)
            assertEquals(name, id, import("after"))

            assertEquals(name, case.getBoolean("enabled"), catalog.route(id).getBoolean("enabled"))
            val kept = catalog.route(id).getJSONObject("lists")
            assertEquals(name, case.strings("kept").associateWith { downloads.strings(it) },
                kept.keys().asSequence().associateWith { kept.strings(it) })
        }
    }

    @Test fun aProvidersProfileIsUsedOnlyWhenItsLinkSaysSo() {
        val json = fixture("routing_import.json").getJSONObject("profile").toString()
        val encoded = Base64.getEncoder().encodeToString(json.toByteArray())
        val cases = fixture("routing_import.json").objects("assignments")
        assertEquals(9, cases.size)
        for (case in cases) {
            val name = case.getString("name")
            val catalog = Catalog(JSONObject().put("assignments", JSONObject()))
            catalog.putSource(JSONObject().put("id", "sub-1").put("name", "Feed").put("nodes", JSONArray()))
            for (step in case.strings("steps")) when (step) {
                "clear" -> catalog.assignRouting("sub-1", null)
                "json" -> catalog.importRouting(json, provider = "sub-1")
                "off" -> catalog.importRouting("happ://routing/off", provider = "sub-1")
                else -> catalog.importRouting("happ://routing/$step/$encoded", provider = "sub-1")
            }
            val own = catalog.routes.single { it.string("providerSubscriptionId") == "sub-1" }
            assertEquals(name, if (case.getBoolean("assigned")) own.string("id") else "", catalog.assignments.string("sub-1"))
        }
    }
}
