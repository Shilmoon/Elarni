package com.elarni

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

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
}
