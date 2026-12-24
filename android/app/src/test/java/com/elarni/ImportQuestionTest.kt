package com.elarni

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ImportQuestionTest {
    private fun address(value: ImportAddress) = obj("text" to value.text).apply {
        value.network?.let { put("network", it) }; value.looksLike?.let { put("looksLike", it) }
    }
    private fun name(value: ImportQuestion.Routing) = obj().apply { value.name?.let { put("name", it) } }
    /** What the dialog is given, as the domain's reply spells it. */
    private fun spelled(question: ImportQuestion) = when (question) {
        is ImportQuestion.Subscription -> obj("kind" to "subscription", "addresses" to JSONArray(listOf(address(question.address))))
        is ImportQuestion.Servers -> obj("kind" to "servers", "count" to question.count,
            "addresses" to JSONArray(question.addresses.map(::address)), "more" to question.more).apply {
            question.detail?.let { put("detail", it) }; question.routing?.let { put("routing", name(it)) }
        }
        is ImportQuestion.Routing -> name(question).put("kind", "routing")
        ImportQuestion.RoutingOff -> obj("kind" to "routingOff")
    }

    /** The links every platform is asked about, with the core as the table has it: it reads servers and nothing else. */
    @Test fun aLinkIsAskedAboutByWhatItAddsAndFromWhere() {
        for (case in JSONArray(repoFile("Vendor/libXray/share/testdata/import_question_cases.json").readText()).objects()) {
            val reason = case.getString("name")
            fun question() = ImportQuestion.of(case.getString("input"), importProfiles = {
                if (!case.has("profiles")) throw AppFailure("unsupported_profile")
                obj("profiles" to case.getJSONArray("profiles")).apply { case.optJSONArray("directives")?.let { put("directives", it) } }
            })
            if (case.isNull("want")) assertEquals(reason, "unsupported_profile", assertThrows(reason, AppFailure::class.java) { question() }.code)
            else assertEquals(reason, requestKey(case.getJSONObject("want")), requestKey(spelled(question())))
        }
    }
}
