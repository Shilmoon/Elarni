package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NativeTest {
    private fun failure(method: String, raw: String): String =
        assertThrows("Expected AppFailure for $raw", AppFailure::class.java) { Native.decode(method, raw) }.code

    @Test fun assetErrorCodesPassThrough() {
        for (code in listOf("invalid_assets", "assets_unavailable", "input_too_large", "invalid_geodata", "missing_geodata", "fetch_cancelled")) {
            val raw = obj("success" to false, "data" to null, "error" to code).toString()
            assertEquals(code, failure("prepareRoutingAssets", raw))
        }
    }

    @Test fun aRefusedDomainOperationKeepsTheLibrarysCode() {
        fun refused(operation: String, payload: JSONObject) =
            assertThrows(AppFailure::class.java) { Native.domain(operation, payload) }.code
        assertEquals("policy_runtime_unsupported", refused("routingPolicyBudget", obj("policyVersion" to 99)))
        assertEquals("policy_invalid", refused("routingPolicyImpact", obj("policyVersion" to 1)))
        assertEquals("invalid_backup", refused("validateCatalogBackupV2", obj("catalog" to obj("version" to 2, "unknown" to true))))
        // Without a code of the policy's or the backup's, the status and the operation decide.
        assertEquals("unsupported_profile", refused("compileProfile", obj("profile" to JSONObject())))
        assertEquals("invalid_input", refused("importRouting", JSONObject()))
        assertEquals("per_app_target_chained", Native.refusalCode("compileProfile", 8, "policy_target_chained"))
        assertEquals("response_too_large", Native.refusalCode("routingDraft", 4, ""))
        assertEquals("unsupported_profile", Native.refusalCode("subscriptionMerge", 7, ""))
        assertEquals("invalid_input", Native.refusalCode("subscriptionMerge", 1, ""))
        assertEquals("invalid_input", Native.refusalCode("prepareConfig", 7, "connection_failed"))
    }

    @Test fun canceledMapsToProbeOrFetchCancellation() {
        val raw = obj("success" to false, "data" to null, "error" to "canceled").toString()
        assertEquals("probe_cancelled", failure("ping", raw))
        assertEquals("fetch_cancelled", failure("prepareRoutingAssets", raw))
        assertEquals("fetch_cancelled", failure("fetchResource", raw))
    }

    @Test fun aTestTheCoreHasNoPlaceForKeepsItsCode() {
        val raw = obj("success" to false, "data" to null, "error" to "probe_admission_failed").toString()
        assertEquals("probe_admission_failed", failure("prepareProbe", raw))
        assertEquals(errorMessageRes("probe_busy"), errorMessageRes("probe_admission_failed"))
    }

    @Test fun missingGeodataFormatsMissingCodes() {
        val withCodes = obj("success" to false, "data" to obj("missing" to JSONArray(listOf("geoip:ru", "geosite:proxied"))), "error" to "missing_geodata").toString()
        assertEquals("missing_geodata:geoip:ru,geosite:proxied", failure("prepareRoutingAssets", withCodes))
        val emptyCodes = obj("success" to false, "data" to obj("missing" to JSONArray()), "error" to "missing_geodata").toString()
        assertEquals("missing_geodata", failure("prepareRoutingAssets", emptyCodes))
    }

    @Test fun resourceReviewTurnsWarningAndFileIntoReview() {
        val catalog = Catalog(JSONObject())
        val sources = mapOf("geoip" to "https://fixture.invalid/geoip.dat", "geosite" to "https://fixture.invalid/geosite.dat")
        val warning = obj("riskCodes" to JSONArray(listOf("loopback_address")), "chain" to JSONArray(listOf("sha256:abc")), "destinations" to JSONArray(listOf("http://127.0.0.1")))
        assertNull(Native.resourceReview(obj("assetRevision" to "a".repeat(64)), catalog, "r1", sources))
        val review = Native.resourceReview(obj("warning" to warning, "file" to "geosite"), catalog, "r1", sources)!!
        assertSame(catalog, review.catalog)
        assertEquals("r1", review.routeID)
        assertEquals("https://fixture.invalid/geosite.dat", review.url)
        assertEquals("geofile", review.kind)
        assertEquals(warning.toString(), review.warning.toString())
        assertEquals("invalid_assets", assertThrows(AppFailure::class.java) {
            Native.resourceReview(obj("warning" to warning, "file" to "unknown"), catalog, "r1", sources)
        }.code)
    }
}
