package com.elarni

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScheduledDownloadTest {
    private fun request(url: String, proxy: String? = null) = obj("url" to url, "approvedChain" to JSONArray(), "proxy" to (proxy ?: JSONObject.NULL))
    private fun code(work: () -> Unit) = try { work(); "" } catch (error: AppFailure) { error.code }

    @Test fun answersOnlyWhatItAsked() {
        val asked = mutableListOf<String>()
        val download = ScheduledDownload("refreshManaged", "r", listOf("fetchResource" to request("https://a.example"), "fetchResource" to request("https://b.example")),
            proxy = { null }, ask = { _, request, _, begin -> begin(); request.getString("url").also(asked::add).let { if (it.contains("b.")) throw AppFailure("provider_error") else obj("body" to it) } })
        download.run()
        assertEquals(listOf("https://a.example", "https://b.example"), asked)
        // The tunnel may have come up meanwhile: the way a request goes does not matter to its answer.
        assertEquals("https://a.example", download.reply("fetchResource", request("https://a.example", proxy = "socks5://127.0.0.1:1")).getString("body"))
        assertEquals("provider_error", code { download.reply("fetchResource", request("https://b.example")) })
        // Another address, option or approval is another request; nothing is downloaded for it.
        assertEquals("fetch_cancelled", code { download.reply("fetchResource", request("https://a.example").put("approvedChain", JSONArray(listOf("https://a.example")))) })
        assertEquals(2, asked.size)
        assertTrue(download.failed); assertFalse(download.ended)
    }
    @Test fun aReplacedOrCancelledDownloadAsksNothingMore() {
        val asked = mutableListOf<String>(); val ended = mutableListOf<String>(); val operations = mutableListOf<String>()
        fun download(ask: (ScheduledDownload) -> JSONObject): ScheduledDownload {
            asked.clear(); operations.clear()
            lateinit var it: ScheduledDownload
            it = ScheduledDownload("refresh", "s", listOf("fetchSubscription" to request("https://a.example"), "fetchSubscription" to request("https://b.example")),
                ask = { _, request, operation, begin -> begin(); asked += request.getString("url"); operations += operation; ask(it) }, end = ended::add, proxy = { null })
            it.run(); return it
        }
        val replaced = download { it.replace(); throw AppFailure("fetch_cancelled") }
        assertTrue(replaced.replaced); assertEquals(1, asked.size); assertEquals("its own operation ends, no other", operations, ended)
        val cancelled = download { throw AppFailure("fetch_cancelled") }
        assertTrue(cancelled.ended); assertFalse(cancelled.failed); assertEquals(1, asked.size)
    }
    @Test fun aTunnelThatComesUpEndsWhatWouldGoAroundIt() {
        val asked = mutableListOf<String>(); val ended = mutableListOf<String>(); var proxy: String? = null
        fun download(made: String?, ask: (ScheduledDownload) -> Unit) {
            asked.clear(); ended.clear()
            lateinit var it: ScheduledDownload
            it = ScheduledDownload("refreshManaged", "r", listOf("fetchResource" to request("https://a.example", made), "fetchResource" to request("https://b.example", made)),
                ask = { _, request, _, begin -> begin(); asked += request.getString("url"); ask(it); obj("body" to "") }, end = ended::add, proxy = { proxy })
            it.run()
            assertEquals("a kept download asks for both", if (it.ended || it.replaced) 1 else 2, asked.size)
            assertFalse(it.failed)
        }
        download(null) { proxy = "socks5://127.0.0.1:1" }
        assertEquals("the second list is not asked around the tunnel", listOf("https://a.example"), asked)
        proxy = null
        download(null) { proxy = "socks5://127.0.0.1:1"; it.rerouted() }
        assertEquals("the one on its way ends too", 1, ended.size); assertEquals(1, asked.size)
        // A server switch keeps the proxy, and the download.
        download("socks5://127.0.0.1:1") { it.rerouted() }
        assertEquals(2, asked.size); assertTrue(ended.isEmpty())
    }
    @Test fun aRequestTheTunnelOvertakesBeforeItIsRegisteredIsNotMade() {
        for (moment in listOf("prepareFetch", "fetchResource")) {
            val calls = mutableListOf<String>(); var proxy: String? = null
            lateinit var it: ScheduledDownload
            it = ScheduledDownload("refreshManaged", "r", listOf("fetchResource" to request("https://a.example")), proxy = { proxy }, end = { id -> calls += "end $id" },
                ask = { method, request, operation, begin -> Native.cancellable(method, request, operation, begin) { name, _ ->
                    calls += name
                    // The tunnel comes up while the core prepares the request: there is nothing to cancel yet.
                    if (name == moment) { proxy = "socks5://127.0.0.1:1"; it.rerouted() }
                    obj("body" to "")
                } })
            it.run()
            assertEquals("the tunnel came up at $moment", if (moment == "prepareFetch") 0 else 1, calls.count { name -> name == "fetchResource" })
            assertEquals("the operation is given back", "releaseFetch", calls.last())
            assertTrue(it.replaced); assertFalse(it.failed)
        }
    }
    @Test fun aListThatNeedsApprovalEndsTheRequests() {
        val asked = mutableListOf<String>()
        val download = ScheduledDownload("refreshManaged", "r", listOf("fetchResource" to request("https://a.example"), "fetchResource" to request("https://b.example")), proxy = { null },
            ask = { _, request, _, begin -> begin(); asked += request.getString("url"); obj("warning" to obj("chain" to JSONArray())) })
        download.run()
        assertEquals("the lists after the review are not asked for", listOf("https://a.example"), asked)
        assertTrue("the review is there to apply", download.reply("fetchResource", request("https://a.example")).has("warning"))
        assertFalse(download.failed); assertFalse(download.ended)
    }
    /** What a fetch sends is this device's identity too, so an answer to the ID before a reset is no answer to the new request. */
    @Test fun anAnswerToTheOldDeviceIdIsNotTheNewOnes() {
        fun source(salt: String) = Catalog(obj("installationID" to "device", "subscriptions" to JSONArray(listOf(obj("id" to "s", "url" to "https://a.example", "deviceSalt" to salt, "nextRefreshAt" to 10.0)))))
        val download = ScheduledDownload("refresh", "s", listOf("fetchSubscription" to source("old").feedRequest("s")), proxy = { null },
            ask = { _, _, _, begin -> begin(); obj("body" to "") })
        download.run()
        assertEquals("", download.reply("fetchSubscription", source("old").feedRequest("s")).getString("body"))
        assertEquals("fetch_cancelled", code { download.reply("fetchSubscription", source("new").feedRequest("s")) })
    }
    @Test fun anotherRefreshLeavesAnotherMark() {
        fun mark(change: (JSONObject) -> Unit): String? {
            val source = obj("id" to "s", "nextRefreshAt" to 10.0, "failures" to 0, "name" to "Provider"); change(source)
            return ScheduledDownload.mark(Catalog(obj("subscriptions" to JSONArray(listOf(source)))), "refresh", "s")
        }
        assertEquals("a new name is no refresh", mark {}, mark { it.put("name", "Renamed") })
        assertNotEquals(mark {}, mark { it.put("nextRefreshAt", 20.0) })
        assertNull(ScheduledDownload.mark(Catalog(obj("subscriptions" to JSONArray())), "refresh", "s"))
    }
}
