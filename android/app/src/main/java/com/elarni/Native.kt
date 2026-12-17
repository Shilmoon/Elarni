package com.elarni

import libXray.LibXray
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

internal fun obj(vararg pairs: Pair<String, Any?>) = JSONObject().apply {
    pairs.forEach { (key, value) -> put(key, value ?: JSONObject.NULL) }
}
internal fun JSONObject.copy() = JSONObject(toString())
internal fun JSONObject.objects(key: String): List<JSONObject> = optJSONArray(key)?.objects() ?: emptyList()
internal fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }
internal fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }
internal fun JSONObject.strings(key: String) = optJSONArray(key)?.strings() ?: emptyList()
internal fun JSONObject.mapObject(key: String) = optJSONObject(key) ?: JSONObject()
internal fun JSONObject.string(key: String, fallback: String = ""): String = if (isNull(key)) fallback else optString(key, fallback)
internal fun JSONObject.merge(other: JSONObject) = apply { other.keys().forEach { put(it, other.get(it)) } }
// Strict readers of a domain reply: a missing value, or one of another type, fails with [code].
internal fun JSONObject.requireSchemaV1(code: String = "invalid_input") {
    val version = opt("schemaVersion")
    if ((version !is Int && version !is Long) || (version as Number).toLong() != 1L) throw AppFailure(code)
}
internal fun JSONObject.strictString(key: String, code: String = "invalid_input"): String = opt(key) as? String ?: throw AppFailure(code)
internal fun JSONObject.strictOptionalString(key: String, code: String = "invalid_input"): String? = if (isNull(key)) null else strictString(key, code)
internal fun JSONObject.strictBoolean(key: String, code: String = "invalid_input"): Boolean = opt(key) as? Boolean ?: throw AppFailure(code)
internal fun JSONObject.strictArray(key: String, code: String = "invalid_input"): JSONArray = opt(key) as? JSONArray ?: throw AppFailure(code)
internal fun JSONObject.strictObject(key: String, code: String = "invalid_input"): JSONObject = opt(key) as? JSONObject ?: throw AppFailure(code)
internal fun JSONObject.strictStringList(key: String, code: String = "invalid_input"): List<String> = strictArray(key, code).strictStrings(code)
internal fun JSONObject.strictStringMap(key: String, code: String = "invalid_input"): Map<String, String> =
    strictObject(key, code).let { map -> map.keys().asSequence().associateWith { map.opt(it) as? String ?: throw AppFailure(code) } }
internal fun JSONArray.strictStrings(code: String = "invalid_input"): List<String> = List(length()) { opt(it) as? String ?: throw AppFailure(code) }
internal fun JSONArray.strictObjects(code: String = "invalid_input"): List<JSONObject> = List(length()) { opt(it) as? JSONObject ?: throw AppFailure(code) }
/** Runs [decode] over a domain reply; a reply that does not parse fails with [code]. */
internal inline fun <T> strictReply(code: String = "invalid_input", decode: () -> T): T =
    try { decode() } catch (error: org.json.JSONException) { throw AppFailure(code, error) }
internal fun newId(): String = ByteArray(32).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it.toInt() and 255) }
internal fun now() = System.currentTimeMillis() / 1000.0
internal fun java.io.InputStream.readBounded(limit: Int): ByteArray {
    val output = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(16 * 1024)
    while (true) {
        val count = read(buffer)
        if (count < 0) break
        if (output.size() + count > limit) throw AppFailure("input_too_large")
        output.write(buffer, 0, count)
    }
    return output.toByteArray()
}

/** [cause] says more than [code] for the app itself, such as a server name without an answer; the UI shows only [code].
 *  [apps] are the packages the failure is about, such as those per_app_target_missing names: its report keeps them, so its
 *  message names them as they were when it failed. [source] is the subscription the failure is about when the command that
 *  failed did not name it, as an import whose subscription stayed with its failed first download. */
class AppFailure(val code: String, cause: Throwable? = null, val apps: List<String> = emptyList(), val source: String? = null) : Exception(code, cause)

object NativeBindings {
    init { System.loadLibrary("elarni_jni") }
    external fun domain(input: ByteArray): ByteArray
    private external fun setDumpable(value: Int): Int
    /**
     * Go loaded as a library reads the CPU features (AES, PMULL) and the vDSO from /proc/self/auxv, which a
     * non-dumpable app process cannot open (golang/go#9229); without them TLS falls back to software AES, about 4x
     * slower per stream. The process is dumpable only until the Go runtime has started: [firstCall] must call into
     * Go, since loading the library starts the runtime on its own thread and only a Go call waits for it.
     */
    fun startCore(firstCall: () -> Unit) {
        val previous = setDumpable(1)
        try { firstCall() } finally { if (previous >= 0) setDumpable(previous) }
    }
}

/** All native error messages are replaced by bounded codes before reaching UI. */
object Native {
    private val operations = ConcurrentHashMap<String, String>()
    val runtimeLock = Any()
    fun domain(operation: String, payload: JSONObject): JSONObject =
        domain(operation, obj("schemaVersion" to 1, "operation" to operation, "payload" to payload).toString().toByteArray(Charsets.UTF_8))
    /** [request] is the whole encoded envelope. */
    fun domain(operation: String, request: ByteArray): JSONObject = try {
        JSONObject(String(NativeBindings.domain(request), Charsets.UTF_8))
    } catch (error: Exception) {
        // A chained per-app target keeps its own code, which names what to change. A merge whose every server the compiler
        // refused fails as the refused servers do (the JNI glue names the compile status unsupported_profile).
        throw AppFailure(if (error is IllegalArgumentException && error.message == "per_app_target_chained") "per_app_target_chained"
            else if (error is IllegalArgumentException && error.message == "response_too_large") "response_too_large"
            else if (operation == "compileProfile" || operation == "subscriptionMerge" && error is IllegalArgumentException && error.message == "unsupported_profile") "unsupported_profile"
            else "invalid_input")
    }

    // A download failure keeps its class, so the app can say whose fault it is.
    private val passedThrough = setOf("hwid_required", "hwid_limit", "invalid_target", "fetch_cancelled", "invalid_backup", "invalid_backup_password", "probe_cancelled", "probe_busy",
        "fetch_failed", "dns_failed", "provider_unreachable", "provider_error", "rate_limited", "subscription_denied", "subscription_unavailable", "recording_empty",
        "input_too_large", "unencrypted_server", "encrypted_feed", "invalid_assets", "assets_unavailable", "invalid_geodata", "missing_geodata")

    internal fun decode(method: String, raw: String): JSONObject {
        val response = JSONObject(raw)
        if (!response.optBoolean("success")) {
            // A cancelled server test returns the transport code "canceled"; a cancelled asset preparation maps to fetch_cancelled.
            val code = response.string("error").let {
                if (it == "canceled") if (method == "ping") "probe_cancelled" else "fetch_cancelled" else it
            }
            if (code == "missing_geodata") {
                val missing = response.optJSONObject("data")?.strings("missing").orEmpty()
                if (missing.isNotEmpty()) throw AppFailure("missing_geodata:" + missing.joinToString(","))
            }
            throw AppFailure(if (code in passedThrough) code else when(method) {
                "importClientProfiles", "normalizeClientInput" -> "unsupported_profile"
                "runXrayFromJson" -> "connection_failed"
                "ping" -> "ping_failed"
                "openCatalogBackup", "sealCatalogBackup", "validateCatalogBackup" -> "invalid_backup"
                "diagnostics" -> "recording_failed"
                else -> "operation_failed"
            })
        }
        return response.optJSONObject("data") ?: JSONObject()
    }

    internal fun resourceReview(reply: JSONObject, catalog: Catalog, routeID: String, sources: Map<String, String>): ResourceReview? {
        val warning = reply.optJSONObject("warning") ?: return null
        val url = sources[reply.string("file")] ?: throw AppFailure("invalid_assets")
        return ResourceReview(catalog, routeID, url, warning, "geofile")
    }

    fun call(method: String, payload: JSONObject = JSONObject()): JSONObject =
        decode(method, LibXray.invoke(obj("apiVersion" to 1, "method" to method, "payload" to payload).toString()))

    fun cancellable(method: String, payload: JSONObject): JSONObject {
        val kind = if (method == "ping") "Probe" else "Fetch"
        val id = UUID.randomUUID().toString()
        val request = payload.copy().put("operationId", id)
        call("prepare$kind", request)
        operations[id] = kind
        try { return call(method, request) }
        finally {
            operations.remove(id)
            runCatching { call("release$kind", obj("operationId" to id)) }
        }
    }

    fun cancelOperations(kind: String? = null) {
        operations.forEach { (id, running) -> if (kind == null || running == kind) runCatching { call("cancel$running", obj("operationId" to id)) } }
    }

    fun qr(bytes: ByteArray): String = try { LibXray.decodeAndroidQRImage(bytes) }
        catch (_: Exception) { throw AppFailure("invalid_qr_image") }
    /** A camera frame's brightness plane, [width] * [height] bytes row by row. */
    fun qrLuma(luma: ByteArray, width: Int, height: Int): String = try { LibXray.decodeAndroidQRLuma(luma, width.toLong(), height.toLong()) }
        catch (_: Exception) { throw AppFailure("invalid_qr_image") }
}
