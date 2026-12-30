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
/** A copy of a whole catalog as [copy] makes one, without its text, except that the servers keep their `config` objects: those
 *  are most of a catalog, and each copy of them took as much memory again. So nobody changes a stored server's `config`, or
 *  anything in it, in place: a changed one is a new object ([Catalog.selectGroup]). */
internal fun JSONObject.copySharingConfigs(): JSONObject = copyWith { key, value ->
    if (key == "subscriptions" && value is JSONArray) value.copyWith { source ->
        if (source is JSONObject) source.copyWith { list, nodes ->
            if ((list == "nodes" || list == "hiddenNodes") && nodes is JSONArray) nodes.copyWith { node ->
                if (node is JSONObject) node.copyWith { field, item -> if (field == "config" && item is JSONObject) item else copied(item) } else copied(node)
            } else copied(nodes)
        } else copied(source)
    } else copied(value)
}
private inline fun JSONObject.copyWith(copy: (String, Any?) -> Any): JSONObject =
    JSONObject().also { next -> keys().forEach { key -> next.put(key, copy(key, opt(key))) } }
private inline fun JSONArray.copyWith(copy: (Any?) -> Any): JSONArray =
    JSONArray().also { next -> for (index in 0 until length()) next.put(copy(opt(index))) }
private fun copied(value: Any?): Any = when (value) {
    is JSONObject -> value.copyWith { _, item -> copied(item) }
    is JSONArray -> value.copyWith(::copied)
    is String, is Boolean, is Int -> value
    null, JSONObject.NULL -> JSONObject.NULL
    // Text gives a number its smallest type, 60.0 becoming 60, and whatever else a caller stored its JSON.
    else -> JSONArray(JSONArray().put(value).toString()).get(0)
}
/** [work], or `input_too_large` where the catalog does not fit the memory: an OutOfMemoryError is no Exception, so nothing that
 *  undoes a change that failed would see it, and it would end the app and the tunnel with it. */
internal inline fun <T> withinMemory(work: () -> T): T = try { work() } catch (error: OutOfMemoryError) { throw AppFailure("input_too_large", error) }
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
    /** The domain library's reply; [status] takes its ELARNI_STATUS_* value, 0 when the operation succeeded. */
    external fun domain(input: ByteArray, status: IntArray): ByteArray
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
    /** The method of each running operation by its ID. */
    private val operations = ConcurrentHashMap<String, String>()
    val runtimeLock = Any()
    fun domain(operation: String, payload: JSONObject): JSONObject =
        domain(operation, obj("schemaVersion" to 1, "operation" to operation, "payload" to payload).toString().toByteArray(Charsets.UTF_8))
    /** [request] is the whole encoded envelope. */
    fun domain(operation: String, request: ByteArray): JSONObject {
        val status = IntArray(1)
        val reply = try { JSONObject(String(NativeBindings.domain(request, status), Charsets.UTF_8)) } catch (_: Exception) { null }
        if (reply == null || status[0] != 0) throw AppFailure(refusalCode(operation, status[0], reply?.string("code").orEmpty()))
        return reply
    }

    /** What a refused [operation] is reported as: the policy or backup [code] the domain library gave, else by its ELARNI_STATUS_* value. */
    internal fun refusalCode(operation: String, status: Int, code: String): String = when {
        // A chained per-app target keeps its own code, which names what to change.
        status == 8 -> "per_app_target_chained"
        code.startsWith("policy_") || code == PolicyRouting.ERR_EXPORT_NOT_REPRESENTABLE || code == "invalid_backup" -> code
        status == 4 -> "response_too_large"
        // A merge whose every server the compiler refused (7) fails as the refused servers do.
        operation == "compileProfile" || operation == "importQuestion" || operation == "subscriptionMerge" && status == 7 -> "unsupported_profile"
        else -> "invalid_input"
    }

    // A download, policy, reload, or probe-scheduler failure keeps its bounded class code.
    private val passedThrough = setOf(
        "hwid_required", "hwid_limit", "invalid_target", "fetch_cancelled", "invalid_backup", "invalid_backup_password",
        "probe_cancelled", "probe_busy", "probe_queue_timeout", "probe_rate_limited", "probe_network_changed",
        "probe_scheduler_closed", "probe_admission_failed",
        "fetch_failed", "dns_failed", "provider_unreachable", "provider_error", "rate_limited", "subscription_denied",
        "subscription_unavailable", "recording_empty", "input_too_large", "unencrypted_server", "encrypted_feed",
        "invalid_assets", "assets_unavailable", "invalid_geodata", "missing_geodata",
        "policy_invalid", "policy_manifest_required", "policy_manifest_oversized", "policy_install_failed",
        "policy_session_changed", "policy_revision_conflict", "policy_strategy_unsupported", "policy_member_unavailable",
        "policy_runtime_unsupported", "policy_budget_exceeded", "policy_group_in_use", "policy_reference_missing",
        "policy_assets_missing", "policy_fallback_running", "policy_group_import_disabled", "backup_failed", "restart_needed", "xray_config_invalid", "xray_reload_failed",
    )

    internal fun canonicalErrorCode(raw: String): String {
        val trimmed = raw.trim()
        return when {
            trimmed.contains("policy_manifest_unsupported_version") -> PolicyRouting.ERR_RUNTIME_UNSUPPORTED
            trimmed.contains("policy_manifest_required") -> "policy_manifest_required"
            trimmed.contains("policy_manifest_oversized") -> "policy_manifest_oversized"
            else -> trimmed.substringBefore(':').trim()
        }
    }

    internal fun mapNativeFailure(method: String, rawError: String, data: JSONObject? = null): AppFailure {
        val normalized = canonicalErrorCode(rawError)
        val code = if (normalized == "canceled") {
            if (method == "ping") "probe_cancelled" else "fetch_cancelled"
        } else normalized
        if (code == "missing_geodata") {
            val missing = data?.strings("missing").orEmpty()
            if (missing.isNotEmpty()) return AppFailure("missing_geodata:" + missing.joinToString(","))
        }
        return AppFailure(if (code in passedThrough) code else when (method) {
            "importClientProfiles", "normalizeClientInput" -> "unsupported_profile"
            "runXrayFromJson" -> "connection_failed"
            "ping" -> "ping_failed"
            "openCatalogBackup", "sealCatalogBackup", "validateCatalogBackup" -> "invalid_backup"
            "diagnostics" -> "recording_failed"
            else -> "operation_failed"
        })
    }

    internal fun decode(method: String, raw: String): JSONObject {
        val response = JSONObject(raw)
        if (!response.optBoolean("success")) {
            throw mapNativeFailure(method, response.string("error"), response.optJSONObject("data"))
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

    fun activeCoreSessionId(): String = LibXray.activeCoreSessionID()

    fun reloadRouting(configUtf8: String) {
        try { LibXray.reloadRouting(configUtf8) }
        catch (error: Exception) { throw mapNativeFailure("reloadRouting", error.message.orEmpty()) }
    }

    fun reloadRoutingWithPolicy(configUtf8: String, manifest: JSONObject, session: String, expectedRevision: Long): JSONObject =
        call("reloadRoutingWithPolicy", obj(
            "configJSON" to configUtf8,
            "policyManifest" to manifest,
            "session" to session,
            "expectedRevision" to expectedRevision,
        ))

    /** [begin] looks once more whether [method] is still wanted, and throws when it is not: once the operation can be cancelled,
     *  and before it runs. */
    fun cancellable(method: String, payload: JSONObject, id: String = UUID.randomUUID().toString(), begin: () -> Unit = {},
        call: (String, JSONObject) -> JSONObject = { name, request -> Native.call(name, request) }): JSONObject {
        val kind = kind(method)
        val request = payload.copy().put("operationId", id)
        call("prepare$kind", request)
        operations[id] = method
        try { begin(); return call(method, request) }
        finally {
            operations.remove(id)
            runCatching { call("release$kind", obj("operationId" to id)) }
        }
    }

    private fun kind(method: String) = if (method == "ping") "Probe" else "Fetch"

    /** Ends the operation [cancellable] runs as [id]. */
    fun cancelOperation(id: String) { operations[id]?.let { method -> runCatching { call("cancel${kind(method)}", obj("operationId" to id)) } } }

    /** Ends the running operations: all of them, those of one [kind], or the calls of one [method]. */
    fun cancelOperations(kind: String? = null, method: String? = null) {
        operations.forEach { (id, running) ->
            if ((kind == null || kind(running) == kind) && (method == null || running == method)) runCatching { call("cancel${kind(running)}", obj("operationId" to id)) }
        }
    }

    fun qr(bytes: ByteArray): String = try { LibXray.decodeAndroidQRImage(bytes) }
        catch (_: Exception) { throw AppFailure("invalid_qr_image") }
    /** A camera frame's brightness plane, [width] * [height] bytes row by row. */
    fun qrLuma(luma: ByteArray, width: Int, height: Int): String = try { LibXray.decodeAndroidQRLuma(luma, width.toLong(), height.toLong()) }
        catch (_: Exception) { throw AppFailure("invalid_qr_image") }
}
