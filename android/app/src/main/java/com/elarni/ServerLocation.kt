package com.elarni

import android.content.Context
import android.content.res.AssetManager
import android.graphics.BitmapFactory
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/** A provider label, not a measured server position. Parsed by elarni-domain. */
data class ServerLocation(val code: String, val name: String)

class ServerLocations internal constructor(
    private val assets: AssetManager?,
    private val locale: () -> Locale,
    private val domain: (String, JSONObject) -> JSONObject,
) {
    constructor(context: Context) : this(
        context.assets,
        { context.resources.configuration.locales[0] },
        { op, payload -> Native.domain(op, payload) },
    )

    private data class Parsed(val code: String?, val russianEntry: Boolean, val displayName: String?)

    private val flagImages = mutableMapOf<String, ImageBitmap?>()

    /** Every region code the shared domain library recognizes (ISO 3166-1 alpha-2 + EU). */
    val codes: Set<String> by lazy {
        domain("serverLocation", obj("listCodes" to true)).strings("codes").toSet()
    }

    // Rows ask for the same names on every recomposition; the domain parser runs once per name.
    private val known = object : LinkedHashMap<String, Parsed>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Parsed>) = size > 8192
    }

    private fun countryName(code: String): String =
        runCatching { Locale.Builder().setRegion(code).build().getDisplayCountry(locale()) }
            .getOrNull()
            ?.takeIf { it.isNotBlank() && !it.equals(code, true) }
            ?: code

    private fun decode(row: JSONObject): Parsed = Parsed(
        code = if (row.isNull("code")) null else row.optString("code").takeIf(String::isNotEmpty),
        russianEntry = row.optBoolean("russianEntry"),
        displayName = if (row.isNull("displayName")) null else row.optString("displayName"),
    )

    private fun parsed(name: String): Parsed {
        synchronized(known) { known[name]?.let { return it } }
        val value = decode(domain("serverLocation", obj("name" to name)).getJSONObject("location"))
        synchronized(known) { known[name] = value }
        return value
    }

    /** Parses all distinct uncached [names] in batched domain calls and returns their locations. */
    fun resolve(names: Iterable<String>): Map<String, ServerLocation?> {
        val unique = names.distinct()
        val resolved = HashMap<String, Parsed>(unique.size)
        val missing = mutableListOf<String>()
        synchronized(known) {
            for (name in unique) {
                val cached = known[name]
                if (cached != null) resolved[name] = cached else missing.add(name)
            }
        }
        if (missing.isNotEmpty()) {
            for (batch in missing.chunked(4096)) {
                val rows = domain("serverLocation", obj("names" to JSONArray(batch))).objects("locations")
                if (rows.size == batch.size) {
                    val decoded = rows.map(::decode)
                    batch.forEachIndexed { index, name -> resolved[name] = decoded[index] }
                    synchronized(known) {
                        batch.forEachIndexed { index, name -> known[name] = decoded[index] }
                    }
                }
            }
        }
        return unique.associateWith { name ->
            (resolved[name] ?: parsed(name)).code?.let { ServerLocation(it, countryName(it)) }
        }
    }

    /** An ISO country code, such as the exit country a trace reports. */
    fun fromCode(code: String): ServerLocation? = if (code in codes) ServerLocation(code, countryName(code)) else null

    fun fromName(name: String): ServerLocation? = parsed(name).code?.let { ServerLocation(it, countryName(it)) }

    /** A Russian label anywhere, a chain's entry included. */
    fun russianEntry(name: String): Boolean = parsed(name).russianEntry

    // The desktop's flag images, exported by scripts/export-android-flags.
    fun flagImage(code: String): ImageBitmap? = flagImages.getOrPut(code) {
        val manager = assets ?: return@getOrPut null
        runCatching { manager.open("flags/$code.webp").use(BitmapFactory::decodeStream)?.asImageBitmap() }.getOrNull()
    }

    fun displayName(name: String): String {
        val entry = parsed(name)
        return entry.displayName ?: entry.code?.let(::countryName) ?: name
    }
}
