package com.elarni

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.KeyStore
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** One private, atomic, authenticated catalog with a sibling encrypted staging file so full-size catalogs keep the entire 12 MiB cap. */
class EncryptedStore(private val context: Context, name: String = "catalog") {
    private val file = AtomicFile(File(context.noBackupFilesDir, "$name.v1.enc"))
    private val pendingFile = AtomicFile(File(context.noBackupFilesDir, "$name.v1.pending.enc"))
    private val alias = "${context.packageName}.$name.v1"
    private val aad = alias.toByteArray(Charsets.UTF_8)
    private val pendingAad = "$alias.pending".toByteArray(Charsets.UTF_8)
    private var keepsOriginal = false
    private fun exists() = file.baseFile.exists() || File(file.baseFile.path + ".bak").exists()
    @Synchronized fun hasPending() = pendingFile.baseFile.exists() || File(pendingFile.baseFile.path + ".bak").exists()
    private fun key(create: Boolean): SecretKey {
        existingKey { KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null) as? SecretKey }?.let { return it }
        // The file outlived its key, which nothing brings back: only a reset gets past it.
        if (!create) throw AppFailure("storage_locked")
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
    }
    @Synchronized fun load(): JSONObject? {
        if (!exists()) return null
        try {
            val bytes = file.openRead().use { input ->
                input.readBounded(16 * 1024 * 1024)
            }
            return JSONObject(String(unseal(bytes, aad) { key(false) }, Charsets.UTF_8))
        } catch (error: Exception) { throw if (error is AppFailure) error else AppFailure(openFailure(error)) }
    }
    /** The loaded file holds what this version refused: the next save first puts a copy beside it ([aside]), or fails. */
    @Synchronized fun keepOriginal() { keepsOriginal = true }
    @Synchronized fun save(value: JSONObject) {
        if (keepsOriginal) {
            try { Files.copy(file.baseFile.toPath(), aside(file.baseFile).toPath()) } catch (_: IOException) { throw AppFailure("storage_unavailable") }
            keepsOriginal = false
        }
        writeAtomic(file, aad, value)
    }
    /** Starts over with [value]. The catalog that did not open stays beside it ([aside]), and is back in its place when this fails. */
    @Synchronized fun startOver(value: JSONObject) {
        val moved = mutableListOf<Pair<File, File>>()
        try {
            for (part in listOf(file.baseFile, File(file.baseFile.path + ".bak")).filter(File::exists))
                moved += part to Files.move(part.toPath(), aside(part).toPath()).toFile()
            keepsOriginal = false
            try { save(value) } catch (error: AppFailure) {
                // Only a key that Android has ended goes, as it reads nothing any more; any other still reads the file kept aside.
                if (error.code != "storage_locked") throw error
                KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
                save(value)
            }
        } catch (error: Exception) {
            moved.forEach { (part, kept) -> kept.renameTo(part) }
            throw if (error is AppFailure) error else AppFailure(saveFailure(error))
        }
    }
    /** Stages a pending transaction candidate in a separate sibling encrypted file so committed + candidate never share one 12 MiB cap. */
    @Synchronized fun savePending(value: JSONObject) {
        writeAtomic(pendingFile, pendingAad, value)
    }
    @Synchronized fun clearPending() {
        pendingFile.delete()
    }
    private fun writeAtomic(target: AtomicFile, targetAad: ByteArray, value: JSONObject) = withinMemory {
        var plain = value.toString().toByteArray(Charsets.UTF_8)
        // The keys of the checked servers only save time: a catalog that fits alone is saved without them.
        if (plain.size > MAX_BYTES && value.remove(PolicyRouting.CHECKED) != null) plain = value.toString().toByteArray(Charsets.UTF_8)
        if (plain.size > MAX_BYTES) throw AppFailure("input_too_large")
        try {
            val sealed = seal(plain, targetAad, key(!exists()))
            val output = target.startWrite()
            try {
                output.write(sealed)
                target.finishWrite(output)
            } catch (error: Throwable) { target.failWrite(output); throw error }
        } catch (error: Exception) { throw if (error is AppFailure) error else AppFailure(saveFailure(error)) }
    }
    companion object {
        const val MAX_BYTES = 12 * 1024 * 1024
        private const val PIECE = 64 * 1024
        /** A free name beside [file] under which it stays when another takes its place, as on the desktops and Apple systems. */
        internal fun aside(file: File, now: Instant = Instant.now()): File {
            val stamp = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC).format(now)
            return (1..100).map { attempt ->
                file.resolveSibling("${file.nameWithoutExtension}.unreadable-$stamp${if (attempt > 1) "-$attempt" else ""}.${file.extension}")
            }.firstOrNull { !it.exists() } ?: throw AppFailure("storage_unavailable")
        }
        /** The key [find] returns, or null once it is gone for good. Android 11's Keystore reports a key it could not reach as missing
         *  (later versions only one that is not there), so only a second miss, through a fresh connection, counts. A Keystore that
         *  fails is unavailable, not a lost key, so it never offers the reset a lost key does. */
        fun existingKey(find: () -> SecretKey?): SecretKey? =
            try { find() ?: find() } catch (error: AppFailure) { throw error } catch (_: Exception) { throw AppFailure("storage_unavailable") }
        /** The code of a saved catalog that failed to open with [error]. Only a file that is damaged, or whose key is gone for
         *  good, offers the reset, which starts without the subscriptions. A Keystore or provider that fails, which also happens for a
         *  moment (keystore2 busy or restarting), is unavailable: the file is kept and opening it again may work. */
        fun openFailure(error: Exception): String = when (error) {
            is AppFailure -> error.code
            // The tag does not match the file, or it opened to something that is not a catalog.
            is javax.crypto.AEADBadTagException, is org.json.JSONException -> "storage_corrupt"
            // Android invalidated the key itself; as for a key that is gone, nothing brings it back.
            is android.security.keystore.KeyPermanentlyInvalidatedException -> "storage_locked"
            else -> "storage_unavailable"
        }
        /** The code of a catalog save that failed with [error]: preserves explicit [AppFailure] codes
         *  (such as `storage_locked` when the existing file's key is gone) and invalidated keys instead
         *  of collapsing them into transient `storage_unavailable`. */
        fun saveFailure(error: Exception): String = when (error) {
            is AppFailure -> error.code
            is android.security.keystore.KeyPermanentlyInvalidatedException -> "storage_locked"
            else -> "storage_unavailable"
        }
        /** "RVAD1", the cipher's 12-byte IV, then the AES-GCM ciphertext and tag; [aad] binds it to one store. */
        fun seal(plain: ByteArray, aad: ByteArray, key: SecretKey): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(aad)
            val header = "RVAD1".toByteArray(Charsets.US_ASCII) + cipher.iv
            return header.copyOf(header.size + plain.size + 16).also { cipher.finish(plain, 0, it, header.size) }
        }
        /** Checks the header before asking for [key], so a damaged file reads as corrupt, not locked. */
        fun unseal(bytes: ByteArray, aad: ByteArray, key: () -> SecretKey): ByteArray {
            if (bytes.size < 33 || String(bytes.copyOfRange(0, 5), Charsets.US_ASCII) != "RVAD1") throw AppFailure("storage_corrupt")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes.copyOfRange(5, 17)))
            cipher.updateAAD(aad)
            // Nothing is returned, so nothing is read, before the last call has checked the tag.
            return ByteArray(bytes.size - 33).also { cipher.finish(bytes, 17, it, 0) }
        }
        /** What one [Cipher.doFinal] makes of [input] from [from] on, into [output] at [at]. The Keystore's cipher takes a call's
         *  input in parts of its own and joins all of their outputs anew for each, so one call took time by the square of the size. */
        private fun Cipher.finish(input: ByteArray, from: Int, output: ByteArray, at: Int) {
            var read = from; var written = at
            while (input.size - read > PIECE) { written += update(input, read, PIECE, output, written); read += PIECE }
            written += doFinal(input, read, input.size - read, output, written)
            check(written == output.size)
        }
    }
}
