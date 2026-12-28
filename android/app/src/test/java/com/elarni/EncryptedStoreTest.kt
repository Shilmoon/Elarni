package com.elarni

import org.junit.Assert.*
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import kotlin.random.Random

// The Android Keystore key and AtomicFile need a device; this covers the file format they protect and how a missing key is told apart.
class EncryptedStoreTest {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val aad = "com.elarni.catalog.v1".toByteArray()
    private val plain = """{"journalVersion":1}""".toByteArray()

    @Test fun roundTripKeepsTheExistingLayout() {
        val sealed = EncryptedStore.seal(plain, aad, key)
        // Installed apps hold files in this layout; a change would make every catalog unreadable.
        assertEquals("RVAD1", String(sealed, 0, 5, Charsets.US_ASCII))
        assertEquals(5 + 12 + plain.size + 16, sealed.size)
        assertArrayEquals(plain, EncryptedStore.unseal(sealed, aad) { key })
    }

    // The file as the versions before the cipher took it in pieces wrote and read it.
    private fun inOneCall(plain: ByteArray): ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.ENCRYPT_MODE, key); updateAAD(aad)
        "RVAD1".toByteArray() + iv + doFinal(plain)
    }
    private fun openInOneCall(bytes: ByteArray): ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes.copyOfRange(5, 17))); updateAAD(aad)
        doFinal(bytes.copyOfRange(17, bytes.size))
    }

    @Test fun filesOfEverySizeOpenInTheVersionBeforeAndBack() {
        val piece = 64 * 1024
        for (size in listOf(0, 1, piece - 1, piece, piece + 1, 2 * piece, 8 * 1024 * 1024)) {
            val plain = Random(size).nextBytes(size); val sealed = EncryptedStore.seal(plain, aad, key)
            assertEquals("$size bytes", 5 + 12 + size + 16, sealed.size)
            assertArrayEquals("$size bytes", plain, EncryptedStore.unseal(sealed, aad) { key })
            assertArrayEquals("$size bytes in the version before", plain, openInOneCall(sealed))
            assertArrayEquals("$size bytes from the version before", plain, EncryptedStore.unseal(inOneCall(plain), aad) { key })
        }
    }

    @Test fun damageInAnyPieceReadsAsCorrupt() {
        val piece = 64 * 1024; val sealed = EncryptedStore.seal(Random(1).nextBytes(3 * piece + 5), aad, key)
        val changed = listOf(17, 17 + piece - 1, 17 + piece, 17 + 3 * piece, sealed.size - 17, sealed.size - 1).associate { at ->
            "byte $at" to sealed.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
        } + listOf(sealed.size - 1, 17 + 2 * piece, 17 + piece + 16, 17 + piece, 33).associate { "cut to $it bytes" to sealed.copyOf(it) } +
            ("one piece twice" to sealed.copyOfRange(0, 17 + piece) + sealed.copyOfRange(17, sealed.size)) +
            ("two pieces swapped" to sealed.copyOfRange(0, 17) + sealed.copyOfRange(17 + piece, 17 + 2 * piece) + sealed.copyOfRange(17, 17 + piece) + sealed.copyOfRange(17 + 2 * piece, sealed.size))
        changed.forEach { (name, bytes) ->
            val error = runCatching { EncryptedStore.unseal(bytes, aad) { key } }.exceptionOrNull()
            assertEquals(name, "storage_corrupt", EncryptedStore.openFailure(error as Exception))
        }
    }

    @Test fun everySaveUsesAFreshNonce() {
        val first = EncryptedStore.seal(plain, aad, key); val second = EncryptedStore.seal(plain, aad, key)
        assertFalse("GCM must never reuse an IV under one key", first.copyOfRange(5, 17).contentEquals(second.copyOfRange(5, 17)))
    }

    @Test fun tamperingOrAnotherStoresFileDoesNotOpen() {
        val sealed = EncryptedStore.seal(plain, aad, key)
        for (index in listOf(5, 17, sealed.size - 1)) {
            val damaged = sealed.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertTrue("byte $index", runCatching { EncryptedStore.unseal(damaged, aad) { key } }.isFailure)
        }
        assertTrue("A file moved from another store", runCatching { EncryptedStore.unseal(sealed, "com.elarni.other.v1".toByteArray()) { key } }.isFailure)
        val otherKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        assertTrue(runCatching { EncryptedStore.unseal(sealed, aad) { otherKey } }.isFailure)
    }

    // A saved catalog whose key is gone offers a reset, so a key that only could not be reached must not read as gone.
    @Test fun onlyAKeyMissingTwiceIsGoneForGood() {
        var asked = 0
        assertNull(EncryptedStore.existingKey { asked++; null })
        assertEquals("Asked again with a fresh Keystore connection", 2, asked)
        asked = 0
        assertSame("Android 11 reports a key it could not reach as missing", key, EncryptedStore.existingKey { if (asked++ == 0) null else key })
        asked = 0
        assertSame(key, EncryptedStore.existingKey { asked++; key })
        assertEquals(1, asked)
        for (failure in listOf(java.security.KeyStoreException("keystore died"), java.security.UnrecoverableKeyException("system error"), IllegalStateException("no service"))) {
            val error = runCatching { EncryptedStore.existingKey { throw failure } }.exceptionOrNull()
            assertEquals("A failing Keystore is not a lost key: ${failure.message}", "storage_unavailable", (error as? AppFailure)?.code)
        }
    }

    // A corrupt or locked catalog offers the reset, which deletes the subscriptions; a Keystore that fails for a moment must not.
    @Test fun onlyADamagedFileOrALostKeyOffersTheReset() {
        val sealed = EncryptedStore.seal(plain, aad, key)
        val tampered = sealed.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        val tagFailure = runCatching { EncryptedStore.unseal(tampered, aad) { key } }.exceptionOrNull() as Exception
        assertEquals("A changed file", "storage_corrupt", EncryptedStore.openFailure(tagFailure))
        assertEquals("Opened to something that is no catalog", "storage_corrupt", EncryptedStore.openFailure(org.json.JSONException("not JSON")))
        assertEquals("storage_locked", EncryptedStore.openFailure(android.security.keystore.KeyPermanentlyInvalidatedException()))
        for (code in listOf("storage_corrupt", "storage_locked", "storage_unavailable", "input_too_large"))
            assertEquals("An app failure keeps its code", code, EncryptedStore.openFailure(AppFailure(code)))
        for (failure in listOf(java.security.KeyStoreException("keystore2 busy"), java.security.ProviderException("Keystore operation failed"),
            java.security.InvalidKeyException("Keystore operation failed"), javax.crypto.IllegalBlockSizeException(),
            android.security.keystore.UserNotAuthenticatedException(), IllegalStateException("no service"), java.io.IOException("read failed")))
            assertEquals("A failing Keystore or read is not a damaged file: $failure", "storage_unavailable", EncryptedStore.openFailure(failure))
    }

    @Test fun savePreservesStorageLockedAndExplicitAppFailures() {
        assertEquals("storage_locked", EncryptedStore.saveFailure(AppFailure("storage_locked")))
        assertEquals("input_too_large", EncryptedStore.saveFailure(AppFailure("input_too_large")))
        assertEquals("storage_locked", EncryptedStore.saveFailure(android.security.keystore.KeyPermanentlyInvalidatedException()))
        for (failure in listOf(java.security.KeyStoreException("keystore2 busy"), java.io.IOException("disk full"), IllegalStateException("no service")))
            assertEquals("storage_unavailable", EncryptedStore.saveFailure(failure))
    }

    @Test fun aDamagedHeaderReadsAsCorruptWithoutAskingForTheKey() {
        val sealed = EncryptedStore.seal(plain, aad, key)
        for (bytes in listOf(sealed.copyOf(32), byteArrayOf(), "RVAD2".toByteArray() + sealed.copyOfRange(5, sealed.size))) {
            val error = runCatching { EncryptedStore.unseal(bytes, aad) { throw AppFailure("storage_locked") } }.exceptionOrNull()
            assertEquals("storage_corrupt", (error as? AppFailure)?.code)
        }
    }
}
