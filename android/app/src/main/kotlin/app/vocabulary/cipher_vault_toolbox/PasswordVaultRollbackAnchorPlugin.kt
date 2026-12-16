package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.UserManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import androidx.annotation.Keep
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private class RollbackAnchorCorruptException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Bounded device-local high-water storage for Password Vault rollback signals.
 *
 * The payload is encrypted and authenticated by an Android Keystore AES-GCM
 * key. Only the ciphertext is written under [Context.getNoBackupFilesDir].
 * Hardware-backed key storage is used when the device provides it, but is not
 * assumed or claimed by this implementation.
 */
@Keep
internal class PasswordVaultRollbackAnchorPlugin(
    context: Context
) {
    private val applicationContext = context.applicationContext
    @Volatile private var nativeFailureCode = 0

    fun clearNativeFailure() { nativeFailureCode = 0 }
    fun lastNativeFailure(): Int = nativeFailureCode
    private fun nativeFailure(phase: Int, error: Exception) {
        if (nativeFailureCode != 0) return
        val kind = when (error) {
            is RollbackAnchorCorruptException -> 1
            is android.security.keystore.UserNotAuthenticatedException -> 2
            is java.security.GeneralSecurityException -> 3
            is android.system.ErrnoException -> 4
            is java.io.IOException -> 5
            else -> 6
        }
        nativeFailureCode = phase * 10 + kind
    }

    fun readinessReason(): String? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val userManager = applicationContext.getSystemService(UserManager::class.java)
            if (userManager?.isUserUnlocked != true) {
                return "device_locked"
            }
        }
        return null
    }

    fun register(binaryMessenger: BinaryMessenger) {
        MethodChannel(binaryMessenger, CHANNEL_NAME).setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "read" -> result.success(read(call))
                    "compareAndWrite" -> result.success(compareAndWrite(call))
                    else -> result.notImplemented()
                }
            } catch (_: Exception) {
                result.error("secure_storage_unavailable", null, null)
            }
        }
    }

    @Keep
    fun readForNative(storageKey: ByteArray, output: ByteArray): Int {
        output.fill(0)
        try {
            if (
                storageKey.size != NATIVE_STORAGE_KEY_BYTES ||
                output.size != RECORD_BYTES
            ) {
                return NATIVE_READ_UNAVAILABLE
            }
            val encodedStorageKey = encodeNativeStorageKey(storageKey)
            return synchronized(OPERATION_LOCK) {
                val payload = try {
                    readPayload(encodedStorageKey)
                } catch (error: RollbackAnchorCorruptException) {
                    nativeFailure(1, error)
                    return@synchronized NATIVE_READ_CORRUPT
                } catch (error: Exception) {
                    nativeFailure(1, error)
                    return@synchronized NATIVE_READ_UNAVAILABLE
                }
                if (payload == null) {
                    return@synchronized NATIVE_READ_MISSING
                }
                try {
                    payload.copyInto(output)
                    NATIVE_READ_FOUND
                } finally {
                    payload.fill(0)
                }
            }
        } finally {
            storageKey.fill(0)
        }
    }

    @Keep
    fun compareAndWriteForNative(
        storageKey: ByteArray,
        expectedPresent: Boolean,
        expected: ByteArray?,
        replacement: ByteArray,
    ): Int {
        try {
            if (
                storageKey.size != NATIVE_STORAGE_KEY_BYTES ||
                expectedPresent != (expected != null) ||
                expected?.size?.let { it != RECORD_BYTES } == true ||
                replacement.size != RECORD_BYTES
            ) {
                return NATIVE_WRITE_UNAVAILABLE
            }
            val encodedStorageKey = encodeNativeStorageKey(storageKey)
            return synchronized(OPERATION_LOCK) {
                val current = try {
                    readPayload(encodedStorageKey)
                } catch (error: Exception) {
                    nativeFailure(2, error)
                    return@synchronized NATIVE_WRITE_UNAVAILABLE
                }
                try {
                    val matches = if (expectedPresent) {
                        current != null &&
                            expected != null &&
                            MessageDigest.isEqual(current, expected)
                    } else {
                        current == null
                    }
                    if (!matches) {
                        return@synchronized NATIVE_WRITE_CONFLICT
                    }
                    try {
                        if (!expectedPresent) {
                            reserveCreationCapacity()
                        }
                        writePayload(encodedStorageKey, replacement)
                        NATIVE_WRITE_WRITTEN
                    } catch (error: Exception) {
                        nativeFailure(3, error)
                        NATIVE_WRITE_INDETERMINATE
                    }
                } finally {
                    current?.fill(0)
                }
            }
        } finally {
            storageKey.fill(0)
            expected?.fill(0)
            replacement.fill(0)
        }
    }

    private fun read(call: MethodCall): ByteArray? = synchronized(OPERATION_LOCK) {
        val storageKey = requireStorageKey(call.argument<String>("storageKey"))
        readPayload(storageKey)
    }

    private fun compareAndWrite(call: MethodCall): String = synchronized(OPERATION_LOCK) {
        val storageKey = requireStorageKey(call.argument<String>("storageKey"))
        val expectedPresent = call.argument<Boolean>("expectedPresent")
            ?: throw IllegalArgumentException("Missing expected-present flag.")
        val expected = call.argument<ByteArray>("expectedBytes")
        val value = requirePayload(call.argument<ByteArray>("valueBytes"))
        if (expectedPresent != (expected != null)) {
            throw IllegalArgumentException("Invalid compare-and-write expectation.")
        }
        if (expected != null) {
            requirePayload(expected)
        }

        val current = readPayload(storageKey)
        val matches = if (expectedPresent) {
            current != null && expected != null && MessageDigest.isEqual(current, expected)
        } else {
            current == null
        }
        if (!matches) {
            current?.fill(0)
            return@synchronized "conflict"
        }
        current?.fill(0)
        if (!expectedPresent) {
            reserveCreationCapacity()
        }
        writePayload(storageKey, value)
        "written"
    }

    private fun readPayload(storageKey: String): ByteArray? {
        val file = anchorFile(storageKey)
        if (!file.exists()) {
            return null
        }
        if (!file.isFile || file.canonicalFile != file.absoluteFile) {
            throw RollbackAnchorCorruptException("Invalid rollback-anchor storage leaf.")
        }
        val blob = readBounded(file)
        try {
            val payload = decrypt(storageKey, blob)
            try {
                if (payload.size != RECORD_BYTES) {
                    throw RollbackAnchorCorruptException(
                        "Invalid rollback-anchor payload length.",
                    )
                }
                return payload
            } catch (error: Exception) {
                payload.fill(0)
                throw error
            }
        } finally {
            blob.fill(0)
        }
    }

    private fun writePayload(storageKey: String, payload: ByteArray) {
        writeEncryptedFile(
            target = anchorFile(storageKey),
            associatedDataKey = storageKey,
            payload = payload
        )
    }

    private fun writeEncryptedFile(
        target: File,
        associatedDataKey: String,
        payload: ByteArray
    ) {
        val directory = anchorDirectory()
        val encrypted = encrypt(associatedDataKey, payload)
        val temporary = File(directory, "${target.name}.partial")
        try {
            if (!temporary.exists() && !temporary.createNewFile()) {
                throw IllegalStateException("Unable to create rollback-anchor temporary leaf.")
            }
            if (!temporary.isFile || temporary.canonicalFile != temporary.absoluteFile) {
                throw IllegalStateException("Invalid rollback-anchor temporary leaf.")
            }
            FileOutputStream(temporary, false).use { output ->
                output.write(encrypted)
                output.flush()
                output.fd.sync()
            }
            Os.rename(temporary.absolutePath, target.absolutePath)
            syncDirectory(directory)
        } finally {
            encrypted.fill(0)
            if (temporary.exists()) {
                temporary.delete()
            }
        }
    }

    private fun encrypt(storageKey: String, payload: ByteArray): ByteArray {
        if (payload.isEmpty() || payload.size > MAX_PAYLOAD_BYTES) {
            throw IllegalArgumentException("Rollback-anchor payload exceeded its budget.")
        }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        if (iv.size != GCM_IV_BYTES) {
            throw IllegalStateException("Unexpected Keystore GCM IV size.")
        }
        updateAssociatedData(cipher, storageKey)
        val ciphertext = cipher.doFinal(payload)
        try {
            return ByteArrayOutputStream().use { buffer ->
                DataOutputStream(buffer).use { output ->
                    output.write(BLOB_MAGIC)
                    output.writeInt(iv.size)
                    output.write(iv)
                    output.writeInt(ciphertext.size)
                    output.write(ciphertext)
                }
                buffer.toByteArray()
            }
        } finally {
            iv.fill(0)
            ciphertext.fill(0)
        }
    }

    private fun decrypt(storageKey: String, blob: ByteArray): ByteArray = try {
        decryptChecked(storageKey, blob)
    } catch (error: RollbackAnchorCorruptException) {
        throw error
    } catch (error: EOFException) {
        throw RollbackAnchorCorruptException("Truncated rollback-anchor blob.", error)
    } catch (error: AEADBadTagException) {
        throw RollbackAnchorCorruptException(
            "Rollback-anchor authentication failed.",
            error,
        )
    }

    private fun decryptChecked(storageKey: String, blob: ByteArray): ByteArray {
        val input = DataInputStream(ByteArrayInputStream(blob))
        val magic = ByteArray(BLOB_MAGIC.size)
        try {
            input.readFully(magic)
            if (!MessageDigest.isEqual(magic, BLOB_MAGIC)) {
                throw RollbackAnchorCorruptException("Invalid rollback-anchor blob magic.")
            }
            val ivLength = input.readInt()
            if (ivLength != GCM_IV_BYTES) {
                throw RollbackAnchorCorruptException("Invalid rollback-anchor IV length.")
            }
            val iv = ByteArray(ivLength)
            try {
                input.readFully(iv)
                return decryptCiphertext(storageKey, input, iv)
            } finally {
                iv.fill(0)
            }
        } finally {
            magic.fill(0)
        }
    }

    private fun decryptCiphertext(
        storageKey: String,
        input: DataInputStream,
        iv: ByteArray,
    ): ByteArray {
        val ciphertextLength = input.readInt()
        if (
            ciphertextLength < GCM_TAG_BYTES ||
            ciphertextLength > MAX_PAYLOAD_BYTES + GCM_TAG_BYTES ||
            input.available() != ciphertextLength
        ) {
            throw RollbackAnchorCorruptException(
                "Invalid rollback-anchor ciphertext length.",
            )
        }
        val ciphertext = ByteArray(ciphertextLength)
        try {
            input.readFully(ciphertext)
            if (input.available() != 0) {
                throw RollbackAnchorCorruptException("Trailing rollback-anchor blob data.")
            }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                getOrCreateKey(),
                GCMParameterSpec(GCM_TAG_BITS, iv)
            )
            updateAssociatedData(cipher, storageKey)
            val plaintext = cipher.doFinal(ciphertext)
            if (plaintext.isEmpty() || plaintext.size > MAX_PAYLOAD_BYTES) {
                plaintext.fill(0)
                throw RollbackAnchorCorruptException(
                    "Rollback-anchor plaintext exceeded its budget.",
                )
            }
            return plaintext
        } finally {
            ciphertext.fill(0)
        }
    }

    private fun updateAssociatedData(cipher: Cipher, storageKey: String) {
        val value = associatedData(storageKey)
        try {
            cipher.updateAAD(value)
        } finally {
            value.fill(0)
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null)
        if (existing != null) {
            return existing as? SecretKey
                ?: throw IllegalStateException("Rollback-anchor key has an invalid type.")
        }
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE_PROVIDER
        )
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(true)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun anchorDirectory(): File {
        return SecureCommunicationStorageDirectory.privateChild(
            applicationContext, "password_vault_rollback_anchors_v1",
        )
    }

    private fun anchorFile(storageKey: String): File {
        return File(anchorDirectory(), "$storageKey.anchor")
    }

    private fun reserveCreationCapacity() {
        val countFile = File(anchorDirectory(), COUNT_FILE_NAME)
        val state = readCount(countFile)
        if (state.count >= MAX_STORAGE_ENTRIES) {
            throw IllegalStateException("Rollback-anchor storage capacity is exhausted.")
        }
        val next = encodeCount(state.count + 1)
        try {
            // Reserve before creating the anchor. A crash can conservatively
            // consume capacity, but can never make the count underestimate
            // the number of tombstones created by this process.
            writeEncryptedFile(
                target = countFile,
                associatedDataKey = COUNT_AAD_KEY,
                payload = next
            )
        } finally {
            next.fill(0)
        }
    }

    private fun readCount(file: File): CountState {
        if (!file.exists()) {
            return CountState(0)
        }
        if (!file.isFile || file.canonicalFile != file.absoluteFile) {
            throw RollbackAnchorCorruptException("Invalid rollback-anchor count leaf.")
        }
        val blob = readBounded(file)
        try {
            val plaintext = decrypt(COUNT_AAD_KEY, blob)
            try {
                if (plaintext.size != COUNT_RECORD_BYTES) {
                    throw RollbackAnchorCorruptException(
                        "Invalid rollback-anchor count length.",
                    )
                }
                val buffer = ByteBuffer.wrap(plaintext).order(ByteOrder.BIG_ENDIAN)
                val magic = ByteArray(COUNT_MAGIC.size)
                buffer.get(magic)
                if (!MessageDigest.isEqual(magic, COUNT_MAGIC)) {
                    throw RollbackAnchorCorruptException(
                        "Invalid rollback-anchor count magic.",
                    )
                }
                val count = buffer.int
                if (count < 0 || count > MAX_STORAGE_ENTRIES) {
                    throw RollbackAnchorCorruptException(
                        "Invalid rollback-anchor count value.",
                    )
                }
                return CountState(count)
            } finally {
                plaintext.fill(0)
            }
        } finally {
            blob.fill(0)
        }
    }

    private fun encodeCount(count: Int): ByteArray {
        if (count < 0 || count > MAX_STORAGE_ENTRIES) {
            throw IllegalArgumentException("Invalid rollback-anchor count value.")
        }
        return ByteBuffer.allocate(COUNT_RECORD_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .put(COUNT_MAGIC)
            .putInt(count)
            .array()
    }

    private fun syncDirectory(directory: File) {
        val descriptor = Os.open(
            directory.absolutePath,
            OsConstants.O_RDONLY or OsConstants.O_CLOEXEC,
            0
        )
        try {
            Os.fsync(descriptor)
        } finally {
            Os.close(descriptor)
        }
    }

    private fun readBounded(file: File): ByteArray {
        if (file.length() < MIN_BLOB_BYTES || file.length() > MAX_BLOB_BYTES) {
            throw RollbackAnchorCorruptException(
                "Rollback-anchor blob is outside its budget.",
            )
        }
        return FileInputStream(file).use { input ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(256)
            var total = 0
            while (true) {
                val count = input.read(buffer)
                if (count < 0) {
                    break
                }
                total += count
                if (total > MAX_BLOB_BYTES) {
                    throw IllegalStateException("Rollback-anchor blob exceeded its budget.")
                }
                output.write(buffer, 0, count)
            }
            buffer.fill(0)
            output.toByteArray()
        }
    }

    private fun encodeNativeStorageKey(value: ByteArray): String {
        val encoded = CharArray(value.size * 2)
        for (index in value.indices) {
            val byte = value[index].toInt() and 0xff
            encoded[index * 2] = HEX_DIGITS[byte ushr 4]
            encoded[index * 2 + 1] = HEX_DIGITS[byte and 0x0f]
        }
        return try {
            encoded.concatToString()
        } finally {
            encoded.fill('\u0000')
        }
    }

    private fun requireStorageKey(value: String?): String {
        if (value == null || !STORAGE_KEY_REGEX.matches(value)) {
            throw IllegalArgumentException("Invalid rollback-anchor storage key.")
        }
        return value
    }

    private fun requirePayload(value: ByteArray?): ByteArray {
        if (value == null || value.size != RECORD_BYTES || value.size > MAX_PAYLOAD_BYTES) {
            throw IllegalArgumentException("Invalid rollback-anchor payload.")
        }
        return value
    }

    private fun associatedData(storageKey: String): ByteArray {
        return "$AAD_DOMAIN:$storageKey".toByteArray(Charsets.US_ASCII)
    }

    private data class CountState(val count: Int)

    private companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/password_vault_rollback_anchor"
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val KEY_ALIAS =
            "app.vocabulary.cipher_vault_toolbox.password_vault_rollback_anchor.v1"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val AAD_DOMAIN = "CVT/Vault/rollback-anchor/android/v1"
        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BYTES = 16
        const val GCM_TAG_BITS = 128
        const val RECORD_BYTES = 136
        const val NATIVE_STORAGE_KEY_BYTES = 32
        const val NATIVE_READ_FOUND = 0
        const val NATIVE_READ_MISSING = 1
        const val NATIVE_READ_CORRUPT = 2
        const val NATIVE_READ_UNAVAILABLE = 3
        const val NATIVE_WRITE_WRITTEN = 0
        const val NATIVE_WRITE_CONFLICT = 1
        const val NATIVE_WRITE_INDETERMINATE = 2
        const val NATIVE_WRITE_UNAVAILABLE = 3
        const val MAX_PAYLOAD_BYTES = 192
        const val MAX_STORAGE_ENTRIES = 4096
        const val COUNT_RECORD_BYTES = 12
        const val COUNT_FILE_NAME = "anchor_count_v1.meta"
        const val COUNT_AAD_KEY = "__anchor_count_v1__"
        const val MIN_BLOB_BYTES = 8 + 4 + GCM_IV_BYTES + 4 + GCM_TAG_BYTES
        const val MAX_BLOB_BYTES = 512
        val STORAGE_KEY_REGEX = Regex("^[0-9a-f]{64}$")
        val BLOB_MAGIC = "CVTAK001".toByteArray(Charsets.US_ASCII)
        val COUNT_MAGIC = "CVTAC001".toByteArray(Charsets.US_ASCII)
        val HEX_DIGITS = "0123456789abcdef".toCharArray()
        val OPERATION_LOCK = Any()
    }
}
