package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.util.AtomicFile
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

internal data class PasswordVaultBiometricBindingRecord(
    val localVaultId: String,
    val authenticatedVaultId: String,
    val viewId: String,
    val credentialGeneration: Long,
    val keyAlias: String,
    val iv: ByteArray,
    val ciphertext: ByteArray,
)

internal class PasswordVaultBiometricBindingStore(context: Context) {
    private val root = File(context.noBackupFilesDir, DIRECTORY_NAME)

    fun read(localVaultId: String): PasswordVaultBiometricBindingRecord? {
        val target = target(localVaultId) ?: return null
        // AtomicFile may recover a valid .bak when the primary was interrupted
        // between startWrite and finishWrite. Do not reject that path before
        // AtomicFile gets a chance to restore it.
        val backup = File(target.path + ".bak")
        if ((!target.exists() && !backup.exists()) ||
            (target.exists() && target.length() > MAXIMUM_FILE_BYTES) ||
            (backup.exists() && backup.length() > MAXIMUM_FILE_BYTES)
        ) return null
        val encoded = runCatching { AtomicFile(target).readFully() }.getOrNull() ?: return null
        return try {
            decode(encoded, localVaultId)
        } finally {
            encoded.fill(0)
        }
    }

    fun write(record: PasswordVaultBiometricBindingRecord): Boolean {
        val target = target(record.localVaultId) ?: return false
        if (!root.exists() && !root.mkdirs()) return false
        val encoded = encode(record) ?: return false
        val atomic = AtomicFile(target)
        var stream: java.io.FileOutputStream? = null
        return try {
            stream = atomic.startWrite()
            stream.write(encoded)
            stream.fd.sync()
            atomic.finishWrite(stream)
            stream = null
            val saved = read(record.localVaultId)
            saved != null && saved.keyAlias == record.keyAlias &&
                saved.authenticatedVaultId == record.authenticatedVaultId &&
                saved.viewId == record.viewId && saved.credentialGeneration == record.credentialGeneration &&
                saved.iv.contentEquals(record.iv) && saved.ciphertext.contentEquals(record.ciphertext)
        } catch (_: Exception) {
            if (stream != null) atomic.failWrite(stream)
            false
        } finally {
            encoded.fill(0)
        }
    }

    fun delete(localVaultId: String): Boolean {
        val target = target(localVaultId) ?: return false
        return runCatching {
            AtomicFile(target).delete()
            !exists(localVaultId)
        }.getOrDefault(false)
    }

    fun exists(localVaultId: String): Boolean = target(localVaultId)?.let {
        it.exists() || File(it.path + ".bak").exists()
    } == true

    private fun target(localVaultId: String): File? {
        if (!PasswordVaultBiometricBindingCrypto.validIdentifier(localVaultId)) return null
        val source = localVaultId.toByteArray(Charsets.UTF_8)
        val digest = try {
            MessageDigest.getInstance("SHA-256").digest(source)
        } finally {
            source.fill(0)
        }
        val name = digest.joinToString("") { "%02x".format(it) } + ".json"
        digest.fill(0)
        return File(root, name)
    }

    private fun encode(record: PasswordVaultBiometricBindingRecord): ByteArray? = runCatching {
        JSONObject().apply {
            put("version", FORMAT_VERSION)
            put("localVaultId", record.localVaultId)
            put("authenticatedVaultId", record.authenticatedVaultId)
            put("viewId", record.viewId)
            put("credentialGeneration", record.credentialGeneration)
            put("keyAlias", record.keyAlias)
            put("iv", Base64.encodeToString(record.iv, Base64.NO_WRAP))
            put("ciphertext", Base64.encodeToString(record.ciphertext, Base64.NO_WRAP))
        }.toString().toByteArray(Charsets.UTF_8)
    }.getOrNull()

    private fun decode(
        encoded: ByteArray,
        expectedLocalVaultId: String,
    ): PasswordVaultBiometricBindingRecord? = runCatching {
        val objectValue = JSONObject(String(encoded, Charsets.UTF_8))
        if (objectValue.keys().asSequence().toSet() != EXPECTED_KEYS) return null
        if (objectValue.getInt("version") != FORMAT_VERSION) return null
        val localVaultId = objectValue.getString("localVaultId")
        val authenticatedVaultId = objectValue.getString("authenticatedVaultId")
        val viewId = objectValue.getString("viewId")
        val generation = objectValue.getLong("credentialGeneration")
        val alias = objectValue.getString("keyAlias")
        if (
            localVaultId != expectedLocalVaultId ||
            generation <= 0 ||
            !PasswordVaultBiometricBindingCrypto.validIdentifier(authenticatedVaultId) ||
            !PasswordVaultBiometricBindingCrypto.validIdentifier(viewId)
        ) return null
        val prefix = MessageDigest.getInstance("SHA-256")
            .digest(localVaultId.toByteArray(Charsets.UTF_8)).take(12).joinToString("") { "%02x".format(it) }
        if (!alias.startsWith("cvt.pv.biometric.$prefix.") ||
            !PasswordVaultBiometricBindingCrypto.validIdentifier(alias)) return null
        val iv = Base64.decode(objectValue.getString("iv"), Base64.NO_WRAP)
        val ciphertext = Base64.decode(objectValue.getString("ciphertext"), Base64.NO_WRAP)
        if (iv.size != GCM_IV_BYTES || ciphertext.size !in GCM_TAG_BYTES..MAXIMUM_CIPHERTEXT_BYTES) {
            iv.fill(0)
            ciphertext.fill(0)
            return null
        }
        PasswordVaultBiometricBindingRecord(
            localVaultId = localVaultId,
            authenticatedVaultId = authenticatedVaultId,
            viewId = viewId,
            credentialGeneration = generation,
            keyAlias = alias,
            iv = iv,
            ciphertext = ciphertext,
        )
    }.getOrNull()

    companion object {
        private const val DIRECTORY_NAME = "password_vault_biometric"
        private const val FORMAT_VERSION = 1
        private const val MAXIMUM_FILE_BYTES = 96 * 1024
        private const val MAXIMUM_CIPHERTEXT_BYTES = 64 * 1024 + 16
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BYTES = 16
        private val EXPECTED_KEYS = setOf(
            "version",
            "localVaultId",
            "authenticatedVaultId",
            "viewId",
            "credentialGeneration",
            "keyAlias",
            "iv",
            "ciphertext",
        )
    }
}
