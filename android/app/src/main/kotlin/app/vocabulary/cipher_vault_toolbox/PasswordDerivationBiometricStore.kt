package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Base64
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

internal data class DerivationBiometricRecord(
    val salt: String, val alias: String, val nonce: ByteArray, val ciphertext: ByteArray,
)

internal class PasswordDerivationBiometricStore(context: Context) {
    private val root = File(context.noBackupFilesDir, "password_derivation_biometric_v1")
    private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun prepareEncryption(salt: String? = null): Pair<String, Cipher>? {
        if (salt != null && !validSalt(salt)) return null
        val alias = DerivationAlias.create(salt)
        if (runCatching { keys.containsAlias(alias) }.getOrDefault(true)) return null
        return try {
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= 30) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
            generator.init(builder.build())
            val key = generator.generateKey()
            if (!hardwareBacked(key)) { deleteKey(alias); return null }
            alias to Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        } catch (_: Exception) { deleteKey(alias); null }
    }

    fun prepareDecryption(record: DerivationBiometricRecord): Cipher? = try {
        val key = keys.getKey(record.alias, null) as? SecretKey
        if (key == null || !hardwareBacked(key)) null else
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, record.nonce))
            }
    } catch (_: Exception) { null }

    fun available(): Boolean {
        if (Build.VERSION.SDK_INT < 24) return false
        val prepared = prepareEncryption() ?: return false
        deleteKey(prepared.first)
        return true
    }

    fun aad(salt: String): ByteArray = ("cipher-vault/password-derivation/android/v1\u0000" + salt).toByteArray(Charsets.UTF_8)

    fun read(salt: String): DerivationBiometricRecord? {
        val file = file(salt) ?: return null
        val backup = File(file.path + ".bak")
        if ((file.exists() && file.length() > 2048) || (backup.exists() && backup.length() > 2048)) return null
        return runCatching {
            val json = JSONObject(String(AtomicFile(file).readFully(), Charsets.UTF_8))
            if (json.getInt("version") != 1 || json.getString("salt") != salt) return null
            val alias = json.getString("alias")
            val nonce = Base64.decode(json.getString("nonce"), Base64.NO_WRAP)
            val ciphertext = Base64.decode(json.getString("ciphertext"), Base64.NO_WRAP)
            if (!DerivationAlias.readable(alias, salt) || nonce.size != 12 || ciphertext.size != 59) return null
            DerivationBiometricRecord(salt, alias, nonce, ciphertext)
        }.getOrNull()
    }

    fun write(record: DerivationBiometricRecord): Boolean {
        val file = file(record.salt) ?: return false
        if (!root.exists() && !root.mkdirs()) return false
        val bytes = JSONObject().apply {
            put("version", 1); put("salt", record.salt); put("alias", record.alias)
            put("nonce", Base64.encodeToString(record.nonce, Base64.NO_WRAP))
            put("ciphertext", Base64.encodeToString(record.ciphertext, Base64.NO_WRAP))
        }.toString().toByteArray(Charsets.UTF_8)
        val atomic = AtomicFile(file)
        var stream: java.io.FileOutputStream? = null
        return try {
            stream = atomic.startWrite(); stream.write(bytes); stream.fd.sync()
            atomic.finishWrite(stream); stream = null
            val saved = read(record.salt)
            saved != null && saved.alias == record.alias && saved.nonce.contentEquals(record.nonce) &&
                saved.ciphertext.contentEquals(record.ciphertext)
        } catch (_: Exception) {
            stream?.let { atomic.failWrite(it) }; false
        } finally { bytes.fill(0) }
    }

    fun deleteKey(alias: String?) {
        if (alias != null && alias.startsWith(DerivationAlias.PREFIX)) runCatching { keys.deleteEntry(alias) }
    }

    private fun file(salt: String): File? = if (validSalt(salt)) File(root, "$salt.json") else null

    private fun hardwareBacked(key: SecretKey): Boolean =
        HardwareBiometricPolicy.verifiedLevel(key).isStrongDeviceBinding

    fun accepted(alias: String): Boolean = runCatching {
        alias.startsWith(DerivationAlias.PREFIX) && hardwareBacked(keys.getKey(alias, null) as SecretKey)
    }.getOrDefault(false)

    fun exists(salt: String): Boolean {
        val target = file(salt) ?: return false
        return target.exists() || File(target.path + ".bak").exists()
    }

    companion object {
        fun validSalt(salt: String): Boolean = salt.matches(Regex("[A-Za-z0-9_-]{43}"))
    }
}

internal object DerivationAlias {
    const val PREFIX = "cvt.derivation.biometric.v1."
    private val uuid = Regex("[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}")

    private fun prefix(salt: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(salt.toByteArray(Charsets.US_ASCII))
        return PREFIX + digest.take(12).joinToString("") { "%02x".format(it) } + "."
    }

    fun create(salt: String?): String =
        (if (salt == null) PREFIX + "probe." else prefix(salt)) + UUID.randomUUID()

    fun belongsTo(alias: String, salt: String): Boolean {
        val expected = prefix(salt)
        return alias.startsWith(expected) && uuid.matches(alias.removePrefix(expected))
    }

    fun readable(alias: String, salt: String): Boolean =
        belongsTo(alias, salt) || (alias.startsWith(PREFIX) && uuid.matches(alias.removePrefix(PREFIX)))
}
