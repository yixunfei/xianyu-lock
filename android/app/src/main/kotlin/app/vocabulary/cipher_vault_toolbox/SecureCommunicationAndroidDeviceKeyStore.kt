package app.vocabulary.cipher_vault_toolbox

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.annotation.Keep
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

@Keep
class SecureCommunicationAndroidDeviceKeyStore {
    private val keyStore: KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply {
        load(null)
    }
    // A rejected newly-created key is removed so it can be retried after a
    // StrongBox/TEE change, but the bounded classification is retained for
    // the current process. Otherwise the very first software/emulator probe is
    // reported as UNKNOWN on the next readiness read.
    @Volatile
    private var lastObservedSecurityLevel = PasswordVaultKeySecurityLevel.UNKNOWN

    @Keep
    @Synchronized
    fun loadOrCreate(keyId: ByteArray, purpose: Int, output: ByteArray): Int {
        output.fill(0)
        if (
            Build.VERSION.SDK_INT < Build.VERSION_CODES.M ||
            keyId.size != KEY_BYTES ||
            keyId.all { it == 0.toByte() } ||
            output.size != KEY_BYTES ||
            purpose !in SUPPORTED_PURPOSES
        ) {
            return RESULT_UNAVAILABLE
        }
        val existing = runCatching { keyStore.containsAlias(KEY_ALIAS) }.getOrNull()
            ?: return RESULT_INDETERMINATE
        val key = if (existing) {
            loadExistingKey() ?: return RESULT_CORRUPT
        } else {
            createHardwareKey() ?: return RESULT_UNAVAILABLE
        }
        val level = securityLevel(key)
        lastObservedSecurityLevel = level
        if (!level.isStrongDeviceBinding) {
            return RESULT_UNAVAILABLE
        }
        val purposeBytes = ByteBuffer.allocate(Int.SIZE_BYTES).putInt(purpose).array()
        var derived: ByteArray? = null
        return try {
            derived = Mac.getInstance(HMAC_ALGORITHM).run {
                init(key)
                update(DERIVATION_DOMAIN)
                update(purposeBytes)
                doFinal(keyId)
            }
            if (derived.size != KEY_BYTES || derived.all { it == 0.toByte() }) {
                RESULT_CORRUPT
            } else {
                derived.copyInto(output)
                RESULT_HARDWARE_BOUND
            }
        } catch (_: GeneralSecurityException) {
            output.fill(0)
            RESULT_CORRUPT
        } catch (_: ProviderException) {
            output.fill(0)
            RESULT_INDETERMINATE
        } finally {
            purposeBytes.fill(0)
            derived?.fill(0)
        }
    }

    /** Returns only the bounded security-level classification used by readiness. */
    @Synchronized
    internal fun currentSecurityLevelForReadiness(): PasswordVaultKeySecurityLevel {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return PasswordVaultKeySecurityLevel.UNKNOWN
        }
        val key = loadExistingKey()
        if (key != null) {
            val level = securityLevel(key)
            lastObservedSecurityLevel = level
            return level
        }
        return lastObservedSecurityLevel
    }

    private fun loadExistingKey(): SecretKey? =
        try {
            keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        } catch (_: GeneralSecurityException) {
            null
        }

    private fun createHardwareKey(): SecretKey? {
        for (preferStrongBox in listOf(true, false)) {
            if (!deleteNewKey()) {
                return null
            }
            val key = generateKey(preferStrongBox) ?: continue
            val level = securityLevel(key)
            lastObservedSecurityLevel = level
            if (level.isStrongDeviceBinding) {
                return key
            }
        }
        deleteNewKey()
        return null
    }

    private fun generateKey(preferStrongBox: Boolean): SecretKey? =
        try {
            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
                KEYSTORE_PROVIDER,
            )
            val builder = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            ).setDigests(KeyProperties.DIGEST_SHA256)
                .setKeySize(KEY_BITS)
                .setUserAuthenticationRequired(false)
            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            generator.init(builder.build())
            generator.generateKey()
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: ProviderException) {
            null
        }

    private fun securityLevel(key: SecretKey): PasswordVaultKeySecurityLevel {
        val keyInfo = try {
            val factory = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE_PROVIDER)
            factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        } catch (_: GeneralSecurityException) {
            return PasswordVaultKeySecurityLevel.UNKNOWN
        } catch (_: ProviderException) {
            return PasswordVaultKeySecurityLevel.UNKNOWN
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            @Suppress("DEPRECATION")
            return PasswordVaultKeySecurityClassifier.fromModernSecurityLevel(
                keyInfo.securityLevel,
            )
        }
        @Suppress("DEPRECATION")
        return PasswordVaultKeySecurityClassifier.fromLegacyHardwareBacked(
            keyInfo.isInsideSecureHardware,
        )
    }

    private fun deleteNewKey(): Boolean =
        runCatching {
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
        }.isSuccess

    private companion object {
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val HMAC_ALGORITHM = "HmacSHA256"
        const val KEY_ALIAS = "cvt.secure_communication.device_key_hmac.v1"
        const val KEY_BYTES = 32
        const val KEY_BITS = KEY_BYTES * 8
        const val RESULT_HARDWARE_BOUND = 2
        const val RESULT_UNAVAILABLE = -1
        const val RESULT_CORRUPT = -2
        const val RESULT_INDETERMINATE = -3
        val SUPPORTED_PURPOSES = setOf(1, 2, 255)
        val DERIVATION_DOMAIN =
            "CVT/device-key-derive/android-keystore-hmac-sha256/v1\u0000"
                .toByteArray(Charsets.UTF_8)
    }
}
