package app.vocabulary.cipher_vault_toolbox

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class PasswordVaultBiometricBindingCrypto {
    private val keyStore: KeyStore = KeyStore.getInstance(KEY_STORE).apply { load(null) }

    fun createEncryptionCipher(
        alias: String,
        requireStrongDeviceBinding: Boolean,
    ): Cipher? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N || !validAlias(alias)) {
            return null
        }
        if (runCatching { keyStore.containsAlias(alias) }.getOrDefault(true)) return null
        return createVerifiedEncryptionCipher(
            alias,
            preferStrongBox = true,
            requireStrongDeviceBinding,
        ) ?: createVerifiedEncryptionCipher(
            alias,
            preferStrongBox = false,
            requireStrongDeviceBinding,
        )
    }

    /** Returns the security domain of the generated Android Keystore key. */
    fun securityLevel(alias: String): PasswordVaultKeySecurityLevel {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N || !validAlias(alias)) {
            return PasswordVaultKeySecurityLevel.UNKNOWN
        }
        val key = runCatching { keyStore.getKey(alias, null) as? SecretKey }
            .getOrNull() ?: return PasswordVaultKeySecurityLevel.UNKNOWN
        return securityLevel(key)
    }

    fun isAcceptedBindingKey(
        alias: String,
        requireStrongDeviceBinding: Boolean,
    ): Boolean = PasswordVaultKeySecurityPolicy.accepts(
        securityLevel(alias),
        requireStrongDeviceBinding,
    )

    /**
     * Probes the same key-generation path used for a binding without exposing
     * a persistent alias. This is capability metadata, not an authentication
     * decision; callers must still use a CryptoObject for every operation.
     */
    fun capabilitySecurityLevel(): PasswordVaultKeySecurityLevel {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return PasswordVaultKeySecurityLevel.UNKNOWN
        }
        val alias = "$ALIAS_PREFIX$CAPABILITY_PROBE_SUFFIX"
        delete(alias)
        return try {
            val key = generateKey(alias, preferStrongBox = true)
                ?: generateKey(alias, preferStrongBox = false)
            if (key == null) {
                PasswordVaultKeySecurityLevel.UNKNOWN
            } else {
                securityLevel(alias)
            }
        } finally {
            delete(alias)
        }
    }

    fun createDecryptionCipher(
        record: PasswordVaultBiometricBindingRecord,
        requireStrongDeviceBinding: Boolean,
    ): Cipher? =
        runCatching {
            val key = keyStore.getKey(record.keyAlias, null) as? SecretKey
                ?: return null
            if (
                !PasswordVaultKeySecurityPolicy.accepts(
                    securityLevel(key),
                    requireStrongDeviceBinding,
                )
            ) {
                return null
            }
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, record.iv))
                // Only initialize the operation before BiometricPrompt. updateAAD
                // already calls Keystore and can cache USER_NOT_AUTHENTICATED;
                // a later successful scan cannot repair that Cipher. Bind the
                // context after authentication, just as enrollment does.
            }
        }.getOrElse { failure ->
            if (PasswordVaultBiometricFailurePolicy.permanentlyInvalidated(failure)) throw failure
            null
        }

    /** Call only on the authenticated CryptoObject, before doFinal, in both directions. */
    fun bindAuthenticatedContext(
        cipher: Cipher,
        record: PasswordVaultBiometricBindingRecord,
    ): Boolean = runCatching {
        cipher.updateAAD(associatedData(record))
        true
    }.getOrDefault(false)

    fun delete(alias: String?) {
        if (alias == null || !validAlias(alias)) return
        runCatching {
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        }
    }

    fun newAlias(localVaultId: String, requestId: String): String? {
        if (!validIdentifier(localVaultId) || !validIdentifier(requestId)) return null
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(localVaultId.toByteArray(Charsets.UTF_8))
        val prefix = digest.take(12).joinToString("") { "%02x".format(it) }
        digest.fill(0)
        return "$ALIAS_PREFIX$prefix.${java.util.UUID.randomUUID()}"
    }

    private fun createVerifiedEncryptionCipher(
        alias: String,
        preferStrongBox: Boolean,
        requireStrongDeviceBinding: Boolean,
    ): Cipher? {
        val key = generateKey(alias, preferStrongBox) ?: return null
        if (
            !PasswordVaultKeySecurityPolicy.accepts(
                securityLevel(key),
                requireStrongDeviceBinding,
            )
        ) {
            delete(alias)
            return null
        }
        val cipher = runCatching {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        }.getOrNull()
        if (cipher == null) {
            delete(alias)
        }
        return cipher
    }

    private fun generateKey(alias: String, preferStrongBox: Boolean): SecretKey? =
        runCatching {
            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                KEY_STORE,
            )
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            ).setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG,
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            generator.init(builder.build())
            generator.generateKey()
        }.getOrNull()

    private fun securityLevel(key: SecretKey) = HardwareBiometricPolicy.verifiedLevel(key)

    private fun associatedData(record: PasswordVaultBiometricBindingRecord): ByteArray {
        val output = ByteArrayOutputStream()
        DataOutputStream(output).use { stream ->
            stream.writeUTF(AAD_DOMAIN)
            stream.writeUTF(record.localVaultId)
            stream.writeUTF(record.authenticatedVaultId)
            stream.writeUTF(record.viewId)
            stream.writeLong(record.credentialGeneration)
            stream.writeUTF(record.keyAlias)
        }
        return output.toByteArray()
    }

    private fun validAlias(value: String): Boolean =
        value.startsWith(ALIAS_PREFIX) && value.length in 32..180 && validIdentifier(value)

    companion object {
        private const val KEY_STORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val TAG_BITS = 128
        private const val ALIAS_PREFIX = "cvt.pv.biometric."
        private const val AAD_DOMAIN = "cipher-vault/password-vault-biometric/v1"
        private const val CAPABILITY_PROBE_SUFFIX = "capability-probe"

        fun validIdentifier(value: String): Boolean =
            value.isNotEmpty() &&
                value.length <= 128 &&
                value.none { it == '\u0000' }
    }
}
