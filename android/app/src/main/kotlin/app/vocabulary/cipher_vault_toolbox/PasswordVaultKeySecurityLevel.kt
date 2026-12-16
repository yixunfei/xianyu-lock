package app.vocabulary.cipher_vault_toolbox

import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

internal enum class PasswordVaultKeySecurityLevel(val wireValue: String) {
    STRONGBOX("strongbox"),
    TEE("tee"),
    SOFTWARE("software"),
    UNKNOWN("unknown"),
    ;

    val isStrongDeviceBinding: Boolean
        get() = this == STRONGBOX || this == TEE
}

internal object PasswordVaultKeySecurityPolicy {
    @Suppress("UNUSED_PARAMETER")
    fun accepts(level: PasswordVaultKeySecurityLevel, requireStrongDeviceBinding: Boolean): Boolean =
        level.isStrongDeviceBinding
}

internal object PasswordVaultKeySecurityClassifier {
    fun fromModernSecurityLevel(securityLevel: Int): PasswordVaultKeySecurityLevel =
        when (securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> PasswordVaultKeySecurityLevel.STRONGBOX
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> PasswordVaultKeySecurityLevel.TEE
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> PasswordVaultKeySecurityLevel.SOFTWARE
            else -> PasswordVaultKeySecurityLevel.UNKNOWN
        }

    fun fromLegacyHardwareBacked(isHardwareBacked: Boolean): PasswordVaultKeySecurityLevel =
        if (isHardwareBacked) {
            PasswordVaultKeySecurityLevel.TEE
        } else {
            PasswordVaultKeySecurityLevel.SOFTWARE
        }
}

/** All Android auth-per-use keys, including standard input mode, have this floor. */
internal data class HardwareBiometricPolicy(
    val level: PasswordVaultKeySecurityLevel,
    val required: Boolean,
    val hardwareEnforced: Boolean,
    val validitySeconds: Int,
    val biometricOnly: Boolean,
    val invalidatedOnEnrollment: Boolean,
) {
    val accepted: Boolean
        get() = level.isStrongDeviceBinding && required && hardwareEnforced &&
            (validitySeconds == -1 || validitySeconds == 0) && biometricOnly && invalidatedOnEnrollment

    companion object {
        fun verifiedLevel(key: SecretKey): PasswordVaultKeySecurityLevel = runCatching {
            val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            verifiedLevel(info)
        }.getOrDefault(PasswordVaultKeySecurityLevel.UNKNOWN)

        @Suppress("DEPRECATION")
        fun verifiedLevel(info: KeyInfo): PasswordVaultKeySecurityLevel {
            if (Build.VERSION.SDK_INT < 24) return PasswordVaultKeySecurityLevel.UNKNOWN
            val level = if (Build.VERSION.SDK_INT >= 31) {
                PasswordVaultKeySecurityClassifier.fromModernSecurityLevel(info.securityLevel)
            } else {
                PasswordVaultKeySecurityClassifier.fromLegacyHardwareBacked(info.isInsideSecureHardware)
            }
            // Before API 30 per-operation keys support biometrics only.
            val policy = HardwareBiometricPolicy(
                level, info.isUserAuthenticationRequired,
                info.isUserAuthenticationRequirementEnforcedBySecureHardware,
                info.userAuthenticationValidityDurationSeconds,
                Build.VERSION.SDK_INT < 30 || info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG,
                info.isInvalidatedByBiometricEnrollment,
            )
            return if (policy.accepted) level else PasswordVaultKeySecurityLevel.UNKNOWN
        }
    }
}
