package app.vocabulary.cipher_vault_toolbox

import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordVaultKeySecurityLevelTest {
    @Test
    fun wireValuesAreStable() {
        assertEquals("strongbox", PasswordVaultKeySecurityLevel.STRONGBOX.wireValue)
        assertEquals("tee", PasswordVaultKeySecurityLevel.TEE.wireValue)
        assertEquals("software", PasswordVaultKeySecurityLevel.SOFTWARE.wireValue)
        assertEquals("unknown", PasswordVaultKeySecurityLevel.UNKNOWN.wireValue)
    }

    @Test
    fun onlyHardwareSecurityLevelsAreStrongBindings() {
        assertTrue(PasswordVaultKeySecurityLevel.STRONGBOX.isStrongDeviceBinding)
        assertTrue(PasswordVaultKeySecurityLevel.TEE.isStrongDeviceBinding)
        assertFalse(PasswordVaultKeySecurityLevel.SOFTWARE.isStrongDeviceBinding)
        assertFalse(PasswordVaultKeySecurityLevel.UNKNOWN.isStrongDeviceBinding)
    }

    @Test
    fun highRiskBindingPolicyRequiresAtLeastTeeForEveryActualKey() {
        assertTrue(
            PasswordVaultKeySecurityPolicy.accepts(
                PasswordVaultKeySecurityLevel.STRONGBOX,
                requireStrongDeviceBinding = true,
            ),
        )
        assertTrue(
            PasswordVaultKeySecurityPolicy.accepts(
                PasswordVaultKeySecurityLevel.TEE,
                requireStrongDeviceBinding = true,
            ),
        )
        assertFalse(
            PasswordVaultKeySecurityPolicy.accepts(
                PasswordVaultKeySecurityLevel.SOFTWARE,
                requireStrongDeviceBinding = true,
            ),
        )
        assertFalse(
            PasswordVaultKeySecurityPolicy.accepts(
                PasswordVaultKeySecurityLevel.UNKNOWN,
                requireStrongDeviceBinding = true,
            ),
        )
    }

    @Test
    fun standardBindingPolicyAlsoRejectsSoftwareAndUnknownKeys() {
        assertFalse(
            PasswordVaultKeySecurityPolicy.accepts(
                PasswordVaultKeySecurityLevel.SOFTWARE,
                requireStrongDeviceBinding = false,
            ),
        )
        assertFalse(
            PasswordVaultKeySecurityPolicy.accepts(
                PasswordVaultKeySecurityLevel.UNKNOWN,
                requireStrongDeviceBinding = false,
            ),
        )
    }

    @Test
    fun onlyHardwareEnforcedPerOperationBiometricKeysAreAdmitted() {
        val valid = HardwareBiometricPolicy(PasswordVaultKeySecurityLevel.TEE, true, true, -1, true, true)
        assertTrue(valid.accepted)
        assertTrue(valid.copy(level = PasswordVaultKeySecurityLevel.STRONGBOX, validitySeconds = 0).accepted)
        assertFalse(valid.copy(required = false).accepted)
        assertFalse(valid.copy(hardwareEnforced = false).accepted)
        assertFalse(valid.copy(level = PasswordVaultKeySecurityLevel.SOFTWARE).accepted)
        assertFalse(valid.copy(level = PasswordVaultKeySecurityLevel.UNKNOWN).accepted)
        assertFalse(valid.copy(validitySeconds = -2).accepted)
        assertFalse(valid.copy(validitySeconds = 30).accepted)
        assertFalse(valid.copy(biometricOnly = false).accepted)
        assertFalse(valid.copy(invalidatedOnEnrollment = false).accepted)
    }

    @Test
    fun canonicalPresenceSignaturesVerifyOnlyTheirOwnChallenge() {
        val keys = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val signature = java.security.Signature.getInstance("SHA256withECDSA")
        repeat(20) {
            val challenge = byteArrayOf(it.toByte())
            signature.initSign(keys.private)
            signature.update(challenge)
            val proof = HardwareAuthGate.canonicalSignature(signature.sign())
            signature.initVerify(keys.public)
            signature.update(challenge)
            assertTrue(signature.verify(proof))
            signature.update(byteArrayOf((it + 1).toByte()))
            assertFalse(signature.verify(proof))
        }
    }

    @Test
    fun modernSecurityLevelsAreClassifiedWithoutOptimisticFallback() {
        assertEquals(
            PasswordVaultKeySecurityLevel.STRONGBOX,
            PasswordVaultKeySecurityClassifier.fromModernSecurityLevel(
                KeyProperties.SECURITY_LEVEL_STRONGBOX,
            ),
        )
        assertEquals(
            PasswordVaultKeySecurityLevel.TEE,
            PasswordVaultKeySecurityClassifier.fromModernSecurityLevel(
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
            ),
        )
        assertEquals(
            PasswordVaultKeySecurityLevel.SOFTWARE,
            PasswordVaultKeySecurityClassifier.fromModernSecurityLevel(
                KeyProperties.SECURITY_LEVEL_SOFTWARE,
            ),
        )
        assertEquals(
            PasswordVaultKeySecurityLevel.UNKNOWN,
            PasswordVaultKeySecurityClassifier.fromModernSecurityLevel(Int.MAX_VALUE),
        )
    }

    @Test
    fun legacyHardwareFlagIsClassifiedConservatively() {
        assertEquals(
            PasswordVaultKeySecurityLevel.TEE,
            PasswordVaultKeySecurityClassifier.fromLegacyHardwareBacked(true),
        )
        assertEquals(
            PasswordVaultKeySecurityLevel.SOFTWARE,
            PasswordVaultKeySecurityClassifier.fromLegacyHardwareBacked(false),
        )
    }
}
