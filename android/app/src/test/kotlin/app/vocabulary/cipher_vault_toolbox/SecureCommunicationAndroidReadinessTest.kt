package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureCommunicationAndroidReadinessTest {
    @Test
    fun blockedReadinessIsFixedAndRedacted() {
        val stage = SecureCommunicationAndroidReadinessStage(
            SecureCommunicationAndroidReadinessStage.STATE_UNAVAILABLE,
            SecureCommunicationAndroidReadinessStage.REASON_HARDWARE_SECURITY_LEVEL_UNKNOWN,
        )
        val snapshot = SecureCommunicationAndroidReadinessSnapshot(
            deviceKey = stage,
            rollbackCheckpoint = supported(),
            encryptedStore = SecureCommunicationAndroidReadinessStage(
                SecureCommunicationAndroidReadinessStage.STATE_NOT_OBSERVED,
                SecureCommunicationAndroidReadinessStage.REASON_ENCRYPTED_STORE_NOT_ATTEMPTED,
            ),
            identityReopen = notObserved(
                SecureCommunicationAndroidReadinessStage.REASON_IDENTITY_NOT_REOPENED,
            ),
            mlsProvider = notObserved(
                SecureCommunicationAndroidReadinessStage.REASON_MLS_PROVIDER_NOT_ADMITTED,
            ),
            protectedIo = notObserved(
                SecureCommunicationAndroidReadinessStage.REASON_PROTECTED_IO_NOT_VERIFIED,
            ),
            protectedDisplay = SecureCommunicationAndroidReadinessStage(
                SecureCommunicationAndroidReadinessStage.STATE_UNVERIFIED,
                SecureCommunicationAndroidReadinessStage.REASON_DISPLAY_PROTECTION_UNVERIFIED,
            ),
            nativeSecretHandles = supported(),
            nativePairingConfirmation = supported(),
            nativeErrorCode = 12,
        )

        val wire = snapshot.toMap(2)
        assertEquals(
            setOf(
                "protocolVersion",
                "platform",
                "overallState",
                "riskProfile",
                "deviceKey",
                "rollbackCheckpoint",
                "encryptedStore",
                "identityReopen",
                "mlsProvider",
                "protectedIo",
                "protectedDisplay",
                "nativeSecretHandles",
                "nativePairingConfirmation",
                "nativeErrorCode",
            ),
            wire.keys,
        )
        assertEquals("blocked", wire["overallState"])
        assertEquals("diagnostic_only", wire["riskProfile"])
        assertEquals(12, wire["nativeErrorCode"])
        assertNotNull(wire["deviceKey"])
        assertFalse((wire["deviceKey"] as Map<*, *>)
            .containsKey("keyAlias"))
    }

    @Test
    fun supportedStagesUseOnlyVerifiedRuntimeReason() {
        val supported = supported()
        assertEquals(
            SecureCommunicationAndroidReadinessStage.STATE_SUPPORTED,
            supported.state,
        )
        assertEquals(
            SecureCommunicationAndroidReadinessStage.REASON_VERIFIED_RUNTIME,
            supported.reasonCode,
        )
        assertTrue(supported.state != SecureCommunicationAndroidReadinessStage.STATE_NOT_OBSERVED)
    }

    private fun supported() = SecureCommunicationAndroidReadinessStage(
        SecureCommunicationAndroidReadinessStage.STATE_SUPPORTED,
        SecureCommunicationAndroidReadinessStage.REASON_VERIFIED_RUNTIME,
    )

    private fun notObserved(reason: String) = SecureCommunicationAndroidReadinessStage(
        SecureCommunicationAndroidReadinessStage.STATE_NOT_OBSERVED,
        reason,
    )
}
