package app.vocabulary.cipher_vault_toolbox

/**
 * Fixed, redacted Android readiness vocabulary. Values are deliberately
 * bounded so this channel cannot become an exception or path telemetry sink.
 */
internal data class SecureCommunicationAndroidReadinessStage(
    val state: String,
    val reasonCode: String,
) {
    fun toMap(): Map<String, String> = mapOf(
        KEY_STATE to state,
        KEY_REASON_CODE to reasonCode,
    )

    companion object {
        const val STATE_SUPPORTED = "supported"
        const val STATE_UNAVAILABLE = "unavailable"
        const val STATE_UNVERIFIED = "unverified"
        const val STATE_NOT_OBSERVED = "not_observed"

        const val REASON_VERIFIED_RUNTIME = "verified_runtime"
        const val REASON_HARDWARE_BACKED_REQUIRED = "hardware_backed_required"
        const val REASON_HARDWARE_SECURITY_LEVEL_SOFTWARE =
            "hardware_security_level_software"
        const val REASON_HARDWARE_SECURITY_LEVEL_UNKNOWN =
            "hardware_security_level_unknown"
        const val REASON_DEVICE_LOCKED = "device_locked"
        const val REASON_CREDENTIAL_STORAGE_UNAVAILABLE =
            "credential_storage_unavailable"
        const val REASON_ROLLBACK_CHECKPOINT_UNAVAILABLE =
            "rollback_checkpoint_unavailable"
        const val REASON_ROLLBACK_CHECKPOINT_PROBE_FAILED =
            "rollback_checkpoint_probe_failed"
        const val REASON_ENCRYPTED_STORE_NOT_ATTEMPTED =
            "encrypted_store_not_attempted"
        const val REASON_ENCRYPTED_STORE_PROBE_FAILED =
            "encrypted_store_probe_failed"
        const val REASON_IDENTITY_NOT_REOPENED = "identity_not_reopened"
        const val REASON_MLS_PROVIDER_NOT_ADMITTED = "mls_provider_not_admitted"
        const val REASON_PROTECTED_IO_NOT_VERIFIED = "protected_io_not_verified"
        const val REASON_DISPLAY_PROTECTION_UNVERIFIED =
            "display_protection_unverified"
        const val REASON_DISPLAY_PROTECTION_UNAVAILABLE =
            "display_protection_unavailable"
        const val REASON_NATIVE_CORE_UNAVAILABLE = "native_core_unavailable"
        const val REASON_NATIVE_PAIRING_CONFIRMATION_UNAVAILABLE =
            "native_pairing_confirmation_unavailable"

        private const val KEY_STATE = "state"
        private const val KEY_REASON_CODE = "reasonCode"
    }
}

internal data class SecureCommunicationAndroidReadinessSnapshot(
    val deviceKey: SecureCommunicationAndroidReadinessStage,
    val rollbackCheckpoint: SecureCommunicationAndroidReadinessStage,
    val encryptedStore: SecureCommunicationAndroidReadinessStage,
    val identityReopen: SecureCommunicationAndroidReadinessStage,
    val mlsProvider: SecureCommunicationAndroidReadinessStage,
    val protectedIo: SecureCommunicationAndroidReadinessStage,
    val protectedDisplay: SecureCommunicationAndroidReadinessStage,
    val nativeSecretHandles: SecureCommunicationAndroidReadinessStage,
    val nativePairingConfirmation: SecureCommunicationAndroidReadinessStage,
    val nativeErrorCode: Int,
) {
    fun toMap(protocolVersion: Int): Map<String, Any> {
        val pairing = nativePairingConfirmation
        val strictReady = listOf(
            deviceKey,
            rollbackCheckpoint,
            encryptedStore,
            identityReopen,
            mlsProvider,
            protectedIo,
            protectedDisplay,
            nativeSecretHandles,
            pairing,
        ).all { it.state == SecureCommunicationAndroidReadinessStage.STATE_SUPPORTED &&
            it.reasonCode == SecureCommunicationAndroidReadinessStage.REASON_VERIFIED_RUNTIME }
        return mapOf(
            KEY_PROTOCOL_VERSION to protocolVersion,
            KEY_PLATFORM to PLATFORM_ANDROID,
            KEY_OVERALL_STATE to if (strictReady) OVERALL_READY else OVERALL_BLOCKED,
            KEY_RISK_PROFILE to if (strictReady) RISK_STRICT_V1 else RISK_DIAGNOSTIC_ONLY,
            KEY_DEVICE_KEY to deviceKey.toMap(),
            KEY_ROLLBACK_CHECKPOINT to rollbackCheckpoint.toMap(),
            KEY_ENCRYPTED_STORE to encryptedStore.toMap(),
            KEY_IDENTITY_REOPEN to identityReopen.toMap(),
            KEY_MLS_PROVIDER to mlsProvider.toMap(),
            KEY_PROTECTED_IO to protectedIo.toMap(),
            KEY_PROTECTED_DISPLAY to protectedDisplay.toMap(),
            KEY_NATIVE_SECRET_HANDLES to nativeSecretHandles.toMap(),
            KEY_NATIVE_PAIRING_CONFIRMATION to pairing.toMap(),
            KEY_NATIVE_ERROR_CODE to nativeErrorCode,
        )
    }

    private fun supported() = SecureCommunicationAndroidReadinessStage(
        SecureCommunicationAndroidReadinessStage.STATE_SUPPORTED,
        SecureCommunicationAndroidReadinessStage.REASON_VERIFIED_RUNTIME,
    )

    private fun unavailable(reasonCode: String) = SecureCommunicationAndroidReadinessStage(
        SecureCommunicationAndroidReadinessStage.STATE_UNAVAILABLE,
        reasonCode,
    )

    private companion object {
        const val PLATFORM_ANDROID = "android"
        const val OVERALL_READY = "ready"
        const val OVERALL_BLOCKED = "blocked"
        const val RISK_STRICT_V1 = "strict_v1"
        const val RISK_DIAGNOSTIC_ONLY = "diagnostic_only"
        const val KEY_PROTOCOL_VERSION = "protocolVersion"
        const val KEY_PLATFORM = "platform"
        const val KEY_OVERALL_STATE = "overallState"
        const val KEY_RISK_PROFILE = "riskProfile"
        const val KEY_DEVICE_KEY = "deviceKey"
        const val KEY_ROLLBACK_CHECKPOINT = "rollbackCheckpoint"
        const val KEY_ENCRYPTED_STORE = "encryptedStore"
        const val KEY_IDENTITY_REOPEN = "identityReopen"
        const val KEY_MLS_PROVIDER = "mlsProvider"
        const val KEY_PROTECTED_IO = "protectedIo"
        const val KEY_PROTECTED_DISPLAY = "protectedDisplay"
        const val KEY_NATIVE_SECRET_HANDLES = "nativeSecretHandles"
        const val KEY_NATIVE_PAIRING_CONFIRMATION = "nativePairingConfirmation"
        const val KEY_NATIVE_ERROR_CODE = "nativeErrorCode"
    }
}
