package app.vocabulary.cipher_vault_toolbox

import androidx.annotation.Keep

@Keep
internal object SecureCommunicationCheckpointNative {
    private const val NATIVE_OK = 0L
    private const val PROBE_EXACT_CAS_VERIFIED = 1L
    private const val NATIVE_UNAVAILABLE = 12
    @Volatile private var lastProbeCode = NATIVE_UNAVAILABLE

    fun probe(store: PasswordVaultRollbackAnchorPlugin): Boolean =
        probeStatus(store) == NATIVE_OK.toInt()

    fun probeStatus(store: PasswordVaultRollbackAnchorPlugin): Int {
        if (!SecureSecretNative.isAvailable()) {
            lastProbeCode = NATIVE_UNAVAILABLE
            return lastProbeCode
        }
        val result = runCatching { nativeRegisterAndProbe(store) }.getOrNull()
        lastProbeCode = verifiedStatus(result)
        return lastProbeCode
    }

    fun lastProbeStatus(): Int = lastProbeCode

    internal fun verifiedStatus(result: LongArray?): Int {
        if (isVerifiedProbeResult(result)) return NATIVE_OK.toInt()
        return result?.firstOrNull()?.takeIf { it in 1L..255L }?.toInt()
            ?: NATIVE_UNAVAILABLE
    }

    internal fun isVerifiedProbeResult(result: LongArray?): Boolean =
        result?.size == 2 &&
            result[0] == NATIVE_OK &&
            result[1] == PROBE_EXACT_CAS_VERIFIED

    @JvmStatic
    private external fun nativeRegisterAndProbe(
        store: PasswordVaultRollbackAnchorPlugin,
    ): LongArray?
}
