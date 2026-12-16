package app.vocabulary.cipher_vault_toolbox

import androidx.annotation.Keep

@Keep
internal object SecureCommunicationDeviceKeyNative {
    private const val NATIVE_OK = 0L
    private const val PROTECTION_HARDWARE_BOUND = 2L
    private const val NATIVE_UNAVAILABLE = 12
    @Volatile private var lastProbeCode = NATIVE_UNAVAILABLE

    fun probe(store: SecureCommunicationAndroidDeviceKeyStore): Boolean {
        if (!SecureSecretNative.isAvailable()) {
            lastProbeCode = NATIVE_UNAVAILABLE
            return false
        }
        val result = runCatching { nativeRegisterAndProbe(store) }.getOrNull()
        lastProbeCode = result?.firstOrNull()?.toInt() ?: NATIVE_UNAVAILABLE
        return isVerifiedProbeResult(result)
    }

    fun lastProbeStatus(): Int = lastProbeCode

    internal fun isVerifiedProbeResult(result: LongArray?): Boolean =
        result?.size == 2 &&
            result[0] == NATIVE_OK &&
            result[1] == PROTECTION_HARDWARE_BOUND

    @JvmStatic
    private external fun nativeRegisterAndProbe(
        store: SecureCommunicationAndroidDeviceKeyStore,
    ): LongArray?
}
