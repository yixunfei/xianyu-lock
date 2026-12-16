package app.vocabulary.cipher_vault_toolbox

import androidx.annotation.Keep

@Keep
internal object SecureCommunicationPairingNative {
    data class Challenge(val handle: Long, val localCode: ByteArray)

    fun available(): Boolean = runCatching {
        SecureSecretNative.isAvailable() && nativeAbiVersion() == 1
    }.getOrDefault(false)

    fun begin(local: Long, peer: Long): Challenge? = runCatching {
        if (!SecureSecretNative.isAvailable()) return null
        val result = nativeBegin(local, peer, System.currentTimeMillis() / 60000L)
        if (result.size != 18 || result[0] != 0L || result[1] <= 0L) return null
        Challenge(result[1], ByteArray(16) { result[it + 2].toByte() })
    }.getOrNull()

    fun confirm(handle: Long, code: ByteArray): Boolean =
        runCatching { nativeConfirm(handle, code) == 0 }.getOrDefault(false)

    fun destroy(handle: Long) { runCatching { nativeDestroy(handle) } }

    private external fun nativeBegin(local: Long, peer: Long, slot: Long): LongArray
    private external fun nativeAbiVersion(): Int
    private external fun nativeConfirm(handle: Long, code: ByteArray): Int
    private external fun nativeDestroy(handle: Long): Int
}
