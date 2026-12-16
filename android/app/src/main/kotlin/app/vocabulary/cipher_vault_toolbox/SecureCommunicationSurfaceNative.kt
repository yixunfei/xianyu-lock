package app.vocabulary.cipher_vault_toolbox

import androidx.annotation.Keep

/** Native producer for the short-lived protected-display runtime proof. */
@Keep
internal object SecureCommunicationSurfaceNative {
    private const val NATIVE_OK = 0

    fun acquire(): Long = if (SecureSecretNative.isAvailable()) {
        runCatching { nativeAcquire() }.getOrDefault(0L)
    } else 0L

    fun heartbeat(lease: Long): Boolean = lease > 0 &&
        SecureSecretNative.isAvailable() &&
            runCatching { nativeHeartbeat(lease) == NATIVE_OK }.getOrDefault(false)

    fun suspend(lease: Long) { if (lease > 0) runCatching { nativeSuspend(lease) } }
    fun release(lease: Long) { if (lease > 0) runCatching { nativeRelease(lease) } }

    @JvmStatic private external fun nativeAcquire(): Long
    @JvmStatic private external fun nativeSuspend(lease: Long)
    @JvmStatic private external fun nativeRelease(lease: Long)

    @JvmStatic
    private external fun nativeHeartbeat(lease: Long): Int
}
