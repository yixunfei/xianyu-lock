package app.vocabulary.cipher_vault_toolbox

internal data class RobustVideoRevealNativeStats(
    val inputFrames: Long,
    val observedFrames: Long,
    val candidateSymbols: Long,
)

internal class SteganographyRobustVideoRevealNative private constructor(
    private var handle: Long,
) : AutoCloseable {
    fun processFrame(ptsMicros: Long, luma: ByteArray): RobustVideoRevealNativeStats {
        requireActive()
        val result = nativeProcessRevealFrame(handle, ptsMicros, luma)
        if (result.size != STATS_RESULT_LENGTH) throw RobustVideoNativeException(10)
        val status = result[0].toInt()
        if (status != STATUS_OK) throw RobustVideoNativeException(status)
        return RobustVideoRevealNativeStats(
            inputFrames = result[1],
            observedFrames = result[2],
            candidateSymbols = result[3],
        )
    }

    fun finishRecovery(): Long {
        requireActive()
        val result = nativeFinishRevealSession(handle)
        if (result.size != CREATE_RESULT_LENGTH) throw RobustVideoNativeException(10)
        val status = result[0].toInt()
        val recoveryHandle = result[1]
        if (status != STATUS_OK || recoveryHandle == 0L) {
            throw RobustVideoNativeException(status)
        }
        close()
        return recoveryHandle
    }

    override fun close() {
        val active = handle
        if (active == 0L) return
        handle = 0L
        val status = nativeDestroyRevealSession(active)
        if (status != STATUS_OK) throw RobustVideoNativeException(status)
    }

    private fun requireActive() {
        check(handle != 0L) { "Robust-video reveal session is closed." }
    }

    companion object {
        private const val STATUS_OK = 0
        private const val CREATE_RESULT_LENGTH = 2
        private const val STATS_RESULT_LENGTH = 4

        fun create(
            width: Int,
            height: Int,
            stride: Int,
            locatorKeyHandle: Long,
        ): SteganographyRobustVideoRevealNative {
            check(SteganographyRobustVideoNative.isAvailable()) {
                "Robust-video native library is unavailable."
            }
            val result = nativeCreateRevealSession(
                width,
                height,
                stride,
                locatorKeyHandle,
            )
            if (result.size != CREATE_RESULT_LENGTH) throw RobustVideoNativeException(10)
            val status = result[0].toInt()
            val handle = result[1]
            if (status != STATUS_OK || handle == 0L) {
                throw RobustVideoNativeException(status)
            }
            return SteganographyRobustVideoRevealNative(handle)
        }

        fun destroyRecovery(handle: Long) {
            if (handle == 0L) return
            val status = nativeDestroyRecovery(handle)
            if (status != STATUS_OK) throw RobustVideoNativeException(status)
        }

        @JvmStatic
        private external fun nativeCreateRevealSession(
            width: Int,
            height: Int,
            stride: Int,
            locatorKeyHandle: Long,
        ): LongArray

        @JvmStatic
        private external fun nativeProcessRevealFrame(
            handle: Long,
            ptsMicros: Long,
            luma: ByteArray,
        ): LongArray

        @JvmStatic
        private external fun nativeFinishRevealSession(handle: Long): LongArray

        @JvmStatic
        private external fun nativeDestroyRevealSession(handle: Long): Int

        @JvmStatic
        private external fun nativeDestroyRecovery(handle: Long): Int
    }
}
