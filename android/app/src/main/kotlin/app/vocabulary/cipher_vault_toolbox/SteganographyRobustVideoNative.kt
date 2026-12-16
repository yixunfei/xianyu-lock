package app.vocabulary.cipher_vault_toolbox

internal data class RobustVideoNativeStats(
    val inputFrames: Long,
    val embeddedFrames: Long,
    val duplicateSlotFrames: Long,
    val candidateSymbols: Long,
    val embeddedBootstrapSymbols: Long,
    val embeddedPayloadSymbols: Long,
    val changedPixels: Long,
)

internal class RobustVideoNativeException(
    val statusCode: Int,
) : Exception("Robust-video native operation failed with status $statusCode.")

internal class SteganographyRobustVideoNative private constructor(
    private var handle: Long,
) : AutoCloseable {
    fun processFrame(ptsMicros: Long, luma: ByteArray): RobustVideoNativeStats {
        requireActive()
        return parseStats(nativeProcessEmbedFrame(handle, ptsMicros, luma))
    }

    fun finish(): RobustVideoNativeStats {
        requireActive()
        return parseStats(nativeFinishEmbedSession(handle))
    }

    override fun close() {
        val active = handle
        if (active == 0L) return
        handle = 0L
        val status = nativeDestroyEmbedSession(active)
        if (status != STATUS_OK) throw RobustVideoNativeException(status)
    }

    private fun requireActive() {
        check(handle != 0L) { "Robust-video native session is closed." }
    }

    companion object {
        private const val STATUS_OK = 0
        private const val CREATE_RESULT_LENGTH = 2
        private const val STATS_RESULT_LENGTH = 8

        private val loaded: Boolean by lazy {
            runCatching { System.loadLibrary("cipher_vault_crypto_core") }.isSuccess
        }

        fun isAvailable(): Boolean = loaded

        fun createEmbedSession(
            width: Int,
            height: Int,
            stride: Int,
            sessionId: ByteArray,
            locatorDescriptor: ByteArray,
            locatorKeyHandle: Long,
            transportBlock: ByteArray,
        ): SteganographyRobustVideoNative {
            check(loaded) { "Robust-video native library is unavailable." }
            val result = nativeCreateEmbedSession(
                width,
                height,
                stride,
                sessionId,
                locatorDescriptor,
                locatorKeyHandle,
                transportBlock,
            )
            if (result.size != CREATE_RESULT_LENGTH) {
                throw RobustVideoNativeException(10)
            }
            val status = result[0].toInt()
            val handle = result[1]
            if (status != STATUS_OK || handle == 0L) {
                throw RobustVideoNativeException(status)
            }
            return SteganographyRobustVideoNative(handle)
        }

        private fun parseStats(result: LongArray): RobustVideoNativeStats {
            if (result.size != STATS_RESULT_LENGTH) {
                throw RobustVideoNativeException(10)
            }
            val status = result[0].toInt()
            if (status != STATUS_OK) throw RobustVideoNativeException(status)
            return RobustVideoNativeStats(
                inputFrames = result[1],
                embeddedFrames = result[2],
                duplicateSlotFrames = result[3],
                candidateSymbols = result[4],
                embeddedBootstrapSymbols = result[5],
                embeddedPayloadSymbols = result[6],
                changedPixels = result[7],
            )
        }

        @JvmStatic
        private external fun nativeCreateEmbedSession(
            width: Int,
            height: Int,
            stride: Int,
            sessionId: ByteArray,
            locatorDescriptor: ByteArray,
            locatorKeyHandle: Long,
            transportBlock: ByteArray,
        ): LongArray

        @JvmStatic
        private external fun nativeProcessEmbedFrame(
            handle: Long,
            ptsMicros: Long,
            luma: ByteArray,
        ): LongArray

        @JvmStatic
        private external fun nativeFinishEmbedSession(handle: Long): LongArray

        @JvmStatic
        private external fun nativeDestroyEmbedSession(handle: Long): Int
    }
}
