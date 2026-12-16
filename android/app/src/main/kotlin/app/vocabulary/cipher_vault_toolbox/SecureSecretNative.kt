package app.vocabulary.cipher_vault_toolbox

internal data class NativeCredentialCreateResult(
    val statusCode: Int,
    val handle: Long,
    val protectionCode: Int,
)

internal data class NativeCredentialEditResult(
    val statusCode: Int,
    val utf16Length: Int,
    val scalarLength: Int,
    val cursorScalarOffset: Int,
)

internal data class NativeCredentialMetadata(
    val statusCode: Int,
    val utf8Length: Int,
    val utf16Length: Int,
    val scalarLength: Int,
    val protectionCode: Int,
)

internal object SecureSecretNative {
    private const val INTERNAL_PANIC_CODE = 10

    private val loaded: Boolean by lazy {
        runCatching { System.loadLibrary("cipher_vault_crypto_core") }.isSuccess
    }

    fun isAvailable(): Boolean = loaded

    fun createCredential(
        characters: CharArray,
        maxUtf8Bytes: Int,
    ): NativeCredentialCreateResult {
        if (!loaded) {
            return NativeCredentialCreateResult(INTERNAL_PANIC_CODE, 0L, 0)
        }
        val result = nativeCreateCredential(characters, maxUtf8Bytes)
        if (result.size != 3) {
            return NativeCredentialCreateResult(INTERNAL_PANIC_CODE, 0L, 0)
        }
        return NativeCredentialCreateResult(
            statusCode = result[0].toInt(),
            handle = result[1],
            protectionCode = result[2].toInt(),
        )
    }

    fun createCredentialUtf8(
        bytes: ByteArray,
        maxUtf8Bytes: Int,
    ): NativeCredentialCreateResult {
        if (!loaded) {
            bytes.fill(0)
            return NativeCredentialCreateResult(INTERNAL_PANIC_CODE, 0L, 0)
        }
        val result = nativeCreateCredentialUtf8(bytes, maxUtf8Bytes)
        if (result.size != 3) {
            return NativeCredentialCreateResult(INTERNAL_PANIC_CODE, 0L, 0)
        }
        return NativeCredentialCreateResult(
            statusCode = result[0].toInt(),
            handle = result[1],
            protectionCode = result[2].toInt(),
        )
    }

    fun editCredentialScalarRange(
        handle: Long,
        start: Int,
        end: Int,
        replacement: CharArray,
    ): NativeCredentialEditResult {
        if (!loaded) {
            return invalidEditResult(INTERNAL_PANIC_CODE)
        }
        val result = nativeEditCredentialScalarRange(
            handle,
            start,
            end,
            replacement,
        )
        if (result.size != 4) {
            return invalidEditResult(INTERNAL_PANIC_CODE)
        }
        return NativeCredentialEditResult(
            statusCode = result[0].toInt(),
            utf16Length = result[1].toInt(),
            scalarLength = result[2].toInt(),
            cursorScalarOffset = result[3].toInt(),
        )
    }

    fun destroyProtectedSecret(handle: Long): Int =
        if (loaded) nativeDestroyProtectedSecret(handle) else INTERNAL_PANIC_CODE

    fun compactCredential(handle: Long): Int =
        if (loaded) nativeCompactCredential(handle) else INTERNAL_PANIC_CODE

    fun copyCredentialUtf16(handle: Long): CharArray? =
        if (loaded) nativeCopyCredentialUtf16(handle) else null

    fun copyCredentialUtf8(handle: Long): ByteArray? =
        if (loaded) nativeCopyCredentialUtf8(handle) else null

    fun credentialMetadata(handle: Long): NativeCredentialMetadata {
        if (!loaded) {
            return invalidMetadata(INTERNAL_PANIC_CODE)
        }
        val result = nativeCredentialMetadata(handle)
        if (result.size != 5) {
            return invalidMetadata(INTERNAL_PANIC_CODE)
        }
        return NativeCredentialMetadata(
            statusCode = result[0].toInt(),
            utf8Length = result[1].toInt(),
            utf16Length = result[2].toInt(),
            scalarLength = result[3].toInt(),
            protectionCode = result[4].toInt(),
        )
    }

    @JvmStatic
    private external fun nativeCreateCredential(
        characters: CharArray,
        maxUtf8Bytes: Int,
    ): LongArray

    @JvmStatic
    private external fun nativeCreateCredentialUtf8(
        bytes: ByteArray,
        maxUtf8Bytes: Int,
    ): LongArray

    @JvmStatic
    private external fun nativeEditCredentialScalarRange(
        handle: Long,
        start: Int,
        end: Int,
        replacement: CharArray,
    ): LongArray

    @JvmStatic
    private external fun nativeDestroyProtectedSecret(handle: Long): Int

    @JvmStatic
    private external fun nativeCompactCredential(handle: Long): Int

    @JvmStatic
    private external fun nativeCopyCredentialUtf16(handle: Long): CharArray?

    @JvmStatic
    private external fun nativeCopyCredentialUtf8(handle: Long): ByteArray?

    @JvmStatic
    private external fun nativeCredentialMetadata(handle: Long): LongArray

    private fun invalidEditResult(statusCode: Int) = NativeCredentialEditResult(
        statusCode = statusCode,
        utf16Length = 0,
        scalarLength = 0,
        cursorScalarOffset = 0,
    )

    private fun invalidMetadata(statusCode: Int) = NativeCredentialMetadata(
        statusCode = statusCode,
        utf8Length = 0,
        utf16Length = 0,
        scalarLength = 0,
        protectionCode = 0,
    )
}
