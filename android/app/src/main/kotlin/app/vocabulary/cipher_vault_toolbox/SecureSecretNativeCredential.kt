package app.vocabulary.cipher_vault_toolbox

internal data class NativeCredentialOwnerCreation(
    val nativeResult: NativeCredentialCreateResult,
    val credential: SecureSecretNativeCredential?,
)

internal class SecureSecretNativeCredential private constructor(
    private var handle: Long,
    val protectionCode: Int,
) {
    var utf16Length: Int = 0
        private set
    var scalarLength: Int = 0
        private set

    fun editScalarRange(
        start: Int,
        end: Int,
        replacement: CharArray,
    ): NativeCredentialEditResult {
        if (handle <= 0L || start !in 0..scalarLength || end !in start..scalarLength) {
            return invalidEditResult()
        }
        val result = SecureSecretNative.editCredentialScalarRange(
            handle = handle,
            start = start,
            end = end,
            replacement = replacement,
        )
        if (!result.hasValidMetadata()) {
            return invalidEditResult()
        }
        if (result.statusCode == 0) {
            utf16Length = result.utf16Length
            scalarLength = result.scalarLength
        }
        return result
    }

    fun transferHandle(): Long {
        val transferred = handle
        handle = 0L
        return transferred
    }

    fun compact(): Int =
        if (handle > 0L) {
            SecureSecretNative.compactCredential(handle)
        } else {
            INVALID_HANDLE_CODE
        }

    fun destroy() {
        val owned = handle
        handle = 0L
        if (owned > 0L) {
            SecureSecretNative.destroyProtectedSecret(owned)
        }
    }

    private fun NativeCredentialEditResult.hasValidMetadata(): Boolean =
        statusCode != 0 ||
            (
                utf16Length >= scalarLength &&
                    scalarLength >= 0 &&
                    cursorScalarOffset in 0..scalarLength
                )

    private fun invalidEditResult() = NativeCredentialEditResult(
        statusCode = INVALID_PARAMETER_CODE,
        utf16Length = utf16Length,
        scalarLength = scalarLength,
        cursorScalarOffset = 0,
    )

    companion object {
        private const val INVALID_PARAMETER_CODE = 4
        private const val INVALID_HANDLE_CODE = 9

        fun create(maximumUtf8Bytes: Int): NativeCredentialOwnerCreation {
            val result = SecureSecretNative.createCredential(
                characters = CharArray(0),
                maxUtf8Bytes = maximumUtf8Bytes,
            )
            val credential = if (result.statusCode == 0 && result.handle > 0L) {
                SecureSecretNativeCredential(
                    handle = result.handle,
                    protectionCode = result.protectionCode,
                )
            } else {
                null
            }
            return NativeCredentialOwnerCreation(result, credential)
        }
    }
}
