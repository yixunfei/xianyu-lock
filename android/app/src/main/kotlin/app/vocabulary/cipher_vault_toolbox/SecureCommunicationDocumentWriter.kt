package app.vocabulary.cipher_vault_toolbox

import java.io.InputStream
import java.io.OutputStream

/** Bounded ciphertext write and exact readback. No URI, key or message text. */
internal object SecureCommunicationDocumentWriter {
    const val MAX_BYTES = 768 * 1024

    fun writeAndVerify(
        bytes: ByteArray,
        output: () -> OutputStream,
        input: () -> InputStream,
        checkpoint: () -> Unit,
    ): ByteArray {
        require(bytes.isNotEmpty() && bytes.size <= MAX_BYTES)
        return writeVerifiedDocumentBytes(bytes, output, input, checkpoint)
    }
}
