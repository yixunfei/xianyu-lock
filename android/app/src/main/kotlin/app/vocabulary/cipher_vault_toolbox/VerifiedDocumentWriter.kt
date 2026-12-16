package app.vocabulary.cipher_vault_toolbox

import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

/** Verifies the exact length and digest through the provider's read stream. */
internal fun writeVerifiedDocumentBytes(
    bytes: ByteArray,
    output: () -> OutputStream,
    input: () -> InputStream,
    checkpoint: () -> Unit,
): ByteArray = bytes.inputStream().use {
    writeVerifiedDocumentStream(it, bytes.size.toLong(), output, input, checkpoint)
}

internal fun writeVerifiedDocumentStream(
    source: InputStream,
    size: Long,
    output: () -> OutputStream,
    input: () -> InputStream,
    checkpoint: () -> Unit,
): ByteArray {
    require(size >= 0)
    val expected = MessageDigest.getInstance("SHA-256")
    val actual = MessageDigest.getInstance("SHA-256")
    val buffer = ByteArray(16 * 1024)
    try {
        checkpoint()
        output().use { stream ->
            var remaining = size
            while (remaining > 0) {
                checkpoint()
                val limit = minOf(buffer.size.toLong(), remaining).toInt()
                val count = source.read(buffer, 0, limit)
                check(count in 1..limit)
                checkpoint()
                stream.write(buffer, 0, count)
                expected.update(buffer, 0, count)
                remaining -= count
            }
            checkpoint()
            check(source.read() == -1)
            stream.flush()
        }
        checkpoint()
        input().use { stream ->
            var length = 0L
            while (true) {
                checkpoint()
                val remaining = size - length
                val count = stream.read(buffer, 0, minOf(buffer.size - 1L, remaining).toInt() + 1)
                if (count == -1) break
                check(count > 0 && count <= remaining) { "Invalid provider length" }
                actual.update(buffer, 0, count)
                length += count
            }
            check(length == size) { "Incomplete provider output" }
        }
        checkpoint()
        val digest = expected.digest()
        check(MessageDigest.isEqual(digest, actual.digest())) { "Provider output changed" }
        return digest
    } finally {
        buffer.fill(0)
    }
}
