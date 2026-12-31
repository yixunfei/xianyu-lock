package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.security.MessageDigest

class SecureCommunicationDocumentWriterTest {
    @Test fun acceptsDartRequestIds() {
        assertTrue(SecureCommunicationDocumentPlugin.validRequestId("B8_ab-C9"))
        assertTrue(SecureCommunicationDocumentPlugin.validRequestId("_".repeat(128)))
        assertFalse(SecureCommunicationDocumentPlugin.validRequestId("A".repeat(129)))
        assertFalse(SecureCommunicationDocumentPlugin.validRequestId("a/b"))
    }

    @Test(timeout = 5000) fun actualFileReopensExactBytes() {
        val path = Files.createTempFile("communication-document-", ".cvtcomm")
        try {
            val bytes = ByteArray(70_001) { (it % 251).toByte() }
            val digest = SecureCommunicationDocumentWriter.writeAndVerify(bytes,
                { Files.newOutputStream(path) }, { Files.newInputStream(path) }, {})
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(bytes), digest)
            assertArrayEquals(bytes, Files.readAllBytes(path))
        } finally { Files.deleteIfExists(path) }
    }

    @Test(timeout = 1000) fun rejectsTruncatedChangedAndTrailingBytes() {
        val bytes = byteArrayOf(1, 2, 3)
        for (readback in listOf(byteArrayOf(1, 2), byteArrayOf(1, 2, 4), byteArrayOf(1, 2, 3, 4))) {
            assertThrows(IllegalStateException::class.java) {
                SecureCommunicationDocumentWriter.writeAndVerify(bytes,
                    { ByteArrayOutputStream() }, { ByteArrayInputStream(readback) }, {})
            }
        }
    }

    @Test(timeout = 1000) fun rejectsZeroProgressAndClosesStreams() {
        var closed = false
        assertThrows(IllegalStateException::class.java) {
            SecureCommunicationDocumentWriter.writeAndVerify(byteArrayOf(1), { ByteArrayOutputStream() },
                { object : InputStream() {
                    override fun read() = 0
                    override fun read(buffer: ByteArray, offset: Int, length: Int) = 0
                    override fun close() { closed = true }
                } }, {})
        }
        assertTrue(closed)
    }

    @Test(timeout = 1000) fun outputFailureAndRevocationNeverReturnAReceipt() {
        var read = false
        assertThrows(IOException::class.java) {
            SecureCommunicationDocumentWriter.writeAndVerify(byteArrayOf(1),
                { throw IOException("Injected full provider") },
                { read = true; ByteArrayInputStream(byteArrayOf(1)) }, {})
        }
        assertFalse(read)
        var opens = 0
        assertThrows(IllegalStateException::class.java) {
            SecureCommunicationDocumentWriter.writeAndVerify(byteArrayOf(1),
                { opens++; ByteArrayOutputStream() }, { ByteArrayInputStream(byteArrayOf(1)) },
                { error("Revoked") })
        }
        assertEquals(0, opens)
    }

    @Test(timeout = 1000) fun rejectsOversizedInputBeforeOpeningProvider() {
        assertThrows(IllegalArgumentException::class.java) {
            SecureCommunicationDocumentWriter.writeAndVerify(ByteArray(SecureCommunicationDocumentWriter.MAX_BYTES + 1),
                { error("Must not open") }, { error("Must not read") }, {})
        }
    }

    @Test(timeout = 1000) fun partialWriteFailureClosesOutputAndNeverReadsBack() {
        var written = 0
        var closed = false
        assertThrows(IOException::class.java) {
            SecureCommunicationDocumentWriter.writeAndVerify(ByteArray(40_000),
                { object : OutputStream() {
                    override fun write(value: Int) { error("Unexpected scalar write") }
                    override fun write(bytes: ByteArray, offset: Int, length: Int) {
                        if (written > 0) throw IOException("Injected partial write")
                        written += length
                    }
                    override fun close() { closed = true }
                } }, { error("Failed write cannot produce a receipt") }, {})
        }
        assertEquals(16 * 1024, written)
        assertTrue(closed)
    }

    @Test(timeout = 1000) fun readCloseFailureCannotReturnVerifiedReceipt() {
        assertThrows(IOException::class.java) {
            SecureCommunicationDocumentWriter.writeAndVerify(byteArrayOf(1),
                { ByteArrayOutputStream() },
                { object : ByteArrayInputStream(byteArrayOf(1)) {
                    override fun close() { throw IOException("Injected close failure") }
                } }, {})
        }
    }
}
