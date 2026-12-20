package app.vocabulary.cipher_vault_toolbox

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import org.junit.Assert.*
import org.junit.Test

class SavedOutputSourceTest {
    @Test fun onlyExplicitPreWriteCancellationIsCancelled() {
        assertEquals("cancelled", documentSaveFailureOutcome(started = false, cancelled = true))
        assertEquals("failedBeforeWrite", documentSaveFailureOutcome(started = false, cancelled = false))
        for (cancelled in listOf(false, true)) {
            assertEquals("indeterminate", documentSaveFailureOutcome(started = true, cancelled = cancelled))
        }
    }

    @Test fun onlyPublicOutputFoldersAndSafeLeavesAreAccepted() {
        val valid = mapOf("protocolVersion" to 1, "requestId" to 1, "folder" to "files",
            "sourceName" to "file.bin", "size" to 5000000000L, "modifiedMs" to 0)
        for (folder in listOf("files", "text", "downloads")) {
            assertNotNull(SavedOutputSource.decode(valid + ("folder" to folder)))
        }
        for (leaf in listOf("", "../a", ".pending", "a.cvt-pending", "a/b", "a\\b")) {
            assertNull(SavedOutputSource.decode(valid + ("sourceName" to leaf)))
        }
        assertNull(SavedOutputSource.decode(valid + ("folder" to "..")))
        assertNull(SavedOutputSource.decode(valid + ("size" to -1)))
        assertNull(SavedOutputSource.decode(valid + ("path" to "other")))
    }

    @Test fun exactStreamAndProviderLengthsRequired() {
        val bytes = ByteArray(100003) { (it % 251).toByte() }
        val output = ByteArrayOutputStream()
        val digest = writeVerifiedDocumentStream(bytes.inputStream(), bytes.size.toLong(),
            { output }, { output.toByteArray().inputStream() }, {})
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(bytes), digest)
        for (size in listOf(bytes.size - 1L, bytes.size + 1L)) {
            assertThrows(IllegalStateException::class.java) {
                writeVerifiedDocumentStream(bytes.inputStream(), size,
                    { ByteArrayOutputStream() }, { error("readback not expected") }, {})
            }
        }
    }
}
