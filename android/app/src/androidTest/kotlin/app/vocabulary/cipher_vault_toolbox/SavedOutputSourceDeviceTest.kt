package app.vocabulary.cipher_vault_toolbox

import android.content.ContextWrapper
import android.system.Os
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

class SavedOutputSourceDeviceTest {
    @Test fun streamsLargeOutputAndRejectsLinksAndReplacements() {
        val host = InstrumentationRegistry.getInstrumentation().targetContext
        val root = File(host.cacheDir, "output-check-" + UUID.randomUUID())
        check(root.mkdir())
        val context = object : ContextWrapper(host) {
            override fun getDir(name: String, mode: Int): File {
                check(name == "flutter")
                return root
            }
        }
        val folder = File(root, "PublicSpaceDownloads")
        val file = File(folder, "sample.bin")
        val copy = File(root, "copy.bin")
        val link = File(folder, "linked.bin")
        val alias = File(root, "cipher_vault")
        val nested = File(folder, "files")
        val nestedFile = File(nested, file.name)
        try {
            check(folder.mkdir())
            val expected = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(65536) { (it % 251).toByte() }
            file.outputStream().use { stream ->
                repeat(257) {
                    stream.write(buffer)
                    expected.update(buffer)
                }
            }
            fun source(name: String, group: String = "downloads") = checkNotNull(
                SavedOutputSource.decode(mapOf(
                    "protocolVersion" to 1, "requestId" to 2, "folder" to group,
                    "sourceName" to name, "size" to file.length(),
                    "modifiedMs" to file.lastModified(),
                )),
            )
            val item = source(file.name)
            val digest = item.read(context) {
                writeVerifiedDocumentStream(it, item.size, { copy.outputStream() }, { copy.inputStream() }, {})
            }
            assertArrayEquals(expected.digest(), digest)
            Os.symlink(file.path, link.path)
            assertTrue(runCatching { source(link.name).read(context) { it.read() } }.isFailure)
            Os.symlink(folder.path, alias.path)
            val second = source(file.name, "files")
            check(nested.mkdir())
            check(file.renameTo(nestedFile))
            assertTrue(runCatching { second.read(context) { it.read() } }.isFailure)
            file.writeBytes(byteArrayOf(1))
            assertTrue(runCatching { item.read(context) { it.read() } }.isFailure)
        } finally {
            link.delete()
            alias.delete()
            nestedFile.delete()
            nested.delete()
            file.delete()
            copy.delete()
            folder.delete()
            root.delete()
        }
    }
}
