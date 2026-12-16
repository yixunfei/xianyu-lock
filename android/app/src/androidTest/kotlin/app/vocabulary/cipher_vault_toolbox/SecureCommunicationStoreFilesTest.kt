package app.vocabulary.cipher_vault_toolbox

import android.system.Os
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class SecureCommunicationStoreFilesTest {
    @Test(timeout = 30000)
    fun frameworkParentAliasDoesNotPermitUnsafePrivateChildren() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(context.packageName.endsWith(".communication_test"))
        val name = "private_probe_" + UUID.randomUUID().toString().replace("-", "")
        val directory = SecureCommunicationStorageDirectory.privateChild(context, name)
        val link = File(directory.parentFile, name + "_link")
        try {
            assertEquals(448, Os.lstat(directory.path).st_mode and 511)
            assertEquals(directory, SecureCommunicationStorageDirectory.privateChild(context, name))
            Os.symlink(directory.path, link.path)
            assertTrue(runCatching {
                SecureCommunicationStorageDirectory.privateChild(context, name + "_link")
            }.isFailure)
            Os.chmod(directory.path, 505)
            assertTrue(runCatching {
                SecureCommunicationStorageDirectory.privateChild(context, name)
            }.isFailure)
        } finally {
            link.delete()
            Os.chmod(directory.path, 448)
            assertTrue(directory.delete())
        }
    }

    @Test(timeout = 30000)
    fun privateDatabaseRejectsUnsafePermissionsAndCompanions() = withDirectory { root ->
        val database = File(root, "probe.sqlite3")
        assertTrue(valid(database))
        database.writeBytes(byteArrayOf(1))
        Os.chmod(database.path, 0x180) // 0600
        assertTrue(valid(database))
        Os.chmod(database.path, 0x1A4) // 0644
        assertFalse(valid(database))
        Os.chmod(database.path, 0x180)
        for (suffix in listOf("-wal", "-shm", "-journal")) {
            val companion = File("${database.path}$suffix")
            Os.symlink(File(root, "missing").path, companion.path)
            assertFalse("dangling link accepted: $suffix", valid(database))
            assertTrue(companion.delete())
            assertTrue(companion.mkdir())
            assertFalse("directory accepted: $suffix", valid(database))
            assertTrue(companion.delete())
        }
        assertTrue(valid(database))
    }

    private fun valid(database: File) =
        SecureCommunicationEncryptedStoreNative.validateExistingDatabaseFiles(database)

    private fun withDirectory(action: (File) -> Unit) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue("test must have an isolated UID", context.packageName.endsWith(".communication_test"))
        val root = File(context.noBackupFilesDir, "store-files-${UUID.randomUUID()}")
        assertTrue(root.mkdir())
        try { action(root) } finally { root.deleteRecursively() }
    }
}
