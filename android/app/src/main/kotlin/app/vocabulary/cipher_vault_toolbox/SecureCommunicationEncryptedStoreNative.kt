package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.system.Os
import android.system.OsConstants
import android.system.ErrnoException
import androidx.annotation.Keep
import java.io.File

@Keep
internal object SecureCommunicationEncryptedStoreNative {
    private const val NATIVE_OK = 0
    private const val NATIVE_UNAVAILABLE = 12
    private const val DATABASE_NAME = "cvt_secure_communication_probe_v1.sqlite3"
    private val FORBIDDEN_MODE_BITS =
        OsConstants.S_IRWXG or OsConstants.S_IRWXO

    fun probe(context: Context): Boolean {
        return probeStatus(context) == NATIVE_OK
    }

    /** Returns only a bounded native error code; no exception text crosses JNI. */
    fun probeStatus(context: Context): Int {
        if (!SecureSecretNative.isAvailable() || !isCredentialStorageAvailable(context)) {
            revoke()
            return NATIVE_UNAVAILABLE
        }
        // Preserve any historical probe at its original location; never hide
        // corruption by silently starting a fresh namespace after an upgrade.
        val legacyRoot = context.noBackupFilesDir.canonicalFile
        val legacyDatabase = File(legacyRoot, DATABASE_NAME)
        val legacyPresent = listOf("", "-wal", "-shm", "-journal").any {
            runCatching { Os.lstat(legacyDatabase.absolutePath + it) }.isSuccess
        }
        val root = if (legacyPresent) legacyRoot else runCatching {
            SecureCommunicationStorageDirectory.privateChild(context, "secure_communication_probe")
        }.getOrNull()
        if (root == null) { revoke(); return NATIVE_UNAVAILABLE }
        if (!isPrivateDirectory(root)) {
            revoke()
            return NATIVE_UNAVAILABLE
        }
        val database = File(root, DATABASE_NAME)
        if (!validateExistingDatabaseFiles(database)) {
            revoke()
            return NATIVE_UNAVAILABLE
        }
        val status = runCatching { nativeProbe(database.absolutePath) }
            .getOrDefault(NATIVE_UNAVAILABLE)
        val verified = isVerifiedNativeStatus(status) && validateExistingDatabaseFiles(database)
        if (!verified) revoke()
        return if (verified) NATIVE_OK else status.takeIf { it != NATIVE_OK } ?: NATIVE_UNAVAILABLE
    }

    /** Returns the native capability evidence published by the last probe. */
    fun capabilityBits(): Long =
        if (SecureSecretNative.isAvailable()) {
            runCatching { nativeCapabilities() }.getOrDefault(0L)
        } else {
            0L
        }

    fun revoke() {
        if (SecureSecretNative.isAvailable()) runCatching { nativeRevoke() }
    }

    internal fun isVerifiedNativeStatus(status: Int?): Boolean = status == NATIVE_OK

    private fun isCredentialStorageAvailable(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return true
        }
        if (context.isDeviceProtectedStorage) {
            return false
        }
        val users = context.getSystemService(UserManager::class.java)
        return users?.isUserUnlocked == true
    }

    private fun isPrivateDirectory(directory: File): Boolean {
        val canonical = runCatching { directory.canonicalFile }.getOrNull() ?: return false
        if (canonical != directory.absoluteFile) {
            return false
        }
        val status = runCatching { Os.lstat(directory.absolutePath) }.getOrNull() ?: return false
        return OsConstants.S_ISDIR(status.st_mode) &&
            status.st_uid == Process.myUid() &&
            status.st_mode and FORBIDDEN_MODE_BITS == 0
    }

    internal fun validateExistingDatabaseFiles(database: File): Boolean {
        val candidates = listOf(
            database,
            File("${database.absolutePath}-wal"),
            File("${database.absolutePath}-shm"),
            File("${database.absolutePath}-journal"),
        )
        for (candidate in candidates) {
            if (!isAbsentOrPrivateRegularFile(candidate)) return false
        }
        return true
    }

    private fun isAbsentOrPrivateRegularFile(file: File): Boolean {
        // lstat also detects dangling symlinks; File.exists follows the target.
        val status = try { Os.lstat(file.absolutePath) } catch (error: ErrnoException) {
            return error.errno == OsConstants.ENOENT
        } catch (_: Exception) { return false }
        return OsConstants.S_ISREG(status.st_mode) &&
            status.st_nlink == 1L &&
            status.st_uid == Process.myUid() &&
            status.st_mode and FORBIDDEN_MODE_BITS == 0
    }

    @JvmStatic
    private external fun nativeProbe(databasePath: String): Int

    @JvmStatic
    private external fun nativeCapabilities(): Long

    @JvmStatic
    private external fun nativeRevoke()
}
