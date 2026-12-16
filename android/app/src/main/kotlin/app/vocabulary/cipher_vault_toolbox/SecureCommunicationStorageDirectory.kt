package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File

/** Resolve only the framework-owned parent alias; never follow a child link.
 * Android's no_backup parent can be 0771 for platform traversal. Secrets live
 * beneath an explicitly private 0700 directory owned by this application UID.
 */
internal object SecureCommunicationStorageDirectory {
    fun privateChild(context: Context, name: String): File {
        require(name.matches(Regex("[a-z0-9_]+")))
        val rawRoot = context.noBackupFilesDir
        val rootStatus = Os.lstat(rawRoot.absolutePath)
        check(OsConstants.S_ISDIR(rootStatus.st_mode) && rootStatus.st_uid == Process.myUid())
        val root = rawRoot.canonicalFile
        val directory = File(root, name)
        try { Os.mkdir(directory.absolutePath, 448) } catch (error: ErrnoException) {
            if (error.errno != OsConstants.EEXIST) throw error
        }
        val status = Os.lstat(directory.absolutePath)
        check(OsConstants.S_ISDIR(status.st_mode) && status.st_uid == Process.myUid() &&
            status.st_mode and (OsConstants.S_IRWXG or OsConstants.S_IRWXO) == 0)
        // canonicalFile is allowed to resolve the framework's parent alias;
        // only the child itself must be a direct, non-link directory.
        check(directory.parentFile?.canonicalFile == root)
        return directory
    }
}
