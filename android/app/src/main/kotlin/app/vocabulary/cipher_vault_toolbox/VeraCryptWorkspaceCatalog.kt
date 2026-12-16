package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.system.Os
import android.system.OsConstants
import org.json.JSONObject
import java.io.File

/**
 * Device-local catalog for the Android DocumentsProvider.
 *
 * The catalog contains only provider metadata. It deliberately has no
 * container path, passphrase, keyfile material, or VeraCrypt header data.
 */
internal class VeraCryptWorkspaceCatalog(context: Context) {
    data class Entry(
        val workspaceId: String,
        val displayName: String,
        val mimeType: String,
        val stageFileName: String,
        val expiresMicrosUtc: Long,
    )

    private val applicationContext = context.applicationContext
    private val preferences = applicationContext.getSharedPreferences(
        PREFERENCES_NAME,
        Context.MODE_PRIVATE,
    )

    fun rootDirectory(): File {
        val root = File(applicationContext.cacheDir, ROOT_DIRECTORY_NAME)
        validateDirectory(root)
        return root
    }

    @Synchronized
    fun publish(entry: Entry): Boolean {
        validateEntry(entry)
        val snapshot = loadActiveCatalog()
        if (!snapshot.entries.containsKey(entry.workspaceId) &&
            snapshot.entries.size >= MAXIMUM_WORKSPACES
        ) {
            throw IllegalStateException("Too many VeraCrypt workspaces.")
        }
        val encoded = JSONObject()
            .put(KEY_WORKSPACE_ID, entry.workspaceId)
            .put(KEY_DISPLAY_NAME, entry.displayName)
            .put(KEY_MIME_TYPE, entry.mimeType)
            .put(KEY_STAGE_FILE_NAME, entry.stageFileName)
            .put(KEY_EXPIRES_MICROS_UTC, entry.expiresMicrosUtc)
            .toString()
        val editor = preferences.edit()
        snapshot.staleKeys.forEach { editor.remove(it) }
        return editor.putString(keyFor(entry.workspaceId), encoded).commit()
    }

    @Synchronized
    fun revoke(workspaceId: String): Boolean {
        validateWorkspaceId(workspaceId)
        val snapshot = loadActiveCatalog()
        val editor = preferences.edit()
        snapshot.staleKeys.forEach { editor.remove(it) }
        return editor.remove(keyFor(workspaceId)).commit()
    }

    @Synchronized
    fun find(workspaceId: String): Entry? {
        validateWorkspaceId(workspaceId)
        return loadActiveCatalog().entries[workspaceId]
    }

    @Synchronized
    fun list(): List<Entry> {
        return loadActiveCatalog().entries.values.asSequence()
            .take(MAXIMUM_WORKSPACES)
            .toList()
    }

    fun stageFile(entry: Entry): File {
        validateEntry(entry)
        val root = rootDirectory()
        val workspace = File(root, entry.workspaceId)
        if (!isSafeDirectory(workspace)) {
            throw IllegalStateException("Invalid VeraCrypt workspace directory.")
        }
        val stage = File(workspace, entry.stageFileName)
        if (!isSafeRegularFile(stage)) {
            throw IllegalStateException("Invalid VeraCrypt workspace stage file.")
        }
        return stage
    }

    fun isExpired(entry: Entry): Boolean {
        return currentMicrosUtc() >= entry.expiresMicrosUtc
    }

    private fun loadActiveCatalog(): CatalogSnapshot {
        val nowMicrosUtc = currentMicrosUtc()
        val entries = linkedMapOf<String, Entry>()
        val staleKeys = linkedSetOf<String>()
        preferences.all.forEach { (key, value) ->
            if (!key.startsWith(KEY_PREFIX)) {
                return@forEach
            }
            val storedWorkspaceId = key.removePrefix(KEY_PREFIX)
            val entry = (value as? String)?.let(::decode)
            if (
                entry == null || entry.workspaceId != storedWorkspaceId ||
                nowMicrosUtc >= entry.expiresMicrosUtc
            ) {
                staleKeys.add(key)
            } else {
                entries[storedWorkspaceId] = entry
            }
        }
        return CatalogSnapshot(entries = entries, staleKeys = staleKeys)
    }

    private fun decode(encoded: String?): Entry? {
        if (encoded.isNullOrEmpty()) {
            return null
        }
        return try {
            val json = JSONObject(encoded)
            val entry = Entry(
                workspaceId = json.getString(KEY_WORKSPACE_ID),
                displayName = json.getString(KEY_DISPLAY_NAME),
                mimeType = json.getString(KEY_MIME_TYPE),
                stageFileName = json.getString(KEY_STAGE_FILE_NAME),
                expiresMicrosUtc = json.getLong(KEY_EXPIRES_MICROS_UTC),
            )
            validateEntry(entry)
            entry
        } catch (_: Exception) {
            null
        }
    }

    private fun validateEntry(entry: Entry) {
        validateWorkspaceId(entry.workspaceId)
        validateLeaf(entry.stageFileName)
        validateText(entry.displayName, MAXIMUM_DISPLAY_NAME_CODE_UNITS)
        validateMimeType(entry.mimeType)
        if (entry.expiresMicrosUtc <= 0) {
            throw IllegalArgumentException("Invalid workspace expiry.")
        }
    }

    private fun validateWorkspaceId(value: String) {
        if (!Regex(WORKSPACE_ID_PATTERN).matches(value)) {
            throw IllegalArgumentException("Invalid workspace id.")
        }
    }

    private fun validateLeaf(value: String) {
        if (
            value.isEmpty() || value.length > MAXIMUM_LEAF_LENGTH ||
            value == "." || value == ".." || value.contains('/') ||
            value.contains('\\') || value.indexOf('\u0000') >= 0
        ) {
            throw IllegalArgumentException("Invalid workspace leaf.")
        }
    }

    private fun validateText(value: String, maximum: Int) {
        if (value.isEmpty() || value.length > maximum || value.any { it.code < 0x20 || it.code == 0x7f }) {
            throw IllegalArgumentException("Invalid workspace text.")
        }
    }

    private fun validateMimeType(value: String) {
        if (
            value.length !in 3..127 || value.count { it == '/' } != 1 ||
            value.any { it.code < 0x21 || it.code > 0x7e || it == '\\' }
        ) {
            throw IllegalArgumentException("Invalid workspace MIME type.")
        }
    }

    private fun validateDirectory(directory: File) {
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("Could not create workspace root.")
        }
        if (!isSafeDirectory(directory)) {
            throw IllegalStateException("Invalid workspace root.")
        }
    }

    private fun isSafeDirectory(directory: File): Boolean {
        if (!directory.isDirectory || isSymlink(directory)) {
            return false
        }
        return hasCanonicalLeafIdentity(directory)
    }

    private fun isSafeRegularFile(file: File): Boolean {
        if (!file.isFile || isSymlink(file)) {
            return false
        }
        return hasCanonicalLeafIdentity(file)
    }

    private fun hasCanonicalLeafIdentity(file: File): Boolean {
        val parent = file.parentFile ?: return false
        return try {
            val canonicalParent = parent.canonicalFile
            file.canonicalFile.path == File(canonicalParent, file.name).path
        } catch (_: Exception) {
            false
        }
    }

    private fun isSymlink(file: File): Boolean {
        return try {
            val mode = Os.lstat(file.path).st_mode
            mode and OsConstants.S_IFMT == OsConstants.S_IFLNK
        } catch (_: Exception) {
            true
        }
    }

    private fun keyFor(workspaceId: String): String = KEY_PREFIX + workspaceId

    private fun currentMicrosUtc(): Long =
        System.currentTimeMillis() * MICROS_PER_MILLISECOND

    private data class CatalogSnapshot(
        val entries: Map<String, Entry>,
        val staleKeys: Set<String>,
    )

    companion object {
        const val ROOT_DIRECTORY_NAME = "veracrypt_workspaces"
        const val PROVIDER_KIND = "android-documents-provider"
        const val AUTHORITY = "app.vocabulary.cipher_vault_toolbox.veracrypt.documents"
        private const val PREFERENCES_NAME = "veracrypt_workspace_provider"
        private const val KEY_PREFIX = "workspace."
        private const val KEY_WORKSPACE_ID = "workspaceId"
        private const val KEY_DISPLAY_NAME = "displayName"
        private const val KEY_MIME_TYPE = "mimeType"
        private const val KEY_STAGE_FILE_NAME = "stageFileName"
        private const val KEY_EXPIRES_MICROS_UTC = "expiresMicrosUtc"
        private const val WORKSPACE_ID_PATTERN = "^[A-Za-z0-9_-]{22}$"
        private const val MAXIMUM_WORKSPACES = 256
        private const val MAXIMUM_LEAF_LENGTH = 255
        private const val MAXIMUM_DISPLAY_NAME_CODE_UNITS = 255
        private const val MICROS_PER_MILLISECOND = 1000L
    }
}
