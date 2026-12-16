package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.InputStream

/** A leaf from the fixed Flutter Documents output directories. No caller-supplied path. */
internal class SavedOutputSource private constructor(
    private val segments: List<String>,
    private val name: String,
    val size: Long,
    private val modifiedMs: Long,
) {
    fun <T> read(context: Context, consume: (InputStream) -> T): T {
        val documents = context.getDir("flutter", Context.MODE_PRIVATE)
        check(OsConstants.S_ISDIR(Os.lstat(documents.path).st_mode))
        var parent = documents.canonicalFile
        for (segment in segments) {
            parent = File(parent, segment)
            check(OsConstants.S_ISDIR(Os.lstat(parent.path).st_mode))
            check(parent.canonicalFile == parent)
        }
        val source = File(parent, name)
        check(source.canonicalFile == source)
        val before = Os.lstat(source.path)
        check(OsConstants.S_ISREG(before.st_mode) && before.st_nlink == 1L)
        val descriptor = Os.open(
            source.path,
            OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK,
            0,
        )
        try {
            fun verify() {
                val opened = Os.fstat(descriptor)
                check(OsConstants.S_ISREG(opened.st_mode) && opened.st_nlink == 1L)
                check(before.st_dev == opened.st_dev && before.st_ino == opened.st_ino)
                check(opened.st_size == size && source.lastModified() == modifiedMs)
                val current = Os.lstat(source.path)
                check(current.st_dev == opened.st_dev && current.st_ino == opened.st_ino)
                check(source.canonicalFile == source)
            }
            verify()
            val result = ParcelFileDescriptor.AutoCloseInputStream(
                ParcelFileDescriptor.dup(descriptor),
            ).use(consume)
            verify()
            return result
        } finally {
            Os.close(descriptor)
        }
    }

    companion object {
        private val keys = setOf(
            "protocolVersion", "requestId", "folder", "sourceName", "size", "modifiedMs",
        )

        fun decode(fields: Map<*, *>?): SavedOutputSource? {
            if (fields == null || fields.keys != keys) return null
            val segments = when (fields["folder"]) {
                "files" -> listOf("cipher_vault", "files")
                "text" -> listOf("cipher_vault", "text_steganography")
                "downloads" -> listOf("PublicSpaceDownloads")
                else -> return null
            }
            val name = fields["sourceName"] as? String ?: return null
            if (name.length !in 1..255 || name.startsWith('.') || name.endsWith(".cvt-pending") ||
                name.any { it == '/' || it == '\\' || it.code < 32 || it.code == 127 }
            ) return null
            val size = integer(fields["size"]) ?: return null
            val modifiedMs = integer(fields["modifiedMs"]) ?: return null
            if (size < 0) return null
            return SavedOutputSource(segments, name, size, modifiedMs)
        }

        private fun integer(value: Any?): Long? = when (value) {
            is Int -> value.toLong()
            is Long -> value
            else -> null
        }
    }
}
