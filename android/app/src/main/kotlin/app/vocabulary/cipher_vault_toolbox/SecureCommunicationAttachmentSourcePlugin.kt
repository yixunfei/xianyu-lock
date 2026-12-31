package app.vocabulary.cipher_vault_toolbox

import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import java.util.UUID
import android.app.Activity
import android.content.Intent
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.system.Os
import android.system.OsConstants
import android.net.Uri
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Resolves an Android document URI to a short-lived app-private source file.
 *
 * The file body never crosses the Flutter channel. Rust consumes the returned
 * private path and the owner explicitly releases it after native preparation.
 */
internal class SecureCommunicationAttachmentSourcePlugin(
    private val activity: ComponentActivity,
    private val registry: ActivityResultRegistry = activity.activityResultRegistry,
    private val openInput: (Uri, CancellationSignal) -> InputStream? = { uri, signal ->
        activity.contentResolver.openAssetFileDescriptor(uri, "r", signal)?.let { asset ->
            try {
                asset.createInputStream()
            } catch (error: Exception) {
                runCatching { asset.close() }
                throw error
            }
        }
    },
    private val deleteFile: (File) -> Boolean = { file ->
        file.delete() || try {
            Os.lstat(file.absolutePath)
            false
        } catch (error: android.system.ErrnoException) {
            error.errno == OsConstants.ENOENT
        }
    },
) {
    private var channel: MethodChannel? = null
    private var pending: Request? = null
    // Main-thread tracking survives a cancelled request until its writer closes.
    private val copying = mutableSetOf<String>()
    private val sources = ConcurrentHashMap<String, File>()
    private val sourceDirectory: File by lazy {
        File(activity.cacheDir, "cipher_vault/secure_communication_sources")
            .also { it.mkdirs() }
    }

    init {
        cleanupStaleSources()
    }

    fun register(messenger: BinaryMessenger) {
        channel = MethodChannel(messenger, CHANNEL).also {
            it.setMethodCallHandler(::handle)
        }
    }

    fun close() {
        pending?.let(::cancelRequest)
        pending = null
        sources.values.forEach { deleteOwned(it) }
        sources.clear()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    private fun onPickerResult(request: Request, resultCode: Int, data: Intent?) {
        request.launcher?.unregister()
        request.launcher = null
        if (pending !== request) return
        if (resultCode != Activity.RESULT_OK || request.cancelled) {
            finish(request, response(request.id, STATUS_CANCELLED))
            return
        }
        val uri = data?.data
        if (uri?.scheme != "content" || uri.toString().length > MAX_URI_UNITS) {
            finish(request, response(request.id, STATUS_INVALID))
            return
        }
        request.uri = uri
        val handler = Handler(Looper.getMainLooper())
        val timeout = Runnable { if (pending === request) cancelRequest(request) }
        handler.postDelayed(timeout, 60_000L)
        copying.add(request.id)
        thread(name = "communication-attachment-source") {
            val result = copySource(request)
            activity.runOnUiThread {
                handler.removeCallbacks(timeout)
                copying.remove(request.id)
                if (request.cancelled || pending !== request) {
                    val abandoned = result.source ?: request.uncleared
                    if (abandoned != null && !deleteOwned(abandoned)) {
                        sources[request.id] = abandoned
                    }
                    if (pending === request) pending = null
                    return@runOnUiThread
                }
                (result.source ?: request.uncleared)?.let { sources[request.id] = it }
                val value = if (request.uncleared != null) {
                    result.value + (KEY_CLEANUP_PENDING to true)
                } else {
                    result.value
                }
                finish(request, value)
            }
        }
        return
    }

    internal fun handle(call: MethodCall, result: MethodChannel.Result) {
        val args = call.arguments as? Map<*, *> ?: run {
            result.error("invalid", "Invalid source request", null)
            return
        }
        val id = args[KEY_ID] as? String
        if (id == null || !ID_PATTERN.matches(id)) {
            result.error("invalid", "Invalid source request", null)
            return
        }
        when (call.method) {
            METHOD_PICK -> pick(id, args, result)
            METHOD_RELEASE -> release(id, args, result)
            METHOD_CANCEL -> cancel(id, args, result)
            else -> result.notImplemented()
        }
    }

    private fun pick(id: String, args: Map<*, *>, result: MethodChannel.Result) {
        val maxBytes = exactLong(args[KEY_MAX_BYTES])
        if (args.keys != setOf(KEY_ID, KEY_MAX_BYTES) ||
            maxBytes == null || maxBytes !in 1..MAX_FILE_BYTES
        ) {
            result.error("invalid", "Invalid source limit", null)
            return
        }
        if (pending != null || copying.isNotEmpty() || sources.containsKey(id)) {
            result.success(response(id, STATUS_BUSY))
            return
        }
        val request = Request(id, maxBytes, result)
        pending = request
        try {
            val launcher = registry.register(
                "cvt-attachment-" + UUID.randomUUID(),
                ActivityResultContracts.StartActivityForResult(),
            ) { reply -> onPickerResult(request, reply.resultCode, reply.data) }
            request.launcher = launcher
            launcher.launch(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                type = "*/*"
                putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false)
            })
        } catch (_: Exception) {
            request.launcher?.unregister()
            finish(request, response(id, STATUS_UNAVAILABLE))
        }
    }

    private fun release(id: String, args: Map<*, *>, result: MethodChannel.Result) {
        if (args.keys != setOf(KEY_ID)) {
            result.error("invalid", "Invalid source release", null)
            return
        }
        if (!deleteSource(id)) {
            result.error("cleanup_pending", "Attachment cleanup is pending.", null)
            return
        }
        result.success(response(id, STATUS_RELEASED))
    }

    private fun deleteSource(id: String): Boolean {
        if (id in copying) return false
        val file = sources[id] ?: return true
        if (!deleteOwned(file)) return false
        sources.remove(id, file)
        return true
    }

    private fun deleteOwned(file: File): Boolean = runCatching { deleteFile(file) }.getOrDefault(false)

    private fun cancel(id: String, args: Map<*, *>, result: MethodChannel.Result) {
        if (args.keys != setOf(KEY_ID)) {
            result.error("invalid", "Invalid source cancellation", null)
            return
        }
        val request = pending?.takeIf { it.id == id }
        val cleanupPending = !deleteSource(id)
        if (request != null) cancelRequest(request)
        result.success(response(id, STATUS_CANCELLED, cleanupPending = cleanupPending))
    }

    private fun cancelRequest(request: Request) {
        request.cancel()
        request.complete(response(request.id, STATUS_CANCELLED, cleanupPending = request.id in copying))
        request.launcher?.unregister()
        request.launcher = null
        if (pending === request) pending = null
    }

    private fun copySource(request: Request): Materialized {
        val id = request.id
        if (request.cancelled) return Materialized(response(id, STATUS_CANCELLED))
        val uri = request.uri ?: return Materialized(response(id, STATUS_INVALID))
        val target = File(sourceDirectory, "cvt-" + UUID.randomUUID().toString() + ".source")
        val descriptor = try {
            Os.open(target.absolutePath, OsConstants.O_CREAT or OsConstants.O_EXCL or
                OsConstants.O_WRONLY or OsConstants.O_CLOEXEC, OsConstants.S_IRUSR or OsConstants.S_IWUSR)
        } catch (_: Exception) {
            return Materialized(response(id, STATUS_CACHE_UNAVAILABLE))
        }
        val buffer = ByteArray(COPY_BUFFER_BYTES)
        var committed = false
        try {
            val input = try {
                openInput(uri, request.signal)
                    ?: return Materialized(response(id, STATUS_READ_FAILED))
            } catch (_: SecurityException) {
                return Materialized(response(id, STATUS_PERMISSION_DENIED))
            } catch (_: Exception) {
                return Materialized(response(id, STATUS_READ_FAILED))
            }
            var length = 0L
            try {
                request.attach(input)
                FileOutputStream(descriptor).use { output ->
                    request.attach(output)
                    while (true) {
                        if (request.cancelled) return Materialized(response(id, STATUS_CANCELLED))
                        val read = try {
                            input.read(buffer)
                        } catch (_: SecurityException) {
                            return Materialized(response(id, STATUS_PERMISSION_DENIED))
                        } catch (_: Exception) {
                            return Materialized(response(id, STATUS_READ_FAILED))
                        }
                        if (read < 0) break
                        if (read == 0) return Materialized(response(id, STATUS_READ_FAILED))
                        if (length > request.maxBytes - read) {
                            return Materialized(response(id, STATUS_TOO_LARGE))
                        }
                        output.write(buffer, 0, read)
                        length += read
                    }
                    if (request.cancelled) return Materialized(response(id, STATUS_CANCELLED))
                    if (length <= 0L) return Materialized(response(id, STATUS_EMPTY))
                    output.fd.sync()
                }
            } finally {
                runCatching { input.close() }
            }
            committed = true
            return Materialized(response(id, STATUS_SELECTED, target.absolutePath, length), target)
        } catch (_: Exception) {
            return Materialized(
                response(id, if (request.cancelled) STATUS_CANCELLED else STATUS_CACHE_UNAVAILABLE),
            )
        } finally {
            // FileOutputStream(FileDescriptor) borrows this application-owned descriptor.
            if (descriptor.valid()) runCatching { Os.close(descriptor) }
            buffer.fill(0)
            request.detach()
            if (!committed && !deleteOwned(target)) request.uncleared = target
        }
    }

    private fun finish(request: Request, value: Map<String, Any?>) {
        if (pending === request) pending = null
        request.complete(value)
    }

    private fun cleanupStaleSources() {
        sourceDirectory.listFiles()?.forEach { file ->
            if (SOURCE_NAME.matches(file.name) && file.isFile) deleteOwned(file)
        }
    }

    private class Request(
        val id: String,
        val maxBytes: Long,
        private val result: MethodChannel.Result,
    ) {
        @Volatile var cancelled = false
        var launcher: ActivityResultLauncher<Intent>? = null
        @Volatile var uri: Uri? = null
        @Volatile var uncleared: File? = null
        val signal = CancellationSignal()
        private val streams = mutableListOf<Closeable>()
        private var completed = false

        @Synchronized fun attach(value: Closeable) {
            if (cancelled) {
                value.close()
                throw IOException()
            }
            streams.add(value)
        }

        @Synchronized fun detach() {
            streams.clear()
        }

        fun cancel() {
            val owned = synchronized(this) {
                cancelled = true
                streams.toList().also { streams.clear() }
            }
            thread(name = "communication-attachment-cancel") {
                runCatching { signal.cancel() }
                owned.forEach { runCatching { it.close() } }
            }
        }

        @Synchronized fun complete(value: Map<String, Any?>) {
            if (completed) return
            completed = true
            result.success(value)
        }
    }

    private data class Materialized(val value: Map<String, Any?>, val source: File? = null)

    private fun response(
        id: String,
        status: String,
        path: String? = null,
        length: Long? = null,
        cleanupPending: Boolean = false,
    ): Map<String, Any?> = mapOf(
        KEY_ID to id,
        KEY_STATUS to status,
        KEY_PATH to path,
        KEY_LENGTH to length,
    ).let { if (cleanupPending) it + (KEY_CLEANUP_PENDING to true) else it }

    private fun exactLong(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }

    private companion object {
        const val CHANNEL = "app.vocabulary.cipher_vault_toolbox/communication_attachment_source"
        const val COPY_BUFFER_BYTES = 256 * 1024
        const val MAX_FILE_BYTES = 1024L * 1024L * 1024L
        const val MAX_URI_UNITS = 4096
        const val KEY_ID = "id"
        const val KEY_MAX_BYTES = "maxBytes"
        const val KEY_STATUS = "status"
        const val KEY_PATH = "path"
        const val KEY_LENGTH = "length"
        const val KEY_CLEANUP_PENDING = "cleanupPending"
        const val METHOD_PICK = "pick"
        const val METHOD_RELEASE = "release"
        const val METHOD_CANCEL = "cancel"
        const val STATUS_SELECTED = "selected"
        const val STATUS_CANCELLED = "cancelled"
        const val STATUS_RELEASED = "released"
        const val STATUS_BUSY = "busy"
        const val STATUS_UNAVAILABLE = "unavailable"
        const val STATUS_INVALID = "invalid"
        const val STATUS_PERMISSION_DENIED = "permissionDenied"
        const val STATUS_READ_FAILED = "readFailed"
        const val STATUS_CACHE_UNAVAILABLE = "cacheUnavailable"
        const val STATUS_EMPTY = "empty"
        const val STATUS_TOO_LARGE = "tooLarge"
        val ID_PATTERN = Regex("[a-zA-Z0-9_-]{1,128}")

        val SOURCE_NAME = Regex("cvt-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.]source")
    }
}
