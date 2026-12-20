package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.CancellationSignal
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import io.flutter.plugin.common.MethodChannel
import java.io.Closeable
import java.io.IOException
import java.util.Locale
import kotlin.concurrent.thread

/** Holds a single SAF destination until the resumed host authorizes writing. */
internal class FileCryptoDocumentSave(
    private val activity: Activity,
    private val hostReady: () -> Boolean,
) {
    private var pending: Request? = null

    val hasPending: Boolean get() = pending != null

    fun pick(arguments: Any?, result: MethodChannel.Result, otherOperationPending: Boolean) {
        val map = arguments as? Map<*, *>
        val id = requestId(map)
        val name = map?.get("name") as? String
        if (id == null || map?.keys != PICK_KEYS || name == null || !validName(name)) {
            result.success(response(id, "invalid"))
            return
        }
        if (hasPending || otherOperationPending || !hostReady()) {
            result.success(response(id, "cancelled"))
            return
        }
        val request = Request(id, result)
        pending = request
        try {
            activity.startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NO_HISTORY)
                val extension = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
                type = MimeTypeMap.getSingleton().getMimeTypeFromExtension(extension)
                    ?: "application/octet-stream"
                putExtra(Intent.EXTRA_TITLE, name)
            }, REQUEST_CODE)
        } catch (_: Exception) {
            pending = null
            request.finish("unavailable")
        }
    }

    fun onActivityResult(code: Int, resultCode: Int, data: Intent?): Boolean {
        if (code != REQUEST_CODE) return false
        val request = pending ?: return true
        request.activityReturned = true
        val uri = data?.data
        if (request.cancelled || resultCode != Activity.RESULT_OK) {
            pending = null
            request.finish("cancelled")
        } else if (uri?.scheme != "content" || uri.toString().length > 4096) {
            pending = null
            request.finish("invalid")
        } else {
            request.uri = uri
            onHostReady()
        }
        return true
    }

    fun onHostReady() {
        val request = pending ?: return
        if (hostReady() && request.uri != null && !request.ready && !request.cancelled) {
            request.ready = true
            request.finish("selected")
        }
    }

    fun onHostUnavailable(hard: Boolean) {
        val request = pending ?: return
        if (hard || request.ready) cancel(request)
    }

    fun cancel(arguments: Any?, result: MethodChannel.Result) {
        val map = arguments as? Map<*, *>
        val id = requestId(map)
        if (id == null || map?.keys != CANCEL_KEYS) {
            result.success(response(id, "invalid"))
            return
        }
        pending?.takeIf { it.id == id }?.let(::cancel)
        result.success(response(id, "cancelled"))
    }

    fun close() {
        pending?.let(::cancel)
        pending = null
    }

    private fun cancel(request: Request) {
        request.cancel()
        request.finish(request.failureOutcome)
        // A fixed activity code stays occupied until its old result arrives.
        if (!request.activityReturned) {
            runCatching { activity.finishActivity(REQUEST_CODE) }
        } else if (!request.worker) {
            pending = null
        }
    }

    fun write(arguments: Any?, result: MethodChannel.Result, fromDocuments: Boolean = false) {
        val map = arguments as? Map<*, *>
        val id = requestId(map)
        val bytes = map?.get("bytes") as? ByteArray
        val source = if (fromDocuments) SavedOutputSource.decode(map) else null
        val request = pending?.takeIf { it.id == id && it.ready && !it.worker && !it.cancelled }
        val valid = if (fromDocuments) source != null else
            map?.keys == WRITE_KEYS && bytes != null && bytes.isNotEmpty()
        if (id == null || !valid) {
            bytes?.fill(0)
            result.success(response(id, "invalid"))
            return
        }
        if (request == null || !hostReady()) {
            bytes?.fill(0)
            result.success(response(id, "cancelled"))
            return
        }
        request.result = result
        request.worker = true
        val uri = checkNotNull(request.uri)
        try {
            thread(name = "file-crypto-document-save") {
                try {
                    val name = writeAndVerify(request, uri, bytes, source)
                    activity.runOnUiThread { finishWrite(request, verified = true, name = name) }
                } catch (_: Exception) {
                    activity.runOnUiThread { finishWrite(request, verified = false, name = null) }
                } finally {
                    bytes?.fill(0)
                }
            }
        } catch (_: Exception) {
            bytes?.fill(0)
            finishWrite(request, verified = false, name = null)
        }
    }

    private fun finishWrite(request: Request, verified: Boolean, name: String?) {
        if (pending !== request) return
        pending = null
        if (verified && !request.cancelled && hostReady()) {
            request.finish("verified", name)
        } else {
            request.finish(request.failureOutcome)
        }
    }

    private fun writeAndVerify(
        request: Request, uri: Uri, bytes: ByteArray?, source: SavedOutputSource?,
    ): String? {
        val resolver = activity.contentResolver
        val deadline = System.nanoTime() + if (source == null) 30_000_000_000L else 600_000_000_000L
        fun checkpoint() = check(!request.cancelled && System.nanoTime() < deadline)
        checkpoint()
        val name = runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null, request.signal)
                ?.use { cursor ->
                    val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (index >= 0 && cursor.moveToFirst()) cursor.getString(index) else null
                }
        }.getOrNull()?.takeIf(::validName)
        fun write(stream: java.io.InputStream, size: Long) = writeVerifiedDocumentStream(
            stream, size,
            output = {
                request.beginWrite()
                val descriptor = resolver.openFileDescriptor(uri, "wt", request.signal) ?: throw IOException()
                request.attach(ParcelFileDescriptor.AutoCloseOutputStream(descriptor))
            },
            input = {
                val asset = resolver.openAssetFileDescriptor(uri, "r", request.signal) ?: throw IOException()
                val input = try {
                    asset.createInputStream()
                } catch (error: Exception) {
                    asset.close()
                    throw error
                }
                request.attach(input)
            },
            checkpoint = ::checkpoint,
        ).fill(0)
        if (source != null) {
            source.read(activity) { stream -> write(stream, source.size) }
        } else {
            val data = checkNotNull(bytes)
            data.inputStream().use { write(it, data.size.toLong()) }
        }
        return name
    }

    private class Request(val id: Int, var result: MethodChannel.Result?) {
        var uri: Uri? = null
        var activityReturned = false
        var ready = false
        var worker = false
        val signal = CancellationSignal()
        @Volatile var cancelled = false
            private set
        @Volatile private var started = false
        private var stream: Closeable? = null

        val failureOutcome: String get() = documentSaveFailureOutcome(started, cancelled)

        @Synchronized fun beginWrite() {
            check(!cancelled)
            // With truncation requested, even a failed open can change the destination.
            started = true
        }

        fun <T : Closeable> attach(value: T): T {
            synchronized(this) {
                if (!cancelled) {
                    stream = value
                    return value
                }
            }
            value.close()
            throw IOException()
        }

        fun cancel() {
            val owned = synchronized(this) {
                if (cancelled) return
                cancelled = true
                stream
            }
            if (worker) thread(name = "file-crypto-document-save-cancel") {
                runCatching { signal.cancel() }
                runCatching { owned?.close() }
            }
        }

        fun finish(status: String, name: String? = null) {
            result?.success(response(id, status, name))
            result = null
        }
    }

    private companion object {
        const val REQUEST_CODE = 0x4358
        const val PROTOCOL_VERSION = 1
        val CANCEL_KEYS = setOf("protocolVersion", "requestId")
        val PICK_KEYS = CANCEL_KEYS + "name"
        val WRITE_KEYS = CANCEL_KEYS + "bytes"

        fun requestId(map: Map<*, *>?): Int? {
            if (map?.get("protocolVersion") != PROTOCOL_VERSION) return null
            return (map["requestId"] as? Int)?.takeIf { it > 0 }
        }

        fun validName(name: String): Boolean = name.length in 1..255 &&
            name != "." && name != ".." && name.none { it == '/' || it == '\\' || it.code < 32 || it.code == 127 }

        fun response(id: Int?, status: String, name: String? = null): Map<String, Any?> = mapOf(
            "protocolVersion" to PROTOCOL_VERSION,
            "requestId" to id,
            "status" to status,
            "name" to name,
        )
    }
}

internal fun documentSaveFailureOutcome(started: Boolean, cancelled: Boolean): String = when {
    started -> "indeterminate"
    cancelled -> "cancelled"
    else -> "failedBeforeWrite"
}
