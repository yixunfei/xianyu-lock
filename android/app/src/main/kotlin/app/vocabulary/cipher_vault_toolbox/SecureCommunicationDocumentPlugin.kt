package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.Closeable
import java.io.IOException
import kotlin.concurrent.thread

/** Owns one SAF destination. The URI never crosses into Dart or persistent logs. */
internal class SecureCommunicationDocumentPlugin(
    private val activity: Activity,
    private val launch: (Intent, Int) -> Unit = { intent, code -> activity.startActivityForResult(intent, code) },
    private val openDocument: (Uri, String, CancellationSignal) -> android.content.res.AssetFileDescriptor? =
        { uri, mode, signal -> activity.contentResolver.openAssetFileDescriptor(uri, mode, signal) },
) {
    private var channel: MethodChannel? = null
    private var pending: Request? = null

    fun register(messenger: BinaryMessenger) {
        channel = MethodChannel(messenger, CHANNEL).also { it.setMethodCallHandler(::handle) }
    }

    fun close() {
        pending?.cancel()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    fun onActivityResult(code: Int, resultCode: Int, data: Intent?): Boolean {
        if (code != REQUEST_CODE) return false
        val request = pending ?: return true
        if (request.cancelled || resultCode != Activity.RESULT_OK) {
            request.finish("cancelled")
            pending = null
            return true
        }
        val uri = data?.data
        if (uri?.scheme != "content" || uri.toString().length > 8192) {
            request.finish("invalid")
            pending = null
            return true
        }
        request.uri = uri
        request.finish("selected")
        return true
    }

    internal fun handle(call: MethodCall, result: MethodChannel.Result) {
        val arguments = call.arguments as? Map<*, *> ?: run {
            result.error("invalid", "Invalid document request", null)
            return
        }
        val id = arguments["id"] as? String
        if (id == null || !validRequestId(id)) {
            result.error("invalid", "Invalid document request", null)
            return
        }
        when (call.method) {
            "pick" -> pick(id, arguments, result)
            "save" -> save(id, arguments, result)
            "cancel" -> {
                if (arguments.keys != setOf("id")) {
                    result.error("invalid", "Invalid cancellation", null)
                    return
                }
                val request = pending?.takeIf { it.id == id }
                request?.cancel()
                // Retain a picker/worker until its actual completion. A timed
                // out observer cannot allocate more blocked provider workers.
                if (request?.uri != null && !request.worker) pending = null
                result.success(mapOf("id" to id, "status" to "cancelled"))
            }
            else -> result.notImplemented()
        }
    }

    private fun pick(id: String, arguments: Map<*, *>, result: MethodChannel.Result) {
        val name = arguments["name"] as? String
        if (arguments.keys != setOf("id", "name") ||
            name == null || !name.matches(Regex("[a-zA-Z]{1,24}\\.cvtcomm"))) {
            result.error("invalid", "Invalid document name", null)
            return
        }
        if (pending != null) {
            result.error("busy", "Document operation still active", null)
            return
        }
        val request = Request(id, result)
        pending = request
        try {
            launch(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "application/octet-stream"
                putExtra(Intent.EXTRA_TITLE, name)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            }, REQUEST_CODE)
        } catch (_: Exception) {
            request.finish("unavailable")
            pending = null
        }
    }

    private fun save(id: String, arguments: Map<*, *>, result: MethodChannel.Result) {
        val bytes = arguments["bytes"] as? ByteArray
        val request = pending?.takeIf { it.id == id && it.uri != null && !it.worker && !it.cancelled }
        if (arguments.keys != setOf("id", "bytes") || request == null ||
            bytes == null || bytes.isEmpty() || bytes.size > SecureCommunicationDocumentWriter.MAX_BYTES) {
            result.error("invalid", "Invalid document write", null)
            return
        }
        request.result = result
        request.worker = true
        try {
            thread(name = "communication-document") {
                val verified = write(request, bytes)
                bytes.fill(0)
                activity.runOnUiThread {
                    if (verified != null && !request.cancelled) {
                        request.finish("verified", verified)
                    } else {
                        request.finish(if (request.started) "indeterminate" else "cancelled")
                    }
                    if (pending === request) pending = null
                }
            }
        } catch (_: Exception) {
            bytes.fill(0)
            request.finish("cancelled")
            pending = null
        }
    }

    private fun write(request: Request, bytes: ByteArray): Map<String, Any>? = try {
        val uri = checkNotNull(request.uri)
        fun <T : Closeable> open(mode: String, stream: (android.content.res.AssetFileDescriptor) -> T): T {
            val descriptor = openDocument(uri, mode, request.signal) ?: throw IOException()
            return try {
                request.attach(stream(descriptor))
            } catch (error: Exception) {
                descriptor.close()
                throw error
            }
        }
        val deadline = System.nanoTime() + 30_000_000_000L
        val digest = SecureCommunicationDocumentWriter.writeAndVerify(
            bytes,
            output = {
                synchronized(request) {
                    check(!request.cancelled)
                    // Opening with truncation itself crosses the write boundary.
                    request.started = true
                }
                open("wt") { it.createOutputStream() }
            },
            input = { open("r") { it.createInputStream() } },
            checkpoint = { check(!request.cancelled && System.nanoTime() < deadline) },
        )
        mapOf("length" to bytes.size, "digest" to digest)
    } catch (_: Exception) { null }

    private class Request(val id: String, var result: MethodChannel.Result?) {
        var uri: Uri? = null
        val signal = CancellationSignal()
        var worker = false
        @Volatile var cancelled = false
        @Volatile var started = false
        private var stream: Closeable? = null

        @Synchronized fun <T : Closeable> attach(value: T): T {
            if (cancelled) {
                value.close()
                throw IOException()
            }
            stream = value
            return value
        }

        fun cancel() {
            val owned: Closeable?
            synchronized(this) {
                if (cancelled) return
                cancelled = true
                owned = stream
            }
            finish(if (started) "indeterminate" else "cancelled")
            if (worker) thread(name = "communication-document-close") {
                try { signal.cancel() } catch (_: Exception) { }
                try { owned?.close() } catch (_: Exception) { }
            }
        }

        fun finish(status: String, extra: Map<String, Any> = emptyMap()) {
            result?.success(mapOf("id" to id, "status" to status) + extra)
            result = null
        }
    }

    companion object {
        fun validRequestId(id: String) = id.matches(Regex("[a-zA-Z0-9_-]{1,128}"))

        const val CHANNEL = "app.vocabulary.cipher_vault_toolbox/communication_document"
        private const val REQUEST_CODE = 0x6c74
    }
}
