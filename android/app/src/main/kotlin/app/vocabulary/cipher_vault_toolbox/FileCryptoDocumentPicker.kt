package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.os.CancellationSignal
import android.provider.OpenableColumns
import io.flutter.plugin.common.MethodChannel
import java.util.Locale
import kotlin.concurrent.thread

/** Selects a document URI without letting a third-party picker cache its body. */
internal class FileCryptoDocumentPicker(
    private val activity: Activity,
    private val hostReady: () -> Boolean,
) {
    @Volatile
    private var pending: PendingPick? = null

    val hasPending: Boolean
        get() = pending != null

    fun pick(
        arguments: Any?,
        result: MethodChannel.Result,
        otherOperationPending: Boolean,
    ) {
        val request = parseRequest(arguments, result) ?: return
        if (!hostReady()) {
            request.complete(response(STATUS_CANCELLED, request.requestId))
            return
        }
        if (otherOperationPending || pending != null) {
            result.success(response(STATUS_BUSY, request.requestId))
            return
        }
        pending = request
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            // Start at shared storage; SAF grants only the selected document.
            // Android/data and Android/obb remain subject to OS restrictions.
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI,
                    android.provider.DocumentsContract.buildDocumentUri(
                        "com.android.externalstorage.documents", "primary:"))
            }
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NO_HISTORY)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false)
        }
        try {
            activity.startActivityForResult(intent, REQUEST_CODE)
        } catch (_: Exception) {
            if (pending === request) pending = null
            request.complete(response(STATUS_UNAVAILABLE, request.requestId))
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != REQUEST_CODE) return false
        val request = pending ?: return true
        request.activityReturned = true
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || request.cancelled) {
            if (pending === request) pending = null
            request.complete(response(STATUS_CANCELLED, request.requestId))
            return true
        }
        if (uri?.scheme != "content" || uri.toString().length > MAX_URI_UNITS) {
            pending = null
            request.complete(response(STATUS_INVALID, request.requestId))
            return true
        }
        request.uri = uri
        onHostReady()
        return true
    }

    fun onHostReady() {
        if (!hostReady()) return
        val request = pending ?: return
        val uri = request.uri ?: return
        request.uri = null
        request.metadataStarted = true
        try {
            thread(name = "file-crypto-document-metadata") {
                val metadata = readMetadata(request, uri)
                activity.runOnUiThread {
                    val ownsRequest = pending === request
                    if (ownsRequest) pending = null
                    request.complete(
                        if (ownsRequest && !request.cancelled && hostReady()) metadata
                        else response(STATUS_CANCELLED, request.requestId),
                    )
                }
            }
        } catch (_: Exception) {
            if (pending === request) pending = null
            request.complete(response(STATUS_UNAVAILABLE, request.requestId))
        }
    }

    fun onHostUnavailable(hard: Boolean) {
        val request = pending ?: return
        if (hard || request.metadataStarted) cancel(request.requestId)
    }

    fun cancel(requestId: Int): Boolean {
        val request = pending
        if (request == null || request.requestId != requestId) return false
        // Keep the cancelled request as a tombstone until Android delivers the
        // old activity result or the metadata worker exits. Reusing the fixed
        // request code sooner could attach that late result to a new pick.
        request.cancelAsync()
        request.complete(response(STATUS_CANCELLED, requestId))
        request.uri = null
        if (!request.activityReturned) {
            runCatching { activity.finishActivity(REQUEST_CODE) }
        } else if (!request.metadataStarted && pending === request) {
            pending = null
        }
        return true
    }

    fun close() {
        val request = pending
        pending = null
        request?.cancelAsync()
        request?.complete(response(STATUS_CANCELLED, request.requestId))
    }

    private fun readMetadata(request: PendingPick, uri: Uri): Map<String, Any?> {
        if (!isActive(request)) return response(STATUS_CANCELLED, request.requestId)
        val signal = CancellationSignal()
        if (!request.attachSignal(signal)) {
            return response(STATUS_CANCELLED, request.requestId)
        }
        var cursor: Cursor? = null
        return try {
            cursor = activity.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null,
                signal,
            )
            if (!isActive(request)) return response(STATUS_CANCELLED, request.requestId)
            if (cursor == null || !cursor.moveToFirst()) return response(STATUS_INVALID, request.requestId)
            val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
            val name = if (nameIndex >= 0 && !cursor.isNull(nameIndex)) {
                cursor.getString(nameIndex)
            } else {
                null
            }
            val length = if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) {
                cursor.getLong(sizeIndex).coerceAtLeast(0L)
            } else {
                0L
            }
            if (name == null || !validFileName(name)) {
                return response(STATUS_INVALID, request.requestId)
            }
            if (!extensionAllowed(name, request.allowedExtensions)) {
                return response(STATUS_WRONG_TYPE, request.requestId)
            }
            response(
                status = STATUS_SELECTED,
                requestId = request.requestId,
                uri = uri.toString(),
                name = name,
                length = length,
            )
        } catch (error: Exception) {
            val status = when {
                request.cancelled -> STATUS_CANCELLED
                error is SecurityException -> STATUS_PERMISSION_DENIED
                else -> STATUS_READ_FAILED
            }
            response(status, request.requestId)
        } finally {
            runCatching { cursor?.close() }
            request.detachSignal(signal)
        }
    }

    private fun parseRequest(
        arguments: Any?,
        result: MethodChannel.Result,
    ): PendingPick? {
        val map = exactMap(arguments, PICK_KEYS)
        val version = exactInt(map?.get(KEY_PROTOCOL_VERSION))
        val requestId = exactInt(map?.get(KEY_REQUEST_ID))
        val allowedExtensions = parseAllowedExtensions(map?.get(KEY_ALLOWED_EXTENSIONS))
        val extensionsWereValid = map != null &&
            (map[KEY_ALLOWED_EXTENSIONS] == null || allowedExtensions != null)
        if (version != PROTOCOL_VERSION || requestId == null || requestId <= 0 ||
            !extensionsWereValid
        ) {
            result.success(response(STATUS_INVALID, requestId))
            return null
        }
        return PendingPick(requestId, result, allowedExtensions)
    }

    private fun parseAllowedExtensions(value: Any?): Set<String>? {
        if (value == null) return null
        val list = value as? List<*> ?: return null
        if (list.isEmpty() || list.size > MAX_ALLOWED_EXTENSIONS) return null
        val result = linkedSetOf<String>()
        for (item in list) {
            val extension = (item as? String)?.lowercase(Locale.ROOT) ?: return null
            if (!EXTENSION.matches(extension) || !result.add(extension)) return null
        }
        return result
    }

    private fun validFileName(value: String): Boolean =
        value.isNotEmpty() && value.length <= MAX_FILE_NAME_UNITS &&
            value != "." && value != ".." &&
            !value.contains('/') && !value.contains('\\') &&
            value.none { it.code == 0 || it.code < 0x20 || it.code == 0x7f }

    private fun extensionAllowed(name: String, allowed: Set<String>?): Boolean {
        if (allowed == null) return true
        val separator = name.lastIndexOf('.')
        if (separator <= 0 || separator == name.lastIndex) return false
        return name.substring(separator + 1).lowercase(Locale.ROOT) in allowed
    }

    private fun isActive(request: PendingPick): Boolean =
        !request.cancelled && pending === request

    private fun exactMap(value: Any?, keys: Set<String>): Map<*, *>? {
        val map = value as? Map<*, *> ?: return null
        return map.takeIf { it.keys == keys }
    }

    private fun exactInt(value: Any?): Int? = when (value) {
        is Int -> value
        is Long -> value.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()
        else -> null
    }

    private class PendingPick(
        val requestId: Int,
        val result: MethodChannel.Result,
        val allowedExtensions: Set<String>?,
    ) {
        @Volatile var cancelled = false
        var activityReturned = false
        var uri: Uri? = null
        var metadataStarted = false
        private var resultCompleted = false
        private var cancellationSignal: CancellationSignal? = null

        @Synchronized
        fun attachSignal(value: CancellationSignal): Boolean {
            if (cancelled) return false
            cancellationSignal = value
            return true
        }

        @Synchronized
        fun detachSignal(value: CancellationSignal) {
            if (cancellationSignal === value) cancellationSignal = null
        }

        fun cancelAsync() {
            val signal = synchronized(this) {
                cancelled = true
                cancellationSignal.also { cancellationSignal = null }
            }
            if (signal != null) {
                thread(name = "file-crypto-document-cancel") {
                    runCatching { signal.cancel() }
                }
            }
        }

        fun complete(value: Map<String, Any?>) {
            if (resultCompleted) return
            resultCompleted = true
            result.success(value)
        }
    }

    private companion object {
        const val PROTOCOL_VERSION = 1
        const val REQUEST_CODE = 0x4357
        const val MAX_URI_UNITS = 4096
        const val MAX_FILE_NAME_UNITS = 255
        const val MAX_ALLOWED_EXTENSIONS = 16
        const val KEY_PROTOCOL_VERSION = "protocolVersion"
        const val KEY_REQUEST_ID = "requestId"
        const val KEY_ALLOWED_EXTENSIONS = "allowedExtensions"
        const val KEY_STATUS = "status"
        const val KEY_URI = "uri"
        const val KEY_NAME = "name"
        const val KEY_LENGTH = "length"
        const val STATUS_SELECTED = "selected"
        const val STATUS_CANCELLED = "cancelled"
        const val STATUS_BUSY = "busy"
        const val STATUS_UNAVAILABLE = "unavailable"
        const val STATUS_INVALID = "invalid"
        const val STATUS_READ_FAILED = "readFailed"
        const val STATUS_PERMISSION_DENIED = "permissionDenied"
        const val STATUS_WRONG_TYPE = "wrongType"
        val EXTENSION = Regex("^[a-z0-9]{1,16}$")
        val PICK_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_REQUEST_ID,
            KEY_ALLOWED_EXTENSIONS,
        )

        fun response(
            status: String,
            requestId: Int? = null,
            uri: String? = null,
            name: String? = null,
            length: Long? = null,
        ): Map<String, Any?> = mapOf(
            KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
            KEY_REQUEST_ID to requestId,
            KEY_STATUS to status,
            KEY_URI to uri,
            KEY_NAME to name,
            KEY_LENGTH to length,
        )
    }
}
