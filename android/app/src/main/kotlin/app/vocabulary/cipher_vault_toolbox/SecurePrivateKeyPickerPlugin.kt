package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.InputStream
import java.security.SecureRandom
import java.util.Locale
import kotlin.concurrent.thread

/** Bounded Android document picker for key files that must not enter Dart. */
internal class SecurePrivateKeyPickerPlugin(
    private val activity: Activity,
    private val hostReady: () -> Boolean,
) {
    private var channel: MethodChannel? = null
    @Volatile
    private var pending: PendingRequest? = null
    private val random = SecureRandom()

    init {
        cleanupAbandonedFiles()
    }

    fun register(messenger: BinaryMessenger) {
        channel = MethodChannel(messenger, CHANNEL_NAME).also {
            it.setMethodCallHandler(::handleCall)
        }
    }

    fun close() {
        val request = pending
        if (request != null) cancelRequest(request)
        pending = null
        channel?.setMethodCallHandler(null)
        channel = null
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != REQUEST_CODE) return false
        val request = pending ?: return true
        request.activityReturned = true
        val uri = data?.data
        if (request.cancelled || resultCode != Activity.RESULT_OK) {
            cancelRequest(request)
        } else if (uri?.scheme != "content" || uri.toString().length > MAX_URI_UNITS) {
            pending = null
            request.finishPick(response(STATUS_INVALID, request.requestId))
        } else {
            // Keep the grant native. Dart must adopt this exact request from a
            // resumed, focused page before we query or read the provider.
            request.uri = uri
            request.finishPick(response(STATUS_READY, request.requestId))
        }
        return true
    }

    fun onHostUnavailable(hard: Boolean = false) {
        val request = pending ?: return
        if (hard || request.materializeResult != null) cancelRequest(request)
    }

    private fun read(call: MethodCall, result: MethodChannel.Result) {
        val requestId = decodeRequestId(call)
        val request = pending
        val uri = request?.uri
        if (requestId == null || request?.requestId != requestId || uri == null ||
            request.cancelled || request.materializeResult != null || !hostReady()
        ) {
            result.success(response(STATUS_CANCELLED, requestId))
            return
        }
        request.uri = null
        request.startMaterialization(result)
        try {
            thread(name = "secure-private-key-materialize") {
                val materialized = try {
                    materialize(request, uri)
                } catch (_: Exception) {
                    MaterializedResult(response(STATUS_UNAVAILABLE, requestId))
                }
                activity.runOnUiThread {
                    val ownsRequest = pending === request
                    if (ownsRequest) {
                        pending = null
                    }
                    if (!ownsRequest || request.cancelled || !hostReady()) {
                        materialized.ownedFile?.let { file ->
                            thread(name = "secure-private-key-discard") {
                                secureDeleteOwnedFile(file)
                            }
                        }
                        request.finishMaterialization(response(STATUS_CANCELLED, requestId))
                    } else {
                        request.finishMaterialization(materialized.response)
                    }
                }
            }
        } catch (_: Exception) {
            pending = null
            request.finishMaterialization(response(STATUS_UNAVAILABLE, requestId))
        }
    }

    private fun handleCall(call: MethodCall, result: MethodChannel.Result) {
        if (call.method != METHOD_PICK) {
            when (call.method) {
                METHOD_READ -> read(call, result)
                METHOD_CANCEL -> cancel(call, result)
                else -> result.notImplemented()
            }
            return
        }
        val arguments = call.arguments as? Map<*, *>
        val version = arguments?.get(KEY_PROTOCOL_VERSION) as? Int
        val maximumBytes = arguments?.get(KEY_MAX_BYTES) as? Int
        val requestId = arguments?.get(KEY_REQUEST_ID) as? Int
        if (arguments?.keys != PICK_KEYS || version != PROTOCOL_VERSION || maximumBytes != MAX_KEY_BYTES ||
            requestId == null || requestId <= 0
        ) {
            result.success(response(STATUS_INVALID, requestId))
            return
        }
        if (pending != null || !hostReady()) {
            result.success(response(STATUS_BUSY, requestId))
            return
        }
        val request = PendingRequest(requestId, result)
        pending = request
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NO_HISTORY)
            // Start at shared storage; SAF grants only the selected document.
            // Android/data and Android/obb remain subject to OS restrictions.
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI,
                    android.provider.DocumentsContract.buildDocumentUri(
                        "com.android.externalstorage.documents", "primary:"))
            }
            type = "*/*"
        }
        try {
            activity.startActivityForResult(intent, REQUEST_CODE)
        } catch (_: Exception) {
            if (pending === request) {
                pending = null
            }
            request.finishPick(response(STATUS_UNAVAILABLE, requestId))
        }
    }

    private fun decodeRequestId(call: MethodCall): Int? {
        val arguments = call.arguments as? Map<*, *>
        if (arguments?.keys != REQUEST_ID_KEYS ||
            arguments[KEY_PROTOCOL_VERSION] != PROTOCOL_VERSION
        ) return null
        return (arguments[KEY_REQUEST_ID] as? Int)?.takeIf { it > 0 }
    }

    private fun cancel(call: MethodCall, result: MethodChannel.Result) {
        val requestId = decodeRequestId(call)
        if (requestId == null) {
            result.success(response(STATUS_INVALID))
            return
        }
        val request = pending
        if (request?.requestId == requestId) cancelRequest(request)
        result.success(response(STATUS_CANCELLED, requestId))
    }

    private fun cancelRequest(request: PendingRequest) {
        val workerPending = request.materializing
        request.cancel()
        request.uri = null
        val outcome = response(STATUS_CANCELLED, request.requestId)
        request.finishPick(outcome)
        request.finishMaterialization(outcome)
        if (!request.activityReturned) {
            // Retain the old request code until its activity result arrives.
            runCatching { activity.finishActivity(REQUEST_CODE) }
        } else if (!workerPending && pending === request) {
            pending = null
        }
    }

    private fun materialize(request: PendingRequest, uri: Uri): MaterializedResult {
        if (!isActive(request)) return MaterializedResult.cancelled()
        val signal = CancellationSignal()
        if (!request.attachSignal(signal)) return MaterializedResult.cancelled()
        try {
            val name = try {
                displayName(uri, signal)
            } catch (_: SecurityException) {
                return MaterializedResult(response(STATUS_PERMISSION_DENIED, request.requestId))
            } catch (_: Exception) {
                return MaterializedResult(response(STATUS_READ_FAILED, request.requestId))
            }?.takeIf(::validFileName)
                ?: return MaterializedResult(response(STATUS_INVALID, request.requestId))
            return copyPrivateKey(request, uri, name, signal)
        } finally {
            request.detachSignal(signal)
        }
    }

    private fun copyPrivateKey(
        request: PendingRequest,
        uri: Uri,
        name: String,
        signal: CancellationSignal,
    ): MaterializedResult {
        if (!isActive(request)) return MaterializedResult.cancelled()
        val extension = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        if (extension !in ALLOWED_EXTENSIONS) {
            return MaterializedResult(response(STATUS_WRONG_TYPE, request.requestId))
        }
        val directory = try {
            File(activity.cacheDir.canonicalFile, DIRECTORY_NAME).takeIf {
                (it.isDirectory || it.mkdir()) && it.isDirectory && it.canonicalFile == it
            }
        } catch (_: Exception) {
            null
        } ?: return MaterializedResult(response(STATUS_CACHE_UNAVAILABLE, request.requestId))
        val target = File(directory, ".private-key-${randomToken()}.tmp")
        val buffer = ByteArray(COPY_BUFFER_BYTES)
        val input = try {
            val descriptor = activity.contentResolver.openAssetFileDescriptor(uri, "r", signal)
                ?: return MaterializedResult(response(STATUS_READ_FAILED, request.requestId))
            try {
                descriptor.createInputStream()
            } catch (error: Exception) {
                runCatching { descriptor.close() }
                throw error
            }
        } catch (_: SecurityException) {
            return MaterializedResult(response(STATUS_PERMISSION_DENIED, request.requestId))
        } catch (_: Exception) {
            return MaterializedResult(response(STATUS_READ_FAILED, request.requestId))
        }
        if (!request.attachSource(input)) {
            runCatching { input.close() }
            return MaterializedResult.cancelled()
        }
        var length = 0
        var committed = false
        var targetDescriptor: FileDescriptor? = null
        try {
            val descriptor = openPrivateKeyTarget(target)
            targetDescriptor = descriptor
            FileOutputStream(descriptor).use { output ->
                while (true) {
                    if (!isActive(request)) return MaterializedResult.cancelled()
                    val read = try {
                        input.read(buffer)
                    } catch (_: SecurityException) {
                        return MaterializedResult(response(STATUS_PERMISSION_DENIED, request.requestId))
                    } catch (_: Exception) {
                        return MaterializedResult(response(STATUS_READ_FAILED, request.requestId))
                    }
                    if (read < 0) break
                    if (read == 0) return MaterializedResult(response(STATUS_READ_FAILED, request.requestId))
                    if (length > MAX_KEY_BYTES - read) {
                        return MaterializedResult(response(STATUS_TOO_LARGE, request.requestId))
                    }
                    output.write(buffer, 0, read)
                    length += read
                }
                if (!isActive(request)) return MaterializedResult.cancelled()
                if (length == 0) return MaterializedResult(response(STATUS_EMPTY, request.requestId))
                output.flush()
                output.fd.sync()
            }
            if (!isActive(request)) return MaterializedResult.cancelled()
            committed = true
            return MaterializedResult(
                response(
                    status = STATUS_SELECTED,
                    requestId = request.requestId,
                    path = target.absolutePath,
                    name = name,
                    length = length,
                    ownedByApp = true,
                ),
                target,
            )
        } catch (_: Exception) {
            return MaterializedResult(response(STATUS_CACHE_UNAVAILABLE, request.requestId))
        } finally {
            runCatching { input.close() }
            request.detachSource(input)
            targetDescriptor?.let { runCatching { Os.close(it) } }
            buffer.fill(0)
            if (targetDescriptor != null && !committed) secureDelete(target, buffer)
        }
    }

    private fun isActive(request: PendingRequest): Boolean =
        !request.cancelled && pending === request

    private fun displayName(uri: Uri, signal: CancellationSignal): String? =
        activity.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null,
            signal,
        )?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }

    private fun validFileName(value: String): Boolean =
        value.isNotEmpty() && value.length <= MAX_FILE_NAME_LENGTH &&
            value != "." && value != ".." &&
            !value.contains('/') && !value.contains('\\') &&
            value.none { it.code == 0 || it.code < 0x20 || it.code == 0x7f }

    private fun randomToken(): String {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        return try {
            bytes.joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 0xff) }
        } finally {
            bytes.fill(0)
        }
    }

    private fun cleanupAbandonedFiles() {
        val directory = runCatching {
            File(activity.cacheDir.canonicalFile, DIRECTORY_NAME).takeIf {
                it.isDirectory && it.canonicalFile == it
            }
        }.getOrNull() ?: return
        val zeros = ByteArray(COPY_BUFFER_BYTES)
        try {
            directory.listFiles()?.forEach { file ->
                if (OWNED_FILE_NAME.matches(file.name)) secureDelete(file, zeros)
            }
        } finally {
            zeros.fill(0)
        }
    }

    private fun secureDelete(file: File, zeros: ByteArray) {
        runCatching {
            val descriptor = Os.open(
                file.absolutePath,
                OsConstants.O_WRONLY or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC,
                0,
            )
            try {
                FileOutputStream(descriptor).use { output ->
                    val stat = Os.fstat(output.fd)
                    if (!OsConstants.S_ISREG(stat.st_mode) || stat.st_nlink != 1L ||
                        stat.st_size !in 0L..MAX_KEY_BYTES.toLong()
                    ) return@use
                    var remaining = stat.st_size
                    while (remaining > 0) {
                        val count = minOf(remaining, zeros.size.toLong()).toInt()
                        output.write(zeros, 0, count)
                        remaining -= count
                    }
                    output.flush()
                    output.fd.sync()
                }
            } finally {
                Os.close(descriptor)
            }
        }
        file.delete()
    }

    private fun openPrivateKeyTarget(file: File): FileDescriptor =
        Os.open(
            file.absolutePath,
            OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL or
                OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC,
            PRIVATE_FILE_MODE,
        )

    private fun secureDeleteOwnedFile(file: File) {
        val zeros = ByteArray(COPY_BUFFER_BYTES)
        try {
            secureDelete(file, zeros)
        } finally {
            zeros.fill(0)
        }
    }

    private fun response(
        status: String,
        requestId: Int? = null,
        path: String? = null,
        name: String? = null,
        length: Int? = null,
        ownedByApp: Boolean? = null,
    ): Map<String, Any?> = mapOf(
        KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
        KEY_REQUEST_ID to requestId,
        KEY_STATUS to status,
        KEY_PATH to path,
        KEY_NAME to name,
        KEY_LENGTH to length,
        KEY_OWNED_BY_APP to ownedByApp,
    )

    private class PendingRequest(
        val requestId: Int,
        private var pickResult: MethodChannel.Result?,
    ) {
        @Volatile var cancelled = false
        var activityReturned = false
        var uri: Uri? = null
        var materializeResult: MethodChannel.Result? = null
        val materializing: Boolean
            get() = workerStarted
        private var workerStarted = false
        private var cancellationSignal: CancellationSignal? = null
        private var source: InputStream? = null

        fun finishPick(outcome: Map<String, Any?>) {
            val result = pickResult
            pickResult = null
            result?.success(outcome)
        }

        fun finishMaterialization(outcome: Map<String, Any?>) {
            val result = materializeResult
            materializeResult = null
            result?.success(outcome)
        }

        fun startMaterialization(result: MethodChannel.Result) {
            workerStarted = true
            materializeResult = result
        }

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

        @Synchronized
        fun attachSource(value: InputStream): Boolean {
            if (cancelled) return false
            source = value
            return true
        }

        @Synchronized
        fun detachSource(value: InputStream) {
            if (source === value) source = null
        }

        fun cancel() {
            val (signal, input) = synchronized(this) {
                cancelled = true
                val current = cancellationSignal to source
                cancellationSignal = null
                source = null
                current
            }
            if (signal != null || input != null) {
                thread(name = "secure-private-key-cancel") {
                    runCatching { signal?.cancel() }
                    runCatching { input?.close() }
                }
            }
        }
    }

    private class MaterializedResult(
        val response: Map<String, Any?>,
        val ownedFile: File? = null,
    ) {
        companion object {
            fun cancelled() = MaterializedResult(emptyMap())
        }
    }

    companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/secure_private_key_picker"
        private const val PROTOCOL_VERSION = 1
        private const val REQUEST_CODE = 0x4356
        private const val MAX_KEY_BYTES = 96 * 1024
        private const val COPY_BUFFER_BYTES = 64 * 1024
        private const val PRIVATE_FILE_MODE = 0x180 // 0600
        private const val MAX_FILE_NAME_LENGTH = 255
        private const val MAX_URI_UNITS = 4096
        private const val DIRECTORY_NAME = "secure_private_key_import"
        private const val METHOD_PICK = "pickPrivateKeyFile"
        private const val METHOD_READ = "readPrivateKeyFile"
        private const val METHOD_CANCEL = "cancelPrivateKeyFile"
        private const val KEY_PROTOCOL_VERSION = "protocolVersion"
        private const val KEY_REQUEST_ID = "requestId"
        private const val KEY_MAX_BYTES = "maxBytes"
        private const val KEY_STATUS = "status"
        private const val KEY_PATH = "path"
        private const val KEY_NAME = "name"
        private const val KEY_LENGTH = "length"
        private const val KEY_OWNED_BY_APP = "ownedByApp"
        private const val STATUS_SELECTED = "selected"
        private const val STATUS_READY = "ready"
        private const val STATUS_CANCELLED = "cancelled"
        private const val STATUS_BUSY = "busy"
        private const val STATUS_UNAVAILABLE = "unavailable"
        private const val STATUS_INVALID = "invalid"
        private const val STATUS_WRONG_TYPE = "wrongType"
        private const val STATUS_READ_FAILED = "readFailed"
        private const val STATUS_CACHE_UNAVAILABLE = "cacheUnavailable"
        private const val STATUS_EMPTY = "empty"
        private const val STATUS_TOO_LARGE = "tooLarge"
        private const val STATUS_PERMISSION_DENIED = "permissionDenied"
        private val ALLOWED_EXTENSIONS = setOf("pem", "key")
        private val REQUEST_ID_KEYS = setOf(KEY_PROTOCOL_VERSION, KEY_REQUEST_ID)
        private val PICK_KEYS = REQUEST_ID_KEYS + KEY_MAX_BYTES
        private val OWNED_FILE_NAME = Regex("""\.private-key-[0-9a-f]{32}\.tmp""")
    }
}
