package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.net.Uri
import android.os.CancellationSignal
import android.system.Os
import android.system.OsConstants
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.InputStream
import kotlin.concurrent.thread

/** Copies an already-granted Android content URI into the file-crypto session. */
internal class FileCryptoContentUriPlugin(
    private val activity: Activity,
    private val hostReady: () -> Boolean,
) {
    private var channel: MethodChannel? = null
    private val documentPicker = FileCryptoDocumentPicker(activity, hostReady)
    private val documentSave = FileCryptoDocumentSave(activity, hostReady)

    @Volatile
    private var pending: PendingRequest? = null

    fun register(messenger: BinaryMessenger) {
        channel = MethodChannel(messenger, CHANNEL_NAME).also {
            it.setMethodCallHandler(::handleCall)
        }
    }

    fun close() {
        val request = pending
        pending = null
        request?.cancelAsync()
        request?.complete(response(STATUS_CANCELLED, request.requestId))
        documentPicker.close()
        documentSave.close()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?): Boolean =
        documentPicker.onActivityResult(requestCode, resultCode, data) ||
            documentSave.onActivityResult(requestCode, resultCode, data)

    fun onHostReady() {
        documentPicker.onHostReady()
        documentSave.onHostReady()
    }

    fun onHostUnavailable(hard: Boolean = false) {
        documentPicker.onHostUnavailable(hard)
        documentSave.onHostUnavailable(hard)
        pending?.let(::cancelMaterialization)
    }

    private fun handleCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_PICK -> documentPicker.pick(
                call.arguments,
                result,
                otherOperationPending = pending != null || documentSave.hasPending,
            )
            "pickSaveDestination" -> documentSave.pick(
                call.arguments,
                result,
                otherOperationPending = pending != null || documentPicker.hasPending,
            )
            "writeSaveDestination" -> documentSave.write(call.arguments, result)
            "writeSavedOutput" -> documentSave.write(call.arguments, result, fromDocuments = true)
            "cancelSaveDestination" -> documentSave.cancel(call.arguments, result)
            METHOD_MATERIALIZE -> materialize(call.arguments, result)
            METHOD_CANCEL -> cancel(call.arguments, result)
            else -> result.notImplemented()
        }
    }

    private fun materialize(arguments: Any?, result: MethodChannel.Result) {
        val request = parseMaterializeRequest(arguments, result) ?: return
        if (!hostReady()) {
            request.complete(response(STATUS_CANCELLED, request.requestId))
            return
        }
        if (pending != null || documentPicker.hasPending || documentSave.hasPending) {
            result.success(response(STATUS_BUSY, request.requestId))
            return
        }
        pending = request
        try {
            thread(name = "file-crypto-content-uri") {
                val materialized = copyContentUri(request)
                activity.runOnUiThread {
                    val ownsRequest = pending === request
                    if (ownsRequest) {
                        pending = null
                    }
                    if (!ownsRequest || request.cancelled || request.resultCompleted ||
                        !hostReady()
                    ) {
                        materialized.ownedFile?.let(::deleteOwnedFile)
                        request.complete(response(STATUS_CANCELLED, request.requestId))
                        return@runOnUiThread
                    }
                    request.complete(materialized.response)
                }
            }
        } catch (_: Exception) {
            if (pending === request) {
                pending = null
            }
            request.complete(response(STATUS_UNAVAILABLE, request.requestId))
        }
    }

    private fun cancel(arguments: Any?, result: MethodChannel.Result) {
        val map = exactMap(arguments, CANCEL_KEYS)
        val version = exactInt(map?.get(KEY_PROTOCOL_VERSION))
        val requestId = exactInt(map?.get(KEY_REQUEST_ID))
        if (version != PROTOCOL_VERSION || requestId == null || requestId <= 0) {
            result.success(response(STATUS_INVALID, requestId))
            return
        }
        val request = pending
        if (request != null && request.requestId == requestId) {
            // Keep admission occupied until the provider worker exits. A
            // blocked provider can then consume at most one worker and one
            // asynchronous close thread instead of accumulating on retries.
            cancelMaterialization(request)
        } else {
            documentPicker.cancel(requestId)
        }
        result.success(response(STATUS_CANCELLED, requestId))
    }

    private fun cancelMaterialization(request: PendingRequest) {
        request.cancelAsync()
        request.complete(response(STATUS_CANCELLED, request.requestId))
    }

    private fun parseMaterializeRequest(
        arguments: Any?,
        result: MethodChannel.Result,
    ): PendingRequest? {
        val map = exactMap(arguments, MATERIALIZE_KEYS)
        val version = exactInt(map?.get(KEY_PROTOCOL_VERSION))
        val requestId = exactInt(map?.get(KEY_REQUEST_ID))
        val uriText = map?.get(KEY_URI) as? String
        val targetPath = map?.get(KEY_TARGET_PATH) as? String
        val maximumBytes = exactLong(map?.get(KEY_MAX_BYTES))
        val expectedBytes = optionalExactLong(map?.get(KEY_EXPECTED_BYTES))
        val uri = uriText?.takeIf { it.length <= MAX_URI_UNITS }?.let(Uri::parse)
        val target = targetPath?.let(::validatedTarget)
        val valid = version == PROTOCOL_VERSION &&
            requestId != null && requestId > 0 &&
            uri?.scheme == "content" && targetPath != null &&
            maximumBytes != null && maximumBytes in 1..MAX_FILE_BYTES &&
            (expectedBytes == null || expectedBytes in 1..maximumBytes)
        if (!valid) {
            result.success(response(STATUS_INVALID, requestId))
            return null
        }
        if (target == null) {
            result.success(response(STATUS_CACHE_UNAVAILABLE, requestId))
            return null
        }
        return PendingRequest(
            requestId = requestId,
            result = result,
            uri = uri,
            target = target,
            targetPath = targetPath,
            maximumBytes = maximumBytes,
            expectedBytes = expectedBytes,
        )
    }

    private fun copyContentUri(request: PendingRequest): MaterializedResult {
        val id = request.requestId
        val buffer = ByteArray(COPY_BUFFER_BYTES)
        var targetDescriptor: FileDescriptor? = null
        var committed = false
        try {
            if (!isActive(request)) return MaterializedResult.cancelled(id)
            val input = try {
                val asset = activity.contentResolver.openAssetFileDescriptor(request.uri, "r", request.signal)
                    ?: return MaterializedResult.readFailed(id)
                try {
                    asset.createInputStream()
                } catch (error: Exception) {
                    runCatching { asset.close() }
                    throw error
                }
            } catch (_: SecurityException) {
                return MaterializedResult.permissionDenied(id)
            } catch (_: Exception) {
                return MaterializedResult.readFailed(id)
            }
            if (!request.attachInput(input)) {
                runCatching { input.close() }
                return MaterializedResult.cancelled(id)
            }
            var length = 0L
            try {
                val descriptor = openExclusiveTarget(request.target)
                targetDescriptor = descriptor
                val output = FileOutputStream(descriptor)
                try {
                    output.use { destination ->
                        if (!request.attachOutput(destination)) {
                            return MaterializedResult.cancelled(id)
                        }
                        while (true) {
                            if (!isActive(request)) return MaterializedResult.cancelled(id)
                            val read = try {
                                input.read(buffer)
                            } catch (_: SecurityException) {
                                return MaterializedResult.permissionDenied(id)
                            } catch (_: Exception) {
                                return MaterializedResult.readFailed(id)
                            }
                            if (read < 0) break
                            if (read == 0) return MaterializedResult.readFailed(id)
                            if (length > request.maximumBytes - read) {
                                return MaterializedResult.tooLarge(id)
                            }
                            destination.write(buffer, 0, read)
                            length += read
                        }
                        if (!isActive(request)) return MaterializedResult.cancelled(id)
                        if (length == 0L) return MaterializedResult.empty(id)
                        if (request.expectedBytes != null && length != request.expectedBytes) {
                            return MaterializedResult.changed(id)
                        }
                        destination.flush()
                        destination.fd.sync()
                        val handleStat = Os.fstat(destination.fd)
                        if (!OsConstants.S_ISREG(handleStat.st_mode) ||
                            handleStat.st_size != length
                        ) {
                            return MaterializedResult.changed(id)
                        }
                    }
                } finally {
                    request.detachOutput(output)
                }
            } finally {
                runCatching { input.close() }
                request.detachInput(input)
            }
            if (!isActive(request)) return MaterializedResult.cancelled(id)
            val pathStat = Os.lstat(request.target.absolutePath)
            if (!OsConstants.S_ISREG(pathStat.st_mode) || pathStat.st_size != length) {
                return MaterializedResult.changed(id)
            }
            committed = true
            // Echo the requested path for the receipt. Disk I/O uses the validated target.
            return MaterializedResult(
                response(status = STATUS_SELECTED, requestId = id, path = request.targetPath, length = length),
                request.target,
            )
        } catch (_: Exception) {
            return if (request.cancelled) {
                MaterializedResult.cancelled(id)
            } else {
                MaterializedResult(response(STATUS_CACHE_UNAVAILABLE, id))
            }
        } finally {
            // Android's FileOutputStream(FileDescriptor) borrows this descriptor.
            targetDescriptor?.let { runCatching { Os.close(it) } }
            buffer.fill(0)
            if (targetDescriptor != null && !committed) {
                deleteOwnedFile(request.target)
            }
        }
    }

    private fun isActive(request: PendingRequest): Boolean =
        !request.cancelled && pending === request

    private fun validatedTarget(rawPath: String): File? {
        if (rawPath.isEmpty() || rawPath.length > MAX_PATH_UNITS) return null
        return try {
            val requested = File(rawPath)
            if (!requested.isAbsolute || !TARGET_NAME.matches(requested.name)) return null
            val root = File(
                activity.cacheDir,
                "cipher_vault/file_crypto_sessions",
            ).canonicalFile
            val parent = requested.parentFile?.canonicalFile ?: return null
            if (!SESSION_NAME.matches(parent.name) || parent.parentFile != root) return null
            val parentStat = Os.lstat(parent.absolutePath)
            val leaseStat = Os.lstat(File(parent, ".lease").absolutePath)
            if (!OsConstants.S_ISDIR(parentStat.st_mode) ||
                !OsConstants.S_ISREG(leaseStat.st_mode)
            ) {
                return null
            }
            val target = File(parent, requested.name)
            if (target.canonicalFile != requested.canonicalFile || target.exists()) {
                return null
            }
            target
        } catch (_: Exception) {
            null
        }
    }

    private fun openExclusiveTarget(file: File): FileDescriptor =
        Os.open(
            file.absolutePath,
            OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL or
                OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC,
            PRIVATE_FILE_MODE,
        )

    private fun deleteOwnedFile(file: File) {
        runCatching {
            val stat = Os.lstat(file.absolutePath)
            if (OsConstants.S_ISREG(stat.st_mode) || OsConstants.S_ISLNK(stat.st_mode)) {
                file.delete()
            }
        }
    }

    private fun exactMap(value: Any?, keys: Set<String>): Map<*, *>? {
        val map = value as? Map<*, *> ?: return null
        return map.takeIf { it.keys == keys }
    }

    private fun exactInt(value: Any?): Int? = when (value) {
        is Int -> value
        is Long -> value.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()
        else -> null
    }

    private fun exactLong(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }

    private fun optionalExactLong(value: Any?): Long? =
        if (value == null) null else exactLong(value)

    private class PendingRequest(
        val requestId: Int,
        val result: MethodChannel.Result,
        val uri: Uri,
        val target: File,
        val targetPath: String,
        val maximumBytes: Long,
        val expectedBytes: Long?,
    ) {
        val signal = CancellationSignal()
        @Volatile var cancelled = false
        @Volatile var resultCompleted = false
        private var input: InputStream? = null
        private var output: FileOutputStream? = null

        @Synchronized
        fun attachInput(value: InputStream): Boolean {
            if (cancelled) return false
            input = value
            return true
        }

        @Synchronized
        fun detachInput(value: InputStream) {
            if (input === value) input = null
        }

        @Synchronized
        fun attachOutput(value: FileOutputStream): Boolean {
            if (cancelled) return false
            output = value
            return true
        }

        @Synchronized
        fun detachOutput(value: FileOutputStream) {
            if (output === value) output = null
        }

        fun cancelAsync() {
            val resources = synchronized(this) {
                if (cancelled) return
                cancelled = true
                Pair(input, output).also {
                    input = null
                    output = null
                }
            }
            // CancellationSignal can synchronously call a remote provider.
            // Keep that binder call off the main thread, even before attachInput.
            thread(name = "file-crypto-content-uri-cancel") {
                runCatching { signal.cancel() }
                runCatching { resources.first?.close() }
                runCatching { resources.second?.close() }
            }
        }

        fun complete(value: Map<String, Any?>) {
            if (resultCompleted) return
            resultCompleted = true
            result.success(value)
        }
    }

    private class MaterializedResult(
        val response: Map<String, Any?>,
        val ownedFile: File? = null,
    ) {
        companion object {
            fun cancelled(requestId: Int) =
                MaterializedResult(response(STATUS_CANCELLED, requestId))

            fun readFailed(requestId: Int) =
                MaterializedResult(response(STATUS_READ_FAILED, requestId))

            fun permissionDenied(requestId: Int) =
                MaterializedResult(response(STATUS_PERMISSION_DENIED, requestId))

            fun empty(requestId: Int) =
                MaterializedResult(response(STATUS_EMPTY, requestId))

            fun tooLarge(requestId: Int) =
                MaterializedResult(response(STATUS_TOO_LARGE, requestId))

            fun changed(requestId: Int) =
                MaterializedResult(response(STATUS_CHANGED, requestId))
        }
    }

    private companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/file_crypto_content_uri"
        const val PROTOCOL_VERSION = 1
        const val COPY_BUFFER_BYTES = 256 * 1024
        const val PRIVATE_FILE_MODE = 0x180 // 0600
        const val MAX_URI_UNITS = 4096
        const val MAX_PATH_UNITS = 4096
        const val MAX_FILE_BYTES = 1024L * 1024L * 1024L
        const val METHOD_PICK = "pick"
        const val METHOD_MATERIALIZE = "materialize"
        const val METHOD_CANCEL = "cancel"
        const val KEY_PROTOCOL_VERSION = "protocolVersion"
        const val KEY_REQUEST_ID = "requestId"
        const val KEY_URI = "uri"
        const val KEY_TARGET_PATH = "targetPath"
        const val KEY_MAX_BYTES = "maxBytes"
        const val KEY_EXPECTED_BYTES = "expectedBytes"
        const val KEY_STATUS = "status"
        const val KEY_PATH = "path"
        const val KEY_LENGTH = "length"
        const val STATUS_SELECTED = "selected"
        const val STATUS_CANCELLED = "cancelled"
        const val STATUS_BUSY = "busy"
        const val STATUS_UNAVAILABLE = "unavailable"
        const val STATUS_INVALID = "invalid"
        const val STATUS_CACHE_UNAVAILABLE = "cacheUnavailable"
        const val STATUS_READ_FAILED = "readFailed"
        const val STATUS_PERMISSION_DENIED = "permissionDenied"
        const val STATUS_EMPTY = "empty"
        const val STATUS_TOO_LARGE = "tooLarge"
        const val STATUS_CHANGED = "changed"
        val SESSION_NAME = Regex("^[0-9a-f]{32}$")
        val TARGET_NAME = Regex("^[0-9a-f]{32}\\.blob$")
        val MATERIALIZE_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_REQUEST_ID,
            KEY_URI,
            KEY_TARGET_PATH,
            KEY_MAX_BYTES,
            KEY_EXPECTED_BYTES,
        )
        val CANCEL_KEYS = setOf(KEY_PROTOCOL_VERSION, KEY_REQUEST_ID)

        fun response(
            status: String,
            requestId: Int? = null,
            path: String? = null,
            length: Long? = null,
        ): Map<String, Any?> = mapOf(
            KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
            KEY_REQUEST_ID to requestId,
            KEY_STATUS to status,
            KEY_PATH to path,
            KEY_LENGTH to length,
        )
    }
}
