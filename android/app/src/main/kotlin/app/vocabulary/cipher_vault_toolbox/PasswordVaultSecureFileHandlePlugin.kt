package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import android.util.Base64
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileDescriptor
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

internal class PasswordVaultSecureFileHandlePlugin(
    private val context: Context
) {
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val secureRandom = SecureRandom()
    private val handles = mutableMapOf<String, OpenHandle>()
    private val sealedFiles = mutableMapOf<String, SealedFile>()
    private val capturedFiles = mutableMapOf<String, CapturedFile>()
    private val closed = AtomicBoolean(false)
    private var channel: MethodChannel? = null

    fun register(binaryMessenger: BinaryMessenger) {
        val registeredChannel = MethodChannel(binaryMessenger, CHANNEL_NAME)
        channel = registeredChannel
        registeredChannel.setMethodCallHandler { call, result ->
            if (closed.get()) {
                result.success(unavailableResponse(call.method))
                return@setMethodCallHandler
            }
            try {
                executor.execute {
                    val response = try {
                        when (call.method) {
                            METHOD_GET_CAPABILITIES -> capabilities(call.arguments)
                            METHOD_CREATE_EXCLUSIVE -> createExclusive(call)
                            METHOD_WRITE -> write(call)
                            METHOD_FINALIZE -> finalizeHandle(call)
                            METHOD_ABORT -> abort(call)
                            METHOD_RENAME_FINALIZED_NO_REPLACE ->
                                renameFinalizedNoReplace(call)
                            METHOD_RELEASE_FINALIZED -> releaseFinalized(call)
                            METHOD_CAPTURE_EXISTING -> captureExisting(call)
                            METHOD_CAPTURE_EXISTING_METADATA ->
                                captureExistingMetadata(call)
                            METHOD_RENAME_CAPTURED_NO_REPLACE ->
                                renameCapturedNoReplace(call)
                            METHOD_UNLINK_CAPTURED -> unlinkCaptured(call)
                            METHOD_RELEASE_CAPTURED -> releaseCaptured(call)
                            else -> null
                        }
                    } catch (_: Exception) {
                        unavailableResponse(call.method)
                    }
                    mainHandler.post {
                        if (response == null) {
                            result.notImplemented()
                        } else {
                            result.success(response)
                        }
                    }
                }
            } catch (_: RejectedExecutionException) {
                result.success(unavailableResponse(call.method))
            }
        }
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        channel?.setMethodCallHandler(null)
        channel = null
        executor.execute {
            val outstanding = handles.values.toList()
            val captured = capturedFiles.values.toList()
            handles.clear()
            sealedFiles.clear()
            capturedFiles.clear()
            outstanding.forEach(::closeAndRemoveOwnedFile)
            captured.forEach { capture -> tryClose(capture.descriptorOwner) }
        }
        executor.shutdown()
    }

    private fun capabilities(arguments: Any?): Map<String, Any> {
        val valid = parseExactMap(arguments, CAPABILITY_ARGUMENT_KEYS)?.let { map ->
            exactInt(map[ARG_PROTOCOL_VERSION]) == PROTOCOL_VERSION &&
                isValidOpaqueId(map[ARG_REQUEST_ID] as? String)
        } == true
        return mapOf(
            RESULT_PROTOCOL_VERSION to PROTOCOL_VERSION,
            RESULT_SUPPORTED to (valid && PasswordVaultSecureDirectoryNative.isAvailable()),
            RESULT_MAXIMUM_CHUNK_BYTES to MAXIMUM_CHUNK_BYTES,
            RESULT_MAXIMUM_FILE_BYTES to MAXIMUM_FILE_BYTES
        )
    }

    private fun createExclusive(call: MethodCall): Map<String, Any?> {
        val map = parseExactMap(call.arguments, CREATE_ARGUMENT_KEYS)
            ?: return openResponse(STATUS_REJECTED, null)
        if (!validateCommon(map)) {
            return openResponse(STATUS_REJECTED, null)
        }
        val absolutePath = map[ARG_ABSOLUTE_PATH] as? String
            ?: return openResponse(STATUS_REJECTED, null)
        val maximumBytes = exactInt(map[ARG_MAXIMUM_BYTES])
            ?: return openResponse(STATUS_REJECTED, null)
        val trustedPath = resolveTrustedPath(absolutePath)
            ?: return openResponse(STATUS_REJECTED, null)
        if (
            maximumBytes !in 1..MAXIMUM_FILE_BYTES ||
            handles.size + sealedFiles.size + capturedFiles.size >= MAXIMUM_OPEN_HANDLES
        ) {
            return openResponse(STATUS_REJECTED, null)
        }

        val nativeDescriptor = openTrustedDescriptor(trustedPath, exclusive = true)
        if (nativeDescriptor < 0) {
            return when (nativeDescriptor) {
                NATIVE_OPEN_CONFLICT -> openResponse(STATUS_CONFLICT, null)
                NATIVE_OPEN_REJECTED -> openResponse(STATUS_REJECTED, null)
                else -> openResponse(STATUS_UNAVAILABLE, null)
            }
        }
        val descriptorOwner = try {
            ParcelFileDescriptor.adoptFd(nativeDescriptor)
        } catch (_: Exception) {
            closeNativeDescriptor(nativeDescriptor)
            return openResponse(STATUS_UNAVAILABLE, null)
        }
        val descriptor = descriptorOwner.fileDescriptor
        val stat = try {
            Os.fstat(descriptor)
        } catch (_: Exception) {
            tryClose(descriptorOwner)
            return openResponse(STATUS_UNAVAILABLE, null)
        }
        val handle = OpenHandle(
            descriptorOwner = descriptorOwner,
            descriptor = descriptor,
            trustedPath = trustedPath,
            device = stat.st_dev,
            inode = stat.st_ino,
            maximumBytes = maximumBytes
        )
        if (!isRegularFile(stat) || stat.st_size != 0L) {
            closeAndRemoveOwnedFile(handle)
            return openResponse(STATUS_UNAVAILABLE, null)
        }
        val handleId = try {
            newUniqueOpaqueId()
        } catch (_: Exception) {
            null
        }
        if (handleId == null) {
            closeAndRemoveOwnedFile(handle)
            return openResponse(STATUS_UNAVAILABLE, null)
        }
        handles[handleId] = handle
        return openResponse(STATUS_OPENED, handleId)
    }

    private fun write(call: MethodCall): Map<String, Any> {
        val argumentBytes = (call.arguments as? Map<*, *>)?.get(ARG_BYTES) as? ByteArray
        var written = 0
        return try {
            val map = parseExactMap(call.arguments, WRITE_ARGUMENT_KEYS)
                ?: return writeResponse(STATUS_REJECTED, 0)
            if (!validateCommon(map)) {
                return writeResponse(STATUS_REJECTED, 0)
            }
            val handleId = map[ARG_HANDLE_ID] as? String
                ?: return writeResponse(STATUS_REJECTED, 0)
            if (!isValidOpaqueId(handleId)) {
                return writeResponse(STATUS_REJECTED, 0)
            }
            val offset = exactInt(map[ARG_OFFSET])
                ?: return writeResponse(STATUS_REJECTED, 0)
            val bytes = argumentBytes
                ?: return writeResponse(STATUS_REJECTED, 0)
            val handle = handles[handleId]
                ?: return writeResponse(STATUS_REJECTED, 0)
            if (
                offset != handle.offset ||
                bytes.isEmpty() ||
                bytes.size > MAXIMUM_CHUNK_BYTES ||
                handle.offset > handle.maximumBytes - bytes.size
            ) {
                return writeResponse(STATUS_REJECTED, 0)
            }
            var succeeded = false
            try {
                while (written < bytes.size) {
                    val count = Os.write(
                        handle.descriptor,
                        bytes,
                        written,
                        bytes.size - written
                    )
                    if (count <= 0) {
                        break
                    }
                    written += count
                }
                succeeded = written == bytes.size
            } catch (_: Exception) {
                // The exact positive progress is retained below so Dart can
                // finalize or abort this same descriptor without reopening.
            }
            handle.offset += written
            writeResponse(
                if (succeeded) STATUS_WRITTEN else STATUS_UNAVAILABLE,
                written
            )
        } finally {
            argumentBytes?.fill(0)
        }
    }

    private fun finalizeHandle(call: MethodCall): Map<String, Any?> {
        val map = parseExactMap(call.arguments, FINALIZE_ARGUMENT_KEYS)
            ?: return finalizeResponse(STATUS_REJECTED, 0)
        if (!validateCommon(map)) {
            return finalizeResponse(STATUS_REJECTED, 0)
        }
        val handleId = map[ARG_HANDLE_ID] as? String
            ?: return finalizeResponse(STATUS_REJECTED, 0)
        if (!isValidOpaqueId(handleId)) {
            return finalizeResponse(STATUS_REJECTED, 0)
        }
        val expectedLength = exactInt(map[ARG_EXPECTED_LENGTH])
            ?: return finalizeResponse(STATUS_REJECTED, 0)
        val handle = handles.remove(handleId)
            ?: return finalizeResponse(STATUS_REJECTED, 0)
        var finalized = false
        try {
            if (expectedLength != handle.offset || expectedLength <= 0) {
                return finalizeResponse(STATUS_REJECTED, handle.offset)
            }
            Os.fsync(handle.descriptor)
            val descriptorStat = Os.fstat(handle.descriptor)
            if (
                !isRegularFile(descriptorStat) ||
                !sameFile(handle, descriptorStat) ||
                descriptorStat.st_size != expectedLength.toLong() ||
                verifyTrustedIdentity(
                    handle.trustedPath,
                    handle.device,
                    handle.inode,
                    expectedLength.toLong()
                ) != NATIVE_RENAMED_DURABLE
            ) {
                return finalizeResponse(STATUS_UNAVAILABLE, descriptorStat.st_size.toInt())
            }
            val sealedId = newUniqueOpaqueId()
            if (sealedId == null) {
                finalized = true
                return finalizeResponse(STATUS_UNAVAILABLE, expectedLength)
            }
            sealedFiles[sealedId] = SealedFile(
                trustedPath = handle.trustedPath,
                device = handle.device,
                inode = handle.inode,
                length = expectedLength.toLong()
            )
            finalized = true
            return finalizeResponse(STATUS_FINALIZED, expectedLength, sealedId)
        } catch (_: Exception) {
            return finalizeResponse(STATUS_UNAVAILABLE, handle.offset)
        } finally {
            tryClose(handle.descriptorOwner)
            if (!finalized) {
                removeOwnedPath(handle)
            }
        }
    }

    private fun abort(call: MethodCall): Map<String, Any> {
        val map = parseExactMap(call.arguments, ABORT_ARGUMENT_KEYS)
            ?: return abortResponse(STATUS_REJECTED)
        if (!validateCommon(map)) {
            return abortResponse(STATUS_REJECTED)
        }
        val handleId = map[ARG_HANDLE_ID] as? String
            ?: return abortResponse(STATUS_REJECTED)
        if (!isValidOpaqueId(handleId)) {
            return abortResponse(STATUS_REJECTED)
        }
        val handle = handles.remove(handleId)
            ?: return abortResponse(STATUS_ALREADY_CLOSED)
        closeAndRemoveOwnedFile(handle)
        return abortResponse(STATUS_ABORTED)
    }

    private fun renameFinalizedNoReplace(call: MethodCall): Map<String, Any> {
        val map = parseExactMap(call.arguments, RENAME_FINALIZED_ARGUMENT_KEYS)
            ?: return renameResponse(STATUS_REJECTED, false)
        if (!validateCommon(map)) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val sealedId = map[ARG_SEALED_ID] as? String
            ?: return renameResponse(STATUS_REJECTED, false)
        val targetAbsolutePath = map[ARG_TARGET_ABSOLUTE_PATH] as? String
            ?: return renameResponse(STATUS_REJECTED, false)
        val targetTrustedPath = resolveTrustedPath(targetAbsolutePath)
            ?: return renameResponse(STATUS_REJECTED, false)
        if (!isValidOpaqueId(sealedId)) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val sealed = sealedFiles[sealedId]
            ?: return renameResponse(STATUS_REJECTED, false)
        if (targetTrustedPath.rootAbsolutePath != sealed.trustedPath.rootAbsolutePath) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val nativeResult = try {
            if (!PasswordVaultSecureDirectoryNative.isAvailable()) {
                NATIVE_UNAVAILABLE
            } else {
                withTrustedRenameBytes(
                    sealed.trustedPath,
                    targetTrustedPath
                ) { rootPathUtf8, sourcePathUtf8, targetPathUtf8 ->
                    PasswordVaultSecureDirectoryNative.renameNoReplace(
                        rootPathUtf8,
                        sourcePathUtf8,
                        targetPathUtf8,
                        sealed.device,
                        sealed.inode,
                        sealed.length
                    )
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            NATIVE_UNAVAILABLE
        } catch (_: SecurityException) {
            NATIVE_UNAVAILABLE
        } catch (_: Exception) {
            NATIVE_UNAVAILABLE
        }
        return when (nativeResult) {
            NATIVE_RENAMED_DURABLE -> {
                sealedFiles.remove(sealedId)
                renameResponse(STATUS_RENAMED, true)
            }
            NATIVE_CONFLICT -> renameResponse(STATUS_CONFLICT, false)
            NATIVE_SOURCE_REJECTED -> {
                sealedFiles.remove(sealedId)
                renameResponse(STATUS_REJECTED, true)
            }
            NATIVE_RENAMED_INDETERMINATE -> {
                sealedFiles.remove(sealedId)
                renameResponse(STATUS_RENAMED_INDETERMINATE, true)
            }
            else -> renameResponse(STATUS_UNAVAILABLE, false)
        }
    }

    private fun releaseFinalized(call: MethodCall): Map<String, Any> {
        val map = parseExactMap(call.arguments, RELEASE_FINALIZED_ARGUMENT_KEYS)
            ?: return abortResponse(STATUS_REJECTED)
        if (!validateCommon(map)) {
            return abortResponse(STATUS_REJECTED)
        }
        val sealedId = map[ARG_SEALED_ID] as? String
            ?: return abortResponse(STATUS_REJECTED)
        if (!isValidOpaqueId(sealedId)) {
            return abortResponse(STATUS_REJECTED)
        }
        return if (sealedFiles.remove(sealedId) == null) {
            abortResponse(STATUS_ALREADY_CLOSED)
        } else {
            abortResponse(STATUS_RELEASED)
        }
    }

    private fun captureExisting(call: MethodCall): Map<String, Any?> {
        val map = parseExactMap(call.arguments, CAPTURE_EXISTING_ARGUMENT_KEYS)
            ?: return captureResponse(STATUS_REJECTED, null)
        if (!validateCommon(map)) {
            return captureResponse(STATUS_REJECTED, null)
        }
        val absolutePath = map[ARG_ABSOLUTE_PATH] as? String
            ?: return captureResponse(STATUS_REJECTED, null)
        val expectedLength = exactInt(map[ARG_EXPECTED_LENGTH])
            ?: return captureResponse(STATUS_REJECTED, null)
        val expectedSha256Hex = map[ARG_EXPECTED_SHA256_HEX] as? String
            ?: return captureResponse(STATUS_REJECTED, null)
        val trustedPath = resolveTrustedPath(absolutePath)
            ?: return captureResponse(STATUS_REJECTED, null)
        if (
            expectedLength !in 1..MAXIMUM_FILE_BYTES ||
            !isValidSha256Hex(expectedSha256Hex) ||
            handles.size + sealedFiles.size + capturedFiles.size >= MAXIMUM_OPEN_HANDLES
        ) {
            return captureResponse(STATUS_REJECTED, null)
        }

        val nativeDescriptor = openTrustedDescriptor(trustedPath, exclusive = false)
        if (nativeDescriptor < 0) {
            return when (nativeDescriptor) {
                NATIVE_OPEN_CONFLICT -> captureResponse(STATUS_CONFLICT, null)
                NATIVE_OPEN_REJECTED -> captureResponse(STATUS_REJECTED, null)
                else -> captureResponse(STATUS_UNAVAILABLE, null)
            }
        }
        val descriptorOwner = try {
            ParcelFileDescriptor.adoptFd(nativeDescriptor)
        } catch (_: Exception) {
            closeNativeDescriptor(nativeDescriptor)
            return captureResponse(STATUS_UNAVAILABLE, null)
        }
        val descriptor = descriptorOwner.fileDescriptor
        val scratch = ByteArray(minOf(MAXIMUM_CHUNK_BYTES, expectedLength))
        var expectedDigest: ByteArray? = null
        var actualDigest: ByteArray? = null
        var descriptorTransferred = false
        try {
            val initialStat = Os.fstat(descriptor)
            if (
                !isRegularFile(initialStat) ||
                initialStat.st_size != expectedLength.toLong() ||
                verifyTrustedIdentity(
                    trustedPath,
                    initialStat.st_dev,
                    initialStat.st_ino,
                    expectedLength.toLong()
                ) != NATIVE_RENAMED_DURABLE
            ) {
                return captureResponse(STATUS_CONFLICT, null)
            }
            val digest = MessageDigest.getInstance("SHA-256")
            var offset = 0
            while (offset < expectedLength) {
                val requested = minOf(scratch.size, expectedLength - offset)
                val count = Os.read(descriptor, scratch, 0, requested)
                if (count <= 0) {
                    return captureResponse(STATUS_CONFLICT, null)
                }
                digest.update(scratch, 0, count)
                scratch.fill(0, 0, count)
                offset += count
            }
            if (Os.read(descriptor, scratch, 0, 1) != 0) {
                return captureResponse(STATUS_CONFLICT, null)
            }
            val descriptorStat = Os.fstat(descriptor)
            if (
                !isRegularFile(descriptorStat) ||
                descriptorStat.st_dev != initialStat.st_dev ||
                descriptorStat.st_ino != initialStat.st_ino ||
                descriptorStat.st_size != expectedLength.toLong() ||
                verifyTrustedIdentity(
                    trustedPath,
                    initialStat.st_dev,
                    initialStat.st_ino,
                    expectedLength.toLong()
                ) != NATIVE_RENAMED_DURABLE
            ) {
                return captureResponse(STATUS_CONFLICT, null)
            }
            expectedDigest = decodeSha256Hex(expectedSha256Hex)
                ?: return captureResponse(STATUS_REJECTED, null)
            actualDigest = digest.digest()
            if (!MessageDigest.isEqual(actualDigest, expectedDigest)) {
                return captureResponse(STATUS_CONFLICT, null)
            }
            val captureId = newUniqueOpaqueId()
                ?: return captureResponse(STATUS_UNAVAILABLE, null)
            capturedFiles[captureId] = CapturedFile(
                descriptorOwner = descriptorOwner,
                descriptor = descriptor,
                trustedPath = trustedPath,
                device = initialStat.st_dev,
                inode = initialStat.st_ino,
                length = expectedLength.toLong()
            )
            descriptorTransferred = true
            return captureResponse(STATUS_CAPTURED, captureId)
        } catch (_: Exception) {
            return captureResponse(STATUS_UNAVAILABLE, null)
        } finally {
            scratch.fill(0)
            expectedDigest?.fill(0)
            actualDigest?.fill(0)
            if (!descriptorTransferred) {
                tryClose(descriptorOwner)
            }
        }
    }

    private fun captureExistingMetadata(call: MethodCall): Map<String, Any?> {
        val map = parseExactMap(call.arguments, CAPTURE_EXISTING_METADATA_ARGUMENT_KEYS)
            ?: return captureResponse(STATUS_REJECTED, null)
        if (!validateCommon(map)) {
            return captureResponse(STATUS_REJECTED, null)
        }
        val absolutePath = map[ARG_ABSOLUTE_PATH] as? String
            ?: return captureResponse(STATUS_REJECTED, null)
        val expectedLength = exactLong(map[ARG_EXPECTED_LENGTH])
            ?: return captureResponse(STATUS_REJECTED, null)
        val trustedPath = resolveTrustedPath(absolutePath)
            ?: return captureResponse(STATUS_REJECTED, null)
        if (
            handles.size + sealedFiles.size + capturedFiles.size >= MAXIMUM_OPEN_HANDLES
        ) {
            return captureResponse(STATUS_REJECTED, null)
        }

        val nativeDescriptor = openTrustedDescriptor(trustedPath, exclusive = false)
        if (nativeDescriptor < 0) {
            return when (nativeDescriptor) {
                NATIVE_OPEN_CONFLICT -> captureResponse(STATUS_CONFLICT, null)
                NATIVE_OPEN_REJECTED -> captureResponse(STATUS_REJECTED, null)
                else -> captureResponse(STATUS_UNAVAILABLE, null)
            }
        }
        val descriptorOwner = try {
            ParcelFileDescriptor.adoptFd(nativeDescriptor)
        } catch (_: Exception) {
            closeNativeDescriptor(nativeDescriptor)
            return captureResponse(STATUS_UNAVAILABLE, null)
        }
        val descriptor = descriptorOwner.fileDescriptor
        var descriptorTransferred = false
        try {
            val descriptorStat = Os.fstat(descriptor)
            if (
                !isRegularFile(descriptorStat) ||
                descriptorStat.st_size != expectedLength ||
                verifyTrustedIdentity(
                    trustedPath,
                    descriptorStat.st_dev,
                    descriptorStat.st_ino,
                    expectedLength
                ) != NATIVE_RENAMED_DURABLE
            ) {
                return captureResponse(STATUS_CONFLICT, null)
            }
            val captureId = newUniqueOpaqueId()
                ?: return captureResponse(STATUS_UNAVAILABLE, null)
            capturedFiles[captureId] = CapturedFile(
                descriptorOwner = descriptorOwner,
                descriptor = descriptor,
                trustedPath = trustedPath,
                device = descriptorStat.st_dev,
                inode = descriptorStat.st_ino,
                length = expectedLength
            )
            descriptorTransferred = true
            return captureResponse(STATUS_CAPTURED, captureId)
        } catch (_: Exception) {
            return captureResponse(STATUS_UNAVAILABLE, null)
        } finally {
            if (!descriptorTransferred) {
                tryClose(descriptorOwner)
            }
        }
    }

    private fun renameCapturedNoReplace(call: MethodCall): Map<String, Any> {
        val map = parseExactMap(call.arguments, RENAME_CAPTURED_ARGUMENT_KEYS)
            ?: return renameResponse(STATUS_REJECTED, false)
        if (!validateCommon(map)) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val captureId = map[ARG_CAPTURE_ID] as? String
            ?: return renameResponse(STATUS_REJECTED, false)
        val targetAbsolutePath = map[ARG_TARGET_ABSOLUTE_PATH] as? String
            ?: return renameResponse(STATUS_REJECTED, false)
        val targetTrustedPath = resolveTrustedPath(targetAbsolutePath)
            ?: return renameResponse(STATUS_REJECTED, false)
        if (!isValidOpaqueId(captureId)) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val capture = capturedFiles[captureId]
            ?: return renameResponse(STATUS_REJECTED, false)
        if (targetTrustedPath.rootAbsolutePath != capture.trustedPath.rootAbsolutePath) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val descriptorStat = try {
            Os.fstat(capture.descriptor)
        } catch (_: Exception) {
            removeCaptured(captureId)
            return renameResponse(STATUS_SOURCE_CHANGED, true)
        }
        if (!sameFile(capture, descriptorStat) || !isRegularFile(descriptorStat)) {
            removeCaptured(captureId)
            return renameResponse(STATUS_SOURCE_CHANGED, true)
        }
        val nativeResult = try {
            if (!PasswordVaultSecureDirectoryNative.isAvailable()) {
                NATIVE_UNAVAILABLE
            } else {
                withTrustedRenameBytes(
                    capture.trustedPath,
                    targetTrustedPath
                ) { rootPathUtf8, sourcePathUtf8, targetPathUtf8 ->
                    PasswordVaultSecureDirectoryNative.renameNoReplace(
                        rootPathUtf8,
                        sourcePathUtf8,
                        targetPathUtf8,
                        capture.device,
                        capture.inode,
                        capture.length
                    )
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            NATIVE_UNAVAILABLE
        } catch (_: SecurityException) {
            NATIVE_UNAVAILABLE
        } catch (_: Exception) {
            NATIVE_UNAVAILABLE
        }
        return when (nativeResult) {
            NATIVE_RENAMED_DURABLE -> {
                removeCaptured(captureId)
                renameResponse(STATUS_RENAMED, true)
            }
            NATIVE_CONFLICT -> renameResponse(STATUS_CONFLICT, false)
            NATIVE_SOURCE_REJECTED -> {
                removeCaptured(captureId)
                renameResponse(STATUS_SOURCE_CHANGED, true)
            }
            NATIVE_RENAMED_INDETERMINATE -> {
                removeCaptured(captureId)
                renameResponse(STATUS_RENAMED_INDETERMINATE, true)
            }
            else -> renameResponse(STATUS_UNAVAILABLE, false)
        }
    }

    private fun unlinkCaptured(call: MethodCall): Map<String, Any> {
        val map = parseExactMap(call.arguments, UNLINK_CAPTURED_ARGUMENT_KEYS)
            ?: return renameResponse(STATUS_REJECTED, false)
        if (!validateCommon(map)) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val captureId = map[ARG_CAPTURE_ID] as? String
            ?: return renameResponse(STATUS_REJECTED, false)
        if (!isValidOpaqueId(captureId)) {
            return renameResponse(STATUS_REJECTED, false)
        }
        val capture = capturedFiles[captureId]
            ?: return renameResponse(STATUS_REJECTED, false)
        val descriptorStat = try {
            Os.fstat(capture.descriptor)
        } catch (_: Exception) {
            removeCaptured(captureId)
            return renameResponse(STATUS_SOURCE_CHANGED, true)
        }
        if (!sameFile(capture, descriptorStat) || !isRegularFile(descriptorStat)) {
            removeCaptured(captureId)
            return renameResponse(STATUS_SOURCE_CHANGED, true)
        }
        val nativeResult = try {
            if (!PasswordVaultSecureDirectoryNative.isAvailable()) {
                NATIVE_UNAVAILABLE
            } else {
                withTrustedPathBytes(capture.trustedPath) { rootPathUtf8, relativePathUtf8 ->
                    PasswordVaultSecureDirectoryNative.unlinkIdentity(
                        rootPathUtf8,
                        relativePathUtf8,
                        capture.device,
                        capture.inode,
                        capture.length
                    )
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            NATIVE_UNAVAILABLE
        } catch (_: SecurityException) {
            NATIVE_UNAVAILABLE
        } catch (_: Exception) {
            NATIVE_UNAVAILABLE
        }
        return when (nativeResult) {
            NATIVE_RENAMED_DURABLE -> {
                removeCaptured(captureId)
                renameResponse(STATUS_UNLINKED, true)
            }
            NATIVE_SOURCE_REJECTED -> {
                removeCaptured(captureId)
                renameResponse(STATUS_SOURCE_CHANGED, true)
            }
            NATIVE_RENAMED_INDETERMINATE -> {
                removeCaptured(captureId)
                renameResponse(STATUS_UNLINKED_INDETERMINATE, true)
            }
            else -> renameResponse(STATUS_UNAVAILABLE, false)
        }
    }

    private fun releaseCaptured(call: MethodCall): Map<String, Any> {
        val map = parseExactMap(call.arguments, RELEASE_CAPTURED_ARGUMENT_KEYS)
            ?: return abortResponse(STATUS_REJECTED)
        if (!validateCommon(map)) {
            return abortResponse(STATUS_REJECTED)
        }
        val captureId = map[ARG_CAPTURE_ID] as? String
            ?: return abortResponse(STATUS_REJECTED)
        if (!isValidOpaqueId(captureId)) {
            return abortResponse(STATUS_REJECTED)
        }
        return if (removeCaptured(captureId)) {
            abortResponse(STATUS_RELEASED)
        } else {
            abortResponse(STATUS_ALREADY_CLOSED)
        }
    }

    private fun removeCaptured(captureId: String): Boolean {
        val capture = capturedFiles.remove(captureId) ?: return false
        tryClose(capture.descriptorOwner)
        return true
    }

    private fun closeAndRemoveOwnedFile(handle: OpenHandle) {
        tryClose(handle.descriptorOwner)
        removeOwnedPath(handle)
    }

    private fun removeOwnedPath(handle: OpenHandle) {
        try {
            withTrustedPathBytes(handle.trustedPath) { rootPathUtf8, relativePathUtf8 ->
                PasswordVaultSecureDirectoryNative.unlinkIdentity(
                    rootPathUtf8,
                    relativePathUtf8,
                    handle.device,
                    handle.inode,
                    handle.offset.toLong()
                )
            }
        } catch (_: Exception) {
            // Never delete a path whose identity cannot be proven.
        }
    }

    private fun sameFile(handle: OpenHandle, stat: StructStat): Boolean {
        return stat.st_dev == handle.device && stat.st_ino == handle.inode
    }

    private fun sameFile(capture: CapturedFile, stat: StructStat): Boolean {
        return stat.st_dev == capture.device &&
            stat.st_ino == capture.inode &&
            stat.st_size == capture.length
    }

    private fun isRegularFile(stat: StructStat): Boolean {
        return stat.st_mode and OsConstants.S_IFMT == OsConstants.S_IFREG
    }

    private fun resolveTrustedPath(value: String): TrustedPath? {
        if (
            value.isEmpty() ||
            value.length > MAXIMUM_PATH_CODE_UNITS ||
            value.indexOf('\u0000') >= 0
        ) {
            return null
        }
        val file = File(value)
        if (!file.isAbsolute || file.name in setOf("", ".", "..")) {
            return null
        }
        val parent = file.parentFile ?: return null
        val canonicalParent = try {
            parent.canonicalFile
        } catch (_: Exception) {
            return null
        }
        val pathRoot = allowedRoots()
            .sortedByDescending { candidate -> candidate.absolute.path.length }
            .firstOrNull { candidate ->
                file.parent == candidate.absolute.path ||
                    file.parent?.startsWith(candidate.absolute.path + File.separator) == true
            } ?: return null
        val relativeParent = if (file.parent == pathRoot.absolute.path) {
            ""
        } else {
            file.parent!!.substring(pathRoot.absolute.path.length + 1)
        }
        // path_provider may report Android's /data/user/0 alias while File.canonicalFile
        // resolves it to /data/data. Accept that root alias, but reject symlinks
        // introduced below the app-private root by requiring the same suffix.
        val expectedCanonicalParent = File(pathRoot.canonical, relativeParent).absolutePath
        if (canonicalParent.path != expectedCanonicalParent) {
            return null
        }
        val relativePath = if (relativeParent.isEmpty()) {
            file.name
        } else {
            relativeParent + File.separator + file.name
        }
        if (
            relativePath.isEmpty() ||
            relativePath.startsWith(File.separator) ||
            relativePath.split(File.separatorChar).any { component ->
                component.isEmpty() || component == "." || component == ".."
            }
        ) {
            return null
        }
        return TrustedPath(
            absolutePath = File(canonicalParent, file.name).absolutePath,
            rootAbsolutePath = pathRoot.absolute.path,
            relativePath = relativePath
        )
    }

    private fun allowedRoots(): List<AllowedRoot> {
        return listOf(context.filesDir, context.noBackupFilesDir, context.cacheDir)
            .mapNotNull { root ->
                try {
                    AllowedRoot(root.absoluteFile, root.canonicalFile)
                } catch (_: Exception) {
                    null
                }
            }
    }

    private fun openTrustedDescriptor(
        trustedPath: TrustedPath,
        exclusive: Boolean
    ): Int {
        return try {
            if (!PasswordVaultSecureDirectoryNative.isAvailable()) {
                NATIVE_OPEN_UNAVAILABLE
            } else {
                withTrustedPathBytes(trustedPath) { rootPathUtf8, relativePathUtf8 ->
                    if (exclusive) {
                        PasswordVaultSecureDirectoryNative.openTrustedExclusive(
                            rootPathUtf8,
                            relativePathUtf8
                        )
                    } else {
                        PasswordVaultSecureDirectoryNative.openTrustedExisting(
                            rootPathUtf8,
                            relativePathUtf8
                        )
                    }
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            NATIVE_OPEN_UNAVAILABLE
        } catch (_: SecurityException) {
            NATIVE_OPEN_UNAVAILABLE
        } catch (_: Exception) {
            NATIVE_OPEN_UNAVAILABLE
        }
    }

    private fun closeNativeDescriptor(descriptor: Int) {
        try {
            PasswordVaultSecureDirectoryNative.closeTrustedDescriptor(descriptor)
        } catch (_: Exception) {
            // Process teardown closes a descriptor if adoption failed and the
            // native close bridge itself is unavailable.
        }
    }

    private fun verifyTrustedIdentity(
        trustedPath: TrustedPath,
        expectedDevice: Long,
        expectedInode: Long,
        expectedLength: Long
    ): Int {
        return try {
            if (!PasswordVaultSecureDirectoryNative.isAvailable()) {
                NATIVE_UNAVAILABLE
            } else {
                withTrustedPathBytes(trustedPath) { rootPathUtf8, relativePathUtf8 ->
                    PasswordVaultSecureDirectoryNative.verifyTrustedIdentity(
                        rootPathUtf8,
                        relativePathUtf8,
                        expectedDevice,
                        expectedInode,
                        expectedLength
                    )
                }
            }
        } catch (_: UnsatisfiedLinkError) {
            NATIVE_UNAVAILABLE
        } catch (_: SecurityException) {
            NATIVE_UNAVAILABLE
        } catch (_: Exception) {
            NATIVE_UNAVAILABLE
        }
    }

    private fun <T> withTrustedPathBytes(
        trustedPath: TrustedPath,
        operation: (ByteArray, ByteArray) -> T
    ): T {
        val rootPathUtf8 = trustedPath.rootAbsolutePath.toByteArray(Charsets.UTF_8)
        val relativePathUtf8 = trustedPath.relativePath.toByteArray(Charsets.UTF_8)
        return try {
            operation(rootPathUtf8, relativePathUtf8)
        } finally {
            rootPathUtf8.fill(0)
            relativePathUtf8.fill(0)
        }
    }

    private fun <T> withTrustedRenameBytes(
        source: TrustedPath,
        target: TrustedPath,
        operation: (ByteArray, ByteArray, ByteArray) -> T
    ): T {
        val rootPathUtf8 = source.rootAbsolutePath.toByteArray(Charsets.UTF_8)
        val sourcePathUtf8 = source.relativePath.toByteArray(Charsets.UTF_8)
        val targetPathUtf8 = target.relativePath.toByteArray(Charsets.UTF_8)
        return try {
            operation(rootPathUtf8, sourcePathUtf8, targetPathUtf8)
        } finally {
            rootPathUtf8.fill(0)
            sourcePathUtf8.fill(0)
            targetPathUtf8.fill(0)
        }
    }

    private fun validateCommon(map: Map<*, *>): Boolean {
        return exactInt(map[ARG_PROTOCOL_VERSION]) == PROTOCOL_VERSION &&
            isValidOpaqueId(map[ARG_REQUEST_ID] as? String)
    }

    private fun parseExactMap(arguments: Any?, keys: Set<String>): Map<*, *>? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.size != keys.size || map.keys.any { it !is String || it !in keys }) {
            return null
        }
        return map
    }

    private fun exactInt(value: Any?): Int? {
        return when (value) {
            is Int -> value.takeIf { it >= 0 }
            is Long -> value.takeIf { it in 0..Int.MAX_VALUE }?.toInt()
            else -> null
        }
    }

    private fun exactLong(value: Any?): Long? {
        return when (value) {
            is Int -> value.takeIf { it >= 0 }?.toLong()
            is Long -> value.takeIf { it >= 0 }
            else -> null
        }
    }

    private fun isValidOpaqueId(value: String?): Boolean {
        return value != null &&
            value.length in MINIMUM_OPAQUE_ID_LENGTH..MAXIMUM_OPAQUE_ID_LENGTH &&
            value.all { character ->
                character in 'a'..'z' ||
                    character in 'A'..'Z' ||
                    character in '0'..'9' ||
                    character == '_' ||
                    character == '-'
            }
    }

    private fun isValidSha256Hex(value: String): Boolean {
        return value.length == SHA256_HEX_LENGTH && value.all { character ->
            character in '0'..'9' || character in 'a'..'f'
        }
    }

    private fun decodeSha256Hex(value: String): ByteArray? {
        if (!isValidSha256Hex(value)) {
            return null
        }
        val decoded = ByteArray(SHA256_BYTES)
        for (index in decoded.indices) {
            val high = hexNibble(value[index * 2]) ?: return null
            val low = hexNibble(value[index * 2 + 1]) ?: return null
            decoded[index] = ((high shl 4) or low).toByte()
        }
        return decoded
    }

    private fun hexNibble(value: Char): Int? = when (value) {
        in '0'..'9' -> value.code - '0'.code
        in 'a'..'f' -> value.code - 'a'.code + 10
        else -> null
    }

    private fun newUniqueOpaqueId(): String? {
        repeat(MAXIMUM_HANDLE_ID_ATTEMPTS) {
            val candidate = newHandleId()
            if (
                !handles.containsKey(candidate) &&
                !sealedFiles.containsKey(candidate) &&
                !capturedFiles.containsKey(candidate)
            ) {
                return candidate
            }
        }
        return null
    }

    private fun newHandleId(): String {
        val bytes = ByteArray(HANDLE_ID_BYTES)
        return try {
            secureRandom.nextBytes(bytes)
            Base64.encodeToString(
                bytes,
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
            )
        } finally {
            bytes.fill(0)
        }
    }

    private fun tryClose(descriptorOwner: ParcelFileDescriptor) {
        try {
            descriptorOwner.close()
        } catch (_: Exception) {
            // The descriptor is removed from the ownership map regardless.
        }
    }

    private fun openResponse(status: String, handleId: String?): Map<String, Any?> =
        mapOf(
            RESULT_PROTOCOL_VERSION to PROTOCOL_VERSION,
            RESULT_STATUS to status,
            RESULT_HANDLE_ID to handleId
        )

    private fun writeResponse(status: String, writtenBytes: Int): Map<String, Any> =
        mapOf(
            RESULT_PROTOCOL_VERSION to PROTOCOL_VERSION,
            RESULT_STATUS to status,
            RESULT_WRITTEN_BYTES to writtenBytes.coerceAtLeast(0)
        )

    private fun finalizeResponse(
        status: String,
        length: Int,
        sealedId: String? = null
    ): Map<String, Any?> =
        mapOf(
            RESULT_PROTOCOL_VERSION to PROTOCOL_VERSION,
            RESULT_STATUS to status,
            RESULT_LENGTH to length.coerceAtLeast(0),
            RESULT_SEALED_ID to sealedId
        )

    private fun abortResponse(status: String): Map<String, Any> =
        mapOf(
            RESULT_PROTOCOL_VERSION to PROTOCOL_VERSION,
            RESULT_STATUS to status
        )

    private fun renameResponse(status: String, consumed: Boolean): Map<String, Any> =
        mapOf(
            RESULT_PROTOCOL_VERSION to PROTOCOL_VERSION,
            RESULT_STATUS to status,
            RESULT_CONSUMED to consumed
        )

    private fun captureResponse(status: String, captureId: String?): Map<String, Any?> =
        mapOf(
            RESULT_PROTOCOL_VERSION to PROTOCOL_VERSION,
            RESULT_STATUS to status,
            RESULT_CAPTURE_ID to captureId
        )

    private fun unavailableResponse(method: String): Map<String, Any?> {
        return when (method) {
            METHOD_CREATE_EXCLUSIVE -> openResponse(STATUS_UNAVAILABLE, null)
            METHOD_WRITE -> writeResponse(STATUS_UNAVAILABLE, 0)
            METHOD_FINALIZE -> finalizeResponse(STATUS_UNAVAILABLE, 0)
            METHOD_ABORT -> abortResponse(STATUS_UNAVAILABLE)
            METHOD_RENAME_FINALIZED_NO_REPLACE ->
                renameResponse(STATUS_UNAVAILABLE, false)
            METHOD_RELEASE_FINALIZED -> abortResponse(STATUS_UNAVAILABLE)
            METHOD_CAPTURE_EXISTING -> captureResponse(STATUS_UNAVAILABLE, null)
            METHOD_CAPTURE_EXISTING_METADATA ->
                captureResponse(STATUS_UNAVAILABLE, null)
            METHOD_RENAME_CAPTURED_NO_REPLACE ->
                renameResponse(STATUS_UNAVAILABLE, false)
            METHOD_UNLINK_CAPTURED -> renameResponse(STATUS_UNAVAILABLE, false)
            METHOD_RELEASE_CAPTURED -> abortResponse(STATUS_UNAVAILABLE)
            else -> mapOf<String, Any?>()
        }
    }

    private data class OpenHandle(
        val descriptorOwner: ParcelFileDescriptor,
        val descriptor: FileDescriptor,
        val trustedPath: TrustedPath,
        val device: Long,
        val inode: Long,
        val maximumBytes: Int,
        var offset: Int = 0
    )

    private data class SealedFile(
        val trustedPath: TrustedPath,
        val device: Long,
        val inode: Long,
        val length: Long
    )

    private data class CapturedFile(
        val descriptorOwner: ParcelFileDescriptor,
        val descriptor: FileDescriptor,
        val trustedPath: TrustedPath,
        val device: Long,
        val inode: Long,
        val length: Long
    )

    private data class TrustedPath(
        val absolutePath: String,
        val rootAbsolutePath: String,
        val relativePath: String
    )

    private data class AllowedRoot(
        val absolute: File,
        val canonical: File
    )

    private companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/secure_file_handle"
        const val PROTOCOL_VERSION = 1
        const val MAXIMUM_CHUNK_BYTES = 64 * 1024
        const val MAXIMUM_FILE_BYTES = 16 * 1024 * 1024
        const val MAXIMUM_OPEN_HANDLES = 4
        const val MAXIMUM_PATH_CODE_UNITS = 4096
        const val HANDLE_ID_BYTES = 32
        const val MAXIMUM_HANDLE_ID_ATTEMPTS = 8
        const val MINIMUM_OPAQUE_ID_LENGTH = 22
        const val MAXIMUM_OPAQUE_ID_LENGTH = 128
        const val SHA256_BYTES = 32
        const val SHA256_HEX_LENGTH = SHA256_BYTES * 2

        const val METHOD_GET_CAPABILITIES = "getCapabilities"
        const val METHOD_CREATE_EXCLUSIVE = "createExclusive"
        const val METHOD_WRITE = "write"
        const val METHOD_FINALIZE = "finalize"
        const val METHOD_ABORT = "abort"
        const val METHOD_RENAME_FINALIZED_NO_REPLACE = "renameFinalizedNoReplace"
        const val METHOD_RELEASE_FINALIZED = "releaseFinalized"
        const val METHOD_CAPTURE_EXISTING = "captureExisting"
        const val METHOD_CAPTURE_EXISTING_METADATA = "captureExistingMetadata"
        const val METHOD_RENAME_CAPTURED_NO_REPLACE = "renameCapturedNoReplace"
        const val METHOD_UNLINK_CAPTURED = "unlinkCaptured"
        const val METHOD_RELEASE_CAPTURED = "releaseCaptured"

        const val ARG_PROTOCOL_VERSION = "protocolVersion"
        const val ARG_REQUEST_ID = "requestId"
        const val ARG_ABSOLUTE_PATH = "absolutePath"
        const val ARG_MAXIMUM_BYTES = "maximumBytes"
        const val ARG_HANDLE_ID = "handleId"
        const val ARG_OFFSET = "offset"
        const val ARG_BYTES = "bytes"
        const val ARG_EXPECTED_LENGTH = "expectedLength"
        const val ARG_SEALED_ID = "sealedId"
        const val ARG_TARGET_ABSOLUTE_PATH = "targetAbsolutePath"
        const val ARG_EXPECTED_SHA256_HEX = "expectedSha256Hex"
        const val ARG_CAPTURE_ID = "captureId"

        const val RESULT_PROTOCOL_VERSION = "protocolVersion"
        const val RESULT_SUPPORTED = "supported"
        const val RESULT_MAXIMUM_CHUNK_BYTES = "maximumChunkBytes"
        const val RESULT_MAXIMUM_FILE_BYTES = "maximumFileBytes"
        const val RESULT_STATUS = "status"
        const val RESULT_HANDLE_ID = "handleId"
        const val RESULT_WRITTEN_BYTES = "writtenBytes"
        const val RESULT_LENGTH = "length"
        const val RESULT_SEALED_ID = "sealedId"
        const val RESULT_CONSUMED = "consumed"
        const val RESULT_CAPTURE_ID = "captureId"

        const val STATUS_OPENED = "opened"
        const val STATUS_WRITTEN = "written"
        const val STATUS_FINALIZED = "finalized"
        const val STATUS_ABORTED = "aborted"
        const val STATUS_ALREADY_CLOSED = "alreadyClosed"
        const val STATUS_CONFLICT = "conflict"
        const val STATUS_REJECTED = "rejected"
        const val STATUS_UNAVAILABLE = "unavailable"
        const val STATUS_RENAMED = "renamed"
        const val STATUS_RENAMED_INDETERMINATE = "renamedIndeterminate"
        const val STATUS_RELEASED = "released"
        const val STATUS_CAPTURED = "captured"
        const val STATUS_SOURCE_CHANGED = "sourceChanged"
        const val STATUS_UNLINKED = "unlinked"
        const val STATUS_UNLINKED_INDETERMINATE = "unlinkedIndeterminate"

        const val NATIVE_RENAMED_DURABLE = 0
        const val NATIVE_CONFLICT = 1
        const val NATIVE_SOURCE_REJECTED = 2
        const val NATIVE_RENAMED_INDETERMINATE = 3
        const val NATIVE_UNAVAILABLE = 4
        const val NATIVE_OPEN_CONFLICT = -1
        const val NATIVE_OPEN_UNAVAILABLE = -2
        const val NATIVE_OPEN_REJECTED = -3

        val CAPABILITY_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID
        )
        val CREATE_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_ABSOLUTE_PATH,
            ARG_MAXIMUM_BYTES
        )
        val WRITE_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_HANDLE_ID,
            ARG_OFFSET,
            ARG_BYTES
        )
        val FINALIZE_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_HANDLE_ID,
            ARG_EXPECTED_LENGTH
        )
        val ABORT_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_HANDLE_ID
        )
        val RENAME_FINALIZED_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_SEALED_ID,
            ARG_TARGET_ABSOLUTE_PATH
        )
        val RELEASE_FINALIZED_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_SEALED_ID
        )
        val CAPTURE_EXISTING_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_ABSOLUTE_PATH,
            ARG_EXPECTED_LENGTH,
            ARG_EXPECTED_SHA256_HEX
        )
        val CAPTURE_EXISTING_METADATA_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_ABSOLUTE_PATH,
            ARG_EXPECTED_LENGTH
        )
        val RENAME_CAPTURED_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_CAPTURE_ID,
            ARG_TARGET_ABSOLUTE_PATH
        )
        val RELEASE_CAPTURED_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_CAPTURE_ID
        )
        val UNLINK_CAPTURED_ARGUMENT_KEYS = RELEASE_CAPTURED_ARGUMENT_KEYS
    }
}
