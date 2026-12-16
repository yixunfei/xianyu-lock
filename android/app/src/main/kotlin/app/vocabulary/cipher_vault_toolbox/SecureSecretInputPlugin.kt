package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.os.Build
import android.util.Log
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

internal class SecureSecretInputPlugin(private val activity: Activity) {
    private var channel: MethodChannel? = null
    private var activeDialog: SecureSecretDialog? = null
    private var activeReveal: SecureSecretRevealDialog? = null
    private var activeCommunicationReveal: SecureCommunicationRevealDialog? = null
    private val clipboard = SecureSecretClipboard(activity)
    private val boundaryState = SecureSecurityBoundaryState()

    fun register(messenger: BinaryMessenger) {
        val registered = MethodChannel(messenger, CHANNEL_NAME)
        registered.setMethodCallHandler(::handleCall)
        channel = registered
    }

    fun close() {
        activeDialog?.dismiss()
        activeDialog = null
        activeReveal?.dismiss()
        activeReveal = null
        activeCommunicationReveal?.dismiss()
        activeCommunicationReveal = null
        clipboard.clearOwned()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    fun onHostBackgrounded(hard: Boolean = false) {
        boundaryState.hostBackgrounded(
            if (hard) {
                SecureSecurityBoundaryState.Kind.HARD
            } else {
                SecureSecurityBoundaryState.Kind.SOFT
            },
        )
        activeDialog?.dismiss()
        activeDialog = null
        activeReveal?.dismiss()
        activeReveal = null
        activeCommunicationReveal?.dismiss()
        activeCommunicationReveal = null
        clipboard.clearOwned()
        publishSecurityBoundary()
    }

    fun retryPendingClipboardClear() = clipboard.retryPendingClear()

    fun onHostResumed() {
        clipboard.retryPendingClear()
        boundaryState.hostResumed()
        publishSecurityBoundary()
    }

    fun hasApplicationOwnedProtectedWindow(): Boolean = hasActiveSensitiveAction()

    fun rejectsAllPartialObscuration(): Boolean =
        boundaryState.rejectAllPartialObscuration

    fun strongDeviceBindingRequirement(): Boolean? =
        boundaryState.strongDeviceBindingRequirement

    private fun handleCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_CONFIGURE_SECURITY_BOUNDARY ->
                result.success(configureSecurityBoundary(call.arguments))
            METHOD_GET_CAPABILITIES -> result.success(capabilities(call.arguments))
            METHOD_PROMPT_CREDENTIAL -> promptCredential(call.arguments, result)
            METHOD_PROMPT_PAYLOAD_CREDENTIAL ->
                promptCredential(call.arguments, result, allowSystemIme = true)
            METHOD_REVEAL_CREDENTIAL -> revealCredential(call.arguments, result)
            METHOD_REVEAL_COMMUNICATION_MESSAGE -> revealCommunicationMessage(call.arguments, result)
            METHOD_CANCEL_ACTIVE_SENSITIVE_ACTION ->
                cancelActiveSensitiveAction(call.arguments, result)
            METHOD_COPY_CREDENTIAL -> copyCredential(call.arguments, result)
            METHOD_PASTE_CREDENTIAL -> pasteCredential(call.arguments, result)
            METHOD_CLEAR_OWNED_CLIPBOARD ->
                clearOwnedClipboard(call.arguments, result)
            else -> result.notImplemented()
        }
    }

    private fun capabilities(arguments: Any?): Map<String, Any?> {
        val map = arguments as? Map<*, *>
        val valid = map?.keys == CAPABILITY_KEYS &&
            exactInt(map[KEY_PROTOCOL_VERSION]) == PROTOCOL_VERSION
        val diagnostic = when {
            !valid -> diagnostic(
                reason = REASON_PROTOCOL_REJECTED,
                operation = OPERATION_NATIVE_CAPABILITIES_REQUEST,
                recoveryAction = RECOVERY_RESTART_APPLICATION,
            )
            !boundaryState.sensitiveSurfaceAllowed(hasProtectedDisplay()) ->
                boundaryDiagnostic()
            !SecureSecretNative.isAvailable() -> diagnostic(
                reason = REASON_NATIVE_CORE_UNAVAILABLE,
                operation = OPERATION_NATIVE_CORE_LOAD,
                recoveryAction = RECOVERY_REPAIR_INSTALLATION,
            )
            else -> null
        }
        return mapOf(
            KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
            KEY_AVAILABLE to (diagnostic == null),
            KEY_MAX_UTF8_BYTES to MAX_CREDENTIAL_UTF8_BYTES,
            KEY_DIAGNOSTIC to diagnostic,
        )
    }

    private fun promptCredential(
        arguments: Any?,
        result: MethodChannel.Result,
        allowSystemIme: Boolean = false,
    ) {
        if (hasActiveSensitiveAction()) {
            result.success(
                response(
                    STATUS_BUSY,
                    diagnostic = diagnostic(
                        reason = REASON_PLATFORM_REJECTED,
                        operation = OPERATION_NATIVE_PROMPT_OWNERSHIP,
                        recoveryAction = RECOVERY_CLOSE_OTHER_PROMPT_AND_RETRY,
                    ),
                ),
            )
            return
        }
        val prompt = decodePrompt(arguments, allowSystemIme)
        if (prompt == null) {
            result.success(
                response(
                    STATUS_INVALID,
                    diagnostic = diagnostic(
                        reason = REASON_PROTOCOL_REJECTED,
                        operation = OPERATION_NATIVE_PROMPT_REQUEST,
                        recoveryAction = RECOVERY_RESTART_APPLICATION,
                    ),
                ),
            )
            return
        }
        val promptAllowed = if (allowSystemIme) {
            boundaryState.allowsSystemImePayloadPrompt
        } else {
            boundaryState.allowsPlatformNativePrompt
        }
        if (!promptAllowed) {
            result.success(
                response(
                    STATUS_UNAVAILABLE,
                    diagnostic = diagnostic(
                        reason = REASON_PLATFORM_REJECTED,
                        operation = OPERATION_NATIVE_PROMPT_MODE,
                        recoveryAction = RECOVERY_RESTART_APPLICATION,
                    ),
                ),
            )
            return
        }
        if (!canStartSensitiveAction()) {
            result.success(
                response(
                    STATUS_UNAVAILABLE,
                    diagnostic = boundaryDiagnostic(),
                ),
            )
            return
        }
        if (!SecureSecretNative.isAvailable()) {
            result.success(
                response(
                    STATUS_UNAVAILABLE,
                    diagnostic = diagnostic(
                        reason = REASON_NATIVE_CORE_UNAVAILABLE,
                        operation = OPERATION_NATIVE_CORE_LOAD,
                        recoveryAction = RECOVERY_REPAIR_INSTALLATION,
                    ),
                ),
            )
            return
        }
        var completed = false
        fun deliver(payload: Map<String, Any?>): Boolean {
            if (completed) {
                return false
            }
            completed = true
            result.success(payload)
            return true
        }
        val dialog = SecureSecretDialog(
            context = activity,
            prompt = prompt,
            inputPolicy = if (allowSystemIme) {
                SecureMaskInputPolicy.systemImePayload
            } else {
                SecureMaskInputPolicy.standard
            },
            onAccepted = { native, utf16Length ->
                activeDialog = null
                if (native.statusCode == 0 && native.handle > 0L) {
                    val transfer = runCatching {
                        deliver(
                            response(
                                status = STATUS_ACCEPTED,
                                handle = native.handle,
                                utf16Length = utf16Length,
                                protection = native.protectionCode,
                            ),
                        )
                    }
                    if (transfer.isFailure || transfer.getOrNull() != true) {
                        SecureSecretNative.destroyProtectedSecret(native.handle)
                        if (transfer.isFailure) {
                            Log.e(
                                LOG_TAG,
                                "Failed to transfer secure credential ownership.",
                                transfer.exceptionOrNull(),
                            )
                        }
                    }
                } else {
                    deliver(
                        response(
                            status = if (native.statusCode == MEMORY_LOCK_UNAVAILABLE_CODE) {
                                STATUS_LOCK_UNAVAILABLE
                            } else {
                                STATUS_INVALID
                            },
                            nativeCode = native.statusCode,
                            diagnostic = if (native.statusCode == MEMORY_LOCK_UNAVAILABLE_CODE) {
                                diagnostic(
                                    reason = REASON_SESSION_CREATION_FAILED,
                                    operation = OPERATION_NATIVE_CREDENTIAL_CREATE,
                                    recoveryAction = RECOVERY_REVIEW_MEMORY_PROTECTION,
                                    nativeCode = native.statusCode,
                                )
                            } else {
                                diagnostic(
                                    reason = REASON_PLATFORM_REJECTED,
                                    operation = OPERATION_NATIVE_CREDENTIAL_CREATE,
                                    recoveryAction = RECOVERY_RESTART_APPLICATION,
                                    nativeCode = native.statusCode,
                                )
                            },
                        ),
                    )
                }
            },
            onCancelled = {
                activeDialog = null
                deliver(response(STATUS_CANCELLED))
            },
        )
        activeDialog = dialog
        runCatching(dialog::show).onFailure { error ->
            activeDialog = null
            // Deliver the failure before dismissing: AlertDialog may invoke
            // its cancel listener synchronously during dismissal. The local
            // guard keeps the MethodChannel callback exactly-once.
            deliver(
                response(
                    STATUS_UNAVAILABLE,
                    diagnostic = diagnostic(
                        reason = REASON_KEYBOARD_INITIALIZATION_FAILED,
                        operation = OPERATION_NATIVE_PROMPT_SHOW,
                        recoveryAction = RECOVERY_RESTART_APPLICATION,
                    ),
                ),
            )
            dialog.dismiss()
            Log.e(LOG_TAG, "Failed to show native secure credential input.", error)
        }
    }

    private fun revealCredential(arguments: Any?, result: MethodChannel.Result) {
        if (hasActiveSensitiveAction()) {
            result.success(actionResponse(STATUS_BUSY))
            return
        }
        val request = decodeReveal(arguments)
        if (request == null || !canStartSensitiveAction() || !SecureSecretNative.isAvailable()) {
            result.success(actionResponse(STATUS_UNAVAILABLE))
            return
        }
        val characters = SecureSecretNative.copyCredentialUtf16(request.handle)
        if (characters == null) {
            result.success(actionResponse(STATUS_INVALID))
            return
        }
        val reveal = SecureSecretRevealDialog(
            context = activity,
            title = request.title,
            dismissLabel = request.dismissLabel,
            characters = characters,
            ttlSeconds = request.ttlSeconds,
            onFinished = { status ->
                activeReveal = null
                result.success(actionResponse(status))
            },
        )
        activeReveal = reveal
        reveal.show()
    }

    private fun revealCommunicationMessage(arguments: Any?, result: MethodChannel.Result) {
        if (hasActiveSensitiveAction()) {
            result.success(actionResponse(STATUS_BUSY))
            return
        }
        val request = decodeReveal(arguments)
        if (request == null || Build.VERSION.SDK_INT < 35 ||
            !canStartSensitiveAction() || !SecureSecretNative.isAvailable()
        ) {
            result.success(actionResponse(STATUS_UNAVAILABLE))
            return
        }
        val characters = SecureSecretNative.copyCredentialUtf16(request.handle)
        if (characters == null) {
            result.success(actionResponse(STATUS_INVALID))
            return
        }
        var delivered = false
        fun deliver(status: String) {
            if (delivered) return
            delivered = true
            result.success(actionResponse(status))
        }
        try {
            val reveal = SecureCommunicationRevealDialog(
                activity, request.title, request.dismissLabel, characters, request.ttlSeconds,
                hostAllowed = ::canStartSensitiveAction,
                onFinished = { status ->
                    activeCommunicationReveal = null
                    deliver(status)
                },
            )
            activeCommunicationReveal = reveal
            reveal.show()
        } catch (_: Exception) {
            characters.fill('\u0000')
            val reveal = activeCommunicationReveal
            activeCommunicationReveal = null
            if (reveal != null) reveal.dismiss() else deliver(STATUS_UNAVAILABLE)
        }
    }

    private fun hasActiveSensitiveAction(): Boolean =
        activeDialog != null || activeReveal != null || activeCommunicationReveal != null

    private fun copyCredential(arguments: Any?, result: MethodChannel.Result) {
        if (hasActiveSensitiveAction()) {
            result.success(actionResponse(STATUS_BUSY))
            return
        }
        val request = decodeClipboard(arguments)
        if (request == null || !canStartSensitiveAction() || !SecureSecretNative.isAvailable()) {
            result.success(actionResponse(STATUS_UNAVAILABLE))
            return
        }
        result.success(
            actionResponse(
                if (clipboard.copy(request.handle, request.ttlSeconds)) {
                    STATUS_COMPLETED
                } else {
                    STATUS_INVALID
                },
            ),
        )
    }

    private fun cancelActiveSensitiveAction(
        arguments: Any?,
        result: MethodChannel.Result,
    ) {
        val map = arguments as? Map<*, *>
        if (map == null || map.keys != CLEAR_CLIPBOARD_KEYS ||
            exactInt(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION
        ) {
            result.success(actionResponse(STATUS_INVALID))
            return
        }
        val dialog = activeDialog
        val reveal = activeReveal
        val communicationReveal = activeCommunicationReveal
        activeDialog = null
        activeReveal = null
        activeCommunicationReveal = null
        dialog?.dismiss()
        reveal?.dismiss()
        communicationReveal?.dismiss()
        result.success(actionResponse(STATUS_COMPLETED))
    }

    private fun clearOwnedClipboard(arguments: Any?, result: MethodChannel.Result) {
        val map = arguments as? Map<*, *>
        if (map == null || map.keys != CLEAR_CLIPBOARD_KEYS ||
            exactInt(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION
        ) {
            result.success(actionResponse(STATUS_INVALID))
            return
        }
        clipboard.clearOwned()
        result.success(actionResponse(STATUS_COMPLETED))
    }

    private fun pasteCredential(arguments: Any?, result: MethodChannel.Result) {
        if (hasActiveSensitiveAction()) {
            result.success(pasteResponse(SecureSecretPasteOutcome(status = STATUS_BUSY)))
            return
        }
        val request = decodePaste(arguments)
        if (request == null || !canStartSensitiveAction() || !SecureSecretNative.isAvailable()) {
            result.success(pasteResponse(SecureSecretPasteOutcome.unavailable()))
            return
        }
        result.success(pasteResponse(clipboard.paste(request)))
    }

    private fun decodePrompt(arguments: Any?, allowSystemIme: Boolean): SecureSecretPrompt? {
        val map = arguments as? Map<*, *> ?: return null
        val expectedKeys = if (allowSystemIme) PROMPT_KEYS + KEY_PASTE_LABEL else PROMPT_KEYS
        if (map.keys != expectedKeys || exactInt(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION) {
            return null
        }
        val title = boundedLabel(map[KEY_TITLE]) ?: return null
        val message = boundedLabel(map[KEY_MESSAGE]) ?: return null
        val confirm = boundedLabel(map[KEY_CONFIRM_LABEL]) ?: return null
        val cancel = boundedLabel(map[KEY_CANCEL_LABEL]) ?: return null
        val invalid = boundedLabel(map[KEY_INVALID_LABEL]) ?: return null
        val maximum = exactInt(map[KEY_MAX_UTF8_BYTES]) ?: return null
        val allowEmpty = map[KEY_ALLOW_EMPTY] as? Boolean ?: return null
        val pasteLabel = if (allowSystemIme) {
            boundedLabel(map[KEY_PASTE_LABEL]) ?: return null
        } else {
            ""
        }
        if (maximum !in 1..MAX_CREDENTIAL_UTF8_BYTES) {
            return null
        }
        return SecureSecretPrompt(
            title = title,
            message = message,
            confirmLabel = confirm,
            cancelLabel = cancel,
            invalidLabel = invalid,
            maxUtf8Bytes = maximum,
            allowEmpty = allowEmpty,
            pasteLabel = pasteLabel,
        )
    }

    private fun configureSecurityBoundary(arguments: Any?): Map<String, Any?> {
        val map = arguments as? Map<*, *>
        val requestedMode = if (
            map?.keys == BOUNDARY_CONFIGURATION_KEYS &&
            exactInt(map[KEY_PROTOCOL_VERSION]) == PROTOCOL_VERSION
        ) {
            map[KEY_HIGH_RISK_MODE] as? Boolean
        } else {
            null
        }
        if (requestedMode == null) {
            boundaryState.failClosed()
        } else {
            boundaryState.configure(requestedMode)
        }
        return securityBoundaryResponse()
    }

    private fun publishSecurityBoundary() {
        // The initial configuration reply includes any earlier host transitions.
        // A buffered pre-configuration denial could otherwise reach Dart after it.
        if (boundaryState.awaitingConfiguration) return
        channel?.invokeMethod(METHOD_SECURITY_BOUNDARY_EVENT, securityBoundaryResponse())
    }

    private fun securityBoundaryResponse(): Map<String, Any?> {
        val displayProtected = hasProtectedDisplay()
        val failure = boundaryState.failure(displayProtected)
        return mapOf(
            KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
            KEY_GENERATION to boundaryState.generation,
            KEY_SENSITIVE_SURFACE_ALLOWED to (failure == SecureSecurityBoundaryState.Failure.NONE),
            KEY_BOUNDARY_KIND to boundaryState.kind.wireValue,
            KEY_FAILURE_REASON to failure.wireValue,
            KEY_NATIVE_CODE to null,
        )
    }

    private fun boundaryDiagnostic(): Map<String, Any?> = when (
        boundaryState.failure(hasProtectedDisplay())
    ) {
        SecureSecurityBoundaryState.Failure.CONFIGURATION_REJECTED -> diagnostic(
            reason = REASON_PROTOCOL_REJECTED,
            operation = OPERATION_SECURITY_BOUNDARY_CONFIGURATION,
            recoveryAction = RECOVERY_RESTART_APPLICATION,
        )
        SecureSecurityBoundaryState.Failure.HOST_INACTIVE -> diagnostic(
            reason = REASON_HOST_NOT_FOREGROUND,
            operation = OPERATION_SECURITY_BOUNDARY_HOST,
            recoveryAction = RECOVERY_RETRY_IN_FOREGROUND,
        )
        SecureSecurityBoundaryState.Failure.DISPLAY_PROTECTION_UNAVAILABLE ->
            diagnostic(
                reason = REASON_DISPLAY_PROTECTION_DENIED,
                operation = OPERATION_DISPLAY_PROTECTION,
                recoveryAction = RECOVERY_RESTART_APPLICATION,
            )
        SecureSecurityBoundaryState.Failure.NONE -> diagnostic(
            reason = REASON_PLATFORM_REJECTED,
            operation = OPERATION_SECURITY_BOUNDARY,
            recoveryAction = RECOVERY_RESTART_APPLICATION,
        )
    }

    private fun diagnostic(
        reason: String,
        operation: String,
        recoveryAction: String,
        nativeCode: Int? = null,
    ): Map<String, Any?> = mapOf(
        KEY_REASON to reason,
        KEY_OPERATION to operation,
        KEY_RECOVERY_ACTION to recoveryAction,
        KEY_NATIVE_CODE to nativeCode,
    )

    private fun hasProtectedDisplay(): Boolean =
        activity.window.attributes.flags and
            WindowManager.LayoutParams.FLAG_SECURE != 0

    private fun canStartSensitiveAction(): Boolean =
        boundaryState.sensitiveSurfaceAllowed(hasProtectedDisplay())

    private fun decodeReveal(arguments: Any?): RevealRequest? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != REVEAL_KEYS || exactInt(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION) {
            return null
        }
        val handle = exactLong(map[KEY_HANDLE])?.takeIf { it > 0L } ?: return null
        val title = boundedLabel(map[KEY_TITLE]) ?: return null
        val dismissLabel = boundedLabel(map[KEY_DISMISS_LABEL]) ?: return null
        val ttlSeconds = exactInt(map[KEY_TTL_SECONDS])
            ?.takeIf { it in 1..MAX_TTL_SECONDS } ?: return null
        return RevealRequest(handle, title, dismissLabel, ttlSeconds)
    }

    private fun decodeClipboard(arguments: Any?): ClipboardRequest? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != CLIPBOARD_KEYS ||
            exactInt(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION
        ) {
            return null
        }
        val handle = exactLong(map[KEY_HANDLE])?.takeIf { it > 0L } ?: return null
        val ttlSeconds = exactInt(map[KEY_TTL_SECONDS])
            ?.takeIf { it in 1..MAX_TTL_SECONDS } ?: return null
        return ClipboardRequest(handle, ttlSeconds)
    }

    private fun decodePaste(arguments: Any?): SecureSecretPasteRequest? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != PASTE_KEYS ||
            exactInt(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION
        ) {
            return null
        }
        val handle = exactLong(map[KEY_HANDLE])?.takeIf { it > 0L } ?: return null
        val start = exactInt(map[KEY_START_SCALAR_OFFSET]) ?: return null
        val end = exactInt(map[KEY_END_SCALAR_OFFSET]) ?: return null
        val maximum = exactInt(map[KEY_MAX_UTF8_BYTES]) ?: return null
        if (start < 0 || end < start || maximum !in 1..MAX_CREDENTIAL_UTF8_BYTES) {
            return null
        }
        return SecureSecretPasteRequest(handle, start, end, maximum)
    }

    private fun response(
        status: String,
        handle: Long? = null,
        utf16Length: Int? = null,
        protection: Int? = null,
        nativeCode: Int? = null,
        diagnostic: Map<String, Any?>? = null,
    ): Map<String, Any?> = mapOf(
        KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
        KEY_STATUS to status,
        KEY_HANDLE to handle,
        KEY_UTF16_LENGTH to utf16Length,
        KEY_PROTECTION to protection,
        KEY_NATIVE_CODE to nativeCode,
        KEY_DIAGNOSTIC to diagnostic,
    )

    private fun actionResponse(status: String, nativeCode: Int? = null): Map<String, Any?> =
        mapOf(
            KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
            KEY_STATUS to status,
            KEY_NATIVE_CODE to nativeCode,
        )

    private fun pasteResponse(outcome: SecureSecretPasteOutcome): Map<String, Any?> =
        mapOf(
            KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
            KEY_STATUS to outcome.status,
            KEY_UTF8_LENGTH to outcome.utf8Length,
            KEY_UTF16_LENGTH to outcome.utf16Length,
            KEY_SCALAR_LENGTH to outcome.scalarLength,
            KEY_CURSOR_SCALAR_OFFSET to outcome.cursorScalarOffset,
            KEY_NATIVE_CODE to outcome.nativeCode,
        )

    private fun boundedLabel(value: Any?): String? =
        (value as? String)?.takeIf { it.length <= MAX_LABEL_UTF16_UNITS }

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

    private data class RevealRequest(
        val handle: Long,
        val title: String,
        val dismissLabel: String,
        val ttlSeconds: Int,
    )

    private data class ClipboardRequest(
        val handle: Long,
        val ttlSeconds: Int,
    )

    companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/secure_secret"
        private const val PROTOCOL_VERSION = 1
        private const val MAX_CREDENTIAL_UTF8_BYTES = 64 * 1024
        private const val MAX_LABEL_UTF16_UNITS = 512
        private const val MAX_TTL_SECONDS = 600
        private const val MEMORY_LOCK_UNAVAILABLE_CODE = 11
        private const val METHOD_GET_CAPABILITIES = "getCapabilities"
        private const val METHOD_CONFIGURE_SECURITY_BOUNDARY = "configureSecurityBoundary"
        private const val METHOD_SECURITY_BOUNDARY_EVENT = "securityBoundary"
        private const val METHOD_PROMPT_CREDENTIAL = "promptCredential"
        private const val METHOD_PROMPT_PAYLOAD_CREDENTIAL =
            "promptPayloadCredential"
        private const val METHOD_REVEAL_CREDENTIAL = "revealCredential"
        private const val METHOD_REVEAL_COMMUNICATION_MESSAGE = "revealCommunicationMessage"
        private const val METHOD_CANCEL_ACTIVE_SENSITIVE_ACTION =
            "cancelActiveSensitiveAction"
        private const val METHOD_COPY_CREDENTIAL = "copyCredentialToClipboard"
        private const val METHOD_PASTE_CREDENTIAL = "pasteCredential"
        private const val METHOD_CLEAR_OWNED_CLIPBOARD = "clearOwnedClipboard"
        private const val KEY_PROTOCOL_VERSION = "protocolVersion"
        private const val KEY_AVAILABLE = "available"
        private const val KEY_TITLE = "title"
        private const val KEY_MESSAGE = "message"
        private const val KEY_CONFIRM_LABEL = "confirmLabel"
        private const val KEY_CANCEL_LABEL = "cancelLabel"
        private const val KEY_INVALID_LABEL = "invalidLabel"
        private const val KEY_MAX_UTF8_BYTES = "maxUtf8Bytes"
        private const val KEY_ALLOW_EMPTY = "allowEmpty"
        private const val KEY_DISMISS_LABEL = "dismissLabel"
        private const val KEY_TTL_SECONDS = "ttlSeconds"
        private const val KEY_STATUS = "status"
        private const val KEY_HANDLE = "handle"
        private const val KEY_UTF16_LENGTH = "utf16Length"
        private const val KEY_UTF8_LENGTH = "utf8Length"
        private const val KEY_SCALAR_LENGTH = "scalarLength"
        private const val KEY_CURSOR_SCALAR_OFFSET = "cursorScalarOffset"
        private const val KEY_START_SCALAR_OFFSET = "startScalarOffset"
        private const val KEY_END_SCALAR_OFFSET = "endScalarOffset"
        private const val KEY_PROTECTION = "protection"
        private const val KEY_NATIVE_CODE = "nativeCode"
        private const val KEY_DIAGNOSTIC = "diagnostic"
        private const val KEY_REASON = "reason"
        private const val KEY_OPERATION = "operation"
        private const val KEY_RECOVERY_ACTION = "recoveryAction"
        private const val KEY_HIGH_RISK_MODE = "highRiskMode"
        private const val KEY_GENERATION = "generation"
        private const val KEY_SENSITIVE_SURFACE_ALLOWED = "sensitiveSurfaceAllowed"
        private const val KEY_BOUNDARY_KIND = "boundaryKind"
        private const val KEY_FAILURE_REASON = "failureReason"
        private const val STATUS_ACCEPTED = "accepted"
        private const val STATUS_CANCELLED = "cancelled"
        private const val STATUS_BUSY = "busy"
        private const val STATUS_UNAVAILABLE = "unavailable"
        private const val STATUS_LOCK_UNAVAILABLE = "lockUnavailable"
        private const val STATUS_INVALID = "invalid"
        private const val STATUS_COMPLETED = "completed"
        private const val REASON_PROTOCOL_REJECTED = "protocolRejected"
        private const val REASON_PLATFORM_REJECTED = "platformRejected"
        private const val REASON_NATIVE_CORE_UNAVAILABLE = "nativeCoreUnavailable"
        private const val REASON_HOST_NOT_FOREGROUND = "hostNotForeground"
        private const val REASON_DISPLAY_PROTECTION_DENIED = "displayProtectionDenied"
        private const val REASON_SESSION_CREATION_FAILED = "sessionCreationFailed"
        private const val REASON_KEYBOARD_INITIALIZATION_FAILED =
            "keyboardInitializationFailed"
        private const val OPERATION_NATIVE_CAPABILITIES_REQUEST =
            "native_capabilities_request"
        private const val OPERATION_NATIVE_PROMPT_OWNERSHIP =
            "native_prompt_ownership"
        private const val OPERATION_NATIVE_PROMPT_REQUEST = "native_prompt_request"
        private const val OPERATION_NATIVE_PROMPT_MODE = "native_prompt_mode"
        private const val OPERATION_NATIVE_PROMPT_SHOW = "native_prompt_show"
        private const val OPERATION_NATIVE_CREDENTIAL_CREATE =
            "native_credential_create"
        private const val OPERATION_NATIVE_CORE_LOAD = "native_core_load"
        private const val OPERATION_SECURITY_BOUNDARY_CONFIGURATION =
            "security_boundary_configuration"
        private const val OPERATION_SECURITY_BOUNDARY_HOST = "security_boundary_host"
        private const val OPERATION_DISPLAY_PROTECTION = "display_protection"
        private const val OPERATION_SECURITY_BOUNDARY = "security_boundary"
        private const val RECOVERY_RETRY_IN_FOREGROUND = "retryInForeground"
        private const val RECOVERY_CLOSE_OTHER_PROMPT_AND_RETRY =
            "closeOtherPromptAndRetry"
        private const val RECOVERY_RESTART_APPLICATION = "restartApplication"
        private const val RECOVERY_REVIEW_MEMORY_PROTECTION =
            "reviewMemoryProtection"
        private const val RECOVERY_REPAIR_INSTALLATION = "repairInstallation"
        private const val LOG_TAG = "SecureSecretInput"

        private const val KEY_PASTE_LABEL = "pasteLabel"
        private val PROMPT_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_TITLE,
            KEY_MESSAGE,
            KEY_CONFIRM_LABEL,
            KEY_CANCEL_LABEL,
            KEY_INVALID_LABEL,
            KEY_MAX_UTF8_BYTES,
            KEY_ALLOW_EMPTY,
        )
        private val CAPABILITY_KEYS = setOf(KEY_PROTOCOL_VERSION)
        private val BOUNDARY_CONFIGURATION_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_HIGH_RISK_MODE,
        )
        private val REVEAL_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_HANDLE,
            KEY_TITLE,
            KEY_DISMISS_LABEL,
            KEY_TTL_SECONDS,
        )
        private val CLIPBOARD_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_HANDLE,
            KEY_TTL_SECONDS,
        )
        private val PASTE_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_HANDLE,
            KEY_START_SCALAR_OFFSET,
            KEY_END_SCALAR_OFFSET,
            KEY_MAX_UTF8_BYTES,
        )
        private val CLEAR_CLIPBOARD_KEYS = setOf(KEY_PROTOCOL_VERSION)
    }
}
