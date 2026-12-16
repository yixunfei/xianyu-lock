package app.vocabulary.cipher_vault_toolbox

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executor

internal class PasswordVaultBiometricBindingPlugin(
    private val activity: MainActivity,
    private val strongDeviceBindingRequirement: () -> Boolean?,
) {
    private val store = PasswordVaultBiometricBindingStore(activity)
    private val crypto = PasswordVaultBiometricBindingCrypto()
    private val executor: Executor = ContextCompat.getMainExecutor(activity)
    private var channel: MethodChannel? = null
    private var active: ActiveOperation? = null
    private var staged: Pair<String, PasswordVaultBiometricBindingRecord>? = null

    fun discardStaged() {
        val record = staged?.second ?: return
        staged = null
        crypto.delete(record.keyAlias)
        record.ciphertext.fill(0)
    }

    fun register(messenger: BinaryMessenger) {
        check(channel == null)
        channel = MethodChannel(messenger, CHANNEL_NAME).also { methodChannel ->
            methodChannel.setMethodCallHandler(::handle)
        }
    }

    fun onHostBackgrounded() {
        discardStaged()
        val operation = active ?: return
        val prompt = operation.prompt
        finish(operation, operationResponse(operation, "cancelled"))
        runCatching { prompt?.cancelAuthentication() }
        crypto.delete(operation.ephemeralAlias)
    }

    fun close() {
        onHostBackgrounded()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            METHOD_CAPABILITIES -> capabilities(call.arguments, result)
            METHOD_INSPECT -> inspect(call.arguments, result)
            METHOD_ENROLL -> enroll(call.arguments, result)
            METHOD_UNLOCK -> unlock(call.arguments, result)
            METHOD_REMOVE -> remove(call.arguments, result)
            "commitEnrollment", "abortEnrollment" -> settleEnrollment(call, result)
            else -> result.notImplemented()
        }
    }

    private fun capabilities(arguments: Any?, result: MethodChannel.Result) {
        val request = parseCommon(arguments, CAPABILITY_KEYS)
        val available = request != null && isAvailable()
        val securityLevel = if (available) {
            crypto.capabilitySecurityLevel()
        } else {
            PasswordVaultKeySecurityLevel.UNKNOWN
        }
        result.success(
            mapOf(
                KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
                KEY_REQUEST_ID to (request?.requestId ?: ""),
                "available" to (available && securityLevel.isStrongDeviceBinding),
                "strongDeviceBinding" to
                    (available && securityLevel.isStrongDeviceBinding),
                "securityLevel" to securityLevel.wireValue,
            ),
        )
    }

    private fun inspect(arguments: Any?, result: MethodChannel.Result) {
        val request = parseVaultRequest(arguments, INSPECT_KEYS)
        if (request == null) {
            result.success(statusResponse("", "unavailable"))
            return
        }
        if (!isAvailable()) {
            result.success(statusResponse(request.requestId, "unavailable"))
            return
        }
        val record = store.read(request.localVaultId)
        val requireStrongBinding = strongDeviceBindingRequirement()
        if (requireStrongBinding == null) {
            result.success(statusResponse(request.requestId, "unavailable"))
            return
        }
        val status = when {
            record != null &&
                crypto.isAcceptedBindingKey(record.keyAlias, requireStrongBinding) -> "enrolled"
            // An unavailable KeyInfo/security-level probe is not evidence
            // that the credential or key was permanently invalidated.
            record != null -> "unavailable"
            store.exists(request.localVaultId) -> "stale"
            else -> "absent"
        }
        result.success(statusResponse(request.requestId, status))
    }

    private fun enroll(arguments: Any?, result: MethodChannel.Result) {
        val request = parseEnrollRequest(arguments)
        if (request == null || !isAvailable()) {
            result.success(statusResponse(request?.requestId ?: "", "unavailable"))
            return
        }
        if (active != null || staged != null || !activity.biometricReady()) {
            result.success(statusResponse(request.requestId, "failed"))
            return
        }
        val alias = crypto.newAlias(request.localVaultId, request.requestId)
        val requireStrongBinding = strongDeviceBindingRequirement()
        if (requireStrongBinding == null) {
            result.success(statusResponse(request.requestId, "unavailable"))
            return
        }
        val cipher = alias?.let {
            crypto.createEncryptionCipher(it, requireStrongBinding)
        }
        if (
            alias == null ||
            cipher == null ||
            cipher.iv?.size != GCM_IV_BYTES ||
            !crypto.isAcceptedBindingKey(alias, requireStrongBinding)
        ) {
            if (cipher != null) crypto.delete(alias)
            result.success(statusResponse(request.requestId, "unavailable"))
            return
        }
        val operation = ActiveOperation(
            requestId = request.requestId,
            kind = OperationKind.enroll,
            result = result,
            ephemeralAlias = alias,
        )
        active = operation
        val callback = enrollmentCallback(operation, request, cipher, alias)
        authenticate(operation, callback, request.localizedReason, cipher)
    }

    private fun unlock(arguments: Any?, result: MethodChannel.Result) {
        val request = parseUnlockRequest(arguments)
        if (request == null || !isAvailable()) {
            result.success(unlockResponse(request?.requestId ?: "", "unavailable"))
            return
        }
        if (active != null || staged != null || !activity.biometricReady()) {
            result.success(unlockResponse(request.requestId, "failed"))
            return
        }
        val record = store.read(request.localVaultId)
        if (record == null) {
            val staleRecord = store.exists(request.localVaultId)
            val status = if (staleRecord) "stale" else "notEnrolled"
            result.success(unlockResponse(request.requestId, status))
            return
        }
        val requireStrongBinding = strongDeviceBindingRequirement()
        if (requireStrongBinding == null) {
            result.success(unlockResponse(request.requestId, "unavailable"))
            return
        }
        if (!crypto.isAcceptedBindingKey(record.keyAlias, requireStrongBinding)) {
            result.success(unlockResponse(request.requestId, "unavailable"))
            return
        }
        val cipher = try {
            crypto.createDecryptionCipher(record, requireStrongBinding)
        } catch (failure: Exception) {
            val stale = PasswordVaultBiometricFailurePolicy.permanentlyInvalidated(failure)
            result.success(unlockResponse(request.requestId, if (stale) "stale" else "failed"))
            return
        }
        if (cipher == null) {
            result.success(unlockResponse(request.requestId, "unavailable"))
            return
        }
        val operation = ActiveOperation(
            requestId = request.requestId,
            kind = OperationKind.unlock,
            result = result,
        )
        active = operation
        val callback = unlockCallback(operation, record, cipher)
        authenticate(operation, callback, request.localizedReason, cipher)
    }

    private fun authenticate(
        operation: ActiveOperation,
        callback: BiometricPrompt.AuthenticationCallback,
        reason: String,
        cipher: javax.crypto.Cipher,
    ) {
        if (!activity.biometricHost.acquire(operation, ::onHostBackgrounded)) {
            onHostBackgrounded()
            return
        }
        try {
            val prompt = BiometricPrompt(activity, executor, callback)
            operation.prompt = prompt
            prompt.authenticate(promptInfo(reason), BiometricPrompt.CryptoObject(cipher))
        } catch (_: Exception) {
            onHostBackgrounded()
        }
    }

    private fun remove(arguments: Any?, result: MethodChannel.Result) {
        val request = parseRemoveRequest(arguments)
        if (request == null || active != null || staged != null) {
            result.success(statusResponse("", "unavailable"))
            return
        }
        val record = store.read(request.localVaultId)
        if (record == null) {
            val hasStaleRecord = store.exists(request.localVaultId)
            val status = when {
                !hasStaleRecord -> "absent"
                request.hasExpectedIdentity -> "identityMismatch"
                store.delete(request.localVaultId) -> "absent"
                else -> "failed"
            }
            result.success(statusResponse(request.requestId, status))
            return
        }
        if (
            request.expectedAuthenticatedVaultId?.let { it != record.authenticatedVaultId } == true ||
            request.expectedViewId?.let { it != record.viewId } == true ||
            request.expectedCredentialGeneration?.let { it != record.credentialGeneration } == true
        ) {
            result.success(statusResponse(request.requestId, "identityMismatch"))
            return
        }
        val removed = store.delete(request.localVaultId)
        if (removed) crypto.delete(record.keyAlias)
        result.success(statusResponse(request.requestId, if (removed) "removed" else "failed"))
    }

    private fun enrollmentCallback(
        operation: ActiveOperation,
        request: EnrollRequest,
        cipher: javax.crypto.Cipher,
        alias: String,
    ) = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            if (!isCurrent(operation)) return
            val authenticatedCipher = result.cryptoObject?.cipher
            if (authenticatedCipher !== cipher) {
                failEnrollment(operation)
                return
            }
            activity.biometricHost.deliver(operation) { completeEnrollment(operation, request, cipher, alias) }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            if (!isCurrent(operation)) return
            crypto.delete(alias)
            finish(operation, statusResponse(operation.requestId, errorStatus(errorCode)))
        }
    }

    private fun completeEnrollment(
        operation: ActiveOperation,
        request: EnrollRequest,
        cipher: javax.crypto.Cipher,
        alias: String,
    ) {
        val requireStrongBinding = strongDeviceBindingRequirement()
        if (requireStrongBinding == null) {
            failEnrollment(operation)
            return
        }
        if (!crypto.isAcceptedBindingKey(alias, requireStrongBinding)) {
            failEnrollment(operation)
            return
        }
        val plaintext = SecureSecretNative.copyCredentialUtf8(request.credentialHandle)
        if (plaintext == null || plaintext.size > MAXIMUM_CREDENTIAL_BYTES) {
            plaintext?.fill(0)
            failEnrollment(operation)
            return
        }
        val draft = PasswordVaultBiometricBindingRecord(
            localVaultId = request.localVaultId,
            authenticatedVaultId = request.authenticatedVaultId,
            viewId = request.viewId,
            credentialGeneration = request.credentialGeneration,
            keyAlias = alias,
            iv = cipher.iv.copyOf(),
            ciphertext = ByteArray(0),
        )
        val ciphertext = try {
            if (!crypto.bindAuthenticatedContext(cipher, draft)) return failEnrollment(operation)
            cipher.doFinal(plaintext)
        } catch (_: Exception) {
            failEnrollment(operation)
            return
        } finally {
            plaintext.fill(0)
        }
        if (!crypto.isAcceptedBindingKey(alias, requireStrongBinding)) {
            ciphertext.fill(0)
            failEnrollment(operation)
            return
        }
        // The old binding remains intact until Flutter has adopted this prompt.
        val pending = operation.requestId to draft.copy(ciphertext = ciphertext)
        staged = pending
        activity.window.decorView.postDelayed({ if (staged === pending) discardStaged() }, 15_000L)
        operation.ephemeralAlias = null
        finish(operation, statusResponse(operation.requestId, "prepared"))
    }

    private fun settleEnrollment(call: MethodCall, result: MethodChannel.Result) {
        val id = parseCommon(call.arguments, CAPABILITY_KEYS)?.requestId
        val pending = staged
        if (id == null || pending == null || pending.first != id) {
            result.success(statusResponse(id ?: "", "failed"))
            return
        }
        val record = pending.second
        val requirement = strongDeviceBindingRequirement()
        if (call.method != "commitEnrollment" || !activity.biometricReady() || requirement == null ||
            !crypto.isAcceptedBindingKey(record.keyAlias, requirement)) {
            discardStaged()
            result.success(statusResponse(id, "cancelled"))
            return
        }
        val previous = store.read(record.localVaultId)
        if (!store.write(record)) {
            discardStaged()
            result.success(statusResponse(id, "failed"))
            return
        }
        staged = null
        record.ciphertext.fill(0)
        if (previous?.keyAlias != record.keyAlias) crypto.delete(previous?.keyAlias)
        result.success(statusResponse(id, "enrolled"))
    }

    private fun failEnrollment(operation: ActiveOperation) {
        crypto.delete(operation.ephemeralAlias)
        finish(operation, statusResponse(operation.requestId, "failed"))
    }

    private fun unlockCallback(
        operation: ActiveOperation,
        record: PasswordVaultBiometricBindingRecord,
        expectedCipher: javax.crypto.Cipher,
    ) = object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
            if (!isCurrent(operation)) return
            val cipher = result.cryptoObject?.cipher
            if (cipher !== expectedCipher) {
                finish(operation, unlockResponse(operation.requestId, "failed"))
                return
            }
            activity.biometricHost.deliver(operation) { completeUnlock(operation, record, cipher) }
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            if (!isCurrent(operation)) return
            finish(operation, unlockResponse(operation.requestId, errorStatus(errorCode)))
        }
    }

    private fun completeUnlock(
        operation: ActiveOperation,
        record: PasswordVaultBiometricBindingRecord,
        cipher: javax.crypto.Cipher,
    ) {
        val requireStrongBinding = strongDeviceBindingRequirement()
        if (requireStrongBinding == null) {
            finish(operation, unlockResponse(operation.requestId, "unavailable"))
            return
        }
        if (!crypto.isAcceptedBindingKey(record.keyAlias, requireStrongBinding)) {
            finish(operation, unlockResponse(operation.requestId, "unavailable"))
            return
        }
        val plaintext = try {
            // AAD is part of the authenticated Keystore operation, not preparation
            // for the prompt. Moving it to createDecryptionCipher breaks the first
            // unlock after successful enrollment on per-use biometric keys.
            if (!crypto.bindAuthenticatedContext(cipher, record)) {
                finish(operation, unlockResponse(operation.requestId, "failed"))
                return
            }
            cipher.doFinal(record.ciphertext)
        } catch (failure: Exception) {
            val stale = PasswordVaultBiometricFailurePolicy.permanentlyInvalidated(failure)
            finish(operation, unlockResponse(operation.requestId, if (stale) "stale" else "failed"))
            return
        }
        val created = try {
            SecureSecretNative.createCredentialUtf8(plaintext, MAXIMUM_CREDENTIAL_BYTES)
        } finally {
            plaintext.fill(0)
        }
        if (created.statusCode != 0 || created.handle <= 0L) {
            SecureSecretNative.destroyProtectedSecret(created.handle)
            finish(operation, unlockResponse(operation.requestId, "failed"))
            return
        }
        val metadata = SecureSecretNative.credentialMetadata(created.handle)
        if (metadata.statusCode != 0 || metadata.protectionCode != 1 || metadata.utf8Length > MAXIMUM_CREDENTIAL_BYTES) {
            SecureSecretNative.destroyProtectedSecret(created.handle)
            finish(operation, unlockResponse(operation.requestId, "failed"))
            return
        }
        finishAccepted(operation, record, created.handle, metadata)
    }

    private fun finishAccepted(
        operation: ActiveOperation,
        record: PasswordVaultBiometricBindingRecord,
        handle: Long,
        metadata: NativeCredentialMetadata,
    ) {
        if (!isCurrent(operation)) {
            SecureSecretNative.destroyProtectedSecret(handle)
            return
        }
        activity.biometricHost.release(operation)
        active = null
        operation.prompt = null
        val response = unlockResponse(
            requestId = operation.requestId,
            status = "accepted",
            handle = handle,
            utf16Length = metadata.utf16Length,
            protection = metadata.protectionCode,
            authenticatedVaultId = record.authenticatedVaultId,
            viewId = record.viewId,
            credentialGeneration = record.credentialGeneration,
        )
        try {
            operation.result.success(response)
        } catch (_: Exception) {
            SecureSecretNative.destroyProtectedSecret(handle)
        }
    }

    private fun finish(operation: ActiveOperation, response: Map<String, Any?>) {
        if (!isCurrent(operation)) return
        activity.biometricHost.release(operation)
        active = null
        operation.prompt = null
        operation.result.success(response)
    }

    private fun isCurrent(operation: ActiveOperation): Boolean = active === operation

    private fun isAvailable(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.N &&
            SecureSecretNative.isAvailable() &&
            BiometricManager.from(activity).canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_STRONG,
            ) == BiometricManager.BIOMETRIC_SUCCESS

    private fun promptInfo(reason: String): BiometricPrompt.PromptInfo =
        BiometricPrompt.PromptInfo.Builder()
            .setTitle(reason)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(activity.getString(android.R.string.cancel))
            .setConfirmationRequired(true)
            .build()

    private fun errorStatus(errorCode: Int): String = when (errorCode) {
        BiometricPrompt.ERROR_CANCELED,
        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_USER_CANCELED -> "cancelled"
        BiometricPrompt.ERROR_HW_NOT_PRESENT,
        BiometricPrompt.ERROR_HW_UNAVAILABLE,
        BiometricPrompt.ERROR_NO_BIOMETRICS -> "unavailable"
        else -> "failed"
    }

    private fun parseCommon(arguments: Any?, expectedKeys: Set<String>): CommonRequest? {
        val map = exactMap(arguments, expectedKeys) ?: return null
        if (exactLong(map[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION.toLong()) return null
        val requestId = map[KEY_REQUEST_ID] as? String ?: return null
        if (!PasswordVaultBiometricBindingCrypto.validIdentifier(requestId)) return null
        return CommonRequest(requestId)
    }

    private fun parseVaultRequest(arguments: Any?, expectedKeys: Set<String>): VaultRequest? {
        val common = parseCommon(arguments, expectedKeys) ?: return null
        val map = arguments as Map<*, *>
        val localVaultId = map[KEY_LOCAL_VAULT_ID] as? String ?: return null
        if (!PasswordVaultBiometricBindingCrypto.validIdentifier(localVaultId)) return null
        return VaultRequest(common.requestId, localVaultId)
    }

    private fun parseEnrollRequest(arguments: Any?): EnrollRequest? {
        val vault = parseVaultRequest(arguments, ENROLL_KEYS) ?: return null
        val map = arguments as Map<*, *>
        val authenticatedVaultId = map[KEY_AUTHENTICATED_VAULT_ID] as? String ?: return null
        val viewId = map[KEY_VIEW_ID] as? String ?: return null
        val generation = exactLong(map[KEY_CREDENTIAL_GENERATION]) ?: return null
        val handle = exactLong(map[KEY_CREDENTIAL_HANDLE]) ?: return null
        val reason = map[KEY_LOCALIZED_REASON] as? String ?: return null
        if (
            !PasswordVaultBiometricBindingCrypto.validIdentifier(authenticatedVaultId) ||
            !PasswordVaultBiometricBindingCrypto.validIdentifier(viewId) ||
            generation <= 0L || handle <= 0L || !validReason(reason)
        ) return null
        return EnrollRequest(
            vault.requestId,
            vault.localVaultId,
            authenticatedVaultId,
            viewId,
            generation,
            handle,
            reason,
        )
    }

    private fun parseUnlockRequest(arguments: Any?): UnlockRequest? {
        val vault = parseVaultRequest(arguments, UNLOCK_KEYS) ?: return null
        val reason = (arguments as Map<*, *>)[KEY_LOCALIZED_REASON] as? String ?: return null
        if (!validReason(reason)) return null
        return UnlockRequest(vault.requestId, vault.localVaultId, reason)
    }

    private fun parseRemoveRequest(arguments: Any?): RemoveRequest? {
        val vault = parseVaultRequest(arguments, REMOVE_KEYS) ?: return null
        val map = arguments as Map<*, *>
        val expectedAuthenticatedVaultId = when (
            val value = map[KEY_EXPECTED_AUTHENTICATED_VAULT_ID]
        ) {
            null -> null
            is String -> value.takeIf(
                PasswordVaultBiometricBindingCrypto::validIdentifier,
            ) ?: return null
            else -> return null
        }
        val expectedViewId = when (val value = map[KEY_EXPECTED_VIEW_ID]) {
            null -> null
            is String -> value.takeIf(
                PasswordVaultBiometricBindingCrypto::validIdentifier,
            ) ?: return null
            else -> return null
        }
        val expectedCredentialGenerationValue = map[KEY_EXPECTED_CREDENTIAL_GENERATION]
        val expectedCredentialGeneration = when (expectedCredentialGenerationValue) {
            null -> null
            else -> exactLong(expectedCredentialGenerationValue)?.takeIf { it > 0L } ?: return null
        }
        return RemoveRequest(
            vault.requestId,
            vault.localVaultId,
            expectedAuthenticatedVaultId,
            expectedViewId,
            expectedCredentialGeneration,
        )
    }

    private fun exactMap(arguments: Any?, expectedKeys: Set<String>): Map<*, *>? {
        val map = arguments as? Map<*, *> ?: return null
        return if (map.keys == expectedKeys) map else null
    }

    private fun exactLong(value: Any?): Long? = when (value) {
        is Int -> value.toLong()
        is Long -> value
        else -> null
    }

    private fun validReason(value: String): Boolean =
        value.isNotEmpty() && value.length <= 256 && value.none { it == '\u0000' }

    private fun statusResponse(requestId: String, status: String): Map<String, Any?> =
        mapOf(
            KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
            KEY_REQUEST_ID to requestId,
            KEY_STATUS to status,
        )

    private fun operationResponse(operation: ActiveOperation, status: String): Map<String, Any?> =
        if (operation.kind == OperationKind.unlock) {
            unlockResponse(operation.requestId, status)
        } else {
            statusResponse(operation.requestId, status)
        }

    private fun unlockResponse(
        requestId: String,
        status: String,
        handle: Long? = null,
        utf16Length: Int? = null,
        protection: Int? = null,
        authenticatedVaultId: String? = null,
        viewId: String? = null,
        credentialGeneration: Long? = null,
    ): Map<String, Any?> = mapOf(
        KEY_PROTOCOL_VERSION to PROTOCOL_VERSION,
        KEY_REQUEST_ID to requestId,
        KEY_STATUS to status,
        "handle" to handle,
        "utf16Length" to utf16Length,
        "protection" to protection,
        KEY_AUTHENTICATED_VAULT_ID to authenticatedVaultId,
        KEY_VIEW_ID to viewId,
        KEY_CREDENTIAL_GENERATION to credentialGeneration,
    )

    private data class CommonRequest(val requestId: String)
    private data class VaultRequest(val requestId: String, val localVaultId: String)
    private data class UnlockRequest(
        val requestId: String,
        val localVaultId: String,
        val localizedReason: String,
    )
    private data class RemoveRequest(
        val requestId: String,
        val localVaultId: String,
        val expectedAuthenticatedVaultId: String?,
        val expectedViewId: String?,
        val expectedCredentialGeneration: Long?,
    ) {
        val hasExpectedIdentity: Boolean
            get() = expectedAuthenticatedVaultId != null ||
                expectedViewId != null || expectedCredentialGeneration != null
    }
    private data class EnrollRequest(
        val requestId: String,
        val localVaultId: String,
        val authenticatedVaultId: String,
        val viewId: String,
        val credentialGeneration: Long,
        val credentialHandle: Long,
        val localizedReason: String,
    )

    private enum class OperationKind { enroll, unlock }

    private data class ActiveOperation(
        val requestId: String,
        val kind: OperationKind,
        val result: MethodChannel.Result,
        var prompt: BiometricPrompt? = null,
        var ephemeralAlias: String? = null,
    )

    companion object {
        private const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/password_vault_biometric"
        private const val PROTOCOL_VERSION = 1
        private const val MAXIMUM_CREDENTIAL_BYTES = 64 * 1024
        private const val GCM_IV_BYTES = 12
        private const val METHOD_CAPABILITIES = "getCapabilities"
        private const val METHOD_INSPECT = "inspect"
        private const val METHOD_ENROLL = "enroll"
        private const val METHOD_UNLOCK = "unlock"
        private const val METHOD_REMOVE = "remove"
        private const val KEY_PROTOCOL_VERSION = "protocolVersion"
        private const val KEY_REQUEST_ID = "requestId"
        private const val KEY_STATUS = "status"
        private const val KEY_LOCAL_VAULT_ID = "localVaultId"
        private const val KEY_AUTHENTICATED_VAULT_ID = "authenticatedVaultId"
        private const val KEY_VIEW_ID = "viewId"
        private const val KEY_CREDENTIAL_GENERATION = "credentialGeneration"
        private const val KEY_CREDENTIAL_HANDLE = "credentialHandle"
        private const val KEY_LOCALIZED_REASON = "localizedReason"
        private const val KEY_EXPECTED_AUTHENTICATED_VAULT_ID =
            "expectedAuthenticatedVaultId"
        private const val KEY_EXPECTED_VIEW_ID = "expectedViewId"
        private const val KEY_EXPECTED_CREDENTIAL_GENERATION =
            "expectedCredentialGeneration"
        private val CAPABILITY_KEYS = setOf(KEY_PROTOCOL_VERSION, KEY_REQUEST_ID)
        private val INSPECT_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_REQUEST_ID,
            KEY_LOCAL_VAULT_ID,
        )
        private val UNLOCK_KEYS = INSPECT_KEYS + KEY_LOCALIZED_REASON
        private val REMOVE_KEYS = INSPECT_KEYS + setOf(
            KEY_EXPECTED_AUTHENTICATED_VAULT_ID,
            KEY_EXPECTED_VIEW_ID,
            KEY_EXPECTED_CREDENTIAL_GENERATION,
        )
        private val ENROLL_KEYS = setOf(
            KEY_PROTOCOL_VERSION,
            KEY_REQUEST_ID,
            KEY_LOCAL_VAULT_ID,
            KEY_AUTHENTICATED_VAULT_ID,
            KEY_VIEW_ID,
            KEY_CREDENTIAL_GENERATION,
            KEY_CREDENTIAL_HANDLE,
            KEY_LOCALIZED_REASON,
        )
    }
}
