package app.vocabulary.cipher_vault_toolbox

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import javax.crypto.Cipher

internal class PasswordDerivationBiometricPlugin(private val activity: MainActivity) {
    private val store = PasswordDerivationBiometricStore(activity)
    private var channel: MethodChannel? = null
    private var active: Operation? = null
    private var staged: Pair<String, DerivationBiometricRecord>? = null

    fun discardStaged() {
        val pending = staged ?: return
        staged = null
        store.deleteKey(pending.second.alias)
        pending.second.ciphertext.fill(0)
    }

    fun register(messenger: BinaryMessenger) {
        channel = MethodChannel(messenger, "app.vocabulary.cipher_vault_toolbox/password_derivation_biometric")
            .also { it.setMethodCallHandler(::handle) }
    }

    fun onHostBackgrounded() {
        discardStaged()
        val operation = active ?: return
        activity.biometricHost.release(operation)
        active = null
        runCatching { operation.prompt?.cancelAuthentication() }
        store.deleteKey(operation.pendingAlias)
        operation.result.success(response(operation.id, "cancelled"))
    }

    fun close() { onHostBackgrounded(); channel?.setMethodCallHandler(null); channel = null }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        val args = call.arguments as? Map<*, *>
        val id = args?.get("requestId") as? String ?: ""
        if (args?.get("protocolVersion") != 1 || id.isEmpty() || id.length > 80) {
            result.success(response(id, "invalid")); return
        }
        when (call.method) {
            "capabilities" -> result.success(capabilities(id))
            "cancel" -> {
                val target = args["operationId"] as? String
                if (target != null && (active?.id == target || staged?.first == target)) onHostBackgrounded()
                result.success(response(id, "completed"))
            }
            "commitEnrollment" -> settle(args["operationId"], id, result)
            "enroll", "restore", "unlock" -> begin(call.method, args, id, result)
            else -> result.notImplemented()
        }
    }

    private fun begin(method: String, args: Map<*, *>, id: String, result: MethodChannel.Result) {
        val salt = args["profileSalt"] as? String ?: ""
        val reason = args["reason"] as? String ?: ""
        val issue = authenticationIssue()
        if (issue != null) { result.success(response(id, issue)); return }
        if (active != null || staged != null || !activity.biometricReady() || !PasswordDerivationBiometricStore.validSalt(salt) || reason.isBlank() || reason.length > 300) {
            result.success(response(id, "unavailable")); return
        }
        val factor = when (val value = args["handle"]) {
            is Long -> value
            is Int -> value.toLong()
            else -> 0L
        }
        if (method != "unlock" && (factor <= 0 || method == "enroll" && store.exists(salt))) {
            result.success(response(id, "invalid")); return
        }
        val record = if (method == "unlock") store.read(salt) else null
        val prepared = if (method != "unlock") store.prepareEncryption(salt) else null
        val cipher = prepared?.second ?: record?.let(store::prepareDecryption)
        if (cipher == null) {
            result.success(response(id, if (method == "unlock") "needsRecovery" else "unavailable"))
            return
        }
        val operation = Operation(id, salt, result, prepared?.first)
        active = operation
        if (!activity.biometricHost.acquire(operation, ::onHostBackgrounded)) {
            finish(operation, "failed"); return
        }
        try {
            val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(authentication: BiometricPrompt.AuthenticationResult) {
                    if (active !== operation) return
                    if (authentication.authenticationType == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL ||
                        authentication.cryptoObject?.cipher !== cipher) {
                        finish(operation, "failed"); return
                    }
                    activity.biometricHost.deliver(operation) {
                        try {
                            if (!store.accepted(operation.pendingAlias ?: record!!.alias)) {
                                finish(operation, "unavailable"); return@deliver
                            }
                            cipher.updateAAD(store.aad(salt))
                            if (method != "unlock") commit(operation, factor, cipher)
                            else open(operation, record!!, cipher)
                        } catch (_: Exception) { finish(operation, "failed") }
                    }
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (active === operation) finish(operation, DerivationBiometricStatus.promptFailure(errorCode))
                }
            })
            operation.prompt = prompt
            prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(reason)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(true)
                .setNegativeButtonText(activity.getString(android.R.string.cancel)).build(),
                BiometricPrompt.CryptoObject(cipher))
        } catch (_: Exception) { finish(operation, "failed") }
    }

    private fun commit(operation: Operation, handle: Long, cipher: Cipher) {
        val plain = SecureSecretNative.copyCredentialUtf8(handle) ?: return finish(operation, "failed")
        val sealed = try {
            if (plain.size != 43) return finish(operation, "invalid")
            cipher.doFinal(plain)
        } finally { plain.fill(0) }
        val record = DerivationBiometricRecord(operation.salt, operation.pendingAlias!!, cipher.iv.copyOf(), sealed)
        val pending = operation.id to record
        staged = pending
        activity.window.decorView.postDelayed({ if (staged === pending) discardStaged() }, 15_000L)
        operation.pendingAlias = null
        finish(operation, "prepared")
    }

    private fun settle(target: Any?, id: String, result: MethodChannel.Result) {
        val pending = staged
        if (pending == null || pending.first != target) { result.success(response(id, "failed")); return }
        val record = pending.second
        val previous = store.read(record.salt)
        if (!activity.biometricReady() || !store.accepted(record.alias) || !store.write(record)) {
            discardStaged()
            result.success(response(id, "failed")); return
        }
        staged = null
        record.ciphertext.fill(0)
        // Legacy aliases contain no profile identifier. A copied JSON file
        // cannot authorize destroying another profile's Keystore entry.
        if (previous != null && previous.alias != record.alias &&
            DerivationAlias.belongsTo(previous.alias, record.salt)) {
            store.deleteKey(previous.alias)
        }
        result.success(response(id, "accepted") + mapOf("profileSalt" to record.salt))
    }

    private fun open(operation: Operation, record: DerivationBiometricRecord, cipher: Cipher) {
        val plain = cipher.doFinal(record.ciphertext)
        val created = try {
            if (plain.size != 43) return finish(operation, "invalid")
            SecureSecretNative.createCredentialUtf8(plain, 43)
        } finally { plain.fill(0) }
        if (created.statusCode != 0 || created.handle <= 0) {
            SecureSecretNative.destroyProtectedSecret(created.handle)
            finish(operation, "failed"); return
        }
        val metadata = SecureSecretNative.credentialMetadata(created.handle)
        if (active !== operation || metadata.statusCode != 0 || metadata.protectionCode != 1 || metadata.utf8Length != 43) {
            SecureSecretNative.destroyProtectedSecret(created.handle)
            finish(operation, "failed"); return
        }
        activity.biometricHost.release(operation)
        active = null
        try {
            operation.result.success(response(operation.id, "accepted") +
                mapOf("profileSalt" to operation.salt, "handle" to created.handle))
        } catch (_: Exception) { SecureSecretNative.destroyProtectedSecret(created.handle) }
    }

    private fun finish(operation: Operation, status: String) {
        if (active !== operation) return
        activity.biometricHost.release(operation)
        active = null; store.deleteKey(operation.pendingAlias)
        operation.result.success(response(operation.id, status) + mapOf("profileSalt" to operation.salt))
    }

    private fun authenticationIssue(): String? {
        if (Build.VERSION.SDK_INT < 24) return "unavailable"
        return DerivationBiometricStatus.issue(
            BiometricManager.from(activity).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        )
    }

    private fun capabilities(id: String): Map<String, Any> {
        val issue = authenticationIssue()
        val supported = issue == null && store.available()
        val value = response(id, "completed").toMutableMap()
        value["method"] = "androidStrong"
        value["available"] = supported
        value["cryptographicBinding"] = supported
        if (!supported) {
            value["issue"] = issue ?: "unavailable"
        } else if (Build.VERSION.SDK_INT >= 31) {
            // Android chooses the enrolled Class 3 modality. The localized hint
            // is for display only and cannot identify the sensor used later.
            runCatching {
                activity.getSystemService(android.hardware.biometrics.BiometricManager::class.java)
                    ?.getStrings(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    ?.promptMessage?.toString()
            }.getOrNull()?.let { value["promptMessage"] = it }
        }
        return value
    }

    private fun response(id: String, status: String): Map<String, Any> =
        mapOf("protocolVersion" to 1, "requestId" to id, "status" to status)

    private class Operation(val id: String, val salt: String, val result: MethodChannel.Result, var pendingAlias: String?) {
        var prompt: BiometricPrompt? = null
    }
}

internal object DerivationBiometricStatus {
    fun issue(status: Int): String? = when (status) {
        BiometricManager.BIOMETRIC_SUCCESS -> null
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "notEnrolled"
        else -> "unavailable"
    }

    fun promptFailure(code: Int): String = when (code) {
        BiometricPrompt.ERROR_LOCKOUT, BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "lockedOut"
        BiometricPrompt.ERROR_NO_BIOMETRICS -> "notEnrolled"
        BiometricPrompt.ERROR_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON,
        BiometricPrompt.ERROR_USER_CANCELED -> "cancelled"
        BiometricPrompt.ERROR_HW_NOT_PRESENT, BiometricPrompt.ERROR_HW_UNAVAILABLE -> "unavailable"
        else -> "failed"
    }
}
