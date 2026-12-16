package app.vocabulary.cipher_vault_toolbox

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/** A local presence check, never a vault key or a derivation factor. The
 * public key is delivered before Dart chooses a fresh challenge. */
internal class HardwareAuthGate(private val activity: MainActivity) {
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private var channel: MethodChannel? = null
    private var current: Attempt? = null
    private class Attempt(val id: String, val purpose: String) {
        var prompt: BiometricPrompt? = null
        var reply: MethodChannel.Result? = null
        var key: PrivateKey? = null
    }

    fun register(messenger: BinaryMessenger) {
        channel = MethodChannel(messenger, "app.vocabulary.cipher_vault_toolbox/hardware_auth")
            .also { it.setMethodCallHandler(::handle) }
    }

    fun close() {
        current?.let { finish(it, null) }
        channel?.setMethodCallHandler(null)
        channel = null
    }

    private fun handle(call: MethodCall, reply: MethodChannel.Result) {
        val id = call.argument<String>("id") ?: return reply.success(null)
        val attempt = current
        when (call.method) {
            "prepare" -> {
                val purpose = call.argument<String>("purpose")
                if (attempt != null || id.length != 32 || purpose !in setOf("secure-input", "asymmetric") ||
                    Build.VERSION.SDK_INT < 24 ||
                    BiometricManager.from(activity).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) !=
                        BiometricManager.BIOMETRIC_SUCCESS) return reply.success(null)
                val next = Attempt(id, purpose!!)
                if (!activity.biometricHost.acquire(next) { finish(next, null) }) return reply.success(null)
                current = next
                next.reply = reply
                try {
                    val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setUserAuthenticationRequired(true)
                        .setInvalidatedByBiometricEnrollment(true)
                    if (Build.VERSION.SDK_INT >= 30) {
                        builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    } else {
                        @Suppress("DEPRECATION")
                        builder.setUserAuthenticationValidityDurationSeconds(-1)
                    }
                    val pair = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        .apply { initialize(builder.build()) }.generateKeyPair()
                    if (!accepted(pair.private)) return finish(next, null)
                    next.key = pair.private
                    next.reply = null
                    reply.success(mapOf("id" to id, "publicKey" to pair.public.encoded))
                } catch (_: Exception) { finish(next, null) }
            }
            "prove" -> {
                if (attempt == null || attempt.id != id || attempt.reply != null) return reply.success(null)
                attempt.reply = reply
                val nonce = call.argument<ByteArray>("nonce")
                val reason = call.argument<String>("reason")
                if (nonce?.size != 32 || reason.isNullOrBlank() || reason.length > 300 ||
                    !activity.biometricReady()) return finish(attempt, null)
                try {
                    authenticate(attempt, nonce, reason)
                } catch (_: Exception) { finish(attempt, null) }
            }
            "cancel" -> {
                if (attempt?.id == id) finish(attempt, null)
                reply.success(null)
            }
            else -> reply.notImplemented()
        }
    }

    private fun accepted(key: PrivateKey): Boolean {
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
        return HardwareBiometricPolicy.verifiedLevel(info).isStrongDeviceBinding
    }

    private fun authenticate(attempt: Attempt, nonce: ByteArray, reason: String) {
        val key = requireNotNull(attempt.key)
        val signer = Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(code: Int, message: CharSequence) = finish(attempt, null)

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (current !== attempt) return
                    if (result.cryptoObject?.signature !== signer) return finish(attempt, null)
                    activity.biometricHost.deliver(attempt) {
                        if (!accepted(key)) return@deliver finish(attempt, null)
                        signer.update("CVT/presence/v1/${attempt.purpose}/${attempt.id}/".toByteArray(Charsets.US_ASCII))
                        signer.update(nonce)
                        finish(attempt, canonicalSignature(signer.sign()))
                    }
                }
            })
        attempt.prompt = prompt
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle(reason)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(activity.getString(android.R.string.cancel))
            .setConfirmationRequired(true).build(), BiometricPrompt.CryptoObject(signer))
    }

    private fun finish(attempt: Attempt, signature: ByteArray?) {
        if (current !== attempt) return
        current = null
        activity.biometricHost.release(attempt)
        if (signature == null) runCatching { attempt.prompt?.cancelAuthentication() }
        runCatching { store.deleteEntry(ALIAS) }
        attempt.reply?.success(signature?.let { mapOf("id" to attempt.id, "signature" to it) })
    }

    companion object {
        private const val ALIAS = "cvt.local-presence.ephemeral.v1"
        private val order = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

        // Android may emit high-S. The shared Rust verifier accepts only
        // canonical low-S DER. Normalize only the locally generated signature.
        internal fun canonicalSignature(der: ByteArray): ByteArray {
            require(der.size in 8..72 && der[0].toInt() == 48 && der[1].toInt() == der.size - 2)
            val endR = 4 + der[3].toInt()
            require(der[2].toInt() == 2 && endR in 5..37 && endR + 2 < der.size && der[endR].toInt() == 2)
            require(der[endR + 1].toInt() == der.size - endR - 2)
            val s = BigInteger(der.copyOfRange(endR + 2, der.size))
            require(s.signum() > 0 && s < order)
            val normalized = s.min(order.subtract(s)).toByteArray()
            return (der.copyOfRange(0, endR + 1) + normalized.size.toByte() + normalized)
                .apply { this[1] = (size - 2).toByte() }
        }
    }
}
