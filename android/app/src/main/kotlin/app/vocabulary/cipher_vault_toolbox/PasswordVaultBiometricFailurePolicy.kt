package app.vocabulary.cipher_vault_toolbox

import android.security.keystore.KeyPermanentlyInvalidatedException

internal object PasswordVaultBiometricFailurePolicy {
    /** Keystore providers sometimes wrap the actionable platform exception. */
    fun permanentlyInvalidated(failure: Throwable): Boolean {
        var cause: Throwable? = failure
        repeat(8) {
            if (cause is KeyPermanentlyInvalidatedException) return true
            cause = cause?.cause
        }
        return false
    }
}
