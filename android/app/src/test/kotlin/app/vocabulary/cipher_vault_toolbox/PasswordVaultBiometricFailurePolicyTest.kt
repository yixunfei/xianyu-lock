package app.vocabulary.cipher_vault_toolbox

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import java.security.KeyStoreException
import javax.crypto.AEADBadTagException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordVaultBiometricFailurePolicyTest {
    @Test
    fun onlyExplicitPermanentInvalidationAuthorizesDeletion() {
        assertTrue(PasswordVaultBiometricFailurePolicy.permanentlyInvalidated(
            KeyPermanentlyInvalidatedException()))
        assertTrue(PasswordVaultBiometricFailurePolicy.permanentlyInvalidated(
            IllegalStateException(KeyPermanentlyInvalidatedException())))
        listOf(UserNotAuthenticatedException(), KeyStoreException(),
            AEADBadTagException(), IllegalStateException()).forEach {
            assertFalse(PasswordVaultBiometricFailurePolicy.permanentlyInvalidated(it))
        }
    }
}
