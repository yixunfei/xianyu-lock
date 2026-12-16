package app.vocabulary.cipher_vault_toolbox

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PasswordDerivationBiometricStatusTest {
    @Test
    fun onlyStrongAuthenticationSuccessProceedsToHardwareBinding() {
        assertNull(DerivationBiometricStatus.issue(BiometricManager.BIOMETRIC_SUCCESS))
        assertEquals("notEnrolled", DerivationBiometricStatus.issue(BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED))
        assertEquals("unavailable", DerivationBiometricStatus.issue(BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE))
        assertEquals("unavailable", DerivationBiometricStatus.issue(BiometricManager.BIOMETRIC_STATUS_UNKNOWN))
    }

    @Test
    fun lockoutsAndHardwareErrorsAreDistinctFromCancellation() {
        for (code in listOf(BiometricPrompt.ERROR_LOCKOUT, BiometricPrompt.ERROR_LOCKOUT_PERMANENT)) {
            assertEquals("lockedOut", DerivationBiometricStatus.promptFailure(code))
        }
        assertEquals("notEnrolled", DerivationBiometricStatus.promptFailure(BiometricPrompt.ERROR_NO_BIOMETRICS))
        assertEquals("cancelled", DerivationBiometricStatus.promptFailure(BiometricPrompt.ERROR_USER_CANCELED))
        assertEquals("unavailable", DerivationBiometricStatus.promptFailure(BiometricPrompt.ERROR_HW_UNAVAILABLE))
        assertEquals("failed", DerivationBiometricStatus.promptFailure(BiometricPrompt.ERROR_TIMEOUT))
    }
}
