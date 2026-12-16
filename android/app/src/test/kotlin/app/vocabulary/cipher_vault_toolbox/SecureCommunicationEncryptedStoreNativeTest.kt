package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureCommunicationEncryptedStoreNativeTest {
    @Test
    fun onlyNativeSuccessIsAccepted() {
        assertTrue(SecureCommunicationEncryptedStoreNative.isVerifiedNativeStatus(0))
        assertFalse(SecureCommunicationEncryptedStoreNative.isVerifiedNativeStatus(1))
        assertFalse(SecureCommunicationEncryptedStoreNative.isVerifiedNativeStatus(12))
        assertFalse(SecureCommunicationEncryptedStoreNative.isVerifiedNativeStatus(null))
    }
}
