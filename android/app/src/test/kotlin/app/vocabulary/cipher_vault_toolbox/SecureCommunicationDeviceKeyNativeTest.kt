package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureCommunicationDeviceKeyNativeTest {
    @Test
    fun onlyExactHardwareBoundProbeResultIsAccepted() {
        assertTrue(
            SecureCommunicationDeviceKeyNative.isVerifiedProbeResult(
                longArrayOf(0, 2),
            ),
        )
        assertFalse(
            SecureCommunicationDeviceKeyNative.isVerifiedProbeResult(
                longArrayOf(0, 1),
            ),
        )
        assertFalse(
            SecureCommunicationDeviceKeyNative.isVerifiedProbeResult(
                longArrayOf(12, 0),
            ),
        )
        assertFalse(SecureCommunicationDeviceKeyNative.isVerifiedProbeResult(null))
        assertFalse(
            SecureCommunicationDeviceKeyNative.isVerifiedProbeResult(longArrayOf(0, 2, 0)),
        )
    }
}
