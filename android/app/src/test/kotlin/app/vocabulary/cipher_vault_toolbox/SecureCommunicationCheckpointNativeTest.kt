package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Test

class SecureCommunicationCheckpointNativeTest {
    @Test fun statusCannotAdmitMissingOrMalformedCasEvidence() {
        assertEquals(0, SecureCommunicationCheckpointNative.verifiedStatus(longArrayOf(0, 1)))
        for (value in arrayOf(null, longArrayOf(0), longArrayOf(0, 0), longArrayOf(0, 1, 0))) {
            assertEquals(12, SecureCommunicationCheckpointNative.verifiedStatus(value))
        }
        assertEquals(16, SecureCommunicationCheckpointNative.verifiedStatus(longArrayOf(16, 0)))
    }
    @Test
    fun onlyExactCasProbeResultIsAccepted() {
        assertTrue(
            SecureCommunicationCheckpointNative.isVerifiedProbeResult(
                longArrayOf(0, 1),
            ),
        )
        assertFalse(
            SecureCommunicationCheckpointNative.isVerifiedProbeResult(
                longArrayOf(0, 0),
            ),
        )
        assertFalse(
            SecureCommunicationCheckpointNative.isVerifiedProbeResult(
                longArrayOf(12, 1),
            ),
        )
        assertFalse(SecureCommunicationCheckpointNative.isVerifiedProbeResult(null))
        assertFalse(
            SecureCommunicationCheckpointNative.isVerifiedProbeResult(longArrayOf(0, 1, 0)),
        )
    }
}
