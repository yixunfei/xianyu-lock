package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureCommunicationSurfaceLeaseTest {
    private val safe = SecureCommunicationSurfaceState(
        observersReady = true,
        hostActive = true,
        displayProtected = true,
        defaultDisplay = true,
        exclusiveWindow = true,
        unlockedInteractive = true,
        accessibilityDisabled = true,
        imeHidden = true,
        captureHidden = true,
        focused = true,
    )

    @Test
    fun missingOrUnknownFactsNeverAdmit() {
        assertFalse(SecureCommunicationSurfaceLease().check(SecureCommunicationSurfaceState()))
        assertTrue(SecureCommunicationSurfaceLease().check(safe))
    }

    @Test
    fun everyRevocationIsTerminalEvenAfterTheEnvironmentRecovers() {
        val unsafeStates = listOf(
            safe.copy(observersReady = false),
            safe.copy(hostActive = false),
            safe.copy(displayProtected = false),
            safe.copy(defaultDisplay = false),
            safe.copy(exclusiveWindow = false),
            safe.copy(unlockedInteractive = false),
            safe.copy(accessibilityDisabled = false),
            safe.copy(imeHidden = false),
            safe.copy(captureHidden = false),
            safe.copy(focused = false),
        )
        for (state in unsafeStates) {
            val lease = SecureCommunicationSurfaceLease()
            assertTrue(lease.check(safe))
            assertFalse(lease.check(state))
            assertFalse(lease.check(safe))
            assertTrue(lease.revoked)
        }
    }

    @Test
    fun explicitCaptureOrSettingsNotificationRevokesOnlyOnce() {
        val lease = SecureCommunicationSurfaceLease()
        assertTrue(lease.check(safe))
        lease.revoke()
        lease.revoke()
        assertFalse(lease.check(safe))
    }
}
