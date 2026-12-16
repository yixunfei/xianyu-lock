package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureSecurityBoundaryStateTest {
    @Test
    fun requiresConfigurationForegroundAndDisplayProtection() {
        val state = SecureSecurityBoundaryState()

        state.hostResumed()
        assertTrue(state.awaitingConfiguration)
        assertFalse(state.sensitiveSurfaceAllowed(displayProtected = true))
        assertTrue(state.rejectAllPartialObscuration)
        assertFalse(state.allowsPlatformNativePrompt)
        assertFalse(state.allowsSystemImePayloadPrompt)
        assertTrue(state.strongDeviceBindingRequirement == null)

        assertTrue(state.configure(requestedHighRiskMode = true))
        assertFalse(state.awaitingConfiguration)
        assertTrue(state.rejectAllPartialObscuration)
        assertFalse(state.allowsPlatformNativePrompt)
        assertTrue(state.allowsSystemImePayloadPrompt)
        assertTrue(state.strongDeviceBindingRequirement == true)
        assertTrue(state.sensitiveSurfaceAllowed(displayProtected = true))
        assertFalse(state.sensitiveSurfaceAllowed(displayProtected = false))

        state.hostBackgrounded(SecureSecurityBoundaryState.Kind.SOFT)
        assertFalse(state.sensitiveSurfaceAllowed(displayProtected = true))
        assertTrue(state.generation == 1L)
        assertTrue(state.kind == SecureSecurityBoundaryState.Kind.SOFT)

        state.hostResumed()
        assertTrue(state.sensitiveSurfaceAllowed(displayProtected = true))
        assertTrue(state.generation == 1L)
        assertTrue(state.kind == SecureSecurityBoundaryState.Kind.NONE)
    }

    @Test
    fun changingModeFailsClosedForTheProcess() {
        val state = SecureSecurityBoundaryState()
        state.hostResumed()

        assertTrue(state.configure(requestedHighRiskMode = false))
        assertFalse(state.rejectAllPartialObscuration)
        assertTrue(state.allowsPlatformNativePrompt)
        assertTrue(state.allowsSystemImePayloadPrompt)
        assertTrue(state.strongDeviceBindingRequirement == false)
        assertFalse(state.configure(requestedHighRiskMode = true))
        assertFalse(state.sensitiveSurfaceAllowed(displayProtected = true))
        assertTrue(state.rejectAllPartialObscuration)
        assertFalse(state.allowsPlatformNativePrompt)
        assertFalse(state.allowsSystemImePayloadPrompt)
        assertTrue(state.strongDeviceBindingRequirement == null)
        assertFalse(state.configure(requestedHighRiskMode = false))
    }

    @Test
    fun invalidConfigurationFailsClosedBeforeModeIsLatched() {
        val state = SecureSecurityBoundaryState()
        state.hostResumed()

        state.failClosed()

        assertFalse(state.awaitingConfiguration)
        assertFalse(state.configure(requestedHighRiskMode = true))
        assertFalse(state.sensitiveSurfaceAllowed(displayProtected = true))
        assertTrue(state.kind == SecureSecurityBoundaryState.Kind.HARD)
    }

    @Test
    fun hardBoundaryEscalatesWithoutIncrementingTheSameHostLossTwice() {
        val state = SecureSecurityBoundaryState()
        state.hostResumed()
        assertTrue(state.configure(requestedHighRiskMode = true))

        state.hostBackgrounded(SecureSecurityBoundaryState.Kind.SOFT)
        state.hostBackgrounded(SecureSecurityBoundaryState.Kind.HARD)

        assertTrue(state.generation == 1L)
        assertTrue(state.kind == SecureSecurityBoundaryState.Kind.HARD)
    }

    @Test
    fun standardModeAllowsNativePromptOnlyAfterProtectedForegroundReady() {
        val state = SecureSecurityBoundaryState()
        state.hostResumed()
        assertTrue(state.configure(requestedHighRiskMode = false))
        assertTrue(state.allowsPlatformNativePrompt)
        assertTrue(state.sensitiveSurfaceAllowed(displayProtected = true))
        assertFalse(state.sensitiveSurfaceAllowed(displayProtected = false))
    }
}
