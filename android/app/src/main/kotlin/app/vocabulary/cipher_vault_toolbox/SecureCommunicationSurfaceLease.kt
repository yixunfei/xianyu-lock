package app.vocabulary.cipher_vault_toolbox

/** All facts are read by the native monitor; unknown facts are represented as false. */
internal data class SecureCommunicationSurfaceState(
    val observersReady: Boolean = false,
    val hostActive: Boolean = false,
    val displayProtected: Boolean = false,
    val defaultDisplay: Boolean = false,
    val exclusiveWindow: Boolean = false,
    val unlockedInteractive: Boolean = false,
    val accessibilityDisabled: Boolean = false,
    val imeHidden: Boolean = false,
    val captureHidden: Boolean = false,
    val focused: Boolean = false,
) {
    /** Bounded diagnostic only; never includes window or service identifiers. */
    val rejectionCode: Int get() = when {
        !observersReady -> 1
        !hostActive -> 2
        !displayProtected -> 3
        !defaultDisplay -> 4
        !exclusiveWindow -> 5
        !unlockedInteractive -> 6
        !accessibilityDisabled -> 7
        !imeHidden -> 8
        !captureHidden -> 9
        !focused -> 10
        else -> 0
    }
    val allowed: Boolean
        get() = observersReady && hostActive && displayProtected && defaultDisplay &&
            exclusiveWindow && unlockedInteractive && accessibilityDisabled && imeHidden &&
            captureHidden && focused
}

/** Revocation is terminal for one reveal, even if the OS subsequently reports safe facts. */
internal class SecureCommunicationSurfaceLease {
    var revoked: Boolean = false
        private set

    fun check(state: SecureCommunicationSurfaceState): Boolean {
        if (!state.allowed) revoke()
        return !revoked
    }

    fun revoke() {
        revoked = true
    }
}
