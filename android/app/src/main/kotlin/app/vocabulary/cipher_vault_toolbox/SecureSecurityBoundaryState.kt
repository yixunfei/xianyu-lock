package app.vocabulary.cipher_vault_toolbox

internal class SecureSecurityBoundaryState {
    enum class Kind(val wireValue: String) {
        NONE("none"),
        SOFT("soft"),
        HARD("hard"),
    }

    enum class Failure(val wireValue: String) {
        NONE("none"),
        CONFIGURATION_REJECTED("configurationRejected"),
        HOST_INACTIVE("hostInactive"),
        DISPLAY_PROTECTION_UNAVAILABLE("displayProtectionUnavailable"),
    }

    var generation: Long = 0
        private set

    var kind: Kind = Kind.NONE
        private set

    var lastFailure: Failure = Failure.CONFIGURATION_REJECTED
        private set

    private var highRiskMode: Boolean? = null
    private var configurationValid = true
    private var hostActive = false

    val awaitingConfiguration: Boolean
        get() = highRiskMode == null && configurationValid

    val rejectAllPartialObscuration: Boolean
        get() = !configurationValid || highRiskMode != false

    val allowsPlatformNativePrompt: Boolean
        get() = configurationValid && highRiskMode == false

    /**
     * The text-steganography payload prompt is a narrowly scoped native
     * surface. It keeps the protected-display and foreground checks below,
     * while allowing the caller to opt into a system IME without downgrading
     * ordinary key/passphrase prompts.
     */
    val allowsSystemImePayloadPrompt: Boolean
        get() = configurationValid && highRiskMode != null

    val strongDeviceBindingRequirement: Boolean?
        get() = if (configurationValid) highRiskMode else null

    fun configure(requestedHighRiskMode: Boolean): Boolean {
        val configured = highRiskMode
        if (configured != null && configured != requestedHighRiskMode) {
            configurationValid = false
            lastFailure = Failure.CONFIGURATION_REJECTED
            return false
        }
        if (configured == null) {
            highRiskMode = requestedHighRiskMode
        }
        return configurationValid
    }

    fun failClosed() {
        configurationValid = false
        kind = Kind.HARD
        lastFailure = Failure.CONFIGURATION_REJECTED
    }

    fun hostResumed() {
        hostActive = true
        kind = Kind.NONE
        lastFailure = Failure.NONE
    }

    fun hostBackgrounded(boundaryKind: Kind) {
        if (!hostActive && boundaryKind <= kind) {
            return
        }
        if (hostActive) {
            generation += 1
        }
        hostActive = false
        kind = boundaryKind
        lastFailure = Failure.HOST_INACTIVE
    }

    fun sensitiveSurfaceAllowed(displayProtected: Boolean): Boolean =
        configurationValid && highRiskMode != null && hostActive && displayProtected

    fun failure(displayProtected: Boolean): Failure = when {
        !configurationValid || highRiskMode == null -> Failure.CONFIGURATION_REJECTED
        !hostActive -> Failure.HOST_INACTIVE
        !displayProtected -> Failure.DISPLAY_PROTECTION_UNAVAILABLE
        else -> Failure.NONE
    }
}
