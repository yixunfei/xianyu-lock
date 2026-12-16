package app.vocabulary.cipher_vault_toolbox

internal enum class SecureMaskInputPolicy(
    val allowsSystemInputConnection: Boolean,
    val exposesAccessibilityEditing: Boolean,
    val acceptsNaturalLanguage: Boolean,
    val reportsAsPassword: Boolean,
) {
    standard(
        allowsSystemInputConnection = true,
        exposesAccessibilityEditing = true,
        acceptsNaturalLanguage = false,
        reportsAsPassword = true,
    ),
    systemImePayload(
        allowsSystemInputConnection = true,
        exposesAccessibilityEditing = false,
        acceptsNaturalLanguage = true,
        reportsAsPassword = false,
    ),
    highRisk(
        allowsSystemInputConnection = false,
        exposesAccessibilityEditing = false,
        acceptsNaturalLanguage = false,
        reportsAsPassword = true,
    ),
}
