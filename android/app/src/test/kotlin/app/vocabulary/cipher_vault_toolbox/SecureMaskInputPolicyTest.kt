package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureMaskInputPolicyTest {
    @Test
    fun standardAllowsSystemAndAccessibilityInput() {
        assertTrue(SecureMaskInputPolicy.standard.allowsSystemInputConnection)
        assertTrue(SecureMaskInputPolicy.standard.exposesAccessibilityEditing)
        assertFalse(SecureMaskInputPolicy.standard.acceptsNaturalLanguage)
        assertTrue(SecureMaskInputPolicy.standard.reportsAsPassword)
    }

    @Test
    fun payloadAllowsNaturalLanguageImeWithoutAccessibilityEditing() {
        assertTrue(SecureMaskInputPolicy.systemImePayload.allowsSystemInputConnection)
        assertFalse(SecureMaskInputPolicy.systemImePayload.exposesAccessibilityEditing)
        assertTrue(SecureMaskInputPolicy.systemImePayload.acceptsNaturalLanguage)
        assertFalse(SecureMaskInputPolicy.systemImePayload.reportsAsPassword)
    }

    @Test
    fun highRiskRejectsSystemAndAccessibilityInput() {
        assertFalse(SecureMaskInputPolicy.highRisk.allowsSystemInputConnection)
        assertFalse(SecureMaskInputPolicy.highRisk.exposesAccessibilityEditing)
        assertFalse(SecureMaskInputPolicy.highRisk.acceptsNaturalLanguage)
        assertTrue(SecureMaskInputPolicy.highRisk.reportsAsPassword)
    }
}
