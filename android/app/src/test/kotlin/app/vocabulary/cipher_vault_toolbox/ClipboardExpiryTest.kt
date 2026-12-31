package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ClipboardExpiryTest {
    @Test
    fun pasteWindowSurvivesFocusChangeAndOwnershipIsCheckedOnReturn() {
        for (owner in listOf("initial", "replacement")) {
            val expiry = ClipboardExpiry("initial", 1000)
            assertEquals(500L, expiry.nextDelay(500, true) { error("not due") })
            assertEquals(60_000L, expiry.nextDelay(1000, false) { error("background") })
            assertEquals(250L, expiry.nextDelay(1010, true) { null })
            var cleared = false
            assertNull(expiry.nextDelay(1260, true) {
                (expiry.owner == owner).also { cleared = it }
            })
            assertEquals(owner == "initial", cleared)
        }
    }

    @Test
    fun unavailableDescriptionIsBoundedByTimeAndAttempts() {
        val expiry = ClipboardExpiry("owner", 1000)
        for (attempt in 1..3) {
            assertEquals(250L * attempt, expiry.nextDelay(1000L * attempt, true) { null })
        }
        assertNull(expiry.nextDelay(4000, true) { null })
        assertNull(ClipboardExpiry("owner", 1000).nextDelay(61_000, true) { error("stale") })
    }
}
