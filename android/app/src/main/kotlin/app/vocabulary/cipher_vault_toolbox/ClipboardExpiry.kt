package app.vocabulary.cipher_vault_toolbox

/** Only the opaque owner and a short, monotonic retry window survive expiry. */
internal class ClipboardExpiry(val owner: String, private val expiresAt: Long) {
    private var attempts = 0

    fun due(now: Long): Boolean = now >= expiresAt

    /** Null means finished. A missing description is inconclusive, never permission to clear. */
    fun nextDelay(now: Long, focused: Boolean, clearIfOwned: () -> Boolean?): Long? {
        if (!due(now)) return expiresAt - now
        val remaining = expiresAt + 60_000L - now
        if (remaining <= 0 || attempts >= 4) return null
        if (!focused) return remaining
        attempts++
        if (clearIfOwned() != null || attempts >= 4) return null
        return minOf(remaining, 250L * attempts)
    }
}
