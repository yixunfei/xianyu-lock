package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BiometricPromptHostTest {
    private class Clock : BiometricDispatch {
        val tasks = mutableListOf<Pair<Long, () -> Unit>>()
        override fun after(delayMillis: Long, task: () -> Unit) {
            tasks.add(delayMillis to task)
        }
        override fun clear() = tasks.clear()
        fun take(delay: Long): () -> Unit = tasks.removeAt(tasks.indexOfFirst { it.first == delay }).second
    }

    @Test
    fun promptRequiresForegroundAndDoesNotAcceptAnEarlierOwnersCallback() {
        val clock = Clock()
        var ready = false
        val host = BiometricPromptHost({ ready }, clock)
        val first = Any()
        val second = Any()
        var cancelled = 0
        var accepted = 0
        assertFalse(host.acquire(first) { cancelled++ })
        ready = true
        assertTrue(host.acquire(first) { cancelled++ })
        assertFalse(host.acquire(second) { cancelled++ })
        host.deliver(first) { accepted++ }
        val late = clock.take(0)
        host.invalidate()
        assertTrue(host.acquire(second) { cancelled++ })
        late()
        host.release(first)
        ready = false
        host.deliver(second) { accepted++; host.release(second) }
        host.deliver(second) { error("duplicate callback") }
        clock.take(0)()
        assertEquals(0, accepted)
        ready = true
        clock.take(50)()
        assertEquals(1, accepted)
        assertEquals(1, cancelled)
        assertTrue(clock.tasks.isEmpty())
    }

    @Test
    fun abandonedFocusTimeoutAndCryptoFailureCancelExactlyOnce() {
        val clock = Clock()
        var ready = true
        val host = BiometricPromptHost({ ready }, clock)
        var cancelled = 0
        val owner = Any()
        assertTrue(host.acquire(owner) { cancelled++ })
        ready = false
        host.deliver(owner) { error("must not be delivered") }
        clock.take(0)()
        repeat(40) { clock.take(50)() }
        ready = true
        val timeout = Any()
        assertTrue(host.acquire(timeout) { cancelled++ })
        clock.take(90_000)()
        host.invalidate()
        val invalid = Any()
        assertTrue(host.acquire(invalid) { cancelled++ })
        host.deliver(invalid) { throw IllegalStateException() }
        clock.take(0)()
        assertEquals(3, cancelled)
        assertTrue(clock.tasks.isEmpty())
    }

    @Test
    fun rebindCannotRemoveKeysFromAnotherProfileOrLegacyNamespace() {
        val salt = "a".repeat(43)
        val current = DerivationAlias.create(salt)
        val legacy = DerivationAlias.PREFIX + java.util.UUID.randomUUID()
        assertTrue(DerivationAlias.readable(legacy, salt))
        assertFalse(DerivationAlias.belongsTo(legacy, salt))
        assertTrue(DerivationAlias.belongsTo(current, salt))
        assertFalse(DerivationAlias.readable(current, "b".repeat(43)))
        assertFalse(DerivationAlias.readable(DerivationAlias.create(null), salt))
        assertFalse(DerivationAlias.readable("cvt.pv.biometric.unrelated", salt))
    }
}
