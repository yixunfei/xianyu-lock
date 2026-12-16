package app.vocabulary.cipher_vault_toolbox

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class SecureBleSendOperationTest {
    @Test(timeout = 1000)
    fun cancellationClosesOnlyItsOwnResourceOnce() {
        val first = SecureBleSendOperation("first", 1000)
        val second = SecureBleSendOperation("second", 1000)
        var firstClosed = 0
        var secondClosed = 0
        first.attach { firstClosed++ }
        second.attach { secondClosed++ }
        first.cancel()
        first.cancel()
        first.finish()
        assertEquals(1, firstClosed)
        assertEquals(0, secondClosed)
        assertTrue(first.finished.isDone)
        second.checkActive()
        second.finish()
        assertEquals(1, secondClosed)
    }

    @Test(timeout = 1000)
    fun cancelBeforeAttachmentPreventsLateGattAdoption() {
        val operation = SecureBleSendOperation("first", 1000)
        operation.cancel()
        var closed = false
        assertThrows(SecureBleFailure::class.java) { operation.attach { closed = true } }
        assertTrue(closed)
        operation.finish()
    }

    @Test(timeout = 1000)
    fun sameTotalBudgetCoversEveryPhase() {
        var now = 0L
        val operation = SecureBleSendOperation("first", 100) { now }
        val ready = CountDownLatch(0)
        now = TimeUnit.MILLISECONDS.toNanos(70)
        operation.await(ready, 100, "phase_timeout")
        now = TimeUnit.MILLISECONDS.toNanos(101)
        val error = assertThrows(SecureBleFailure::class.java) { operation.await(ready, 100, "phase_timeout") }
        assertEquals("ble_total_timeout", error.code)
    }

    @Test(timeout = 1500)
    fun cancellationWakesAStalledCallbackWait() {
        val operation = SecureBleSendOperation("first", 30_000)
        val started = CountDownLatch(1)
        val done = CountDownLatch(1)
        val error = AtomicReference<String>()
        val thread = Thread {
            started.countDown()
            try {
                operation.await(CountDownLatch(1), 10_000, "phase_timeout")
            } catch (failure: SecureBleFailure) {
                error.set(failure.code)
            } finally {
                operation.finish()
                done.countDown()
            }
        }
        thread.start()
        assertTrue(started.await(500, TimeUnit.MILLISECONDS))
        operation.cancel()
        assertTrue(done.await(500, TimeUnit.MILLISECONDS))
        assertEquals("ble_cancelled", error.get())
        thread.join(500)
    }

    @Test(timeout = 1000)
    fun cleanupFailureCannotConfirmCancellation() {
        val operation = SecureBleSendOperation("first", 1000)
        operation.attach { throw IllegalStateException("cleanup failed") }
        operation.cancel()
        operation.finish()
        assertTrue(operation.finished.isCompletedExceptionally)
    }
}
