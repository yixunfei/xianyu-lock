package app.vocabulary.cipher_vault_toolbox

import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** One monotonic budget and resource owner across connect, MTU and all writes. */
internal class SecureBleSendOperation(
    val id: String,
    timeoutMillis: Long,
    private val clock: () -> Long = System::nanoTime,
) {
    private val started = clock()
    private val budget = TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
    private var release: (() -> Unit)? = null
    @Volatile private var failure: String? = null
    val bytesTransferred = AtomicInteger(0)
    val finished = CompletableFuture<Unit>()

    @Synchronized
    fun attach(close: () -> Unit) {
        if (failure != null || finished.isDone) {
            close()
            throw SecureBleFailure(failure ?: "ble_cancelled")
        }
        check(release == null)
        release = close
    }

    @Synchronized
    fun cancel(code: String = "ble_cancelled") {
        if (finished.isDone) return
        if (failure == null) failure = code
        try {
            release?.invoke()
            release = null
        } catch (_: Exception) {
            // The worker retries cleanup before confirming cancellation.
        }
    }

    @Synchronized
    fun finish() {
        try {
            release?.invoke()
            release = null
            finished.complete(Unit)
        } catch (error: Exception) {
            finished.completeExceptionally(error)
        }
    }

    fun checkActive() {
        failure?.let { throw SecureBleFailure(it) }
        if (clock() - started >= budget) throw SecureBleFailure("ble_total_timeout")
        if (Thread.currentThread().isInterrupted) throw SecureBleFailure("ble_cancelled")
    }

    fun await(latch: CountDownLatch, phaseMillis: Long, code: String) {
        val phaseStart = clock()
        val phaseBudget = TimeUnit.MILLISECONDS.toNanos(phaseMillis)
        while (true) {
            checkActive()
            val remaining = minOf(budget - (clock() - started), phaseBudget - (clock() - phaseStart))
            if (remaining <= 0) throw SecureBleFailure(code)
            if (latch.await(minOf(remaining, TimeUnit.MILLISECONDS.toNanos(25)), TimeUnit.NANOSECONDS)) {
                checkActive()
                return
            }
        }
    }
}

internal class SecureBleFailure(val code: String) : Exception()
