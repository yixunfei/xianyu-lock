package app.vocabulary.cipher_vault_toolbox

import android.os.Handler
import android.os.Looper

/** All AndroidX prompts on an Activity share a callback slot. Keep exactly
 * one owner and wait for the system sheet to return focus before delivery. */
internal class BiometricPromptHost(
    private val ready: () -> Boolean,
    private val dispatch: BiometricDispatch = MainBiometricDispatch(),
) {
    private var current: Any? = null
    private var cancel: (() -> Unit)? = null
    private var returning = false

    fun acquire(owner: Any, onCancel: () -> Unit): Boolean {
        if (current != null || !ready()) return false
        current = owner
        returning = false
        cancel = onCancel
        dispatch.after(90_000L) { if (current === owner) invalidate() }
        return true
    }

    fun release(owner: Any) {
        if (current !== owner) return
        current = null
        cancel = null
        returning = false
        dispatch.clear()
    }

    fun invalidate() {
        val owner = current ?: return
        val callback = cancel
        release(owner)
        callback?.invoke()
    }

    fun deliver(owner: Any, action: () -> Unit) {
        if (current !== owner || returning) return
        returning = true
        fun settle(remaining: Int) {
            if (current !== owner) return
            when {
                ready() -> runCatching(action).onFailure { if (current === owner) invalidate() }
                remaining == 0 -> invalidate()
                else -> dispatch.after(50L) { settle(remaining - 1) }
            }
        }
        dispatch.after(0L) { settle(40) }
    }
}

internal interface BiometricDispatch {
    fun after(delayMillis: Long, task: () -> Unit)
    fun clear()
}

private class MainBiometricDispatch : BiometricDispatch {
    private val main = Handler(Looper.getMainLooper())

    override fun after(delayMillis: Long, task: () -> Unit) {
        main.postDelayed({ task() }, delayMillis)
    }

    override fun clear() = main.removeCallbacksAndMessages(null)
}
