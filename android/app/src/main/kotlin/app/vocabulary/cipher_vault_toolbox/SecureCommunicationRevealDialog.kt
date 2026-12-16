package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.MotionEvent
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.ScrollView
import androidx.appcompat.app.AlertDialog

/** Owns the JNI character copy until dismissal; the Rust source remains borrowed. */
internal class SecureCommunicationRevealDialog(
    activity: Activity,
    title: String,
    dismissLabel: String,
    characters: CharArray,
    private val ttlSeconds: Int,
    hostAllowed: () -> Boolean,
    private val onFinished: (String) -> Unit,
) {
    private val handler = Handler(Looper.getMainLooper())
    private val secret = characters
    private val value = CommunicationSecretCanvasView(activity).also {
        val padding = (24 * activity.resources.displayMetrics.density).toInt()
        it.setPadding(padding, padding, padding, padding)
        it.visibility = View.INVISIBLE
    }
    private val scroll = ScrollView(activity).also {
        it.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        it.isSaveEnabled = false
        it.addView(value, ViewGroup.LayoutParams(-1, -2))
    }
    private var finished = false
    private var started = false
    var isShowingProtectedContent = false
        private set
    private val dialog = object : AlertDialog(activity) {
        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            val unsafeFlags = MotionEvent.FLAG_WINDOW_IS_OBSCURED or
                MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
            if (event.flags and unsafeFlags != 0) {
                finish("unavailable")
                return true
            }
            return super.dispatchTouchEvent(event)
        }
    }.also {
        it.setTitle(title)
        it.setView(scroll)
        it.setButton(AlertDialog.BUTTON_POSITIVE, dismissLabel) { _, _ -> finish("completed") }
        it.setOnCancelListener { finish("cancelled") }
        it.setOnDismissListener { finish("cancelled") }
    }
    private val monitor = SecureCommunicationSurfaceMonitor(
        activity = activity,
        hostAllowed = hostAllowed,
        onRevoked = { finish("unavailable") },
        publishNativeProof = true,
        keepAlive = true,
    )

    fun show() {
        if (finished || started) return
        started = true
        if (ttlSeconds !in 1..300 || !monitor.start()) {
            finish("unavailable")
            return
        }
        try {
            val window = checkNotNull(dialog.window)
            // Protection is configured before adding the window to WindowManager.
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)
            if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
            monitor.attach(window) {
                value.reveal(secret)
                value.visibility = View.VISIBLE
                isShowingProtectedContent = true
            }
            dialog.show()
            handler.postDelayed({ finish("completed") }, ttlSeconds * 1000L)
        } catch (_: Exception) {
            finish("unavailable")
        }
    }

    fun dismiss() = finish("cancelled")

    private fun finish(status: String) {
        if (finished) return
        finished = true
        isShowingProtectedContent = false
        monitor.close()
        handler.removeCallbacksAndMessages(null)
        value.clearSecret()
        secret.fill('\u0000')
        if (dialog.isShowing) dialog.dismiss()
        onFinished(status)
    }
}

