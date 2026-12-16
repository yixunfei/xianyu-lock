package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import androidx.appcompat.app.AlertDialog

/** Native keypad, no IME, clipboard, autofill, accessibility or Dart text path. */
internal class SecureCommunicationPairingDialog(
    activity: Activity,
    private val challenge: SecureCommunicationPairingNative.Challenge,
    hostAllowed: () -> Boolean,
    private val onFinished: (String, Long) -> Unit,
) {
    private val handler = Handler(Looper.getMainLooper())
    private val entered = CharArray(32)
    private var count = 0
    private var finished = false
    private var admitted = false
    private val chinese = activity.resources.configuration.locales[0].language == "zh"
    private val localValue = CommunicationSecretCanvasView(activity)
    private val peerValue = CommunicationSecretCanvasView(activity)
    private val body = LinearLayout(activity).apply {
        orientation = LinearLayout.VERTICAL
        val p = (16 * resources.displayMetrics.density).toInt()
        setPadding(p, p, p, p)
        visibility = View.INVISIBLE
        isSaveEnabled = false
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
        addView(localValue)
        addView(peerValue)
    }
    private val dialog = object : AlertDialog(activity) {
        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            if (event.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or
                    MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0) {
                finish("unavailable")
                return true
            }
            return super.dispatchTouchEvent(event)
        }
    }.also {
        it.setTitle(if (chinese) "可信配对" else "Trusted pairing")
        it.setView(ScrollView(activity).apply { addView(body); isSaveEnabled = false })
        it.setButton(AlertDialog.BUTTON_NEGATIVE, if (chinese) "取消" else "Cancel") { _, _ -> finish("cancelled") }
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

    init {
        for (row in "0123456789ABCDEF".chunked(4)) {
            val line = LinearLayout(activity)
            for (digit in row) line.addView(Button(activity).apply {
                text = digit.toString()
                filterTouchesWhenObscured = true
                setOnClickListener { if (admitted && monitor.check() && count < 32) {
                    entered[count++] = digit
                    renderInput()
                } }
            }, LinearLayout.LayoutParams(0, -2, 1f))
            body.addView(line)
        }
        body.addView(Button(activity).apply {
            text = if (chinese) "退格" else "Backspace"
            setOnClickListener { if (admitted && monitor.check() && count > 0) {
                entered[--count] = '\u0000'
                renderInput()
            } }
        })
        body.addView(Button(activity).apply {
            text = if (chinese) "确认配对" else "Confirm pairing"
            setOnClickListener { confirm() }
        })
    }

    fun show() {
        if (finished || !monitor.start()) { finish("unavailable"); return }
        try {
            val window = checkNotNull(dialog.window)
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)
            if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
            monitor.attach(window) {
                admitted = true
                localValue.reveal(formatSafetyCode(local = true))
                renderInput()
                body.visibility = View.VISIBLE
            }
            dialog.show()
            handler.postDelayed({ finish("cancelled") }, 120000)
        } catch (_: Exception) { finish("unavailable") }
    }

    private fun renderInput() {
        peerValue.reveal(formatSafetyCode(local = false))
    }

    /** Formats directly into the view-owned buffer; labels are public constants. */
    private fun formatSafetyCode(local: Boolean): CharArray {
        val label = if (local) {
            if (chinese) "本机安全码\n" else "Local safety code\n"
        } else if (chinese) "对端安全码\n" else "Peer safety code\n"
        val digits = if (local) 32 else count
        val output = CharArray(label.length + digits + (digits - 1).coerceAtLeast(0) / 4)
        label.toCharArray(output, 0, 0, label.length)
        var offset = label.length
        for (i in 0 until digits) {
            if (i > 0 && i % 4 == 0) output[offset++] = ' '
            output[offset++] = if (local) {
                val byte = challenge.localCode[i / 2].toInt() and 255
                "0123456789ABCDEF"[if (i % 2 == 0) byte ushr 4 else byte and 15]
            } else entered[i]
        }
        return output
    }

    private fun confirm() {
        if (finished || !admitted || count != 32 || !monitor.check()) return
        val bytes = ByteArray(16) { i ->
            ((entered[i * 2].digitToInt(16) shl 4) or entered[i * 2 + 1].digitToInt(16)).toByte()
        }
        val matched = SecureCommunicationPairingNative.confirm(challenge.handle, bytes)
        bytes.fill(0)
        if (!monitor.check()) return
        finish(if (matched) "completed" else "mismatch")
    }

    fun dismiss() = finish("cancelled")

    private fun finish(status: String) {
        if (finished) return
        finished = true
        admitted = false
        monitor.close()
        handler.removeCallbacksAndMessages(null)
        entered.fill('\u0000')
        challenge.localCode.fill(0)
        localValue.clearSecret()
        peerValue.clearSecret()
        body.visibility = View.INVISIBLE
        if (status != "completed") SecureCommunicationPairingNative.destroy(challenge.handle)
        if (dialog.isShowing) dialog.dismiss()
        onFinished(status, if (status == "completed") challenge.handle else 0)
    }
}
