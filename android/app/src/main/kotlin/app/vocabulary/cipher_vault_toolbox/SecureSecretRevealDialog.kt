package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import android.widget.TextView
import androidx.appcompat.app.AlertDialog

internal class SecureSecretRevealDialog(
    context: Context,
    title: String,
    dismissLabel: String,
    characters: CharArray,
    private val ttlSeconds: Int,
    private val onFinished: (String) -> Unit,
) {
    private val handler = Handler(Looper.getMainLooper())
    private val secret = WipeableCharSequence(characters)
    private val value = TextView(context).also { textView ->
        val padding = (24 * context.resources.displayMetrics.density).toInt()
        textView.setPadding(padding, padding, padding, padding)
        textView.text = secret
        textView.setTextIsSelectable(false)
        textView.isLongClickable = false
        textView.filterTouchesWhenObscured = true
        textView.customSelectionActionModeCallback = DisabledSelectionActionModeCallback
    }
    private var completed = false
    private val expiration = Runnable { finish(STATUS_COMPLETED) }
    private val dialog = AlertDialog.Builder(context)
        .setTitle(title)
        .setView(value)
        .setPositiveButton(dismissLabel) { _, _ -> finish(STATUS_COMPLETED) }
        .setOnCancelListener { finish(STATUS_CANCELLED) }
        .setOnDismissListener { finish(STATUS_CANCELLED) }
        .create()

    fun show() {
        dialog.setOnShowListener {
            dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                dialog.window?.setHideOverlayWindows(true)
            }
        }
        dialog.show()
        handler.postDelayed(expiration, ttlSeconds * 1000L)
    }

    fun dismiss() {
        finish(STATUS_CANCELLED)
    }

    private fun finish(status: String) {
        if (completed) {
            return
        }
        completed = true
        handler.removeCallbacks(expiration)
        value.text = ""
        secret.clear()
        if (dialog.isShowing) {
            dialog.dismiss()
        }
        onFinished(status)
    }

    private companion object {
        const val STATUS_COMPLETED = "completed"
        const val STATUS_CANCELLED = "cancelled"
    }
}
