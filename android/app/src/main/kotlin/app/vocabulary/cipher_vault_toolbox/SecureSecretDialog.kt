package app.vocabulary.cipher_vault_toolbox

import android.content.Context
import android.os.Build
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AlertDialog

internal data class SecureSecretPrompt(
    val title: String,
    val message: String,
    val confirmLabel: String,
    val cancelLabel: String,
    val invalidLabel: String,
    val maxUtf8Bytes: Int,
    val allowEmpty: Boolean,
    val pasteLabel: String,
)

internal class SecureSecretDialog(
    context: Context,
    private val prompt: SecureSecretPrompt,
    private val inputPolicy: SecureMaskInputPolicy = SecureMaskInputPolicy.standard,
    private val onAccepted: (NativeCredentialCreateResult, Int) -> Unit,
    private val onCancelled: () -> Unit,
) {
    private val editor = createEditor(context)
    private var credential: SecureSecretNativeCredential? = null
    private var completed = false

    private val dialog = AlertDialog.Builder(context)
        .setTitle(prompt.title)
        .setView(createContent(context))
        .setPositiveButton(prompt.confirmLabel, null)
        .setNegativeButton(prompt.cancelLabel) { _, _ -> finishCancelled() }
        .setOnCancelListener { finishCancelled() }
        .create()

    fun show() {
        val creation = SecureSecretNativeCredential.create(prompt.maxUtf8Bytes)
        val createdCredential = creation.credential
        if (createdCredential == null) {
            completed = true
            onAccepted(creation.nativeResult, 0)
            return
        }
        credential = createdCredential
        editor.editHandler = createdCredential::editScalarRange
        editor.maximumUtf8Bytes = prompt.maxUtf8Bytes
        editor.invalidHandler = { editor.error = prompt.invalidLabel }
        dialog.setOnShowListener {
            protectWindow()
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                submit()
            }
            editor.setOnEditorActionListener { _, actionId, event ->
                val submitted =
                    actionId == EditorInfo.IME_ACTION_DONE ||
                        (event?.keyCode == android.view.KeyEvent.KEYCODE_ENTER &&
                            event.action == android.view.KeyEvent.ACTION_UP)
                if (submitted) {
                    submit()
                }
                submitted
            }
            if (inputPolicy.allowsSystemInputConnection) {
                editor.requestFocus()
                dialog.window?.setSoftInputMode(
                    WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE,
                )
            }
        }
        dialog.show()
    }

    fun dismiss() {
        clearEditor()
        if (dialog.isShowing) {
            dialog.dismiss()
        }
        finishCancelled()
    }

    private fun submit() {
        val owned = credential ?: return
        if (!prompt.allowEmpty && owned.utf16Length == 0) {
            editor.error = prompt.invalidLabel
            return
        }
        val compactStatus = owned.compact()
        if (compactStatus != 0) {
            owned.destroy()
            credential = null
            completed = true
            clearEditor()
            dialog.dismiss()
            onAccepted(NativeCredentialCreateResult(compactStatus, 0L, 0), 0)
            return
        }
        val utf16Length = owned.utf16Length
        val protectionCode = owned.protectionCode
        val handle = owned.transferHandle()
        credential = null
        completed = true
        clearEditor()
        dialog.dismiss()
        onAccepted(
            NativeCredentialCreateResult(0, handle, protectionCode),
            utf16Length,
        )
    }

    private fun createContent(context: Context): LinearLayout {
        val density = context.resources.displayMetrics.density
        return LinearLayout(context).also { layout ->
            layout.orientation = LinearLayout.VERTICAL
            val horizontal = (24 * density).toInt()
            val vertical = (8 * density).toInt()
            layout.setPadding(horizontal, vertical, horizontal, 0)
            if (prompt.message.isNotEmpty()) {
                layout.addView(
                    TextView(context).also { it.text = prompt.message },
                    ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                    ),
                )
            }
            layout.addView(
                editor,
                ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
            if (editor.allowsClipboardPaste) {
                layout.addView(Button(context).apply {
                    text = prompt.pasteLabel
                    filterTouchesWhenObscured = true
                    setOnClickListener {
                        editor.requestFocus()
                        editor.pasteClipboard()
                    }
                })
            }
        }
    }

    private fun protectWindow() {
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            dialog.window?.setHideOverlayWindows(true)
        }
    }

    private fun clearEditor() {
        editor.setOnEditorActionListener(null)
        editor.clearMask()
    }

    private fun finishCancelled() {
        if (completed) {
            return
        }
        completed = true
        credential?.destroy()
        credential = null
        clearEditor()
        onCancelled()
    }

    private fun createEditor(context: Context): SecureMaskEditText =
        SecureMaskEditText(
            context,
            inputPolicy,
            allowsClipboardPaste = inputPolicy.acceptsNaturalLanguage && prompt.pasteLabel.isNotEmpty(),
        ).also { input ->
        input.imeOptions =
            EditorInfo.IME_ACTION_DONE or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            } else {
                0
            }
        input.isSingleLine = true
        input.filterTouchesWhenObscured = true
        input.setAutofillHints(null)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            input.importantForAutofill =
                View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }
        input.setSelectAllOnFocus(false)
        input.customSelectionActionModeCallback = DisabledSelectionActionModeCallback
        input.customInsertionActionModeCallback = DisabledSelectionActionModeCallback
    }
}
