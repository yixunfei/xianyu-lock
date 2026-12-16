package app.vocabulary.cipher_vault_toolbox

import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.view.KeyEvent
import android.view.View
import android.view.accessibility.AccessibilityNodeInfo
import android.view.autofill.AutofillValue
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.CompletionInfo
import android.view.inputmethod.CorrectionInfo
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputConnectionWrapper
import android.view.inputmethod.InputContentInfo
import android.widget.PopupMenu
import android.widget.EditText
import java.util.Arrays
import kotlin.math.max
import kotlin.math.min

/**
 * An editor whose Android-owned text buffer contains only one mask character
 * per Unicode scalar. Real UTF-16 input is forwarded straight to Rust-owned
 * protected storage and the transient caller-owned array is wiped.
 */
internal class SecureMaskEditText(
    context: Context,
    private val inputPolicy: SecureMaskInputPolicy = SecureMaskInputPolicy.standard,
    val allowsClipboardPaste: Boolean = false,
) : EditText(context) {
    var editHandler: ((Int, Int, CharArray) -> NativeCredentialEditResult)? = null
    var invalidHandler: ((Int) -> Unit)? = null
    var maximumUtf8Bytes: Int = 0
    private var composingRange: TextRange? = null

    init {
        isSingleLine = true
        setTextIsSelectable(false)
        isLongClickable = allowsClipboardPaste
        if (allowsClipboardPaste) {
            setOnLongClickListener { showPasteMenu() }
            setOnContextClickListener { showPasteMenu() }
        }
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (inputPolicy.allowsSystemInputConnection) {
            inputType = InputType.TYPE_CLASS_TEXT or inputVariation(inputPolicy)
        } else {
            inputType = InputType.TYPE_NULL
            isCursorVisible = false
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            contentDescription = null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
            }
        }
    }

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection? {
        if (!inputPolicy.allowsSystemInputConnection) {
            return null
        }
        val target = super.onCreateInputConnection(outAttrs) ?: return null
        outAttrs.imeOptions = outAttrs.imeOptions or EditorInfo.IME_FLAG_NO_EXTRACT_UI
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            outAttrs.imeOptions =
                outAttrs.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        }
        return MaskingInputConnection(target)
    }

    override fun onTextContextMenuItem(id: Int): Boolean =
        (id == android.R.id.paste || id == android.R.id.pasteAsPlainText) && pasteClipboard()

    private fun showPasteMenu(): Boolean {
        PopupMenu(context, this).apply {
            menu.add(0, android.R.id.paste, 0, android.R.string.paste)
            setOnMenuItemClickListener { pasteClipboard() }
            show()
        }
        return true
    }

    fun pasteClipboard(): Boolean {
        if (!allowsClipboardPaste || editHandler == null) return false
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE)
            as? ClipboardManager ?: return false
        val clip = try {
            clipboard.primaryClip
        } catch (_: SecurityException) {
            return false
        } ?: return false
        if (clip.itemCount == 0) return false
        val value = clip.getItemAt(0).text ?: return false
        return value.isNotEmpty() && replaceInput(value, keepComposing = false)
    }

    override fun performAccessibilityAction(action: Int, arguments: Bundle?): Boolean {
        if (!inputPolicy.exposesAccessibilityEditing) {
            return false
        }
        if (action == AccessibilityNodeInfo.ACTION_SET_TEXT) {
            val replacement = arguments
                ?.getCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE)
            return replaceInput(replacement, keepComposing = false, replaceAll = true)
        }
        if (action in BLOCKED_ACCESSIBILITY_ACTION_IDS) return false
        return super.performAccessibilityAction(action, arguments)
    }

    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        if (!inputPolicy.exposesAccessibilityEditing) {
            info.text = null
            info.contentDescription = null
            info.isEditable = false
            info.isPassword = inputPolicy.reportsAsPassword
            info.removeAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT)
        }
        for (action in BLOCKED_ACCESSIBILITY_ACTIONS) {
            info.removeAction(action)
        }
    }

    override fun autofill(value: AutofillValue?) {
        // Native secure prompts deliberately reject platform autofill. Some
        // providers retain supplied values in immutable framework objects.
    }

    override fun getAutofillType(): Int = View.AUTOFILL_TYPE_NONE

    override fun getAutofillValue(): AutofillValue? = null

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (handlePayloadPasteShortcut(keyCode, event)) return true
        if (keyCode == KeyEvent.KEYCODE_DEL) {
            return deleteAroundCursor(before = 1, after = 0)
        }
        if (keyCode == KeyEvent.KEYCODE_FORWARD_DEL) {
            return deleteAroundCursor(before = 0, after = 1)
        }
        val unicodeScalar = event.unicodeChar
        if (unicodeScalar != 0) {
            if (unicodeScalar in Character.MIN_CODE_POINT..Character.MAX_CODE_POINT) {
                return replaceSelectedRange(Character.toChars(unicodeScalar))
            }
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onKeyShortcut(keyCode: Int, event: KeyEvent): Boolean =
        handlePayloadPasteShortcut(keyCode, event) || super.onKeyShortcut(keyCode, event)

    private fun handlePayloadPasteShortcut(keyCode: Int, event: KeyEvent): Boolean {
        if (!inputPolicy.acceptsNaturalLanguage ||
            keyCode != KeyEvent.KEYCODE_V || !event.isCtrlPressed
        ) return false
        pasteClipboard()
        return true
    }

    override fun onKeyUp(keyCode: Int, event: KeyEvent): Boolean {
        if (keyCode == KeyEvent.KEYCODE_DEL || keyCode == KeyEvent.KEYCODE_FORWARD_DEL) {
            return true
        }
        if (event.unicodeChar != 0) {
            return true
        }
        return super.onKeyUp(keyCode, event)
    }

    fun clearMask() {
        editHandler = null
        invalidHandler = null
        maximumUtf8Bytes = 0
        composingRange = null
        setText("")
        clearFocus()
    }

    private fun replaceSelectedRange(characters: CharArray): Boolean {
        val range = activeReplacementRange()
        if (range == null) {
            Arrays.fill(characters, '\u0000')
            return false
        }
        composingRange = null
        return applyNativeEdit(range.start, range.end, characters) != null
    }

    private fun replaceInput(
        value: CharSequence?,
        keepComposing: Boolean,
        replaceAll: Boolean = false,
    ): Boolean {
        val range = if (replaceAll) TextRange(0, length()) else activeReplacementRange()
            ?: return false
        val characters = copySensitive(value)
        if (characters == null) {
            invalidHandler?.invoke(INPUT_TOO_LARGE_CODE)
            return false
        }
        val result = applyNativeEdit(range.start, range.end, characters)
            ?: return false
        composingRange = if (keepComposing) {
            TextRange(range.start, result.cursorScalarOffset)
        } else {
            null
        }
        return true
    }

    private fun deleteAroundCursor(before: Int, after: Int): Boolean {
        val range = activeReplacementRange() ?: return false
        val start = max(0, range.start - before)
        val end = min(length(), range.end + after)
        if (start == end) {
            return true
        }
        composingRange = null
        return applyNativeEdit(start, end, CharArray(0)) != null
    }

    private fun applyNativeEdit(
        start: Int,
        end: Int,
        characters: CharArray,
    ): NativeCredentialEditResult? {
        val handler = editHandler
        if (handler == null) {
            Arrays.fill(characters, '\u0000')
            return null
        }
        val result = try {
            handler(start, end, characters)
        } finally {
            Arrays.fill(characters, '\u0000')
        }
        if (result.statusCode != 0) {
            invalidHandler?.invoke(result.statusCode)
            return null
        }
        synchronizeMask(result.scalarLength, result.cursorScalarOffset)
        error = null
        return result
    }

    private fun synchronizeMask(scalarLength: Int, cursor: Int) {
        val mask = MASK.toString().repeat(scalarLength)
        setText(mask)
        setSelection(cursor.coerceIn(0, scalarLength))
    }

    private fun activeReplacementRange(): TextRange? {
        composingRange?.let { tracked ->
            if (tracked.start in 0..length() && tracked.end in tracked.start..length()) {
                return tracked
            }
            composingRange = null
        }
        val content = text ?: return null
        val composingStart = BaseInputConnection.getComposingSpanStart(content)
        val composingEnd = BaseInputConnection.getComposingSpanEnd(content)
        if (composingStart >= 0 && composingEnd >= 0) {
            return TextRange(
                min(composingStart, composingEnd),
                max(composingStart, composingEnd),
            )
        }
        if (selectionStart < 0 || selectionEnd < 0) {
            return null
        }
        return TextRange(min(selectionStart, selectionEnd), max(selectionStart, selectionEnd))
    }

    private fun copySensitive(value: CharSequence?): CharArray? {
        if (value == null) {
            return CharArray(0)
        }
        if (maximumUtf8Bytes <= 0 || value.length > maximumUtf8Bytes) {
            return null
        }
        return CharArray(value.length) { index -> value[index] }
    }

    private fun inputVariation(policy: SecureMaskInputPolicy): Int =
        if (policy.acceptsNaturalLanguage) {
            InputType.TYPE_TEXT_VARIATION_NORMAL
        } else {
            InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }

    private inner class MaskingInputConnection(target: InputConnection) :
        InputConnectionWrapper(target, false) {
        override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean =
            replaceInput(text, keepComposing = false)

        override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean =
            replaceInput(text, keepComposing = true)

        override fun commitCompletion(text: CompletionInfo?): Boolean = false

        override fun commitCorrection(correctionInfo: CorrectionInfo?): Boolean = false

        override fun commitContent(
            inputContentInfo: InputContentInfo,
            flags: Int,
            opts: Bundle?,
        ): Boolean = false

        override fun performPrivateCommand(action: String?, data: Bundle?): Boolean = false

        override fun setComposingRegion(start: Int, end: Int): Boolean {
            if (start !in 0..length() || end !in 0..length()) {
                return false
            }
            composingRange = TextRange(min(start, end), max(start, end))
            return super.setComposingRegion(start, end)
        }

        override fun finishComposingText(): Boolean {
            composingRange = null
            return super.finishComposingText()
        }

        override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean =
            deleteAroundCursor(beforeLength.coerceAtLeast(0), afterLength.coerceAtLeast(0))

        override fun deleteSurroundingTextInCodePoints(
            beforeLength: Int,
            afterLength: Int,
        ): Boolean = deleteSurroundingText(beforeLength, afterLength)

        override fun sendKeyEvent(event: KeyEvent): Boolean = dispatchKeyEvent(event)

        override fun performContextMenuAction(id: Int): Boolean =
            onTextContextMenuItem(id)
    }

    private data class TextRange(val start: Int, val end: Int)

    private companion object {
        const val MASK = '\u2022'
        const val INPUT_TOO_LARGE_CODE = 2
        val BLOCKED_ACCESSIBILITY_ACTIONS = setOf(
            AccessibilityNodeInfo.AccessibilityAction.ACTION_PASTE,
            AccessibilityNodeInfo.AccessibilityAction.ACTION_CUT,
            AccessibilityNodeInfo.AccessibilityAction.ACTION_COPY,
        )
        val BLOCKED_ACCESSIBILITY_ACTION_IDS =
            BLOCKED_ACCESSIBILITY_ACTIONS.mapTo(mutableSetOf()) { it.id }
    }
}
