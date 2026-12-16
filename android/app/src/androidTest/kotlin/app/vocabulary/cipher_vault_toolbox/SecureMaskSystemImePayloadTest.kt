package app.vocabulary.cipher_vault_toolbox

import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.text.InputType
import android.view.KeyEvent
import android.view.WindowManager
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inputmethod.EditorInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class SecureMaskSystemImePayloadTest {
    @Test(timeout = 15000)
    @SdkSuppress(minSdkVersion = 28)
    fun nativeClipboardPasteUsesTheSamePolicyForShortcutMenuAndButton() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            lateinit var dialog: Dialog
            lateinit var enabledEditor: SecureMaskEditText
            val store = FakeProtectedValue(maximumUtf8Bytes = 12)
            val focused = CountDownLatch(1)
            scenario.onActivity { activity ->
                enabledEditor = payloadEditor(store, allowsPaste = true)
                dialog = Dialog(activity).apply {
                    setContentView(enabledEditor)
                    window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    window?.decorView?.viewTreeObserver?.addOnWindowFocusChangeListener {
                        if (it) focused.countDown()
                    }
                    show()
                }
                enabledEditor.requestFocus()
            }
            try {
                assertTrue("Paste test window did not gain focus", focused.await(5, TimeUnit.SECONDS))
                scenario.onActivity { activity ->
                    assertTrue(enabledEditor.hasWindowFocus())
                    val clipboard = checkNotNull(activity.getSystemService(ClipboardManager::class.java))
                    val label = "cvt native paste test"
                    clipboard.setPrimaryClip(ClipData.newPlainText(label, "文"))
                    try {
                        assertNativePastePolicy(enabledEditor, store)
                    } finally {
                        if (clipboard.primaryClipDescription?.label == label) {
                            clipboard.clearPrimaryClip()
                        }
                    }
                }
            } finally {
                scenario.onActivity { dialog.dismiss() }
            }
        }
    }

    private fun assertNativePastePolicy(
        enabled: SecureMaskEditText,
        store: FakeProtectedValue,
    ) {
        val ctrlV = KeyEvent(0, 0, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_V, 0,
            KeyEvent.META_CTRL_ON)
        assertTrue(enabled.isLongClickable)
        assertTrue(enabled.isContextClickable)
        assertTrue(enabled.onKeyShortcut(KeyEvent.KEYCODE_V, ctrlV))
        assertTrue(enabled.onTextContextMenuItem(android.R.id.paste))
        assertTrue(enabled.pasteClipboard())
        assertEquals("文文文", store.value)
        assertEquals("•••", enabled.text.toString())
        assertTrue(enabled.pasteClipboard())
        assertFalse(enabled.pasteClipboard())

        val disabledStore = FakeProtectedValue(maximumUtf8Bytes = 12)
        val disabled = payloadEditor(disabledStore)
        assertFalse(disabled.isLongClickable)
        assertFalse(disabled.isContextClickable)
        assertTrue(disabled.onKeyShortcut(KeyEvent.KEYCODE_V, ctrlV))
        assertFalse(disabled.onTextContextMenuItem(android.R.id.paste))
        assertFalse(disabled.pasteClipboard())
        assertEquals("", disabledStore.value)

        val credential = SecureMaskEditText(enabled.context, SecureMaskInputPolicy.standard)
        assertFalse(credential.onTextContextMenuItem(android.R.id.paste))
        assertFalse(credential.pasteClipboard())
    }

    @Test
    fun chineseCompositionCommitsToProtectedValueAndLeavesOnlyMask() {
        onMainThread {
            val store = FakeProtectedValue(maximumUtf8Bytes = 18)
            val editor = payloadEditor(store)
            val connection = editor.onCreateInputConnection(EditorInfo())

            assertNotNull(connection)
            assertEquals(
                InputType.TYPE_TEXT_VARIATION_NORMAL,
                editor.inputType and InputType.TYPE_MASK_VARIATION,
            )
            assertTrue(connection!!.setComposingText("zhong", 1))
            assertEquals("zhong", store.value)
            assertEquals("•••••", editor.text.toString())

            assertTrue(connection.setComposingText("中", 1))
            assertEquals("中", store.value)
            assertEquals("•", editor.text.toString())

            assertTrue(connection.commitText("中文", 1))
            assertEquals("中文", store.value)
            assertEquals("••", editor.text.toString())

            assertTrue(connection.deleteSurroundingTextInCodePoints(1, 0))
            assertEquals("中", store.value)
            assertEquals("•", editor.text.toString())

            assertTrue(connection.commitText("😀", 1))
            assertEquals("中😀", store.value)
            assertEquals("••", editor.text.toString())
        }
    }

    @Test
    fun payloadReportsNaturalLanguageSemanticsWithoutAccessibilityEditing() {
        onMainThread {
            val store = FakeProtectedValue(maximumUtf8Bytes = 18)
            val editor = payloadEditor(store)
            val attributes = EditorInfo()
            val connection = editor.onCreateInputConnection(attributes)

            assertNotNull(connection)
            assertEquals(
                InputType.TYPE_TEXT_VARIATION_NORMAL,
                attributes.inputType and InputType.TYPE_MASK_VARIATION,
            )
            assertFalse(isPasswordVariation(attributes.inputType))

            val node = AccessibilityNodeInfo.obtain()
            try {
                editor.onInitializeAccessibilityNodeInfo(node)
                assertFalse(node.isPassword)
                assertFalse(node.isEditable)
                assertNull(node.text)
                assertNull(node.contentDescription)
                assertFalse(
                    node.actionList.contains(
                        AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT,
                    ),
                )
            } finally {
                node.recycle()
            }
        }
    }

    @Test
    fun payloadInputRejectsTextBeyondTheUtf8Budget() {
        onMainThread {
            val store = FakeProtectedValue(maximumUtf8Bytes = 6)
            var rejectedCode: Int? = null
            val editor = payloadEditor(store).also {
                it.invalidHandler = { code -> rejectedCode = code }
            }
            val connection = editor.onCreateInputConnection(EditorInfo())

            assertNotNull(connection)
            assertFalse(connection!!.setComposingText("中文本", 1))
            assertEquals("", store.value)
            assertEquals("", editor.text.toString())
            assertEquals(2, rejectedCode)
        }
    }

    @Test
    fun ordinaryCredentialKeepsPasswordInputVariation() {
        onMainThread {
            val context = InstrumentationRegistry.getInstrumentation().targetContext
            val editor = SecureMaskEditText(context, SecureMaskInputPolicy.standard)
            val attributes = EditorInfo()

            assertEquals(
                InputType.TYPE_TEXT_VARIATION_PASSWORD,
                editor.inputType and InputType.TYPE_MASK_VARIATION,
            )
            assertNotNull(editor.onCreateInputConnection(attributes))
            assertTrue(isPasswordVariation(attributes.inputType))
            assertFalse(SecureMaskInputPolicy.standard.acceptsNaturalLanguage)
        }
    }

    private fun isPasswordVariation(inputType: Int): Boolean =
        inputType and InputType.TYPE_MASK_VARIATION in setOf(
            InputType.TYPE_TEXT_VARIATION_PASSWORD,
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
            InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
        )

    private fun payloadEditor(
        store: FakeProtectedValue,
        allowsPaste: Boolean = false,
    ): SecureMaskEditText {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        return SecureMaskEditText(
            context,
            SecureMaskInputPolicy.systemImePayload,
            allowsClipboardPaste = allowsPaste,
        ).also { editor ->
            editor.maximumUtf8Bytes = store.maximumUtf8Bytes
            editor.editHandler = store::edit
        }
    }

    private fun onMainThread(action: () -> Unit) {
        InstrumentationRegistry.getInstrumentation().runOnMainSync(action)
    }
}

private class FakeProtectedValue(val maximumUtf8Bytes: Int) {
    var value: String = ""
        private set

    fun edit(start: Int, end: Int, replacement: CharArray): NativeCredentialEditResult {
        val current = value.codePoints().toArray()
        if (start !in 0..current.size || end !in start..current.size) {
            return outcome(statusCode = 4, cursor = start.coerceAtLeast(0))
        }
        val inserted = String(replacement)
        val next = buildString {
            for (index in 0 until start) appendCodePoint(current[index])
            append(inserted)
            for (index in end until current.size) appendCodePoint(current[index])
        }
        if (next.toByteArray(Charsets.UTF_8).size > maximumUtf8Bytes) {
            return outcome(statusCode = 2, cursor = start)
        }
        value = next
        val insertedScalars = inserted.codePointCount(0, inserted.length)
        return outcome(statusCode = 0, cursor = start + insertedScalars)
    }

    private fun outcome(statusCode: Int, cursor: Int): NativeCredentialEditResult =
        NativeCredentialEditResult(
            statusCode = statusCode,
            utf16Length = value.length,
            scalarLength = value.codePointCount(0, value.length),
            cursorScalarOffset = cursor,
        )
}
