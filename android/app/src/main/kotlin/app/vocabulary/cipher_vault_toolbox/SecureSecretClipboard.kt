package app.vocabulary.cipher_vault_toolbox

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.util.Base64
import java.security.SecureRandom

internal class SecureSecretClipboard(private val context: Context) {
    private val handler = Handler(Looper.getMainLooper())
    private val random = SecureRandom()
    private var retryClear = false
    private var cleanup: Runnable? = null
    private var ownershipId: String? = null

    fun copy(handle: Long, ttlSeconds: Int): Boolean {
        if (handle <= 0L || ttlSeconds !in 1..MAX_TTL_SECONDS) {
            return false
        }
        val characters = SecureSecretNative.copyCredentialUtf16(handle) ?: return false
        val secret = WipeableCharSequence(characters)
        try {
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE)
                as? ClipboardManager ?: return false
            val nextOwnership = generateOwnershipId() ?: return false
            val clip = ClipData.newPlainText(ownershipLabel(nextOwnership), secret)
            clip.description.extras = PersistableBundle().apply {
                putString(OWNERSHIP_EXTRA, nextOwnership)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
            clipboard.setPrimaryClip(clip)
            return scheduleClear(nextOwnership, ttlSeconds)
        } catch (_: Exception) {
            return false
        } finally {
            secret.clear()
        }
    }

    fun clearOwned() {
        val current = ownershipId ?: return
        cleanup?.let(handler::removeCallbacks)
        cleanup = null
        retryClear = true
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE)
            as? ClipboardManager ?: return
        try {
            val description = clipboard.primaryClipDescription ?: return
            if (owns(description, current)) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
            ownershipId = null
            retryClear = false
        } catch (_: Exception) {
            // Clipboard clearing is best-effort after ownership verification.
        }
    }

    fun paste(request: SecureSecretPasteRequest): SecureSecretPasteOutcome {
        if (request.handle <= 0L || request.startScalarOffset < 0 ||
            request.endScalarOffset < request.startScalarOffset ||
            request.maximumUtf8Bytes !in 1..MAX_CREDENTIAL_UTF8_BYTES
        ) {
            return SecureSecretPasteOutcome.invalid()
        }
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE)
            as? ClipboardManager ?: return SecureSecretPasteOutcome.unavailable()
        val clip = try {
            clipboard.primaryClip
        } catch (_: Exception) {
            return SecureSecretPasteOutcome.unavailable()
        } ?: return SecureSecretPasteOutcome.empty()
        if (clip.itemCount == 0) {
            return SecureSecretPasteOutcome.empty()
        }
        val text = try {
            clip.getItemAt(0).text
        } catch (_: Exception) {
            return SecureSecretPasteOutcome.unavailable()
        } ?: return SecureSecretPasteOutcome.nonText()
        if (text.length > request.maximumUtf8Bytes) {
            return SecureSecretPasteOutcome.tooLarge()
        }
        val characters = CharArray(text.length)
        try {
            for (index in characters.indices) {
                characters[index] = text[index]
            }
            return applyPaste(request, characters)
        } finally {
            characters.fill('\u0000')
        }
    }

    private fun applyPaste(
        request: SecureSecretPasteRequest,
        characters: CharArray,
    ): SecureSecretPasteOutcome {
        when (validateUtf8(characters, request.maximumUtf8Bytes)) {
            ClipboardTextValidation.EMPTY -> return SecureSecretPasteOutcome.empty()
            ClipboardTextValidation.TOO_LARGE -> return SecureSecretPasteOutcome.tooLarge()
            ClipboardTextValidation.MALFORMED -> return SecureSecretPasteOutcome.malformed()
            ClipboardTextValidation.VALID -> Unit
        }
        val edit = SecureSecretNative.editCredentialScalarRange(
            handle = request.handle,
            start = request.startScalarOffset,
            end = request.endScalarOffset,
            replacement = characters,
        )
        if (edit.statusCode != 0) {
            return if (edit.statusCode == INPUT_TOO_LARGE_CODE) {
                SecureSecretPasteOutcome.tooLarge()
            } else {
                SecureSecretPasteOutcome.invalid(edit.statusCode)
            }
        }
        val metadata = SecureSecretNative.credentialMetadata(request.handle)
        if (metadata.statusCode != 0 ||
            metadata.utf8Length !in 0..request.maximumUtf8Bytes ||
            metadata.utf16Length != edit.utf16Length ||
            metadata.scalarLength != edit.scalarLength ||
            edit.cursorScalarOffset !in 0..metadata.scalarLength
        ) {
            return SecureSecretPasteOutcome.invalid(metadata.statusCode)
        }
        return SecureSecretPasteOutcome.completed(
            utf8Length = metadata.utf8Length,
            utf16Length = metadata.utf16Length,
            scalarLength = metadata.scalarLength,
            cursorScalarOffset = edit.cursorScalarOffset,
        )
    }

    private fun validateUtf8(
        characters: CharArray,
        maximumUtf8Bytes: Int,
    ): ClipboardTextValidation {
        if (characters.isEmpty()) {
            return ClipboardTextValidation.EMPTY
        }
        var utf8Length = 0
        var index = 0
        while (index < characters.size) {
            val unit = characters[index].code
            val encodedLength = when {
                unit in HIGH_SURROGATE_START..HIGH_SURROGATE_END -> {
                    if (index + 1 >= characters.size ||
                        characters[index + 1].code !in LOW_SURROGATE_START..LOW_SURROGATE_END
                    ) {
                        return ClipboardTextValidation.MALFORMED
                    }
                    index += 1
                    4
                }
                unit in LOW_SURROGATE_START..LOW_SURROGATE_END -> {
                    return ClipboardTextValidation.MALFORMED
                }
                unit <= ASCII_MAX -> 1
                unit <= TWO_BYTE_UTF8_MAX -> 2
                else -> 3
            }
            if (utf8Length > maximumUtf8Bytes - encodedLength) {
                return ClipboardTextValidation.TOO_LARGE
            }
            utf8Length += encodedLength
            index += 1
        }
        return ClipboardTextValidation.VALID
    }

    fun retryPendingClear() {
        if (retryClear) clearOwned()
    }

    private fun scheduleClear(nextOwnership: String, ttlSeconds: Int): Boolean {
        cleanup?.let(handler::removeCallbacks)
        retryClear = false
        ownershipId = nextOwnership
        val task = Runnable { if (ownershipId == nextOwnership) clearOwned() }
        cleanup = task
        if (handler.postDelayed(task, ttlSeconds * 1000L)) return true
        clearOwned()
        return false
    }

    private fun owns(description: ClipDescription, expected: String): Boolean {
        return description.label?.toString() == ownershipLabel(expected) &&
            description.extras?.getString(OWNERSHIP_EXTRA) == expected
    }

    private fun generateOwnershipId(): String? {
        val bytes = ByteArray(OWNERSHIP_BYTES)
        return try {
            random.nextBytes(bytes)
            Base64.encodeToString(
                bytes,
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING,
            )
        } catch (_: Exception) {
            null
        } finally {
            bytes.fill(0)
        }
    }

    private fun ownershipLabel(value: String): String = "$OWNERSHIP_PREFIX$value"

    private companion object {
        const val MAX_TTL_SECONDS = 600
        const val MAX_CREDENTIAL_UTF8_BYTES = 64 * 1024
        const val INPUT_TOO_LARGE_CODE = 2
        const val ASCII_MAX = 0x7F
        const val TWO_BYTE_UTF8_MAX = 0x7FF
        const val HIGH_SURROGATE_START = 0xD800
        const val HIGH_SURROGATE_END = 0xDBFF
        const val LOW_SURROGATE_START = 0xDC00
        const val LOW_SURROGATE_END = 0xDFFF
        const val OWNERSHIP_BYTES = 32
        const val OWNERSHIP_PREFIX = "cipher-vault-toolbox-secret:"
        const val OWNERSHIP_EXTRA =
            "app.vocabulary.cipher_vault_toolbox.SECRET_CLIPBOARD_OWNERSHIP"
    }
}

internal data class SecureSecretPasteRequest(
    val handle: Long,
    val startScalarOffset: Int,
    val endScalarOffset: Int,
    val maximumUtf8Bytes: Int,
)

internal data class SecureSecretPasteOutcome(
    val status: String,
    val utf8Length: Int? = null,
    val utf16Length: Int? = null,
    val scalarLength: Int? = null,
    val cursorScalarOffset: Int? = null,
    val nativeCode: Int? = null,
) {
    companion object {
        fun completed(
            utf8Length: Int,
            utf16Length: Int,
            scalarLength: Int,
            cursorScalarOffset: Int,
        ) = SecureSecretPasteOutcome(
            status = "completed",
            utf8Length = utf8Length,
            utf16Length = utf16Length,
            scalarLength = scalarLength,
            cursorScalarOffset = cursorScalarOffset,
        )

        fun empty() = SecureSecretPasteOutcome(status = "empty")
        fun nonText() = SecureSecretPasteOutcome(status = "nonText")
        fun tooLarge() = SecureSecretPasteOutcome(status = "tooLarge")
        fun malformed() = SecureSecretPasteOutcome(status = "malformed")
        fun unavailable() = SecureSecretPasteOutcome(status = "unavailable")
        fun invalid(nativeCode: Int? = null) =
            SecureSecretPasteOutcome(status = "invalid", nativeCode = nativeCode)
    }
}

private enum class ClipboardTextValidation { EMPTY, TOO_LARGE, MALFORMED, VALID }
