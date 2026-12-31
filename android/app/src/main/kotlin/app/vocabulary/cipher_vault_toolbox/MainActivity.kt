package app.vocabulary.cipher_vault_toolbox

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.app.KeyguardManager
import android.app.ActivityManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.PowerManager
import android.os.SystemClock
import android.content.Intent
import android.util.Base64
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.SecureRandom

class MainActivity : FlutterFragmentActivity() {
    private val clipboardHandler = Handler(Looper.getMainLooper())
    private val clipboardSecureRandom = SecureRandom()
    private var clipboardCleanupGeneration = 0L
    private var pendingClipboardCleanup: Runnable? = null
    private var pendingClipboardExpiry: ClipboardExpiry? = null
    private var rejectObscuredTouchSequence = false
    private var forwardedTouchSequence = false
    private var pickerHostResumed = false
    private var screenBoundaryActive = false
    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) applyScreenBoundary()
        }
    }
    private val rollbackAnchorPlugin by lazy {
        PasswordVaultRollbackAnchorPlugin(this)
    }
    private val secureFileHandlePlugin by lazy {
        PasswordVaultSecureFileHandlePlugin(this)
    }
    private val veraCryptWorkspacePlugin by lazy {
        VeraCryptWorkspacePlugin(this)
    }
    private val secureSecretInputPlugin by lazy {
        SecureSecretInputPlugin(this)
    }
    private val secureCommunicationPlatformSecurityPlugin by lazy {
        SecureCommunicationPlatformSecurityPlugin(this, rollbackAnchorPlugin) {
            secureCommunicationPairingPlugin.runtimeAvailable()
        }
    }
    private val secureCommunicationPairingPlugin by lazy {
        SecureCommunicationPairingPlugin(this)
    }
    private val secureCommunicationBlePlugin by lazy {
        SecureCommunicationBlePlugin(this)
    }
    private val secureCommunicationLanPlugin by lazy { SecureCommunicationLanPlugin(this) }
    private val securePrivateKeyPickerPlugin by lazy {
        SecurePrivateKeyPickerPlugin(this, ::pickerHostReady)
    }
    internal val biometricHost by lazy { BiometricPromptHost(::pickerHostReady) }
    private val hardwareAuthGate by lazy { HardwareAuthGate(this) }
    internal fun biometricReady(): Boolean = pickerHostReady()
    private val passwordVaultBiometricBindingPlugin by lazy {
        PasswordVaultBiometricBindingPlugin(
            this,
            secureSecretInputPlugin::strongDeviceBindingRequirement,
        )
    }
    private val passwordDerivationBiometricPlugin by lazy { PasswordDerivationBiometricPlugin(this) }
    private val steganographyAndroidMediaPlugin by lazy {
        SteganographyAndroidMediaPlugin(this)
    }
    private val authenticatorQrScannerPlugin by lazy {
        AuthenticatorQrScannerPlugin()
    }
    private val fileCryptoContentUriPlugin by lazy {
        FileCryptoContentUriPlugin(this, ::pickerHostReady)
    }
    private val secureCommunicationDocumentPlugin by lazy {
        SecureCommunicationDocumentPlugin(this)
    }
    private val secureCommunicationAttachmentSourcePlugin by lazy {
        SecureCommunicationAttachmentSourcePlugin(this)
    }
    private val secureKeyboardSignalPlugin by lazy {
        SecureKeyboardSignalPlugin(this)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        super.onCreate(savedInstanceState)
        val screenOffFilter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(screenOffReceiver, screenOffFilter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(screenOffReceiver, screenOffFilter)
        }
        window.decorView.post { protectViewTreeFromObscuredTouches(window.decorView) }
    }

    override fun onPostResume() {
        super.onPostResume()
        pickerHostResumed = true
        secureCommunicationLanPlugin.onHostResumed()
        protectViewTreeFromObscuredTouches(window.decorView)
        if (screenLocked()) {
            applyScreenBoundary()
        } else {
            screenBoundaryActive = false
            secureSecretInputPlugin.onHostResumed()
        }
        if (pickerHostReady()) fileCryptoContentUriPlugin.onHostReady()
        secureCommunicationPairingPlugin.onHostResumed()
        secureCommunicationPlatformSecurityPlugin.onHostResumed()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            secureSecretInputPlugin.retryPendingClipboardClear()
            if (pendingClipboardExpiry?.due(SystemClock.elapsedRealtime()) == true) {
                pendingClipboardCleanup?.run()
            }
        }
        secureCommunicationLanPlugin.onWindowFocusChanged(hasFocus)
        secureCommunicationPlatformSecurityPlugin.onWindowFocusChanged(
            hasFocus,
            applicationOwnedSurface =
                SecureCommunicationSurfaceMonitor.ownsProtectedWindow(this) ||
                secureSecretInputPlugin.hasApplicationOwnedProtectedWindow() ||
                    secureCommunicationPairingPlugin.hasApplicationOwnedProtectedWindow(),
        )
        if (!hasFocus) {
            // Prompt sheets can temporarily own focus. Once a result has
            // returned, a second focus loss cancels any uncommitted record.
            passwordVaultBiometricBindingPlugin.discardStaged()
            passwordDerivationBiometricPlugin.discardStaged()
            securePrivateKeyPickerPlugin.onHostUnavailable()
            fileCryptoContentUriPlugin.onHostUnavailable()
        } else if (pickerHostReady()) {
            if (screenBoundaryActive) {
                screenBoundaryActive = false
                secureSecretInputPlugin.onHostResumed()
            }
            fileCryptoContentUriPlugin.onHostReady()
        }
    }

    override fun onPause() {
        pickerHostResumed = false
        biometricHost.invalidate()
        passwordVaultBiometricBindingPlugin.onHostBackgrounded()
        passwordDerivationBiometricPlugin.onHostBackgrounded()
        securePrivateKeyPickerPlugin.onHostUnavailable()
        fileCryptoContentUriPlugin.onHostUnavailable()
        secureCommunicationLanPlugin.onHostBackgrounded()
        // Activity-backed pickers and provider UIs legitimately pause or stop
        // this host. Dart only preserves this soft boundary while an exact
        // application-owned external-operation lease is active.
        secureKeyboardSignalPlugin.cancelPlayback()
        secureSecretInputPlugin.onHostBackgrounded()
        secureCommunicationPairingPlugin.onHostBackgrounded()
        secureCommunicationPlatformSecurityPlugin.onHostBackgrounded()
        super.onPause()
    }

    override fun onStop() {
        if (screenLocked()) {
            applyScreenBoundary()
        } else {
            secureSecretInputPlugin.onHostBackgrounded()
        }
        passwordVaultBiometricBindingPlugin.onHostBackgrounded()
        passwordDerivationBiometricPlugin.onHostBackgrounded()
        super.onStop()
    }

    private fun pickerHostReady(): Boolean =
        pickerHostResumed && hasWindowFocus() && !isFinishing && !isDestroyed &&
            !screenLocked() &&
            window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    private fun screenLocked(): Boolean {
        val keyguard = getSystemService(KeyguardManager::class.java)
        val power = getSystemService(PowerManager::class.java)
        return power?.isInteractive != true ||
            keyguard?.isDeviceLocked == true || keyguard?.isKeyguardLocked == true
    }

    private fun applyScreenBoundary() {
        if (screenBoundaryActive) return
        screenBoundaryActive = true
        biometricHost.invalidate()
        passwordVaultBiometricBindingPlugin.onHostBackgrounded()
        passwordDerivationBiometricPlugin.onHostBackgrounded()
        secureSecretInputPlugin.onHostBackgrounded(hard = true)
        securePrivateKeyPickerPlugin.onHostUnavailable(hard = true)
        fileCryptoContentUriPlugin.onHostUnavailable(hard = true)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (secureCommunicationDocumentPlugin.onActivityResult(requestCode, resultCode, data)) {
            return
        }
        if (veraCryptWorkspacePlugin.onActivityResult(requestCode, resultCode, data)) {
            return
        }
        if (securePrivateKeyPickerPlugin.onActivityResult(requestCode, resultCode, data)) {
            return
        }
        if (fileCryptoContentUriPlugin.onActivityResult(requestCode, resultCode, data)) {
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        val action = event.actionMasked
        if (action == MotionEvent.ACTION_DOWN) {
            rejectObscuredTouchSequence = shouldRejectObscuredTouch(event)
            forwardedTouchSequence = !rejectObscuredTouchSequence
            if (rejectObscuredTouchSequence) {
                return true
            }
            return super.dispatchTouchEvent(event)
        }

        if (!rejectObscuredTouchSequence && shouldRejectObscuredTouch(event)) {
            val cancelForwardedSequence = forwardedTouchSequence
            forwardedTouchSequence = false
            rejectObscuredTouchSequence = true
            if (cancelForwardedSequence) {
                cancelForwardedTouchSequence(event)
            }
        }

        val terminal =
            action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL
        if (rejectObscuredTouchSequence) {
            if (terminal) {
                resetTouchSequenceSecurityState()
            }
            return true
        }

        return try {
            super.dispatchTouchEvent(event)
        } finally {
            if (terminal) {
                resetTouchSequenceSecurityState()
            }
        }
    }

    private fun shouldRejectObscuredTouch(event: MotionEvent): Boolean {
        val fullyObscured =
            event.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED != 0
        val partiallyObscured =
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                (Build.VERSION.SDK_INT < Build.VERSION_CODES.S ||
                    secureSecretInputPlugin.rejectsAllPartialObscuration()) &&
                event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0

        // Standard mode retains trusted system/accessibility overlays on API
        // 31+. High-risk mode rejects every partial obscuration in addition to
        // HIDE_OVERLAY_WINDOWS; semantic actions are blocked at the input view.
        return fullyObscured || partiallyObscured
    }

    private fun cancelForwardedTouchSequence(event: MotionEvent) {
        val pointerProperties = Array(event.pointerCount) { index ->
            MotionEvent.PointerProperties().also {
                event.getPointerProperties(index, it)
            }
        }
        val pointerCoordinates = Array(event.pointerCount) { index ->
            MotionEvent.PointerCoords().also {
                event.getPointerCoords(index, it)
            }
        }
        val cancellation = MotionEvent.obtain(
            event.downTime,
            event.eventTime,
            MotionEvent.ACTION_CANCEL,
            event.pointerCount,
            pointerProperties,
            pointerCoordinates,
            event.metaState,
            event.buttonState,
            event.xPrecision,
            event.yPrecision,
            event.deviceId,
            event.edgeFlags,
            event.source,
            0 // Clear obscuration flags so View security filters deliver CANCEL.
        )
        try {
            // Call the superclass so this synthetic, unobscured cancellation
            // reaches Flutter and every View without re-entering this filter.
            super.dispatchTouchEvent(cancellation)
        } finally {
            cancellation.recycle()
        }
    }

    private fun resetTouchSequenceSecurityState() {
        rejectObscuredTouchSequence = false
        forwardedTouchSequence = false
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        rollbackAnchorPlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        secureFileHandlePlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        veraCryptWorkspacePlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        secureSecretInputPlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        secureCommunicationPairingPlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        secureCommunicationBlePlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        secureCommunicationLanPlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        secureCommunicationPlatformSecurityPlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        securePrivateKeyPickerPlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        passwordVaultBiometricBindingPlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        hardwareAuthGate.register(flutterEngine.dartExecutor.binaryMessenger)
        passwordDerivationBiometricPlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        steganographyAndroidMediaPlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        authenticatorQrScannerPlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        secureCommunicationDocumentPlugin.register(flutterEngine.dartExecutor.binaryMessenger)
        secureCommunicationAttachmentSourcePlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        fileCryptoContentUriPlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        secureKeyboardSignalPlugin.register(
            flutterEngine.dartExecutor.binaryMessenger,
        )
        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            SECURE_CLIPBOARD_CHANNEL
        ).setMethodCallHandler { call, result ->
            when (call.method) {
                METHOD_GET_CAPABILITIES ->
                    result.success(
                        clipboardCapabilities(
                            requestIsValid = validateCapabilitiesRequest(call.arguments)
                        )
                    )
                METHOD_COPY_SENSITIVE ->
                    result.success(
                        handleClipboardCopy(
                            arguments = call.arguments,
                            sensitive = true
                        )
                    )
                METHOD_COPY_ORDINARY_OWNED ->
                    result.success(
                        handleClipboardCopy(
                            arguments = call.arguments,
                            sensitive = false
                        )
                    )
                METHOD_CLEAR_OWNED ->
                    result.success(handleClearOwnedClipboard(call.arguments))
                else -> result.notImplemented()
            }
        }
        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            DEVICE_MEMORY_CHANNEL,
        ).setMethodCallHandler { call, result ->
            if (call.method != DEVICE_MEMORY_METHOD) {
                result.notImplemented()
                return@setMethodCallHandler
            }
            val memory = getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val info = ActivityManager.MemoryInfo()
            memory.getMemoryInfo(info)
            result.success(
                mapOf(
                    "availableBytes" to info.availMem,
                    "totalBytes" to if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN) {
                        info.totalMem
                    } else {
                        null
                    },
                ),
            )
        }
    }

    override fun onDestroy() {
        unregisterReceiver(screenOffReceiver)
        secureSecretInputPlugin.onHostBackgrounded(hard = true)
        secureKeyboardSignalPlugin.close()
        fileCryptoContentUriPlugin.close()
        secureCommunicationDocumentPlugin.close()
        secureCommunicationAttachmentSourcePlugin.close()
        authenticatorQrScannerPlugin.close()
        steganographyAndroidMediaPlugin.close()
        biometricHost.invalidate()
        hardwareAuthGate.close()
        passwordVaultBiometricBindingPlugin.close()
        passwordDerivationBiometricPlugin.close()
        securePrivateKeyPickerPlugin.close()
        secureCommunicationPlatformSecurityPlugin.close()
        secureCommunicationPairingPlugin.close()
        secureCommunicationBlePlugin.close()
        secureCommunicationLanPlugin.close()
        secureSecretInputPlugin.close()
        veraCryptWorkspacePlugin.close()
        secureFileHandlePlugin.close()
        super.onDestroy()
    }

    private fun validateCapabilitiesRequest(arguments: Any?): Boolean {
        val map = arguments as? Map<*, *> ?: return false
        return map.keys == CAPABILITIES_ARGUMENT_KEYS &&
            exactInt(map[ARG_PROTOCOL_VERSION]) == CLIPBOARD_PROTOCOL_VERSION
    }

    private fun clipboardCapabilities(requestIsValid: Boolean): Map<String, Any> {
        val platformSupportsOwnedDescriptions =
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.N
        return mapOf(
            RESULT_PROTOCOL_VERSION to CLIPBOARD_PROTOCOL_VERSION,
            RESULT_SENSITIVE_WRITE_AVAILABLE to
                (requestIsValid && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU),
            RESULT_ORDINARY_OWNED_WRITE_AVAILABLE to
                (requestIsValid && platformSupportsOwnedDescriptions),
            RESULT_MAXIMUM_TTL_SECONDS to MAXIMUM_CLIPBOARD_TTL_SECONDS,
            RESULT_MAXIMUM_UTF8_BYTES to MAXIMUM_CLIPBOARD_UTF8_BYTES
        )
    }

    private fun handleClipboardCopy(
        arguments: Any?,
        sensitive: Boolean
    ): Map<String, Any?> {
        if (
            sensitive &&
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
        ) {
            return clipboardWriteResult(
                status = STATUS_KNOWN_NOT_WRITTEN,
                ownershipId = null,
                cleanupScheduled = false
            )
        }
        if (
            !sensitive &&
            Build.VERSION.SDK_INT < Build.VERSION_CODES.N
        ) {
            return clipboardWriteResult(
                status = STATUS_KNOWN_NOT_WRITTEN,
                ownershipId = null,
                cleanupScheduled = false
            )
        }
        val request = parseClipboardCopyRequest(arguments)
            ?: return clipboardWriteResult(
                status = STATUS_KNOWN_NOT_WRITTEN,
                ownershipId = null,
                cleanupScheduled = false
            )

        val clipboard = try {
            getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        } catch (_: Exception) {
            return clipboardWriteResult(
                status = STATUS_KNOWN_NOT_WRITTEN,
                ownershipId = null,
                cleanupScheduled = false
            )
        }
        val ownershipId = generateClipboardOwnershipId()
            ?: return clipboardWriteResult(
                status = STATUS_KNOWN_NOT_WRITTEN,
                ownershipId = null,
                cleanupScheduled = false
            )
        val clip = try {
            buildOwnedPlainTextClip(
                text = request.text,
                ownershipId = ownershipId,
                sensitive = sensitive
            )
        } catch (_: Exception) {
            return clipboardWriteResult(
                status = STATUS_KNOWN_NOT_WRITTEN,
                ownershipId = null,
                cleanupScheduled = false
            )
        }

        try {
            // From this point onward Android offers no transactional receipt. An
            // exception can therefore mean either "not written" or "written but
            // acknowledgement failed", so it must never trigger a plain fallback.
            clipboard.setPrimaryClip(clip)
        } catch (_: Exception) {
            // Android does not expose an atomic commit receipt. Preserve the
            // generated ownership capability and schedule a prompt metadata-
            // only quarantine: if setPrimaryClip committed before throwing,
            // the owned clip is removed; if it did not, existing user content
            // and its independent expiry task are left untouched.
            val cleanupScheduled = scheduleIndeterminateClipboardQuarantine(
                clipboard = clipboard,
                ownershipId = ownershipId
            )
            return clipboardWriteResult(
                status = STATUS_INDETERMINATE,
                ownershipId = ownershipId,
                cleanupScheduled = cleanupScheduled
            )
        }

        val cleanupScheduled = scheduleOwnedClipboardClear(
            clipboard = clipboard,
            ownershipId = ownershipId,
            ttlSeconds = request.ttlSeconds
        )
        return clipboardWriteResult(
            status = if (sensitive) {
                STATUS_WRITTEN_WITH_PLATFORM_HINTS
            } else {
                STATUS_WRITTEN_ORDINARY
            },
            ownershipId = ownershipId,
            cleanupScheduled = cleanupScheduled
        )
    }

    private fun parseClipboardCopyRequest(arguments: Any?): ClipboardCopyRequest? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != COPY_ARGUMENT_KEYS) {
            return null
        }
        if (exactInt(map[ARG_PROTOCOL_VERSION]) != CLIPBOARD_PROTOCOL_VERSION) {
            return null
        }
        val requestId = map[ARG_REQUEST_ID] as? String ?: return null
        if (!isValidRequestId(requestId)) {
            return null
        }
        val text = map[ARG_TEXT] as? String ?: return null
        if (text.length > MAXIMUM_CLIPBOARD_UTF8_BYTES) {
            return null
        }
        val encodedText = try {
            text.toByteArray(Charsets.UTF_8)
        } catch (_: Exception) {
            return null
        }
        val utf8Length = try {
            encodedText.size
        } finally {
            encodedText.fill(0)
        }
        if (utf8Length > MAXIMUM_CLIPBOARD_UTF8_BYTES) {
            return null
        }
        val ttlSeconds = exactInt(map[ARG_TTL_SECONDS]) ?: return null
        if (ttlSeconds !in 1..MAXIMUM_CLIPBOARD_TTL_SECONDS) {
            return null
        }
        return ClipboardCopyRequest(
            requestId = requestId,
            text = text,
            ttlSeconds = ttlSeconds
        )
    }

    private fun handleClearOwnedClipboard(arguments: Any?): Map<String, Any?> {
        val ownershipId = parseClearOwnedRequest(arguments)
            ?: return clipboardClearResult(
                status = STATUS_OWNERSHIP_MISMATCH,
                ownershipId = null
            )
        val clipboard = try {
            getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        } catch (_: Exception) {
            return clipboardClearResult(
                status = STATUS_INDETERMINATE,
                ownershipId = ownershipId
            )
        }
        val ownsCurrentClipboard = try {
            clipboardDescriptionHasOwnership(clipboard, ownershipId)
        } catch (_: Exception) {
            return clipboardClearResult(
                status = STATUS_INDETERMINATE,
                ownershipId = ownershipId
            )
        }
        if (ownsCurrentClipboard == null) {
            return clipboardClearResult(
                status = STATUS_INDETERMINATE,
                ownershipId = ownershipId
            )
        }
        if (!ownsCurrentClipboard) {
            invalidatePendingClipboardCleanup(ownershipId)
            return clipboardClearResult(
                status = STATUS_OWNERSHIP_MISMATCH,
                ownershipId = ownershipId
            )
        }

        try {
            clearPrimaryClipboardWithoutReading(clipboard)
        } catch (_: Exception) {
            return clipboardClearResult(
                status = STATUS_INDETERMINATE,
                ownershipId = ownershipId
            )
        }
        invalidatePendingClipboardCleanup(ownershipId)
        return clipboardClearResult(
            status = STATUS_CLEARED,
            ownershipId = ownershipId
        )
    }

    private fun parseClearOwnedRequest(arguments: Any?): String? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != CLEAR_ARGUMENT_KEYS) {
            return null
        }
        if (exactInt(map[ARG_PROTOCOL_VERSION]) != CLIPBOARD_PROTOCOL_VERSION) {
            return null
        }
        val requestId = map[ARG_REQUEST_ID] as? String ?: return null
        if (!isValidRequestId(requestId)) {
            return null
        }
        val ownershipId = map[ARG_OWNERSHIP_ID] as? String ?: return null
        return ownershipId.takeIf(::isValidClipboardOwnershipId)
    }

    private fun buildOwnedPlainTextClip(
        text: String,
        ownershipId: String,
        sensitive: Boolean
    ): ClipData {
        val clip = ClipData.newPlainText(
            clipboardOwnershipLabel(ownershipId),
            text
        )
        clip.description.extras = PersistableBundle().apply {
            putString(CLIPBOARD_OWNERSHIP_EXTRA, ownershipId)
            if (sensitive) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        return clip
    }

    private fun generateClipboardOwnershipId(): String? {
        val randomBytes = ByteArray(CLIPBOARD_OWNERSHIP_BYTES)
        return try {
            clipboardSecureRandom.nextBytes(randomBytes)
            Base64.encodeToString(
                randomBytes,
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
            )
        } catch (_: Exception) {
            null
        } finally {
            randomBytes.fill(0)
        }
    }

    private fun scheduleOwnedClipboardClear(
        clipboard: ClipboardManager,
        ownershipId: String,
        ttlSeconds: Int
    ): Boolean {
        cancelPendingClipboardCleanup()
        clipboardCleanupGeneration += 1
        val generation = clipboardCleanupGeneration
        val delay = ttlSeconds * 1000L
        val expiry = ClipboardExpiry(ownershipId, SystemClock.elapsedRealtime() + delay)
        val cleanup = Runnable {
            if (generation != clipboardCleanupGeneration) return@Runnable
            val task = pendingClipboardCleanup ?: return@Runnable
            clipboardHandler.removeCallbacks(task)
            val retry = expiry.nextDelay(SystemClock.elapsedRealtime(), hasWindowFocus()) {
                try {
                    val owned = clipboardDescriptionHasOwnership(clipboard, ownershipId)
                    if (owned == true) clearPrimaryClipboardWithoutReading(clipboard)
                    owned
                } catch (_: Exception) {
                    null
                }
            }
            if (generation != clipboardCleanupGeneration) return@Runnable
            if (retry == null || !clipboardHandler.postDelayed(task, retry)) {
                invalidatePendingClipboardCleanup(ownershipId)
            }
        }
        pendingClipboardCleanup = cleanup
        pendingClipboardExpiry = expiry
        val accepted = try {
            clipboardHandler.postDelayed(cleanup, delay)
        } catch (_: Exception) {
            false
        }
        if (!accepted) invalidatePendingClipboardCleanup(ownershipId)
        return accepted
    }

    private fun scheduleIndeterminateClipboardQuarantine(
        clipboard: ClipboardManager,
        ownershipId: String
    ): Boolean {
        val cleanup = Runnable {
            try {
                if (clipboardDescriptionHasOwnership(clipboard, ownershipId) == true) {
                    clearPrimaryClipboardWithoutReading(clipboard)
                }
            } catch (_: Exception) {
                // The Dart ownership lease and the platform TTL remain bounded
                // fallbacks. Never inspect clipboard payloads to infer commit.
            }
        }
        return try {
            clipboardHandler.postDelayed(
                cleanup,
                INDETERMINATE_CLIPBOARD_QUARANTINE_DELAY_MILLIS
            )
        } catch (_: Exception) {
            false
        }
    }

    private fun clipboardDescriptionHasOwnership(
        clipboard: ClipboardManager,
        ownershipId: String
    ): Boolean? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return false
        }
        val description = clipboard.primaryClipDescription ?: return null
        val labelMatches =
            description.label?.toString() == clipboardOwnershipLabel(ownershipId)
        val extraMatches =
            description.extras?.getString(CLIPBOARD_OWNERSHIP_EXTRA) == ownershipId
        return labelMatches && extraMatches
    }

    private fun clearPrimaryClipboardWithoutReading(clipboard: ClipboardManager) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    private fun invalidatePendingClipboardCleanup(ownershipId: String) {
        if (pendingClipboardExpiry?.owner == ownershipId) {
            cancelPendingClipboardCleanup()
            clipboardCleanupGeneration += 1
        }
    }

    private fun cancelPendingClipboardCleanup() {
        pendingClipboardCleanup?.let(clipboardHandler::removeCallbacks)
        pendingClipboardCleanup = null
        pendingClipboardExpiry = null
    }

    private fun isValidRequestId(requestId: String): Boolean {
        if (
            requestId.length !in
            MINIMUM_CLIPBOARD_REQUEST_ID_LENGTH..MAXIMUM_CLIPBOARD_REQUEST_ID_LENGTH
        ) {
            return false
        }
        return requestId.all { character ->
            character in 'a'..'z' ||
                character in 'A'..'Z' ||
                character in '0'..'9' ||
                character == '-' ||
                character == '_'
        }
    }

    private fun isValidClipboardOwnershipId(ownershipId: String): Boolean {
        return ownershipId.length == CLIPBOARD_OWNERSHIP_BASE64URL_LENGTH &&
            ownershipId.all { character ->
                character in 'a'..'z' ||
                    character in 'A'..'Z' ||
                    character in '0'..'9' ||
                    character == '-' ||
                    character == '_'
            }
    }

    private fun clipboardOwnershipLabel(ownershipId: String): String {
        return "$CLIPBOARD_OWNERSHIP_LABEL_PREFIX$ownershipId"
    }

    private fun exactInt(value: Any?): Int? {
        return when (value) {
            is Int -> value
            is Long -> value.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()
            else -> null
        }
    }

    private fun clipboardWriteResult(
        status: String,
        ownershipId: String?,
        cleanupScheduled: Boolean
    ): Map<String, Any?> {
        return mapOf(
            RESULT_PROTOCOL_VERSION to CLIPBOARD_PROTOCOL_VERSION,
            RESULT_STATUS to status,
            RESULT_OWNERSHIP_ID to ownershipId,
            RESULT_CLEANUP_SCHEDULED to cleanupScheduled
        )
    }

    private fun clipboardClearResult(
        status: String,
        ownershipId: String?
    ): Map<String, Any?> {
        return mapOf(
            RESULT_PROTOCOL_VERSION to CLIPBOARD_PROTOCOL_VERSION,
            RESULT_STATUS to status,
            RESULT_OWNERSHIP_ID to ownershipId
        )
    }

    private fun protectViewTreeFromObscuredTouches(view: View) {
        view.filterTouchesWhenObscured = true
        if (view is ViewGroup) {
            for (index in 0 until view.childCount) {
                protectViewTreeFromObscuredTouches(view.getChildAt(index))
            }
        }
    }

    private data class ClipboardCopyRequest(
        val requestId: String,
        val text: String,
        val ttlSeconds: Int
    )

    private companion object {
        const val SECURE_CLIPBOARD_CHANNEL =
            "app.vocabulary.cipher_vault_toolbox/secure_clipboard"
        const val DEVICE_MEMORY_CHANNEL =
            "app.vocabulary.cipher_vault_toolbox/device_memory"
        const val DEVICE_MEMORY_METHOD = "getAvailableMemory"
        const val CLIPBOARD_PROTOCOL_VERSION = 1
        const val MAXIMUM_CLIPBOARD_TTL_SECONDS = 600
        const val MAXIMUM_CLIPBOARD_UTF8_BYTES = 262_144
        const val MINIMUM_CLIPBOARD_REQUEST_ID_LENGTH = 16
        const val MAXIMUM_CLIPBOARD_REQUEST_ID_LENGTH = 128
        const val INDETERMINATE_CLIPBOARD_QUARANTINE_DELAY_MILLIS = 100L
        const val CLIPBOARD_OWNERSHIP_BYTES = 32
        const val CLIPBOARD_OWNERSHIP_BASE64URL_LENGTH = 43
        const val CLIPBOARD_OWNERSHIP_LABEL_PREFIX =
            "cipher-vault-toolbox-owned:"
        const val CLIPBOARD_OWNERSHIP_EXTRA =
            "app.vocabulary.cipher_vault_toolbox.CLIPBOARD_OWNERSHIP_ID"

        const val METHOD_GET_CAPABILITIES = "getCapabilities"
        const val METHOD_COPY_SENSITIVE = "copySensitive"
        const val METHOD_COPY_ORDINARY_OWNED = "copyOrdinaryOwned"
        const val METHOD_CLEAR_OWNED = "clearOwned"

        const val ARG_PROTOCOL_VERSION = "protocolVersion"
        const val ARG_REQUEST_ID = "requestId"
        const val ARG_TEXT = "text"
        const val ARG_TTL_SECONDS = "ttlSeconds"
        const val ARG_OWNERSHIP_ID = "ownershipId"

        const val RESULT_PROTOCOL_VERSION = "protocolVersion"
        const val RESULT_SENSITIVE_WRITE_AVAILABLE = "sensitiveWriteAvailable"
        const val RESULT_ORDINARY_OWNED_WRITE_AVAILABLE =
            "ordinaryOwnedWriteAvailable"
        const val RESULT_MAXIMUM_TTL_SECONDS = "maximumTtlSeconds"
        const val RESULT_MAXIMUM_UTF8_BYTES = "maximumUtf8Bytes"
        const val RESULT_STATUS = "status"
        const val RESULT_OWNERSHIP_ID = "ownershipId"
        const val RESULT_CLEANUP_SCHEDULED = "cleanupScheduled"

        const val STATUS_WRITTEN_WITH_PLATFORM_HINTS = "writtenWithPlatformHints"
        const val STATUS_WRITTEN_ORDINARY = "writtenOrdinary"
        const val STATUS_KNOWN_NOT_WRITTEN = "knownNotWritten"
        const val STATUS_INDETERMINATE = "indeterminate"
        const val STATUS_CLEARED = "cleared"
        const val STATUS_OWNERSHIP_MISMATCH = "ownershipMismatch"

        val CAPABILITIES_ARGUMENT_KEYS = setOf(ARG_PROTOCOL_VERSION)
        val COPY_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_TEXT,
            ARG_TTL_SECONDS
        )
        val CLEAR_ARGUMENT_KEYS = setOf(
            ARG_PROTOCOL_VERSION,
            ARG_REQUEST_ID,
            ARG_OWNERSHIP_ID
        )
    }
}
