package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.database.ContentObserver
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.view.Display
import android.view.ViewTreeObserver
import android.view.Window
import android.view.WindowInsets
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import java.util.function.Consumer

/** Native revocation never waits for Dart or a platform-channel round trip. */
internal class SecureCommunicationSurfaceMonitor(
    private val activity: Activity,
    private val hostAllowed: () -> Boolean,
    private val onRevoked: () -> Unit,
    private val publishNativeProof: Boolean = false,
    private val keepAlive: Boolean = false,
    private val maxLifetimeMs: Long = 0,
) {
    companion object {
        // Main-thread registry for the actual monitored windows, including
        // focus handoff before the first empty frame. No Dart boolean grants it.
        private val ownedWindows = mutableSetOf<SecureCommunicationSurfaceMonitor>()
        fun ownsProtectedWindow(activity: Activity): Boolean = ownedWindows.any {
            it.activity === activity && it.isRunning && it.window !== activity.window &&
                (it.awaitingWindow || it.window.decorView.hasWindowFocus())
        }
    }
    private val handler = Handler(Looper.getMainLooper())
    private val lease = SecureCommunicationSurfaceLease()
    private val accessibility = activity.getSystemService(AccessibilityManager::class.java)
    private val windows = activity.getSystemService(WindowManager::class.java)
    private var window: Window = activity.window
    private var observersReady = false
    private var recordingHidden = false
    private var captureCallback: Activity.ScreenCaptureCallback? = null
    private var recordingCallback: Consumer<Int>? = null
    private var observerRegistered = false
    private var accessibilityRegistered = false
    private var touchRegistered = false
    private var attachedTree: ViewTreeObserver? = null
    private var closed = false
    private var awaitingWindow = false
    private var windowDeadline = 0L
    private var onAdmitted: (() -> Unit)? = null
    private var nativeLease = 0L
    private var startedAt = 0L
    var failureCode = 0
        private set
    val isRunning: Boolean get() = !closed && !lease.revoked && observersReady
    private val settingObserver = object : ContentObserver(handler) {
        override fun onChange(selfChange: Boolean) = revoke(14)
    }
    private val accessibilityListener = AccessibilityManager.AccessibilityStateChangeListener {
        revoke()
    }
    private val touchListener = AccessibilityManager.TouchExplorationStateChangeListener {
        revoke()
    }
    private val focusListener = ViewTreeObserver.OnWindowFocusChangeListener { focused ->
        if (focused) checkFrame() else if (!awaitingWindow) revoke()
    }
    private val preDrawListener = ViewTreeObserver.OnPreDrawListener { checkFrame() }
    private val poll = object : Runnable {
        override fun run() {
            if (checkFrame()) handler.postDelayed(this, 100)
        }
    }

    fun start(): Boolean {
        if (Build.VERSION.SDK_INT < 35 || closed) { failureCode = 11; return false }
        return try {
            registerObservers()
            startedAt = SystemClock.elapsedRealtime()
            observersReady = true
            val allowed = check()
            if (allowed && keepAlive) handler.postDelayed(poll, 100)
            allowed
        } catch (_: Exception) {
            revoke(12)
            false
        }
    }

    fun attach(revealWindow: Window, admitted: () -> Unit) {
        if (closed || lease.revoked) return
        // No display evidence while the new window is waiting for real focus.
        SecureCommunicationSurfaceNative.suspend(nativeLease)
        window = revealWindow
        ownedWindows.add(this)
        awaitingWindow = true
        windowDeadline = SystemClock.elapsedRealtime() + 2000
        onAdmitted = admitted
        attachedTree = revealWindow.decorView.viewTreeObserver.also {
            it.addOnPreDrawListener(preDrawListener)
            it.addOnWindowFocusChangeListener(focusListener)
        }
        // Android may grant focus only after drawing an empty first frame.
        // The owner leaves secret content detached until the admission callback.
        handler.postDelayed(poll, 100)
    }

    private fun checkFrame(): Boolean {
        if (closed || lease.revoked) return false
        if (!awaitingWindow) return check()
        if (SystemClock.elapsedRealtime() >= windowDeadline) {
            revoke(16)
            return false
        }
        if (!window.decorView.hasWindowFocus() || window.decorView.rootWindowInsets == null) {
            return true
        }
        if (!check()) return false
        awaitingWindow = false
        val admitted = onAdmitted
        onAdmitted = null
        admitted?.invoke()
        return true
    }

    fun check(): Boolean {
        if (closed || lease.revoked) return false
        if (maxLifetimeMs > 0 && SystemClock.elapsedRealtime() - startedAt >= maxLifetimeMs) {
            close()
            return false
        }
        val state = runCatching { snapshot() }.getOrNull()
        val allowed = state != null && lease.check(state)
        if (allowed && publishNativeProof) {
            if (nativeLease == 0L) nativeLease = SecureCommunicationSurfaceNative.acquire()
            if (!SecureCommunicationSurfaceNative.heartbeat(nativeLease)) {
                revoke(13)
                return false
            }
        }
        if (!allowed) revoke(state?.rejectionCode ?: 12)
        return allowed
    }

    fun close() {
        if (closed) return
        closed = true
        ownedWindows.remove(this)
        SecureCommunicationSurfaceNative.release(nativeLease)
        nativeLease = 0L
        onAdmitted = null
        lease.revoke()
        handler.removeCallbacksAndMessages(null)
        if (attachedTree != null) window.decorView.viewTreeObserver.takeIf { it.isAlive }?.let {
            it.removeOnPreDrawListener(preDrawListener)
            it.removeOnWindowFocusChangeListener(focusListener)
        }
        if (observerRegistered) runCatching {
            activity.contentResolver.unregisterContentObserver(settingObserver)
        }
        if (accessibilityRegistered) runCatching {
            accessibility?.removeAccessibilityStateChangeListener(accessibilityListener)
        }
        if (touchRegistered) runCatching {
            accessibility?.removeTouchExplorationStateChangeListener(touchListener)
        }
        if (Build.VERSION.SDK_INT >= 35) {
            captureCallback?.let { runCatching { activity.unregisterScreenCaptureCallback(it) } }
            recordingCallback?.let { runCatching { windows.removeScreenRecordingCallback(it) } }
        }
    }

    private fun revoke(reason: Int = 14) {
        if (closed) return
        failureCode = reason
        SecureCommunicationEncryptedStoreNative.revoke()
        lease.revoke()
        close()
        onRevoked()
    }

    @android.annotation.TargetApi(35)
    private fun registerObservers() {
        checkNotNull(accessibility)
        accessibility.addAccessibilityStateChangeListener(accessibilityListener, handler)
        accessibilityRegistered = true
        accessibility.addTouchExplorationStateChangeListener(touchListener, handler)
        touchRegistered = true
        for (setting in arrayOf(
            Settings.Secure.DEFAULT_INPUT_METHOD,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            Settings.Secure.ACCESSIBILITY_ENABLED,
        )) {
            activity.contentResolver.registerContentObserver(
                Settings.Secure.getUriFor(setting), false, settingObserver,
            )
            observerRegistered = true
        }
        captureCallback = Activity.ScreenCaptureCallback { revoke(15) }.also {
            activity.registerScreenCaptureCallback(activity.mainExecutor, it)
        }
        recordingCallback = Consumer<Int> { state ->
            recordingHidden = state == WindowManager.SCREEN_RECORDING_STATE_NOT_VISIBLE
            if (!recordingHidden) revoke()
        }.also {
            recordingHidden = windows.addScreenRecordingCallback(activity.mainExecutor, it) ==
                WindowManager.SCREEN_RECORDING_STATE_NOT_VISIBLE
        }
    }

    @android.annotation.TargetApi(35)
    private fun snapshot(): SecureCommunicationSurfaceState {
        val keyguard = activity.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val power = activity.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val insets = window.decorView.rootWindowInsets
        val hostInsets = activity.window.decorView.rootWindowInsets
        return SecureCommunicationSurfaceState(
            observersReady = observersReady,
            hostActive = hostAllowed() && !activity.isFinishing && !activity.isDestroyed,
            displayProtected = secure(window) && secure(activity.window),
            defaultDisplay = window.decorView.display?.displayId == Display.DEFAULT_DISPLAY,
            exclusiveWindow = !activity.isInMultiWindowMode && !activity.isInPictureInPictureMode,
            unlockedInteractive = keyguard?.isDeviceLocked == false && power?.isInteractive == true,
            accessibilityDisabled = accessibility?.isEnabled == false &&
                accessibility.isTouchExplorationEnabled == false,
            imeHidden = insets != null && hostInsets != null &&
                !insets.isVisible(WindowInsets.Type.ime()) &&
                !hostInsets.isVisible(WindowInsets.Type.ime()),
            captureHidden = recordingHidden,
            focused = window.decorView.hasWindowFocus(),
        )
    }

    private fun secure(value: Window): Boolean =
        value.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
}
