package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import java.io.File
import org.json.JSONObject

internal class SecureCommunicationPlatformSecurityPlugin(
    private val activity: Activity,
    private val rollbackAnchorStore: PasswordVaultRollbackAnchorPlugin,
    private val pairingAvailable: () -> Boolean,
) {
    private var channel: MethodChannel? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private val probeExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "cvt-secure-communication-platform-probe").apply {
            isDaemon = true
        }
    }
    private val probePending = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private var active = false
    private var generation = 0L
    private var surfaceMonitor: SecureCommunicationSurfaceMonitor? = null
    private val diagnostics = SecureCommunicationProbeDiagnostics()
    private val deviceKeyStore: SecureCommunicationAndroidDeviceKeyStore? by lazy(
        LazyThreadSafetyMode.SYNCHRONIZED,
    ) {
        runCatching { SecureCommunicationAndroidDeviceKeyStore() }.getOrNull()
    }

    fun register(messenger: BinaryMessenger) {
        closed.set(false)
        val registered = MethodChannel(messenger, CHANNEL_NAME)
        registered.setMethodCallHandler(::handleCall)
        channel = registered
    }

    fun close() {
        onHostBackgrounded()
        closed.set(true)
        channel?.setMethodCallHandler(null)
        channel = null
        probeExecutor.shutdownNow()
    }

    fun onHostResumed() { active = true }

    /**
     * Window focus is a separate security boundary from Activity resume. A
     * window can remain resumed while a system surface, IME, accessibility
     * overlay, or external activity owns focus. In that state any previously
     * published capability evidence is stale and must be revoked immediately.
     */
    fun onWindowFocusChanged(
        hasFocus: Boolean,
        applicationOwnedSurface: Boolean = false,
    ) {
        if (hasFocus) {
            active = !closed.get()
            return
        }
        // A native pairing/input/reveal dialog is an application-owned,
        // separately monitored protected window. Handing focus to it must not
        // revoke the activity's generation before that monitor can refresh the
        // native display lease.
        surfaceMonitor?.close()
        surfaceMonitor = null
        if (applicationOwnedSurface) return
        diagnostics.record(SecureCommunicationProbeDiagnostics.Event.FOCUS_LOST)
        active = false
        generation++
        SecureCommunicationEncryptedStoreNative.revoke()
    }

    fun onHostBackgrounded() {
        diagnostics.record(SecureCommunicationProbeDiagnostics.Event.BACKGROUND)
        surfaceMonitor?.close()
        surfaceMonitor = null
        active = false
        generation++
        SecureCommunicationEncryptedStoreNative.revoke()
    }

    private fun handleCall(call: MethodCall, result: MethodChannel.Result) {
        if (call.method !in setOf(METHOD_PROBE, METHOD_READINESS, "diagnostics")) {
            result.notImplemented()
            return
        }
        val arguments = call.arguments as? Map<*, *>
        if (
            arguments?.keys != REQUEST_KEYS ||
            exactInt(arguments[KEY_PROTOCOL_VERSION]) != PROTOCOL_VERSION
        ) {
            result.error(ERROR_PROTOCOL_REJECTED, null, null)
            return
        }
        if (call.method == "diagnostics") {
            result.success(diagnosticSnapshot())
            return
        }
        if (!probePending.compareAndSet(false, true)) {
            diagnostics.record(SecureCommunicationProbeDiagnostics.Event.PROBE_BUSY)
            result.error(ERROR_PROBE_IN_PROGRESS, null, null)
            return
        }
        // Stop a previous lease before the worker starts a new storage probe;
        // otherwise a heartbeat could race begin_storage_probe and invalidate
        // the new probe generation.
        surfaceMonitor?.close()
        surfaceMonitor = null
        val expected = generation
        diagnostics.record(SecureCommunicationProbeDiagnostics.Event.PROBE_STARTED)
        val protectedDisplay =
            activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
        try {
            probeExecutor.execute {
                val snapshot = runCatching { snapshot(protectedDisplay) }.getOrNull()
                mainHandler.post { completeProbe(call, result, snapshot, expected) }
            }
        } catch (_: RejectedExecutionException) {
            probePending.set(false)
            result.error(ERROR_PROBE_UNAVAILABLE, null, null)
        }
    }

    private fun completeProbe(call: MethodCall, result: MethodChannel.Result,
                              snapshot: AndroidProbeSnapshot?, expected: Long) {
        probePending.set(false)
        if (snapshot == null || closed.get() || !active || generation != expected) {
            diagnostics.record(SecureCommunicationProbeDiagnostics.Event.PROBE_FAILED)
            SecureCommunicationEncryptedStoreNative.revoke()
            result.error(ERROR_PROBE_UNAVAILABLE, null, null)
            return
        }
        // Inspect pairing before publishing the display lease; an unsuccessful
        // pairing surface probe must not leave a stale supported display value.
        val pairing = pairingAvailable()
        val admittedSnapshot = refreshProtectedDisplay(snapshot)
        val readiness = admittedSnapshot.toReadinessMap(PROTOCOL_VERSION, pairing)
        diagnostics.complete(readiness,
            SecureCommunicationDeviceKeyNative.lastProbeStatus(),
            SecureCommunicationCheckpointNative.lastProbeStatus(), admittedSnapshot.storeStatus)
        persistDiagnosticSnapshot()
        result.success(if (call.method == METHOD_READINESS) readiness
            else admittedSnapshot.toProbeMap(PROTOCOL_VERSION, pairing))
    }

    private fun snapshot(protectedDisplay: Boolean): AndroidProbeSnapshot {
        val nativeSecretHandles = SecureCommunicationSecretProbe.verify()
        val deviceKeyWrapping = deviceKeyStore?.let {
            SecureCommunicationDeviceKeyNative.probe(it)
        } == true
        rollbackAnchorStore.clearNativeFailure()
        val exactRollbackCheckpoint =
            SecureCommunicationCheckpointNative.probe(rollbackAnchorStore)
        val encryptedStoreStatus = if (deviceKeyWrapping && exactRollbackCheckpoint) {
            SecureCommunicationEncryptedStoreNative.probeStatus(activity.applicationContext)
        } else {
            STATUS_NOT_ATTEMPTED
        }
        val encryptedRecordStore =
            encryptedStoreStatus == STATUS_OK
        val nativeCapabilities = if (encryptedRecordStore) {
            SecureCommunicationEncryptedStoreNative.capabilityBits()
        } else {
            0L
        }
        return AndroidProbeSnapshot(
            storeStatus = encryptedStoreStatus,
            protectedDisplay = displayStage(protectedDisplay),
            nativeSecretHandles = primitive(
                nativeSecretHandles,
                SecureCommunicationAndroidReadinessStage.REASON_NATIVE_CORE_UNAVAILABLE,
            ),
            deviceKey = deviceKeyStage(deviceKeyWrapping),
            rollbackCheckpoint = rollbackStage(exactRollbackCheckpoint),
            encryptedStore = encryptedStoreStage(
                deviceKeyWrapping,
                exactRollbackCheckpoint,
                encryptedStoreStatus,
            ),
            identityReopen = capabilityStage(
                nativeCapabilities,
                CAPABILITY_IDENTITY_RECOVERY,
                SecureCommunicationAndroidReadinessStage.REASON_IDENTITY_NOT_REOPENED,
            ),
            mlsProvider = capabilityStage(
                nativeCapabilities,
                CAPABILITY_MLS_SESSION,
                SecureCommunicationAndroidReadinessStage.REASON_MLS_PROVIDER_NOT_ADMITTED,
            ),
            protectedIo = capabilityStage(
                nativeCapabilities,
                CAPABILITY_PROTECTED_MESSAGE_IO,
                SecureCommunicationAndroidReadinessStage.REASON_PROTECTED_IO_NOT_VERIFIED,
            ),
            nativeErrorCode = when {
                !deviceKeyWrapping -> SecureCommunicationDeviceKeyNative.lastProbeStatus()
                !exactRollbackCheckpoint -> SecureCommunicationCheckpointNative.lastProbeStatus()
                encryptedStoreStatus != STATUS_NOT_ATTEMPTED -> encryptedStoreStatus
                else -> STATUS_OK
            },
        )
    }

    /** Starts the real API 35+ monitor and publishes only the display proof
     * for this probe generation. Storage and provider evidence stay separate. */
    private fun refreshProtectedDisplay(snapshot: AndroidProbeSnapshot): AndroidProbeSnapshot {
        val secureWindow =
            activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
        if (!secureWindow || android.os.Build.VERSION.SDK_INT < 35) {
            return snapshot.copy(
                protectedDisplay = displayStage(secureWindow),
            )
        }
        lateinit var candidate: SecureCommunicationSurfaceMonitor
        candidate = SecureCommunicationSurfaceMonitor(
            activity = activity,
            hostAllowed = { active && !closed.get() },
            onRevoked = {
                diagnostics.surfaceFailure = candidate.failureCode
                diagnostics.record(SecureCommunicationProbeDiagnostics.Event.SURFACE_REVOKED)
                if (surfaceMonitor === candidate) surfaceMonitor = null
            },
            publishNativeProof = true,
            keepAlive = true,
            maxLifetimeMs = 5000,
        )
        if (!candidate.start()) {
            candidate.close()
            return snapshot.copy(
                protectedDisplay = unavailable(
                    SecureCommunicationAndroidReadinessStage
                        .REASON_DISPLAY_PROTECTION_UNAVAILABLE,
                ),
            )
        }
        surfaceMonitor = candidate
        diagnostics.surfaceFailure = 0
        return snapshot.copy(protectedDisplay = supported())
    }

    private fun diagnosticSnapshot() = diagnostics.snapshot(
        generation, active, probePending.get(), surfaceMonitor?.isRunning == true,
        rollbackAnchorStore.lastNativeFailure(),
    )

    private fun persistDiagnosticSnapshot() {
        val text = JSONObject(diagnosticSnapshot()).toString()
        // Dedicated, single bounded report; no payload or arbitrary exception text.
        runCatching { probeExecutor.execute {
            runCatching {
                val directory = File(activity.cacheDir, "communication-diagnostics")
                if (directory.exists() || directory.mkdir()) {
                    File(directory, "last-probe.json").writeText(text, Charsets.UTF_8)
                }
            }
        } }
    }

    private fun deviceKeyStage(available: Boolean): SecureCommunicationAndroidReadinessStage {
        if (available) return supported()
        if (!SecureSecretNative.isAvailable()) {
            return unavailable(SecureCommunicationAndroidReadinessStage.REASON_NATIVE_CORE_UNAVAILABLE)
        }
        val store = deviceKeyStore ?: return unavailable(
            SecureCommunicationAndroidReadinessStage.REASON_CREDENTIAL_STORAGE_UNAVAILABLE,
        )
        return when (store.currentSecurityLevelForReadiness()) {
            PasswordVaultKeySecurityLevel.SOFTWARE -> unavailable(
                SecureCommunicationAndroidReadinessStage.REASON_HARDWARE_SECURITY_LEVEL_SOFTWARE,
            )
            PasswordVaultKeySecurityLevel.UNKNOWN -> unavailable(
                SecureCommunicationAndroidReadinessStage.REASON_HARDWARE_SECURITY_LEVEL_UNKNOWN,
            )
            PasswordVaultKeySecurityLevel.STRONGBOX,
            PasswordVaultKeySecurityLevel.TEE -> unavailable(
                SecureCommunicationAndroidReadinessStage.REASON_HARDWARE_BACKED_REQUIRED,
            )
        }
    }

    private fun rollbackStage(available: Boolean): SecureCommunicationAndroidReadinessStage {
        if (available) return supported()
        if (!SecureSecretNative.isAvailable()) {
            return unavailable(SecureCommunicationAndroidReadinessStage.REASON_NATIVE_CORE_UNAVAILABLE)
        }
        return unavailable(
            rollbackAnchorStore.readinessReason()
                ?: when (SecureCommunicationCheckpointNative.lastProbeStatus()) {
                    STATUS_STORAGE_CORRUPT ->
                        SecureCommunicationAndroidReadinessStage
                            .REASON_ROLLBACK_CHECKPOINT_UNAVAILABLE
                    else ->
                        SecureCommunicationAndroidReadinessStage
                            .REASON_ROLLBACK_CHECKPOINT_PROBE_FAILED
                }
        )
    }

    private fun encryptedStoreStage(
        deviceKeyAvailable: Boolean,
        rollbackAvailable: Boolean,
        status: Int,
    ): SecureCommunicationAndroidReadinessStage {
        if (!deviceKeyAvailable || !rollbackAvailable) {
            return SecureCommunicationAndroidReadinessStage(
                SecureCommunicationAndroidReadinessStage.STATE_NOT_OBSERVED,
                SecureCommunicationAndroidReadinessStage.REASON_ENCRYPTED_STORE_NOT_ATTEMPTED,
            )
        }
        return if (status == STATUS_OK) {
            supported()
        } else {
            unavailable(SecureCommunicationAndroidReadinessStage.REASON_ENCRYPTED_STORE_PROBE_FAILED)
        }
    }

    private fun capabilityStage(
        capabilities: Long,
        requiredBit: Long,
        unavailableReason: String,
    ): SecureCommunicationAndroidReadinessStage = if (capabilities and requiredBit != 0L) {
        supported()
    } else {
        SecureCommunicationAndroidReadinessStage(
            SecureCommunicationAndroidReadinessStage.STATE_NOT_OBSERVED,
            unavailableReason,
        )
    }

    private fun displayStage(
        secureWindow: Boolean,
    ): SecureCommunicationAndroidReadinessStage = if (!secureWindow) {
        unavailable(SecureCommunicationAndroidReadinessStage.REASON_DISPLAY_PROTECTION_UNAVAILABLE)
    } else {
        SecureCommunicationAndroidReadinessStage(
            SecureCommunicationAndroidReadinessStage.STATE_UNVERIFIED,
            SecureCommunicationAndroidReadinessStage.REASON_DISPLAY_PROTECTION_UNVERIFIED,
        )
    }

    private fun supported() = SecureCommunicationAndroidReadinessStage(
        SecureCommunicationAndroidReadinessStage.STATE_SUPPORTED,
        SecureCommunicationAndroidReadinessStage.REASON_VERIFIED_RUNTIME,
    )

    private fun unavailable(reason: String) = SecureCommunicationAndroidReadinessStage(
        SecureCommunicationAndroidReadinessStage.STATE_UNAVAILABLE,
        reason,
    )

    private fun primitive(
        available: Boolean,
        unavailableReason: String,
    ): SecureCommunicationAndroidReadinessStage = if (available) {
        supported()
    } else {
        unavailable(unavailableReason)
    }

    private data class AndroidProbeSnapshot(
        val storeStatus: Int,
        val protectedDisplay: SecureCommunicationAndroidReadinessStage,
        val nativeSecretHandles: SecureCommunicationAndroidReadinessStage,
        val deviceKey: SecureCommunicationAndroidReadinessStage,
        val rollbackCheckpoint: SecureCommunicationAndroidReadinessStage,
        val encryptedStore: SecureCommunicationAndroidReadinessStage,
        val identityReopen: SecureCommunicationAndroidReadinessStage,
        val mlsProvider: SecureCommunicationAndroidReadinessStage,
        val protectedIo: SecureCommunicationAndroidReadinessStage,
        val nativeErrorCode: Int,
    ) {
        fun toReadinessMap(protocolVersion: Int, pairingAvailable: Boolean) =
            SecureCommunicationAndroidReadinessSnapshot(
                deviceKey = deviceKey,
                rollbackCheckpoint = rollbackCheckpoint,
                encryptedStore = encryptedStore,
                identityReopen = identityReopen,
                mlsProvider = mlsProvider,
                protectedIo = protectedIo,
                protectedDisplay = protectedDisplay,
                nativeSecretHandles = nativeSecretHandles,
                nativePairingConfirmation = if (pairingAvailable) supported() else unavailable(
                    SecureCommunicationAndroidReadinessStage
                        .REASON_NATIVE_PAIRING_CONFIRMATION_UNAVAILABLE,
                ),
                nativeErrorCode = nativeErrorCode,
            ).toMap(protocolVersion)

        fun toProbeMap(protocolVersion: Int, pairingAvailable: Boolean): Map<String, Any> =
            mapOf(
                KEY_PROTOCOL_VERSION to protocolVersion,
                KEY_PLATFORM to PLATFORM_ANDROID,
                KEY_PROTECTED_DISPLAY to protectedDisplay.toMap(),
                KEY_NATIVE_SECRET_HANDLES to nativeSecretHandles.toMap(),
                KEY_DEVICE_KEY_WRAPPING to deviceKey.toMap(),
                KEY_ENCRYPTED_RECORD_STORE to encryptedStore.toMap(),
                KEY_EXACT_ROLLBACK_CHECKPOINT to rollbackCheckpoint.toMap(),
                KEY_NATIVE_PAIRING_CONFIRMATION to if (pairingAvailable) {
                    supported().toMap()
                } else {
                    unavailable(REASON_HOST_CAPABILITY_UNAVAILABLE).toMap()
                },
            )

        private fun supported() = SecureCommunicationAndroidReadinessStage(
            SecureCommunicationAndroidReadinessStage.STATE_SUPPORTED,
            SecureCommunicationAndroidReadinessStage.REASON_VERIFIED_RUNTIME,
        )

        private fun unavailable(reason: String) = SecureCommunicationAndroidReadinessStage(
            SecureCommunicationAndroidReadinessStage.STATE_UNAVAILABLE,
            reason,
        )
    }

    private companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/secure_communication_platform_security"
        const val STATUS_OK = 0
        const val STATUS_NOT_ATTEMPTED = -1
        const val STATUS_UNAVAILABLE = 12
        const val STATUS_STORAGE_CORRUPT = 16
        const val CAPABILITY_IDENTITY_RECOVERY = 1L shl 14
        const val CAPABILITY_MLS_SESSION = 1L shl 3
        const val CAPABILITY_PROTECTED_MESSAGE_IO = 1L shl 16
        const val METHOD_READINESS = "readiness"
        const val PLATFORM_ANDROID = "android"
        const val KEY_PROTOCOL_VERSION = "protocolVersion"
        const val KEY_PLATFORM = "platform"
        const val KEY_PROTECTED_DISPLAY = "protectedDisplay"
        const val KEY_NATIVE_SECRET_HANDLES = "nativeSecretHandles"
        const val KEY_DEVICE_KEY_WRAPPING = "deviceKeyWrapping"
        const val KEY_ENCRYPTED_RECORD_STORE = "encryptedRecordStore"
        const val KEY_EXACT_ROLLBACK_CHECKPOINT = "exactRollbackCheckpoint"
        const val KEY_NATIVE_PAIRING_CONFIRMATION = "nativePairingConfirmation"
        const val REASON_HOST_CAPABILITY_UNAVAILABLE = "host_capability_unavailable"
        const val METHOD_PROBE = "probe"
        const val PROTOCOL_VERSION = 1
        const val ERROR_PROTOCOL_REJECTED = "protocol_rejected"
        const val ERROR_PROBE_IN_PROGRESS = "probe_in_progress"
        const val ERROR_PROBE_UNAVAILABLE = "probe_unavailable"
        val REQUEST_KEYS = setOf(KEY_PROTOCOL_VERSION)
    }

    private fun exactInt(value: Any?): Int? = when (value) {
        is Int -> value
        is Long -> value.takeIf { it in Int.MIN_VALUE..Int.MAX_VALUE }?.toInt()
        else -> null
    }
}
