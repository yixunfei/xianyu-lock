package app.vocabulary.cipher_vault_toolbox

import android.os.Build
import android.os.SystemClock

/** Process-local, bounded facts. No arbitrary strings, handles or exceptions. */
internal class SecureCommunicationProbeDiagnostics {
    enum class Event { PROBE_STARTED, PROBE_COMPLETED, PROBE_FAILED, PROBE_BUSY,
        FOCUS_LOST, BACKGROUND, SURFACE_REVOKED }
    private var sequence = 0
    private var started = 0L
    private var completed = 0L
    private var durationMs = 0
    private var readiness: Map<String, Any>? = null
    private var keyStatus = 12
    private var checkpointStatus = 12
    private var storeStatus = -1
    private val events = ArrayDeque<Int>()
    var surfaceFailure = 0

    fun record(event: Event) {
        if (events.size == 32) events.removeFirst()
        events.addLast(event.ordinal)
        if (event == Event.PROBE_STARTED) {
            sequence = (sequence + 1).coerceAtMost(1000000)
            started = SystemClock.elapsedRealtime()
        }
    }

    fun complete(value: Map<String, Any>, deviceKey: Int, checkpoint: Int, store: Int) {
        readiness = value
        keyStatus = deviceKey.coerceIn(0, 255)
        checkpointStatus = checkpoint.coerceIn(0, 255)
        storeStatus = store.coerceIn(-1, 255)
        completed = SystemClock.elapsedRealtime()
        durationMs = (completed - started).coerceIn(0, 60000).toInt()
        record(Event.PROBE_COMPLETED)
    }

    fun snapshot(generation: Long, active: Boolean, pending: Boolean, monitorRunning: Boolean,
                 checkpointFailure: Int): Map<String, Any?> = mapOf(
        "schemaVersion" to 1,
        "apiLevel" to Build.VERSION.SDK_INT,
        "probeSequence" to sequence,
        "generation" to generation.coerceIn(0, 1000000),
        "hostActive" to active,
        "probePending" to pending,
        "monitorRunning" to monitorRunning,
        "surfaceFailureCode" to surfaceFailure,
        "deviceKeyStatus" to keyStatus,
        "checkpointStatus" to checkpointStatus,
        "checkpointFailureCode" to checkpointFailure,
        "storeStatus" to storeStatus,
        "nativeCapabilities" to SecureCommunicationEncryptedStoreNative.capabilityBits(),
        "lastProbeDurationMs" to durationMs,
        "lastProbeAgeMs" to if (completed == 0L) -1 else
            (SystemClock.elapsedRealtime() - completed).coerceIn(0, 86400000).toInt(),
        "lastReadiness" to readiness,
        "events" to events.toList(),
    )
}
