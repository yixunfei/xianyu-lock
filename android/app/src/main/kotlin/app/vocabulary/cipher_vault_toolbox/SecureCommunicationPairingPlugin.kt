package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

internal class SecureCommunicationPairingPlugin(private val activity: Activity) {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private var channel: MethodChannel? = null
    private var active = false
    private var closed = false
    private var pending = false
    private var generation = 0
    private var dialog: SecureCommunicationPairingDialog? = null
    private val issued = ArrayDeque<Long>()

    fun register(messenger: BinaryMessenger) {
        channel = MethodChannel(messenger, "app.vocabulary.cipher_vault_toolbox/secure_communication_pairing").also {
            it.setMethodCallHandler(::handle)
        }
    }

    fun onHostResumed() { active = true }

    fun hasApplicationOwnedProtectedWindow(): Boolean = dialog != null

    fun runtimeAvailable(): Boolean {
        if (closed || !active || pending || !SecureCommunicationPairingNative.available()) return false
        val monitor = SecureCommunicationSurfaceMonitor(
            activity = activity,
            hostAllowed = { active && !closed },
            onRevoked = {},
        )
        return try { monitor.start() } finally { monitor.close() }
    }

    fun onHostBackgrounded() {
        active = false
        cancel()
        while (issued.isNotEmpty()) SecureCommunicationPairingNative.destroy(issued.removeFirst())
    }

    private fun cancel() {
        generation++
        dialog?.dismiss()
        dialog = null
    }

    fun close() {
        onHostBackgrounded()
        closed = true
        channel?.setMethodCallHandler(null)
        channel = null
        worker.shutdown()
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        if (call.method == "cancel") {
            cancel()
            result.success(null)
            return
        }
        if (call.method != "confirm") { result.notImplemented(); return }
        val args = call.arguments as? Map<*, *>
        val local = exactLong(args?.get("localInvitation")) ?: 0
        val peer = exactLong(args?.get("peerInvitation")) ?: 0
        if (args?.keys != setOf("protocolVersion", "localInvitation", "peerInvitation") ||
            args["protocolVersion"] != 1 || local <= 0 || peer <= 0) {
            result.error("protocol_rejected", null, null)
            return
        }
        if (closed || !active || pending) { reply(result, "unavailable"); return }
        pending = true
        val expected = ++generation
        worker.execute {
            val challenge = SecureCommunicationPairingNative.begin(local, peer)
            main.post {
                if (challenge == null || closed || !active || expected != generation) {
                    challenge?.let { SecureCommunicationPairingNative.destroy(it.handle) }
                    pending = false
                    reply(result, "unavailable")
                } else {
                    dialog = SecureCommunicationPairingDialog(activity, challenge, { active && !closed }) { status, handle ->
                        pending = false
                        dialog = null
                        if (handle != 0L) {
                            if (issued.size == 8) SecureCommunicationPairingNative.destroy(issued.removeFirst())
                            issued.addLast(handle)
                        }
                        reply(result, status, handle)
                    }.also { it.show() }
                }
            }
        }
    }

    private fun reply(result: MethodChannel.Result, status: String, handle: Long = 0) {
        result.success(mapOf("protocolVersion" to 1, "status" to status, "confirmationHandle" to handle))
    }

    private fun exactLong(value: Any?): Long? = when (value) {
        is Long -> value
        is Int -> value.toLong()
        else -> null
    }
}
