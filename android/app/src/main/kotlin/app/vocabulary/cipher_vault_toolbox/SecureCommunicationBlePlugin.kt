package app.vocabulary.cipher_vault_toolbox

import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/** Android BLE central transport for opaque CVTFRM01 frames. */
internal class SecureCommunicationBlePlugin(private val context: ComponentActivity) {
    companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/secure_communication_ble"
        private const val PROTOCOL_VERSION = 1
        private const val MAX_CAPSULE_BYTES = SecureBleFrameInbox.MAX_CAPSULE
        private const val MAX_FRAME_BYTES = SecureBleFrameInbox.MAX_FRAME_BYTES
    }

    private val main = Handler(Looper.getMainLooper())
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()
    private var channel: MethodChannel? = null
    @Volatile private var closed = false
    private var activeSend: SecureBleSendOperation? = null
    private var lastSend: SecureBleSendOperation? = null
    private var sendUnavailable = false
    private var receiving = false
    @Volatile private var activeReceiver: SecureBleGattReceiver? = null

    private var permissionReply: MethodChannel.Result? = null
    private val permissionLauncher by lazy {
        context.activityResultRegistry.register("cvt-ble-permissions-" + java.util.UUID.randomUUID(),
            ActivityResultContracts.RequestMultiplePermissions()) { granted ->
            permissionReply?.success(granted.isNotEmpty() && granted.values.all { it })
            permissionReply = null
        }
    }

    private fun permissions(receiving: Boolean): List<String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return if (receiving) listOf(Manifest.permission.BLUETOOTH, Manifest.permission.BLUETOOTH_ADMIN)
                else listOf(Manifest.permission.BLUETOOTH)
        }
        return if (receiving) listOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE)
            else listOf(Manifest.permission.BLUETOOTH_CONNECT)
    }

    private fun requestPermission(role: Any?, result: MethodChannel.Result) {
        if (role != "send" && role != "receive") {
            replyError(result, "ble_invalid_request")
            return
        }
        val missing = permissions(role == "receive").filterNot(::hasPermission)
        if (missing.isEmpty()) { result.success(true); return }
        if (closed || !context.hasWindowFocus() || permissionReply != null) { result.success(false); return }
        permissionReply = result
        try {
            permissionLauncher.launch(missing.toTypedArray())
        } catch (_: Exception) {
            permissionReply = null
            result.success(false)
        }
    }

    fun register(messenger: BinaryMessenger) {
        check(channel == null) { "BLE plugin is already registered." }
        channel = MethodChannel(messenger, CHANNEL_NAME).also {
            it.setMethodCallHandler(::handle)
        }
    }

    fun close() {
        closed = true
        if (permissionReply != null) permissionReply?.success(false)
        permissionReply = null
        permissionLauncher.unregister()
        channel?.setMethodCallHandler(null)
        channel = null
        activeSend?.cancel()
        executor.shutdownNow()
        try { activeReceiver?.cancel() } catch (_: Exception) { sendUnavailable = true }
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "requestPermission" -> requestPermission(call.arguments, result)
            "probe" -> result.success(probe(call.arguments))
            "sendFrames" -> sendFrames(call.arguments, result)
            "receiveFrames" -> receiveFrames(call.arguments, result)
            "cancel" -> cancelSend(call.arguments, result)
            "sendProgress" -> sendProgress(call.arguments, result)
            else -> result.notImplemented()
        }
    }

    private fun probe(arguments: Any?): Map<String, Any> {
        if (sendUnavailable) return capability("ble_cleanup_unconfirmed", "unavailable", 0)
        if (!validProtocol(arguments)) {
            return capability("ble_protocol_rejected", "unavailable", 0)
        }
        val manager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            ?: return capability("bluetooth_manager_unavailable", "unavailable", 0)
        val adapter = manager.adapter
            ?: return capability("bluetooth_adapter_unavailable", "unavailable", 0)
        if (permissions(false).any { !hasPermission(it) }) {
            return capability("bluetooth_permission_missing", "unavailable", 0)
        }
        if (!adapter.isEnabled || !context.packageManager.hasSystemFeature("android.hardware.bluetooth_le")) {
            return capability("bluetooth_le_unavailable", "unavailable", 0)
        }
        // A peer address is still selected by the explicit foreground operation.
        // This probe does not infer trust or create a contact from discovery.
        return capability("android_ble_backend_ready_peer_gate", "unverified", MAX_CAPSULE_BYTES)
    }

    private fun sendFrames(arguments: Any?, result: MethodChannel.Result) {
        val request = parseSendRequest(arguments)
            ?: run { result.error("ble_invalid_request", "Invalid BLE request.", null); return }
        if (closed || sendUnavailable || receiving || activeSend != null) {
            replyError(result, "ble_busy")
            return
        }
        val operation = SecureBleSendOperation(request.operationId, request.timeoutMillis)
        activeSend = operation
        executor.execute {
            var failure: String? = null
            var receipt: ByteArray? = null
            try {
                receipt = SecureBleGattSender(context, operation).send(request.address, request.frames)
            } catch (error: SecureBleFailure) {
                failure = error.code
            } catch (_: Exception) {
                failure = "ble_transport_failed"
            } finally {
                operation.finish()
                if (operation.finished.isCompletedExceptionally) failure = "ble_cleanup_failed"
                val outcome = failure
                main.post {
                    if (operation.finished.isCompletedExceptionally) sendUnavailable = true
                    lastSend = operation
                    if (activeSend === operation) activeSend = null
                    if (outcome == null) {
                        result.success(mapOf("operationId" to operation.id, "receipt" to receipt))
                    } else result.error(outcome, "BLE transport failed.", null)
                }
            }
        }
    }

    private fun cancelSend(arguments: Any?, result: MethodChannel.Result) {
        val id = parseOperationId(arguments)
            ?: run { replyError(result, "ble_invalid_request"); return }
        val operation = activeSend?.takeIf { it.id == id } ?: lastSend?.takeIf { it.id == id }
        if (operation == null) {
            result.success(null)
            return
        }
        operation.cancel()
        operation.finished.whenComplete { _, error ->
            if (error == null) replySuccess(result, null) else replyError(result, "ble_cleanup_failed")
        }
    }

    private fun sendProgress(arguments: Any?, result: MethodChannel.Result) {
        val id = parseOperationId(arguments)
            ?: run { replyError(result, "ble_invalid_request"); return }
        val operation = activeSend?.takeIf { it.id == id } ?: lastSend?.takeIf { it.id == id }
        if (operation == null) {
            replyError(result, "ble_operation_unknown")
        } else {
            result.success(mapOf("operationId" to id, "bytesTransferred" to operation.bytesTransferred.get()))
        }
    }

    private fun parseOperationId(arguments: Any?): String? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != setOf("protocolVersion", "operationId") || map["protocolVersion"] != PROTOCOL_VERSION) return null
        return (map["operationId"] as? String)?.takeIf { safeOperationId(it) }
    }

    private fun safeOperationId(value: String): Boolean =
        value.length in 1..128 && value.all { it.code in 0x21..0x7e }

    private fun receiveFrames(arguments: Any?, result: MethodChannel.Result) {
        if (closed || sendUnavailable || receiving || activeSend != null) {
            replyError(result, "ble_busy")
            return
        }
        val map = arguments as? Map<*, *>
        val timeout = (map?.get("timeoutMillis") as? Number)?.toLong()
        if (map == null || map.keys != setOf("protocolVersion", "timeoutMillis") ||
            map["protocolVersion"] != PROTOCOL_VERSION || timeout == null ||
            timeout <= 0 || timeout > 30 * 60 * 1000L) {
            result.error("ble_invalid_request", "Invalid BLE receive request.", null)
            return
        }
        receiving = true
        val receiver = SecureBleGattReceiver(context, timeout)
        activeReceiver = receiver
        executor.execute {
            var delivered = false
            var failure: String? = null
            try {
                receiver.receive { frames ->
                    delivered = true
                    main.post {
                        if (activeReceiver === receiver && !closed) result.success(frames)
                        else replyError(result, "ble_cancelled")
                    }
                }
            } catch (error: SecureBleFailure) {
                failure = error.code
            } catch (_: Exception) {
                failure = "ble_receive_failed"
            } finally {
                val outcome = failure
                main.post {
                    if (receiver.cleanupFailed) sendUnavailable = true
                    if (activeReceiver === receiver) activeReceiver = null
                    receiving = false
                    if (!delivered) result.error(outcome ?: "ble_receive_failed", "BLE receive failed.", null)
                }
            }
        }
    }

    private fun parseSendRequest(arguments: Any?): SendRequest? {
        val map = arguments as? Map<*, *> ?: return null
        if (map.keys != setOf("protocolVersion", "operationId", "peerAddress", "frames", "timeoutMillis") ||
            map["protocolVersion"] != PROTOCOL_VERSION) return null
        val address = map["peerAddress"] as? String ?: return null
        val operationId = map["operationId"] as? String ?: return null
        if (!safeOperationId(operationId)) return null
        if (!BluetoothAdapter.checkBluetoothAddress(address)) return null
        val timeout = (map["timeoutMillis"] as? Number)?.toLong() ?: return null
        if (timeout <= 0 || timeout > 30 * 60 * 1000L) return null
        val rawFrames = map["frames"] as? List<*> ?: return null
        if (rawFrames.isEmpty() || rawFrames.size > 1024) return null
        val frames = rawFrames.map { it as? ByteArray ?: return null }.toList()
        if (frames.any { it.size <= 34 || it.size > MAX_FRAME_BYTES }) return null
        return SendRequest(operationId, address, frames, timeout)
    }

    private fun validProtocol(arguments: Any?): Boolean {
        val map = arguments as? Map<*, *> ?: return false
        return map.keys == setOf("protocolVersion", "peerAddress") && map["protocolVersion"] == PROTOCOL_VERSION &&
            (map["peerAddress"] as? String)?.let { BluetoothAdapter.checkBluetoothAddress(it) } == true
    }

    private fun capability(reason: String, state: String, maxBytes: Int): Map<String, Any> = mapOf(
        "protocolVersion" to PROTOCOL_VERSION,
        "state" to state,
        "reasonCode" to reason,
        "maxBytes" to maxBytes,
    )

    private fun hasPermission(permission: String): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.M || context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    private fun replySuccess(result: MethodChannel.Result, value: Any?) = main.post { result.success(value) }
    private fun replyError(result: MethodChannel.Result, code: String) = main.post { result.error(code, "BLE transport failed.", null) }

    private data class SendRequest(val operationId: String, val address: String, val frames: List<ByteArray>, val timeoutMillis: Long)
}
