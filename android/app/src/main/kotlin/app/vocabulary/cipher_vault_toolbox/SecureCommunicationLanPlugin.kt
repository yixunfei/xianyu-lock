package app.vocabulary.cipher_vault_toolbox

import android.app.Activity
import android.content.Context
import android.net.wifi.WifiManager
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/** Wi-Fi filtering permission only; Rust independently admits every LAN I/O. */
internal class SecureCommunicationLanPlugin(private val activity: Activity) {
    private val handler = Handler(Looper.getMainLooper())
    private val leases = mutableMapOf<Long, Runnable>()
    private var channel: MethodChannel? = null
    private var multicast: WifiManager.MulticastLock? = null
    private var foreground = false
    private var sequence = 0L
    private var failed = false

    fun register(messenger: BinaryMessenger) {
        check(channel == null)
        channel = MethodChannel(
            messenger, "app.vocabulary.cipher_vault_toolbox/secure_communication_lan",
        ).also { it.setMethodCallHandler(::handle) }
    }

    fun onHostResumed() { foreground = true }

    fun onWindowFocusChanged(hasFocus: Boolean) {
        if (!hasFocus) releaseAll()
    }

    fun onHostBackgrounded() {
        foreground = false
        releaseAll()
    }

    private fun releaseAll() {
        leases.values.forEach(handler::removeCallbacks)
        leases.clear()
        releaseLock()
    }

    fun close() {
        onHostBackgrounded()
        channel?.setMethodCallHandler(null)
        channel = null
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        val arguments = call.arguments as? Map<*, *>
        if (arguments == null || arguments["protocolVersion"] != 1) {
            result.error("lan_invalid_request", "Invalid LAN host request.", null)
            return
        }
        when (call.method) {
            "acquireMulticast" -> {
                if (arguments.keys != setOf("protocolVersion")) {
                    result.error("lan_invalid_request", "Invalid LAN host request.", null)
                } else acquire(result)
            }
            "releaseMulticast" -> {
                val value = arguments["lease"]
                val token = when (value) {
                    is Int -> value.toLong()
                    is Long -> value
                    else -> null
                }
                if (arguments.keys != setOf("protocolVersion", "lease") || token == null || token <= 0) {
                    result.error("lan_invalid_request", "Invalid LAN lease.", null)
                } else {
                    release(token)
                    result.success(null)
                }
            }
            else -> result.notImplemented()
        }
    }

    private fun acquire(result: MethodChannel.Result) {
        if (!foreground || !activity.hasWindowFocus() || failed ||
            leases.size >= 4 || sequence == Long.MAX_VALUE
        ) {
            result.error("lan_multicast_unavailable", "LAN discovery unavailable.", null)
            return
        }
        try {
            if (multicast?.isHeld != true) {
                val manager = activity.applicationContext.getSystemService(Context.WIFI_SERVICE)
                    as? WifiManager ?: throw IllegalStateException()
                if (!manager.isWifiEnabled) throw IllegalStateException()
                val lock = manager.createMulticastLock("cvt-foreground-lan")
                lock.setReferenceCounted(false)
                multicast = lock
                lock.acquire()
                if (!lock.isHeld) throw IllegalStateException()
            }
            val token = ++sequence
            val expiry = Runnable { release(token) }
            leases[token] = expiry
            if (!handler.postDelayed(expiry, 120_000)) {
                release(token)
                throw IllegalStateException()
            }
            result.success(mapOf("protocolVersion" to 1, "lease" to token))
        } catch (_: Exception) {
            if (leases.isEmpty()) releaseLock()
            result.error("lan_multicast_unavailable", "LAN discovery unavailable.", null)
        }
    }

    private fun release(token: Long) {
        leases.remove(token)?.let(handler::removeCallbacks)
        if (leases.isEmpty()) releaseLock()
    }

    private fun releaseLock() {
        val lock = multicast
        multicast = null
        try {
            if (lock?.isHeld == true) lock.release()
        } catch (_: Exception) {
            // Do not reacquire if cleanup cannot be confirmed in this process.
            failed = true
        }
    }
}
