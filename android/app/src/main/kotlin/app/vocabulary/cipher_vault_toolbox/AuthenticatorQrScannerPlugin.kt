package app.vocabulary.cipher_vault_toolbox

import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * Fail-closed platform endpoint for the Authenticator scanner protocol.
 *
 * Camera/decoder integration must call the Rust parser before completing
 * `scan`; until that native decoder is linked this endpoint reports
 * unsupported and never returns a raw barcode string to Flutter.
 */
internal class AuthenticatorQrScannerPlugin {
    private var channel: MethodChannel? = null

    fun register(messenger: BinaryMessenger) {
        check(channel == null)
        channel = MethodChannel(messenger, CHANNEL_NAME).also { registered ->
            registered.setMethodCallHandler(::handle)
        }
    }

    fun close() {
        channel?.setMethodCallHandler(null)
        channel = null
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        val valid = validArguments(call.arguments)
        when (call.method) {
            "capabilities" -> result.success(
                mapOf(
                    "protocolVersion" to PROTOCOL_VERSION,
                    "supported" to false,
                    "returnsOpaqueHandle" to true,
                )
            )
            "scan" -> result.success(
                mapOf(
                    "protocolVersion" to PROTOCOL_VERSION,
                    "status" to if (valid) "unsupported" else "rejected",
                )
            )
            "stop", "dispose" -> result.success(null)
            else -> result.notImplemented()
        }
    }

    private fun validArguments(value: Any?): Boolean {
        val arguments = value as? Map<*, *> ?: return false
        return (arguments["protocolVersion"] as? Int) == PROTOCOL_VERSION
    }

    private companion object {
        const val CHANNEL_NAME =
            "app.vocabulary.cipher_vault_toolbox/authenticator_qr"
        const val PROTOCOL_VERSION = 1
    }
}
