import Flutter
import Foundation

/// Fail-closed native scanner endpoint. A camera implementation may replace
/// the unsupported branch only when it hands bounded QR bytes directly to the
/// Rust parser and returns an opaque seed handle plus metadata.
final class AuthenticatorQrScannerPlugin: NSObject {
  static let channelName =
    "app.vocabulary.cipher_vault_toolbox/authenticator_qr"
  private static let protocolVersion = 1
  private var channel: FlutterMethodChannel?

  func register(binaryMessenger: FlutterBinaryMessenger) {
    let registered = FlutterMethodChannel(
      name: Self.channelName,
      binaryMessenger: binaryMessenger
    )
    registered.setMethodCallHandler { [weak self] call, result in
      self?.handle(call: call, result: result)
    }
    channel = registered
  }

  func close() {
    channel?.setMethodCallHandler(nil)
    channel = nil
  }

  private func handle(call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "capabilities":
      result([
        "protocolVersion": Self.protocolVersion,
        "supported": false,
        "returnsOpaqueHandle": true,
      ])
    case "scan":
      result([
        "protocolVersion": Self.protocolVersion,
        "status": Self.validArguments(call.arguments) ? "unsupported" : "rejected",
      ])
    case "stop", "dispose":
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private static func validArguments(_ value: Any?) -> Bool {
    guard let arguments = value as? [String: Any] else { return false }
    return arguments["protocolVersion"] as? Int == protocolVersion
  }
}
