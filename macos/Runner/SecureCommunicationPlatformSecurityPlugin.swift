import Cocoa
import FlutterMacOS

final class SecureCommunicationPlatformSecurityPlugin: NSObject, FlutterPlugin {
  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/secure_communication_platform_security"
  private static let protocolVersion = 1

  private weak var owner: NSWindow?
  private let probeQueue = DispatchQueue(
    label: "app.vocabulary.cipherVaultToolbox.secureCommunicationProbe"
  )
  private var probePending = false

  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger
    )
    registrar.addMethodCallDelegate(
      SecureCommunicationPlatformSecurityPlugin(owner: registrar.view?.window),
      channel: channel
    )
  }

  private init(owner: NSWindow?) {
    self.owner = owner
    super.init()
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard call.method == "probe" else {
      result(FlutterMethodNotImplemented)
      return
    }
    guard
      let arguments = call.arguments as? [String: Any],
      Set(arguments.keys) == Set(["protocolVersion"]),
      arguments["protocolVersion"] as? Int == Self.protocolVersion
    else {
      result(
        FlutterError(
          code: "protocol_rejected",
          message: nil,
          details: nil
        )
      )
      return
    }
    guard !probePending else {
      result(
        FlutterError(code: "probe_in_progress", message: nil, details: nil)
      )
      return
    }
    probePending = true
    let sharingDisabled = owner?.sharingType == .none
    probeQueue.async { [self] in
      let nativeSecretHandles = SecureSecretNativeCore.shared.load()
      let deviceKeyWrapping =
        SecureCommunicationDarwinDeviceKeyNative.shared.probe()
      DispatchQueue.main.async { [self] in
        probePending = false
        result(
          snapshot(
            sharingDisabled: sharingDisabled,
            nativeSecretHandles: nativeSecretHandles,
            deviceKeyWrapping: deviceKeyWrapping
          )
        )
      }
    }
  }

  private func snapshot(
    sharingDisabled: Bool,
    nativeSecretHandles: Bool,
    deviceKeyWrapping: Bool
  ) -> [String: Any] {
    return [
      "protocolVersion": Self.protocolVersion,
      "platform": "macos",
      // NSWindow.sharingType is retained as defense in depth, but without
      // verified ScreenCaptureKit and physical-screenshot evidence it cannot
      // satisfy the strict protected-display claim by itself.
      "protectedDisplay": sharingDisabled
        ? unverified("display_protection_unverified")
        : unavailable("display_protection_unavailable"),
      // Loading a symbol does not prove locked allocation and revocation.
      "nativeSecretHandles": nativeSecretHandles
        ? unverified("not_integrated") : unavailable("native_core_unavailable"),
      "deviceKeyWrapping": primitive(
        deviceKeyWrapping,
        unavailableReason: "host_capability_unavailable"
      ),
      "encryptedRecordStore": unavailable("not_integrated"),
      "nativePairingConfirmation": unavailable("not_integrated"),
      "exactRollbackCheckpoint": unavailable("not_integrated"),
    ]
  }

  private func supported() -> [String: String] {
    ["state": "supported", "reasonCode": "verified_runtime"]
  }

  private func primitive(
    _ available: Bool,
    unavailableReason: String
  ) -> [String: String] {
    available ? supported() : unavailable(unavailableReason)
  }

  private func unavailable(_ reason: String) -> [String: String] {
    ["state": "unavailable", "reasonCode": reason]
  }

  private func unverified(_ reason: String) -> [String: String] {
    ["state": "unverified", "reasonCode": reason]
  }
}
