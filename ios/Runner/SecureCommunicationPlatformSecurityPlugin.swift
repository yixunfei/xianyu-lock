import Flutter
import UIKit

final class SecureCommunicationPlatformSecurityPlugin {
  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/secure_communication_platform_security"
  private static let protocolVersion = 1

  private let probeQueue = DispatchQueue(
    label: "app.vocabulary.cipherVaultToolbox.secureCommunicationProbe"
  )
  private let checkpointStore: PasswordVaultRollbackAnchorStore
  private var probePending = false

  private init(checkpointStore: PasswordVaultRollbackAnchorStore) {
    self.checkpointStore = checkpointStore
  }

  static func register(
    with registrar: FlutterPluginRegistrar,
    checkpointStore: PasswordVaultRollbackAnchorStore
  ) {
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger()
    )
    // The host injects its existing rollback store through the custom registry.
    let instance = SecureCommunicationPlatformSecurityPlugin(
      checkpointStore: checkpointStore
    )
    channel.setMethodCallHandler { call, result in
      instance.handle(call, result: result)
    }
    let pairingChannel = FlutterMethodChannel(
      name: "app.vocabulary.cipher_vault_toolbox/secure_communication_pairing",
      binaryMessenger: registrar.messenger()
    )
    pairingChannel.setMethodCallHandler { call, result in
      if call.method == "cancel" { result(nil); return }
      guard call.method == "confirm" else { result(FlutterMethodNotImplemented); return }
      // No verified screenshot-prevention primitive exists on this iOS host.
      // Never return a confirmation handle from an ordinary UIKit dialog.
      result(["protocolVersion": 1, "status": "unavailable", "confirmationHandle": 0])
    }
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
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
    let applicationActive = UIApplication.shared.applicationState == .active
    probeQueue.async { [self] in
      let nativeSecretHandles = IOSSecureSecretNativeCore.shared.load()
      let deviceKeyWrapping = applicationActive
        && SecureCommunicationDarwinDeviceKeyNative.shared.probe()
      let exactRollbackCheckpoint = applicationActive
        && SecureCommunicationDarwinCheckpointNative.shared.probe(
          store: checkpointStore
        )
      DispatchQueue.main.async { [self] in
        probePending = false
        let responseApplicationActive = applicationActive
          && UIApplication.shared.applicationState == .active
        let responseCaptureActive = UIScreen.main.isCaptured
        result(
          snapshot(
            applicationActive: responseApplicationActive,
            captureActive: responseCaptureActive,
            nativeSecretHandles: nativeSecretHandles,
            deviceKeyWrapping: deviceKeyWrapping,
            exactRollbackCheckpoint: exactRollbackCheckpoint
          )
        )
      }
    }
  }

  private func snapshot(
    applicationActive: Bool,
    captureActive: Bool,
    nativeSecretHandles: Bool,
    deviceKeyWrapping: Bool,
    exactRollbackCheckpoint: Bool
  ) -> [String: Any] {
    let display: [String: String]
    if !applicationActive {
      display = unavailable("application_inactive")
    } else if captureActive {
      display = unavailable("capture_active")
    } else {
      // iOS can report active capture, but its public APIs do not provide a
      // verified primitive that prevents a screenshot of ordinary content.
      display = unverified("display_protection_unverified")
    }
    return [
      "protocolVersion": Self.protocolVersion,
      "platform": "ios",
      "protectedDisplay": display,
      // Loading a symbol does not prove locked allocation and revocation.
      "nativeSecretHandles": nativeSecretHandles
        ? unverified("not_integrated") : unavailable("native_core_unavailable"),
      "deviceKeyWrapping": applicationActive
        ? primitive(
          deviceKeyWrapping,
          unavailableReason: "host_capability_unavailable"
        )
        : unavailable("application_inactive"),
      "encryptedRecordStore": unavailable("not_integrated"),
      "nativePairingConfirmation": unavailable("not_integrated"),
      "exactRollbackCheckpoint": applicationActive
        ? primitive(
          exactRollbackCheckpoint,
          unavailableReason: "host_capability_unavailable"
        )
        : unavailable("application_inactive"),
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
