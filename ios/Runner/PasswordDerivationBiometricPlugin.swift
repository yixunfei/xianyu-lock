import Flutter
import Foundation
import LocalAuthentication
import Security
import UIKit

final class PasswordDerivationBiometricPlugin: NSObject, FlutterPlugin {
  private static let service = "app.vocabulary.cipher-vault.password-derivation.biometric.v1"
  private let queue = DispatchQueue(label: "cvt.password-derivation.keychain", qos: .userInitiated)
  private var active: Operation?
  private var observer: NSObjectProtocol?

  override init() {
    super.init()
    observer = NotificationCenter.default.addObserver(
      forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main
    ) { [weak self] _ in self?.cancel() }
  }

  deinit {
    if let observer { NotificationCenter.default.removeObserver(observer) }
    active?.context.invalidate()
  }

  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: "app.vocabulary.cipher_vault_toolbox/password_derivation_biometric",
      binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(PasswordDerivationBiometricPlugin(), channel: channel)
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard let args = call.arguments as? [String: Any],
      args["protocolVersion"] as? Int == 1, let id = args["requestId"] as? String,
      !id.isEmpty, id.count <= 80 else { result(response("", "invalid")); return }
    switch call.method {
    case "capabilities":
      let context = LAContext()
      defer { context.invalidate() }
      let capability = biometry(context)
      var value = response(id, "completed")
      value["method"] = capability.method
      value["issue"] = capability.issue
      value["available"] = capability.issue == nil
      value["cryptographicBinding"] = capability.issue == nil
      result(value)
    case "cancel": cancel(); result(response(id, "completed"))
    case "enroll", "restore", "unlock": begin(call.method, args, id, result)
    default: result(FlutterMethodNotImplemented)
    }
  }

  private func begin(_ method: String, _ args: [String: Any], _ id: String, _ result: @escaping FlutterResult) {
    guard active == nil, UIApplication.shared.applicationState != .background,
      let salt = args["profileSalt"] as? String, validSalt(salt),
      let reason = args["reason"] as? String, !reason.isEmpty, reason.count <= 300
      else { result(response(id, "unavailable")); return }
    let context = LAContext()
    context.localizedFallbackTitle = ""
    context.touchIDAuthenticationAllowableReuseDuration = 0
    if let issue = biometry(context).issue {
      context.invalidate()
      result(response(id, issue))
      return
    }
    let operation = Operation(id, salt, context, result)
    active = operation
    if method == "enroll" || method == "restore" {
      guard let number = args["handle"] as? NSNumber, number.int64Value > 0 else {
        finish(operation, "invalid"); return
      }
      let handle = number.uint64Value
      context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { [weak self] success, error in
        let failure = Self.authenticationFailure((error as? LAError)?.code)
        DispatchQueue.main.async {
          guard let self, self.active === operation else { return }
          guard success else { self.finish(operation, failure); return }
          guard UIApplication.shared.applicationState != .background else {
            self.finish(operation, "cancelled"); return
          }
          self.enroll(operation, handle, restoring: method == "restore")
        }
      }
    } else {
      // The current-set Keychain ACL authenticates the read itself. A separate
      // evaluatePolicy here could start Face ID twice for one user action.
      context.localizedReason = reason
      queue.async { [weak self] in self?.read(operation) }
    }
  }

  private func enroll(_ operation: Operation, _ handle: UInt64, restoring: Bool) {
    guard var bytes = IOSSecureSecretNativeCore.shared.copyCredentialBytes(
      handle: handle, maximumUtf8Bytes: 43), bytes.count == 43 else {
      finish(operation, "invalid"); return
    }
    defer { bytes.withUnsafeMutableBytes { IOSSecureSecretNativeCore.shared.secureZero($0) } }
    guard let control = SecAccessControlCreateWithFlags(nil,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil) else {
      finish(operation, "unavailable"); return
    }
    var data = Data(bytes)
    defer { data.resetBytes(in: 0..<data.count) }
    var query = baseQuery(operation.salt)
    query[kSecUseAuthenticationContext as String] = operation.context
    let attributes: [String: Any] = [kSecValueData as String: data, kSecAttrAccessControl as String: control]
    // A new random factor must never replace an existing profile. Only
    // recovery with the authenticated backup may update the existing item.
    var status = errSecItemNotFound
    if restoring {
      status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }
    if status == errSecItemNotFound {
      for (key, value) in attributes { query[key] = value }
      status = SecItemAdd(query as CFDictionary, nil)
    }
    finish(operation, status == errSecSuccess ? "accepted" : "failed")
  }

  private func read(_ operation: Operation) {
    var query = baseQuery(operation.salt)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    query[kSecUseAuthenticationContext as String] = operation.context
    var value: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &value)
    guard status == errSecSuccess, var data = value as? Data, data.count == 43 else {
      DispatchQueue.main.async { [weak self] in
        guard let self, self.active === operation else { return }
        let failure: String
        switch status {
        case errSecItemNotFound: failure = "needsRecovery"
        case errSecUserCanceled: failure = "cancelled"
        default: failure = self.biometry(operation.context).issue ?? "failed"
        }
        self.finish(operation, failure)
      }
      return
    }
    var bytes = [UInt8](data)
    data.resetBytes(in: 0..<data.count)
    let creation = SecureSecretNativeCredential.importUtf8(bytes: &bytes, maximumUtf8Bytes: 43)
    bytes.withUnsafeMutableBytes { IOSSecureSecretNativeCore.shared.secureZero($0) }
    DispatchQueue.main.async { [weak self] in
      guard let self, self.active === operation, UIApplication.shared.applicationState != .background,
        creation.statusCode == 0, let credential = creation.credential else {
        creation.credential?.destroy(); self?.finish(operation, "cancelled"); return
      }
      self.active = nil; operation.context.invalidate()
      var response = self.response(operation.id, "accepted")
      response["profileSalt"] = operation.salt
      response["handle"] = Int64(credential.transferHandle())
      operation.result(response)
    }
  }

  private func finish(_ operation: Operation, _ status: String) {
    guard active === operation else { return }
    active = nil; operation.context.invalidate()
    var value = response(operation.id, status); value["profileSalt"] = operation.salt
    operation.result(value)
  }

  private func cancel() { if let active { finish(active, "cancelled") } }

  private func biometry(_ context: LAContext) -> (method: String, issue: String?) {
    var error: NSError?
    let available = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    // biometryType is populated by canEvaluatePolicy, even on some failures.
    let method = Self.methodName(context.biometryType)
    guard available else {
      return (method, Self.authenticationFailure((error as? LAError)?.code))
    }
    guard method != "unknown", IOSSecureSecretNativeCore.shared.load(),
      SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        .biometryCurrentSet, nil) != nil else { return (method, "unavailable") }
    return (method, nil)
  }

  static func methodName(_ type: LABiometryType) -> String {
    switch type {
    case .faceID: return "faceID"
    case .touchID: return "touchID"
    default: return "unknown"
    }
  }

  static func authenticationFailure(_ code: LAError.Code?) -> String {
    switch code {
    case .biometryNotEnrolled: return "notEnrolled"
    case .biometryLockout: return "lockedOut"
    case .userCancel, .appCancel, .systemCancel, .userFallback: return "cancelled"
    case .authenticationFailed: return "failed"
    default: return "unavailable"
    }
  }

  private func baseQuery(_ salt: String) -> [String: Any] {
    [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Self.service,
      kSecAttrAccount as String: salt, kSecAttrSynchronizable as String: false]
  }

  private func response(_ id: String, _ status: String) -> [String: Any] {
    ["protocolVersion": 1, "requestId": id, "status": status]
  }

  private func validSalt(_ salt: String) -> Bool {
    salt.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil
  }

  private final class Operation {
    let id: String, salt: String
    let context: LAContext
    let result: FlutterResult
    init(_ id: String, _ salt: String, _ context: LAContext, _ result: @escaping FlutterResult) {
      self.id = id; self.salt = salt; self.context = context; self.result = result
    }
  }
}
