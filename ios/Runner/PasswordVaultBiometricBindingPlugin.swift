import Flutter
import Foundation
import LocalAuthentication
import UIKit

final class PasswordVaultBiometricBindingPlugin: NSObject, FlutterPlugin {
  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/password_vault_biometric"
  private static let protocolVersion = 1

  private let store = IOSPasswordVaultBiometricKeychainStore()
  private let keychainQueue = DispatchQueue(
    label: "app.vocabulary.cipher-vault.password-vault-biometric",
    qos: .userInitiated
  )
  private var activeOperation: PasswordVaultBiometricOperation?
  private var backgroundObserver: NSObjectProtocol?

  override init() {
    super.init()
    backgroundObserver = NotificationCenter.default.addObserver(
      forName: UIApplication.didEnterBackgroundNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      self?.cancelActiveOperationForBackground()
    }
  }

  deinit {
    if let backgroundObserver {
      NotificationCenter.default.removeObserver(backgroundObserver)
    }
    activeOperation?.context.invalidate()
  }

  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger()
    )
    let instance = PasswordVaultBiometricBindingPlugin()
    registrar.addMethodCallDelegate(instance, channel: channel)
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if !Thread.isMainThread {
      DispatchQueue.main.async { [weak self] in
        self?.handle(call, result: result)
      }
      return
    }
    switch call.method {
    case "getCapabilities":
      result(capabilities(arguments: call.arguments))
    case "inspect":
      result(inspect(arguments: call.arguments))
    case "enroll":
      enroll(arguments: call.arguments, result: result)
    case "unlock":
      unlock(arguments: call.arguments, result: result)
    case "remove":
      result(remove(arguments: call.arguments))
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func capabilities(arguments: Any?) -> [String: Any] {
    let request = parseCommon(arguments, keys: capabilityKeys)
    let available = request != nil && isAvailable()
    return [
      "protocolVersion": Self.protocolVersion,
      "requestId": request?.requestId ?? candidateRequestId(arguments),
      "available": available,
      // The current Keychain binding cannot prove a Secure Enclave key level.
      "strongDeviceBinding": false,
      "securityLevel": "unknown",
    ]
  }

  private func inspect(arguments: Any?) -> [String: Any] {
    guard let request = parseVaultRequest(arguments, keys: inspectKeys) else {
      return statusResponse(
        requestId: candidateRequestId(arguments),
        status: "unavailable"
      )
    }
    guard isAvailable() else {
      return statusResponse(requestId: request.requestId, status: "unavailable")
    }
    let status: String
    switch store.inspect(localVaultId: request.localVaultId) {
    case .absent:
      status = "absent"
    case .present:
      status = "enrolled"
    case .stale:
      status = "stale"
    case .unavailable:
      status = "unavailable"
    }
    return statusResponse(requestId: request.requestId, status: status)
  }

  private func enroll(arguments: Any?, result: @escaping FlutterResult) {
    guard let request = parseEnrollRequest(arguments) else {
      result(
        statusResponse(
          requestId: candidateRequestId(arguments),
          status: "unavailable"
        )
      )
      return
    }
    guard isAvailable() else {
      result(statusResponse(requestId: request.requestId, status: "unavailable"))
      return
    }
    guard activeOperation == nil else {
      result(statusResponse(requestId: request.requestId, status: "failed"))
      return
    }
    guard !hostIsBackgrounded else {
      result(statusResponse(requestId: request.requestId, status: "cancelled"))
      return
    }
    guard
      let identity = store.makeIdentity(
        localVaultId: request.localVaultId,
        authenticatedVaultId: request.authenticatedVaultId,
        viewId: request.viewId,
        credentialGeneration: request.credentialGeneration
      )
    else {
      result(statusResponse(requestId: request.requestId, status: "failed"))
      return
    }

    let context = makeBiometricContext()
    var evaluationError: NSError?
    guard
      context.canEvaluatePolicy(
        .deviceOwnerAuthenticationWithBiometrics,
        error: &evaluationError
      )
    else {
      result(statusResponse(requestId: request.requestId, status: "unavailable"))
      return
    }
    let operation = PasswordVaultBiometricOperation(
      requestId: request.requestId,
      kind: .enroll,
      context: context,
      result: result
    )
    activeOperation = operation
    context.evaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics,
      localizedReason: request.localizedReason
    ) { [weak self, weak operation] success, error in
      DispatchQueue.main.async {
        guard let self, let operation else { return }
        self.completeEnrollmentAuthentication(
          operation: operation,
          request: request,
          identity: identity,
          success: success,
          error: error
        )
      }
    }
  }

  private func completeEnrollmentAuthentication(
    operation: PasswordVaultBiometricOperation,
    request: PasswordVaultBiometricEnrollRequest,
    identity: IOSPasswordVaultBiometricIdentity,
    success: Bool,
    error: Error?
  ) {
    guard isCurrent(operation) else { return }
    guard !hostIsBackgrounded else {
      finish(operation, status: "cancelled")
      return
    }
    guard success else {
      finish(operation, status: authenticationFailureStatus(error))
      return
    }
    guard
      let metadata = IOSSecureSecretNativeCore.shared.credentialMetadata(
        handle: request.credentialHandle
      ),
      metadata.utf8Length <= IOSPasswordVaultBiometricKeychainStore
        .maximumCredentialBytes,
      metadata.utf16Length >= metadata.scalarLength
    else {
      finish(operation, status: "failed")
      return
    }
    guard var credentialBytes = IOSSecureSecretNativeCore.shared
      .copyCredentialBytes(
        handle: request.credentialHandle,
        maximumUtf8Bytes: IOSPasswordVaultBiometricKeychainStore
          .maximumCredentialBytes
      )
    else {
      finish(operation, status: "failed")
      return
    }
    defer {
      IOSPasswordVaultBiometricKeychainStore.wipe(&credentialBytes)
    }
    guard credentialBytes.count == metadata.utf8Length else {
      finish(operation, status: "failed")
      return
    }
    guard isCurrent(operation), !hostIsBackgrounded else {
      finish(operation, status: "cancelled")
      return
    }
    switch store.replace(
      identity: identity, credentialBytes: credentialBytes, context: operation.context
    ) {
    case .stored:
      finish(operation, status: "enrolled")
    case .unavailable:
      finish(operation, status: "unavailable")
    case .failed:
      finish(operation, status: "failed")
    }
  }

  private func unlock(arguments: Any?, result: @escaping FlutterResult) {
    guard let request = parseUnlockRequest(arguments) else {
      result(
        unlockResponse(
          requestId: candidateRequestId(arguments),
          status: "unavailable"
        )
      )
      return
    }
    guard isAvailable() else {
      result(unlockResponse(requestId: request.requestId, status: "unavailable"))
      return
    }
    guard activeOperation == nil else {
      result(unlockResponse(requestId: request.requestId, status: "failed"))
      return
    }
    guard !hostIsBackgrounded else {
      result(unlockResponse(requestId: request.requestId, status: "cancelled"))
      return
    }
    let context = makeBiometricContext()
    let operation = PasswordVaultBiometricOperation(
      requestId: request.requestId,
      kind: .unlock,
      context: context,
      result: result
    )
    activeOperation = operation
    keychainQueue.async { [weak self, weak operation] in
      guard let self, let operation else { return }
      let outcome = self.store.readAuthenticated(
        localVaultId: request.localVaultId,
        localizedReason: request.localizedReason,
        context: context
      )
      DispatchQueue.main.async { [weak self, weak operation] in
        guard let self, let operation else { return }
        self.completeUnlock(
          operation: operation,
          request: request,
          outcome: outcome
        )
      }
    }
  }

  private func completeUnlock(
    operation: PasswordVaultBiometricOperation,
    request: PasswordVaultBiometricUnlockRequest,
    outcome: IOSPasswordVaultBiometricAuthenticatedRead
  ) {
    switch outcome {
    case let .accepted(opened):
      guard isCurrent(operation) else { return }
      guard !hostIsBackgrounded else {
        finish(operation, status: "cancelled", unlock: true)
        return
      }
      let identity = opened.identity
      opened.withCredentialBytes { credentialBytes in
        completeAcceptedUnlock(
          operation: operation,
          request: request,
          identity: identity,
          credentialBytes: &credentialBytes
        )
      }
    case .cancelled:
      finishIfCurrent(operation, status: "cancelled", unlock: true)
    case .notEnrolled:
      finishIfCurrent(operation, status: "notEnrolled", unlock: true)
    case .stale:
      finishIfCurrent(operation, status: "stale", unlock: true)
    case .unavailable:
      finishIfCurrent(operation, status: "unavailable", unlock: true)
    case .failed:
      finishIfCurrent(operation, status: "failed", unlock: true)
    }
  }

  private func completeAcceptedUnlock(
    operation: PasswordVaultBiometricOperation,
    request: PasswordVaultBiometricUnlockRequest,
    identity: IOSPasswordVaultBiometricIdentity,
    credentialBytes: inout [UInt8]
  ) {
    guard
      identity.localVaultId == request.localVaultId,
      identity.credentialGeneration <= UInt64(Int64.max)
    else {
      finish(operation, status: "stale", unlock: true)
      return
    }
    let creation = SecureSecretNativeCredential.importUtf8(
      bytes: &credentialBytes,
      maximumUtf8Bytes: IOSPasswordVaultBiometricKeychainStore
        .maximumCredentialBytes
    )
    guard let credential = creation.credential else {
      finish(operation, status: "failed", unlock: true)
      return
    }
    guard
      let metadata = IOSSecureSecretNativeCore.shared.credentialMetadata(
        handle: credential.handle
      ),
      metadata.utf8Length == credentialBytes.count,
      metadata.utf16Length >= metadata.scalarLength,
      metadata.protectionCode == credential.protectionCode
    else {
      credential.destroy()
      finish(operation, status: "failed", unlock: true)
      return
    }
    guard isCurrent(operation), !hostIsBackgrounded else {
      credential.destroy()
      finishIfCurrent(operation, status: "cancelled", unlock: true)
      return
    }
    let handle = credential.transferHandle()
    guard finishAccepted(operation, identity: identity, handle: handle, metadata: metadata)
    else {
      IOSSecureSecretNativeCore.shared.destroySecret(handle)
      return
    }
  }

  private func remove(arguments: Any?) -> [String: Any] {
    guard let request = parseRemoveRequest(arguments) else {
      return statusResponse(
        requestId: candidateRequestId(arguments),
        status: "unavailable"
      )
    }
    guard activeOperation == nil else {
      return statusResponse(requestId: request.requestId, status: "failed")
    }
    let status: String
    switch store.remove(
      localVaultId: request.localVaultId,
      expectedAuthenticatedVaultId: request.expectedAuthenticatedVaultId,
      expectedViewId: request.expectedViewId,
      expectedCredentialGeneration: request.expectedCredentialGeneration
    ) {
    case .removed:
      status = "removed"
    case .absent:
      status = "absent"
    case .identityMismatch:
      status = "identityMismatch"
    case .unavailable:
      status = "unavailable"
    case .failed:
      status = "failed"
    }
    return statusResponse(requestId: request.requestId, status: status)
  }

  private func finishAccepted(
    _ operation: PasswordVaultBiometricOperation,
    identity: IOSPasswordVaultBiometricIdentity,
    handle: UInt64,
    metadata: NativeCredentialMetadata
  ) -> Bool {
    guard isCurrent(operation), handle > 0, handle <= UInt64(Int64.max) else {
      return false
    }
    activeOperation = nil
    operation.context.invalidate()
    operation.result(
      unlockResponse(
        requestId: operation.requestId,
        status: "accepted",
        handle: Int64(handle),
        utf16Length: metadata.utf16Length,
        protection: Int(metadata.protectionCode),
        authenticatedVaultId: identity.authenticatedVaultId,
        viewId: identity.viewId,
        credentialGeneration: Int64(identity.credentialGeneration)
      )
    )
    return true
  }

  private func finish(
    _ operation: PasswordVaultBiometricOperation,
    status: String,
    unlock: Bool = false
  ) {
    guard isCurrent(operation) else { return }
    activeOperation = nil
    operation.context.invalidate()
    if unlock {
      operation.result(unlockResponse(requestId: operation.requestId, status: status))
    } else {
      operation.result(statusResponse(requestId: operation.requestId, status: status))
    }
  }

  private func finishIfCurrent(
    _ operation: PasswordVaultBiometricOperation,
    status: String,
    unlock: Bool
  ) {
    guard isCurrent(operation) else { return }
    finish(operation, status: status, unlock: unlock)
  }

  private func cancelActiveOperationForBackground() {
    guard let operation = activeOperation else { return }
    operation.context.invalidate()
    finish(
      operation,
      status: "cancelled",
      unlock: operation.kind == .unlock
    )
  }

  private func isCurrent(_ operation: PasswordVaultBiometricOperation) -> Bool {
    activeOperation === operation
  }

  private var hostIsBackgrounded: Bool {
    UIApplication.shared.applicationState == .background
  }

  private func isAvailable() -> Bool {
    guard
      IOSSecureSecretNativeCore.shared.load(),
      store.supportsCurrentBiometryBinding()
    else {
      return false
    }
    let context = makeBiometricContext()
    var error: NSError?
    return context.canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics,
      error: &error
    )
  }

  private func makeBiometricContext() -> LAContext {
    let context = LAContext()
    context.localizedFallbackTitle = ""
    context.touchIDAuthenticationAllowableReuseDuration = 0
    return context
  }

  private func authenticationFailureStatus(_ error: Error?) -> String {
    guard let code = (error as? LAError)?.code else { return "failed" }
    switch code {
    case .userCancel, .appCancel, .systemCancel:
      return "cancelled"
    case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
      return "unavailable"
    default:
      return "failed"
    }
  }

  private func parseCommon(
    _ arguments: Any?,
    keys: Set<String>
  ) -> PasswordVaultBiometricCommonRequest? {
    guard
      let map = exactMap(arguments, keys: keys),
      exactInt64(map["protocolVersion"]) == Int64(Self.protocolVersion),
      let requestId = map["requestId"] as? String,
      Self.isValidIdentifier(requestId)
    else {
      return nil
    }
    return PasswordVaultBiometricCommonRequest(requestId: requestId)
  }

  private func parseVaultRequest(
    _ arguments: Any?,
    keys: Set<String>
  ) -> PasswordVaultBiometricVaultRequest? {
    guard
      let common = parseCommon(arguments, keys: keys),
      let map = arguments as? [String: Any],
      let localVaultId = map["localVaultId"] as? String,
      Self.isValidIdentifier(localVaultId)
    else {
      return nil
    }
    return PasswordVaultBiometricVaultRequest(
      requestId: common.requestId,
      localVaultId: localVaultId
    )
  }

  private func parseEnrollRequest(
    _ arguments: Any?
  ) -> PasswordVaultBiometricEnrollRequest? {
    guard
      let vault = parseVaultRequest(arguments, keys: enrollKeys),
      let map = arguments as? [String: Any],
      let authenticatedVaultId = map["authenticatedVaultId"] as? String,
      Self.isValidIdentifier(authenticatedVaultId),
      let viewId = map["viewId"] as? String,
      Self.isValidIdentifier(viewId),
      let generation = exactInt64(map["credentialGeneration"]),
      generation > 0,
      let credentialHandle = exactInt64(map["credentialHandle"]),
      credentialHandle > 0,
      let localizedReason = map["localizedReason"] as? String,
      Self.isValidReason(localizedReason)
    else {
      return nil
    }
    return PasswordVaultBiometricEnrollRequest(
      requestId: vault.requestId,
      localVaultId: vault.localVaultId,
      authenticatedVaultId: authenticatedVaultId,
      viewId: viewId,
      credentialGeneration: UInt64(generation),
      credentialHandle: UInt64(credentialHandle),
      localizedReason: localizedReason
    )
  }

  private func parseUnlockRequest(
    _ arguments: Any?
  ) -> PasswordVaultBiometricUnlockRequest? {
    guard
      let vault = parseVaultRequest(arguments, keys: unlockKeys),
      let map = arguments as? [String: Any],
      let localizedReason = map["localizedReason"] as? String,
      Self.isValidReason(localizedReason)
    else {
      return nil
    }
    return PasswordVaultBiometricUnlockRequest(
      requestId: vault.requestId,
      localVaultId: vault.localVaultId,
      localizedReason: localizedReason
    )
  }

  private func parseRemoveRequest(
    _ arguments: Any?
  ) -> PasswordVaultBiometricRemoveRequest? {
    guard
      let vault = parseVaultRequest(arguments, keys: removeKeys),
      let map = arguments as? [String: Any]
    else {
      return nil
    }
    guard
      let expectedAuthenticatedVaultId = parseNullableIdentifier(
        map["expectedAuthenticatedVaultId"]
      ),
      let expectedViewId = parseNullableIdentifier(map["expectedViewId"]),
      let expectedCredentialGeneration = parseNullablePositiveUInt64(
        map["expectedCredentialGeneration"]
      )
    else { return nil }
    return PasswordVaultBiometricRemoveRequest(
      requestId: vault.requestId,
      localVaultId: vault.localVaultId,
      expectedAuthenticatedVaultId: expectedAuthenticatedVaultId,
      expectedViewId: expectedViewId,
      expectedCredentialGeneration: expectedCredentialGeneration
    )
  }

  private func parseNullableIdentifier(_ value: Any?) -> String?? {
    if value is NSNull { return .some(nil) }
    guard
      let identifier = value as? String,
      Self.isValidIdentifier(identifier)
    else { return nil }
    return .some(identifier)
  }

  private func parseNullablePositiveUInt64(_ value: Any?) -> UInt64?? {
    if value is NSNull { return .some(nil) }
    guard let exact = exactInt64(value), exact > 0 else { return nil }
    return .some(UInt64(exact))
  }

  private func exactMap(
    _ arguments: Any?,
    keys: Set<String>
  ) -> [String: Any]? {
    guard let map = arguments as? [String: Any], Set(map.keys) == keys else {
      return nil
    }
    return map
  }

  private func exactInt64(_ value: Any?) -> Int64? {
    guard let number = value as? NSNumber else { return nil }
    if CFGetTypeID(number) == CFBooleanGetTypeID() { return nil }
    let objectiveCType = String(cString: number.objCType)
    if objectiveCType == "f" || objectiveCType == "d" { return nil }
    let integer = number.int64Value
    guard NSNumber(value: integer) == number else { return nil }
    return integer
  }

  private func candidateRequestId(_ arguments: Any?) -> String {
    guard
      let map = arguments as? [String: Any],
      let requestId = map["requestId"] as? String,
      Self.isValidIdentifier(requestId)
    else {
      return ""
    }
    return requestId
  }

  private func statusResponse(
    requestId: String,
    status: String
  ) -> [String: Any] {
    [
      "protocolVersion": Self.protocolVersion,
      "requestId": requestId,
      "status": status,
    ]
  }

  private func unlockResponse(
    requestId: String,
    status: String,
    handle: Int64? = nil,
    utf16Length: Int? = nil,
    protection: Int? = nil,
    authenticatedVaultId: String? = nil,
    viewId: String? = nil,
    credentialGeneration: Int64? = nil
  ) -> [String: Any] {
    [
      "protocolVersion": Self.protocolVersion,
      "requestId": requestId,
      "status": status,
      "handle": handle.map { $0 as Any } ?? NSNull(),
      "utf16Length": utf16Length.map { $0 as Any } ?? NSNull(),
      "protection": protection.map { $0 as Any } ?? NSNull(),
      "authenticatedVaultId": authenticatedVaultId.map { $0 as Any }
        ?? NSNull(),
      "viewId": viewId.map { $0 as Any } ?? NSNull(),
      "credentialGeneration": credentialGeneration.map { $0 as Any }
        ?? NSNull(),
    ]
  }

  private static func isValidIdentifier(_ value: String) -> Bool {
    IOSPasswordVaultBiometricKeychainStore.isValidIdentifier(value)
  }

  private static func isValidReason(_ value: String) -> Bool {
    !value.isEmpty && value.utf16.count <= 256 && !value.contains("\u{0}")
  }

  private var capabilityKeys: Set<String> {
    ["protocolVersion", "requestId"]
  }

  private var inspectKeys: Set<String> {
    ["protocolVersion", "requestId", "localVaultId"]
  }

  private var enrollKeys: Set<String> {
    [
      "protocolVersion",
      "requestId",
      "localVaultId",
      "authenticatedVaultId",
      "viewId",
      "credentialGeneration",
      "credentialHandle",
      "localizedReason",
    ]
  }

  private var unlockKeys: Set<String> {
    inspectKeys.union(["localizedReason"])
  }

  private var removeKeys: Set<String> {
    inspectKeys.union([
      "expectedAuthenticatedVaultId",
      "expectedViewId",
      "expectedCredentialGeneration",
    ])
  }
}

private final class PasswordVaultBiometricOperation {
  enum Kind {
    case enroll
    case unlock
  }

  let requestId: String
  let kind: Kind
  let context: LAContext
  let result: FlutterResult

  init(
    requestId: String,
    kind: Kind,
    context: LAContext,
    result: @escaping FlutterResult
  ) {
    self.requestId = requestId
    self.kind = kind
    self.context = context
    self.result = result
  }
}

private struct PasswordVaultBiometricCommonRequest {
  let requestId: String
}

private struct PasswordVaultBiometricVaultRequest {
  let requestId: String
  let localVaultId: String
}

private struct PasswordVaultBiometricEnrollRequest {
  let requestId: String
  let localVaultId: String
  let authenticatedVaultId: String
  let viewId: String
  let credentialGeneration: UInt64
  let credentialHandle: UInt64
  let localizedReason: String
}

private struct PasswordVaultBiometricUnlockRequest {
  let requestId: String
  let localVaultId: String
  let localizedReason: String
}

private struct PasswordVaultBiometricRemoveRequest {
  let requestId: String
  let localVaultId: String
  let expectedAuthenticatedVaultId: String?
  let expectedViewId: String?
  let expectedCredentialGeneration: UInt64?
}
