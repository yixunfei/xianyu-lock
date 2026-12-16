import Flutter
import UIKit

final class SecureSecretInputPlugin: NSObject, FlutterPlugin {
  private enum SecurityBoundaryKind: Int {
    case none = 0
    case soft = 1
    case hard = 2

    var wireValue: String {
      switch self {
      case .none: return "none"
      case .soft: return "soft"
      case .hard: return "hard"
      }
    }
  }

  private enum SecurityBoundaryFailure: String {
    case none
    case configurationRejected
    case hostInactive
    case screenCapture
  }

  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/secure_secret"
  private static let protocolVersion = 1
  private static let maximumUtf8Bytes = 64 * 1024
  private static let maximumLabelUnits = 512
  private static let maximumTtlSeconds = 600

  private var activeSession: SecureSecretPromptSession?
  private var activeReveal: IOSSecureSecretRevealSession?
  private var clipboardTimer: Timer?
  private var clipboardChangeCount: Int?
  private var applicationObservers: [NSObjectProtocol] = []
  private var screenCaptureObserver: NSObjectProtocol?
  private var methodChannel: FlutterMethodChannel?
  private var highRiskMode: Bool?
  private var boundaryConfigurationValid = true
  private var applicationIsActive = false
  private var boundaryGeneration = 0
  private var latestBoundaryKind = SecurityBoundaryKind.none

  override init() {
    super.init()
    let center = NotificationCenter.default
    applicationObservers.append(
      center.addObserver(
        forName: UIApplication.willResignActiveNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.securityBoundaryBecameUnsafe(kind: .soft) }
    )
    applicationObservers.append(
      center.addObserver(
        forName: UIApplication.didEnterBackgroundNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.securityBoundaryBecameUnsafe(kind: .soft) }
    )
    applicationObservers.append(
      center.addObserver(
        forName: UIApplication.protectedDataWillBecomeUnavailableNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.securityBoundaryBecameUnsafe(kind: .hard) }
    )
    applicationObservers.append(
      center.addObserver(
        forName: UIApplication.didBecomeActiveNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        self?.recoverSecurityBoundary()
      }
    )
    applicationIsActive = UIApplication.shared.applicationState == .active
    screenCaptureObserver = center.addObserver(
      forName: UIScreen.capturedDidChangeNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      guard let self else { return }
      if UIScreen.main.isCaptured {
        self.invalidateSensitiveState(kind: .hard, hostRemainsActive: true)
      } else {
        self.recoverSecurityBoundary()
      }
    }
  }

  deinit {
    for observer in applicationObservers {
      NotificationCenter.default.removeObserver(observer)
    }
    if let screenCaptureObserver {
      NotificationCenter.default.removeObserver(screenCaptureObserver)
    }
    clipboardTimer?.invalidate()
    clearOwnedClipboard()
  }

  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger()
    )
    let instance = SecureSecretInputPlugin()
    instance.methodChannel = channel
    registrar.addMethodCallDelegate(instance, channel: channel)
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "configureSecurityBoundary":
      result(configureSecurityBoundary(arguments: call.arguments))
    case "getCapabilities":
      result(capabilities(arguments: call.arguments))
    case "promptCredential":
      promptCredential(arguments: call.arguments, result: result)
    case "promptPayloadCredential":
      promptCredential(
        arguments: call.arguments,
        result: result,
        allowSystemIme: true
      )
    case "revealCredential":
      revealCredential(arguments: call.arguments, result: result)
    case "cancelActiveSensitiveAction":
      guard isProtocolVersionOnlyRequest(call.arguments) else {
        result(actionResponse(status: "invalid"))
        return
      }
      activeSession?.cancel()
      activeReveal?.cancel()
      result(actionResponse(status: "completed"))
    case "copyCredentialToClipboard":
      copyCredential(arguments: call.arguments, result: result)
    case "pasteCredential":
      pasteCredential(arguments: call.arguments, result: result)
    case "clearOwnedClipboard":
      guard isProtocolVersionOnlyRequest(call.arguments) else {
        result(actionResponse(status: "invalid"))
        return
      }
      clearOwnedClipboard()
      result(actionResponse(status: "completed"))
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func capabilities(arguments: Any?) -> [String: Any] {
    let arguments = arguments as? [String: Any]
    let valid = exactInt(arguments?["protocolVersion"]) == Self.protocolVersion
      && arguments?.count == 1
    return [
      "protocolVersion": Self.protocolVersion,
      "available": valid && canStartSensitiveAction()
        && IOSSecureSecretNativeCore.shared.load(),
      "maxUtf8Bytes": Self.maximumUtf8Bytes,
    ]
  }

  private func promptCredential(
    arguments: Any?,
    result: @escaping FlutterResult,
    allowSystemIme: Bool = false
  ) {
    guard activeSession == nil, activeReveal == nil else {
      result(response(status: "busy"))
      return
    }
    guard
      (highRiskMode == false || allowSystemIme),
      canStartSensitiveAction(),
      let configuration = decodeConfiguration(arguments, payload: allowSystemIme),
      IOSSecureSecretNativeCore.shared.load(),
      let presenter = activePresenter()
    else {
      result(response(status: "unavailable"))
      return
    }
    let session = SecureSecretPromptSession(
      configuration: configuration,
      presenter: presenter
    ) { [weak self] response in
      self?.activeSession = nil
      result(response)
    }
    activeSession = session
    session.start()
  }

  private func revealCredential(
    arguments: Any?,
    result: @escaping FlutterResult
  ) {
    guard activeSession == nil, activeReveal == nil else {
      result(actionResponse(status: "busy"))
      return
    }
    guard
      canStartSensitiveAction(),
      let request = decodeReveal(arguments),
      IOSSecureSecretNativeCore.shared.load(),
      let presenter = activePresenter()
    else {
      result(actionResponse(status: "unavailable"))
      return
    }
    var session: IOSSecureSecretRevealSession?
    let status = IOSSecureSecretNativeCore.shared.consumeCredentialString(
      handle: request.handle
    ) { [weak self] secret in
      guard let self else { return }
      let created = IOSSecureSecretRevealSession(
        presenter: presenter,
        title: request.title,
        dismissLabel: request.dismissLabel,
        secret: secret,
        ttlSeconds: request.ttlSeconds
      ) { [weak self] response in
        self?.activeReveal = nil
        result(response)
      }
      session = created
      self.activeReveal = created
      created.start()
    }
    if status != 0 || session == nil {
      activeReveal = nil
      result(actionResponse(status: "invalid", nativeCode: status))
    }
  }

  private func copyCredential(
    arguments: Any?,
    result: @escaping FlutterResult
  ) {
    guard activeSession == nil, activeReveal == nil else {
      result(actionResponse(status: "busy"))
      return
    }
    guard canStartSensitiveAction(), let request = decodeClipboard(arguments) else {
      result(actionResponse(status: "unavailable"))
      return
    }
    var written = false
    let status = IOSSecureSecretNativeCore.shared.consumeCredentialString(
      handle: request.handle
    ) { [weak self] secret in
      written = self?.writeClipboard(secret, ttlSeconds: request.ttlSeconds)
        ?? false
    }
    result(
      actionResponse(
        status: status == 0 && written ? "completed" : "invalid",
        nativeCode: status == 0 ? nil : status
      )
    )
  }

  private func pasteCredential(
    arguments: Any?,
    result: @escaping FlutterResult
  ) {
    guard activeSession == nil, activeReveal == nil else {
      result(pasteResponse(status: "busy"))
      return
    }
    guard
      canStartSensitiveAction(),
      let request = decodePaste(arguments),
      IOSSecureSecretNativeCore.shared.load()
    else {
      result(pasteResponse(status: "unavailable"))
      return
    }
    let pasteboard = UIPasteboard.general
    guard pasteboard.numberOfItems > 0 else {
      result(pasteResponse(status: "empty"))
      return
    }
    guard pasteboard.hasStrings else {
      result(pasteResponse(status: "nonText"))
      return
    }
    guard let text = pasteboard.string else {
      result(pasteResponse(status: "unavailable"))
      return
    }
    result(pasteResponse(outcome: applyPaste(request, text: text)))
  }

  private func decodeConfiguration(
    _ value: Any?,
    payload: Bool
  ) -> SecureSecretPromptConfiguration? {
    let keys = payload ? promptKeys.union(["pasteLabel"]) : promptKeys
    guard let map = value as? [String: Any], Set(map.keys) == keys else {
      return nil
    }
    let pasteLabel = boundedLabel(map["pasteLabel"])
    guard
      !payload || pasteLabel != nil,
      exactInt(map["protocolVersion"]) == Self.protocolVersion,
      let title = boundedLabel(map["title"]),
      let message = boundedLabel(map["message"]),
      let confirm = boundedLabel(map["confirmLabel"]),
      let cancel = boundedLabel(map["cancelLabel"]),
      boundedLabel(map["invalidLabel"]) != nil,
      let maximum = exactInt(map["maxUtf8Bytes"]),
      (1...Self.maximumUtf8Bytes).contains(maximum),
      let allowEmpty = map["allowEmpty"] as? Bool
    else {
      return nil
    }
    return SecureSecretPromptConfiguration(
      title: title,
      message: message,
      confirmLabel: confirm,
      cancelLabel: cancel,
      maximumUtf8Bytes: maximum,
      allowEmpty: allowEmpty,
      pasteLabel: pasteLabel
    )
  }

  private func decodeReveal(_ value: Any?) -> RevealRequest? {
    guard let map = value as? [String: Any], Set(map.keys) == revealKeys else {
      return nil
    }
    guard
      exactInt(map["protocolVersion"]) == Self.protocolVersion,
      let handle = exactUInt64(map["handle"]), handle != 0,
      let title = boundedLabel(map["title"]),
      let dismissLabel = boundedLabel(map["dismissLabel"]),
      let ttlSeconds = exactInt(map["ttlSeconds"]),
      (1...Self.maximumTtlSeconds).contains(ttlSeconds)
    else {
      return nil
    }
    return RevealRequest(
      handle: handle,
      title: title,
      dismissLabel: dismissLabel,
      ttlSeconds: ttlSeconds
    )
  }

  private func decodeClipboard(_ value: Any?) -> ClipboardRequest? {
    guard let map = value as? [String: Any], Set(map.keys) == clipboardKeys else {
      return nil
    }
    guard
      exactInt(map["protocolVersion"]) == Self.protocolVersion,
      let handle = exactUInt64(map["handle"]), handle != 0,
      let ttlSeconds = exactInt(map["ttlSeconds"]),
      (1...Self.maximumTtlSeconds).contains(ttlSeconds)
    else {
      return nil
    }
    return ClipboardRequest(handle: handle, ttlSeconds: ttlSeconds)
  }

  private func decodePaste(_ value: Any?) -> PasteRequest? {
    guard let map = value as? [String: Any], Set(map.keys) == pasteKeys else {
      return nil
    }
    guard
      exactInt(map["protocolVersion"]) == Self.protocolVersion,
      let handle = exactUInt64(map["handle"]), handle != 0,
      let start = exactInt(map["startScalarOffset"]), start >= 0,
      let end = exactInt(map["endScalarOffset"]), end >= start,
      let maximum = exactInt(map["maxUtf8Bytes"]),
      (1...Self.maximumUtf8Bytes).contains(maximum)
    else {
      return nil
    }
    return PasteRequest(
      handle: handle,
      startScalarOffset: start,
      endScalarOffset: end,
      maximumUtf8Bytes: maximum
    )
  }

  private func applyPaste(
    _ request: PasteRequest,
    text: String
  ) -> PasteOutcome {
    guard !text.isEmpty else { return PasteOutcome(status: "empty") }
    guard text.lengthOfBytes(using: .utf8) <= request.maximumUtf8Bytes else {
      return PasteOutcome(status: "tooLarge")
    }
    var units = Array(text.utf16)
    defer {
      units.withUnsafeMutableBytes { IOSSecureSecretNativeCore.shared.secureZero($0) }
    }
    var nextUtf16Length = 0
    var nextScalarLength = 0
    var nextCursor = 0
    let status = units.withUnsafeBufferPointer {
      IOSSecureSecretNativeCore.shared.editCredentialScalarRange(
        handle: request.handle,
        range: NSRange(
          location: request.startScalarOffset,
          length: request.endScalarOffset - request.startScalarOffset
        ),
        replacement: $0,
        outputUtf16Length: &nextUtf16Length,
        outputScalarLength: &nextScalarLength,
        outputCursorScalarOffset: &nextCursor
      )
    }
    guard status == 0 else {
      return PasteOutcome(
        status: status == 2 ? "tooLarge" : "invalid",
        nativeCode: status == 2 ? nil : status
      )
    }
    guard
      let metadata = IOSSecureSecretNativeCore.shared.credentialMetadata(
        handle: request.handle
      ),
      metadata.utf8Length <= request.maximumUtf8Bytes,
      metadata.utf16Length == nextUtf16Length,
      metadata.scalarLength == nextScalarLength,
      (0...metadata.scalarLength).contains(nextCursor)
    else {
      return PasteOutcome(status: "invalid")
    }
    return PasteOutcome(
      status: "completed",
      utf8Length: metadata.utf8Length,
      utf16Length: metadata.utf16Length,
      scalarLength: metadata.scalarLength,
      cursorScalarOffset: nextCursor
    )
  }

  private func isProtocolVersionOnlyRequest(_ value: Any?) -> Bool {
    guard
      let map = value as? [String: Any],
      Set(map.keys) == clearClipboardKeys
    else {
      return false
    }
    return exactInt(map["protocolVersion"]) == Self.protocolVersion
  }

  private func configureSecurityBoundary(arguments: Any?) -> [String: Any] {
    guard
      let arguments = arguments as? [String: Any],
      Set(arguments.keys) == boundaryConfigurationKeys,
      exactInt(arguments["protocolVersion"]) == Self.protocolVersion,
      let requestedHighRiskMode = arguments["highRiskMode"] as? Bool
    else {
      boundaryConfigurationValid = false
      return securityBoundaryResponse()
    }
    if let highRiskMode, highRiskMode != requestedHighRiskMode {
      boundaryConfigurationValid = false
    } else if self.highRiskMode == nil {
      self.highRiskMode = requestedHighRiskMode
    }
    return securityBoundaryResponse()
  }

  private func securityBoundaryBecameUnsafe(kind: SecurityBoundaryKind) {
    applicationIsActive = false
    invalidateSensitiveState(kind: kind, hostRemainsActive: false)
  }

  private func invalidateSensitiveState(
    kind: SecurityBoundaryKind,
    hostRemainsActive: Bool
  ) {
    if latestBoundaryKind == .none {
      boundaryGeneration += 1
    }
    if kind.rawValue > latestBoundaryKind.rawValue {
      latestBoundaryKind = kind
    }
    applicationIsActive = hostRemainsActive
    activeSession?.cancel()
    activeReveal?.cancel()
    clearOwnedClipboard()
    publishSecurityBoundary()
  }

  private func recoverSecurityBoundary() {
    applicationIsActive = UIApplication.shared.applicationState == .active
    if applicationIsActive && !UIScreen.main.isCaptured {
      latestBoundaryKind = .none
    }
    publishSecurityBoundary()
  }

  private func publishSecurityBoundary() {
    guard highRiskMode != nil || !boundaryConfigurationValid else { return }
    methodChannel?.invokeMethod(
      "securityBoundary",
      arguments: securityBoundaryResponse()
    )
  }

  private func securityBoundaryResponse() -> [String: Any] {
    let failure = currentSecurityBoundaryFailure()
    return [
      "protocolVersion": Self.protocolVersion,
      "generation": boundaryGeneration,
      "sensitiveSurfaceAllowed": failure == .none,
      "boundaryKind": latestBoundaryKind.wireValue,
      "failureReason": failure.rawValue,
      "nativeCode": NSNull(),
    ]
  }

  private func currentSecurityBoundaryFailure() -> SecurityBoundaryFailure {
    guard boundaryConfigurationValid, highRiskMode != nil else {
      return .configurationRejected
    }
    guard applicationIsActive else { return .hostInactive }
    if highRiskMode == true && UIScreen.main.isCaptured {
      return .screenCapture
    }
    return .none
  }

  private func canStartSensitiveAction() -> Bool {
    currentSecurityBoundaryFailure() == .none
  }

  private func writeClipboard(_ secret: String, ttlSeconds: Int) -> Bool {
    let pasteboard = UIPasteboard.general
    clipboardTimer?.invalidate()
    clipboardChangeCount = nil
    let before = pasteboard.changeCount
    pasteboard.setItems(
      [["public.utf8-plain-text": secret]],
      options: [
        .localOnly: true,
        .expirationDate: Date().addingTimeInterval(TimeInterval(ttlSeconds)),
      ]
    )
    guard before < Int.max, pasteboard.changeCount == before + 1 else {
      return false
    }
    clipboardChangeCount = pasteboard.changeCount
    clipboardTimer = Timer.scheduledTimer(
      withTimeInterval: TimeInterval(ttlSeconds),
      repeats: false
    ) { [weak self] _ in self?.clearOwnedClipboard() }
    return true
  }

  private func clearOwnedClipboard() {
    clipboardTimer?.invalidate()
    clipboardTimer = nil
    guard let expected = clipboardChangeCount else { return }
    clipboardChangeCount = nil
    let pasteboard = UIPasteboard.general
    if pasteboard.changeCount == expected {
      pasteboard.items = []
    }
  }

  private func activePresenter() -> UIViewController? {
    let scenes = UIApplication.shared.connectedScenes.compactMap {
      $0 as? UIWindowScene
    }
    let root = scenes
      .flatMap(\.windows)
      .first(where: \.isKeyWindow)?
      .rootViewController
    var presenter = root
    while let presented = presenter?.presentedViewController {
      presenter = presented
    }
    return presenter
  }

  private func boundedLabel(_ value: Any?) -> String? {
    guard let label = value as? String, label.utf16.count <= Self.maximumLabelUnits else {
      return nil
    }
    return label
  }

  private func exactInt(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber else { return nil }
    if CFGetTypeID(number) == CFBooleanGetTypeID() { return nil }
    let integer = number.int64Value
    guard NSNumber(value: integer) == number else { return nil }
    return Int(exactly: integer)
  }

  private func exactUInt64(_ value: Any?) -> UInt64? {
    guard let number = value as? NSNumber else { return nil }
    if CFGetTypeID(number) == CFBooleanGetTypeID() { return nil }
    let integer = number.int64Value
    guard integer > 0, NSNumber(value: integer) == number else { return nil }
    return UInt64(integer)
  }

  private func response(status: String) -> [String: Any] {
    [
      "protocolVersion": Self.protocolVersion,
      "status": status,
      "handle": NSNull(),
      "utf16Length": NSNull(),
      "protection": NSNull(),
      "nativeCode": NSNull(),
    ]
  }

  private func actionResponse(
    status: String,
    nativeCode: Int32? = nil
  ) -> [String: Any] {
    [
      "protocolVersion": Self.protocolVersion,
      "status": status,
      "nativeCode": nativeCode.map { Int($0) as Any } ?? NSNull(),
    ]
  }

  private func pasteResponse(
    status: String,
    nativeCode: Int32? = nil
  ) -> [String: Any] {
    pasteResponse(outcome: PasteOutcome(status: status, nativeCode: nativeCode))
  }

  private func pasteResponse(outcome: PasteOutcome) -> [String: Any] {
    [
      "protocolVersion": Self.protocolVersion,
      "status": outcome.status,
      "utf8Length": outcome.utf8Length.map { $0 as Any } ?? NSNull(),
      "utf16Length": outcome.utf16Length.map { $0 as Any } ?? NSNull(),
      "scalarLength": outcome.scalarLength.map { $0 as Any } ?? NSNull(),
      "cursorScalarOffset": outcome.cursorScalarOffset.map { $0 as Any } ?? NSNull(),
      "nativeCode": outcome.nativeCode.map { Int($0) as Any } ?? NSNull(),
    ]
  }

  private var promptKeys: Set<String> {
    [
      "protocolVersion",
      "title",
      "message",
      "confirmLabel",
      "cancelLabel",
      "invalidLabel",
      "maxUtf8Bytes",
      "allowEmpty",
    ]
  }

  private var revealKeys: Set<String> {
    ["protocolVersion", "handle", "title", "dismissLabel", "ttlSeconds"]
  }

  private var clipboardKeys: Set<String> {
    ["protocolVersion", "handle", "ttlSeconds"]
  }

  private var pasteKeys: Set<String> {
    [
      "protocolVersion",
      "handle",
      "startScalarOffset",
      "endScalarOffset",
      "maxUtf8Bytes",
    ]
  }

  private var clearClipboardKeys: Set<String> {
    ["protocolVersion"]
  }

  private var boundaryConfigurationKeys: Set<String> {
    ["protocolVersion", "highRiskMode"]
  }

  private struct RevealRequest {
    let handle: UInt64
    let title: String
    let dismissLabel: String
    let ttlSeconds: Int
  }

  private struct ClipboardRequest {
    let handle: UInt64
    let ttlSeconds: Int
  }

  private struct PasteRequest {
    let handle: UInt64
    let startScalarOffset: Int
    let endScalarOffset: Int
    let maximumUtf8Bytes: Int
  }

  private struct PasteOutcome {
    let status: String
    let utf8Length: Int?
    let utf16Length: Int?
    let scalarLength: Int?
    let cursorScalarOffset: Int?
    let nativeCode: Int32?

    init(
      status: String,
      utf8Length: Int? = nil,
      utf16Length: Int? = nil,
      scalarLength: Int? = nil,
      cursorScalarOffset: Int? = nil,
      nativeCode: Int32? = nil
    ) {
      self.status = status
      self.utf8Length = utf8Length
      self.utf16Length = utf16Length
      self.scalarLength = scalarLength
      self.cursorScalarOffset = cursorScalarOffset
      self.nativeCode = nativeCode
    }
  }
}

private final class IOSSecureSecretRevealSession {
  private let presenter: UIViewController
  private let title: String
  private let dismissLabel: String
  private var secret: String?
  private let ttlSeconds: Int
  private let completion: ([String: Any]) -> Void
  private weak var alert: UIAlertController?
  private var timer: Timer?
  private var observers: [NSObjectProtocol] = []
  private var completed = false

  init(
    presenter: UIViewController,
    title: String,
    dismissLabel: String,
    secret: String,
    ttlSeconds: Int,
    completion: @escaping ([String: Any]) -> Void
  ) {
    self.presenter = presenter
    self.title = title
    self.dismissLabel = dismissLabel
    self.secret = secret
    self.ttlSeconds = ttlSeconds
    self.completion = completion
  }

  func start() {
    guard !UIScreen.main.isCaptured, let secret else {
      finish(status: "unavailable")
      return
    }
    installObservers()
    let alert = UIAlertController(
      title: title,
      message: secret,
      preferredStyle: .alert
    )
    alert.addAction(
      UIAlertAction(title: dismissLabel, style: .cancel) { [weak self] _ in
        self?.finish(status: "completed")
      }
    )
    self.alert = alert
    presenter.present(alert, animated: true)
    timer = Timer.scheduledTimer(
      withTimeInterval: TimeInterval(ttlSeconds),
      repeats: false
    ) { [weak self] _ in self?.finish(status: "completed") }
  }

  func cancel() {
    finish(status: "cancelled")
  }

  private func installObservers() {
    let center = NotificationCenter.default
    observers.append(
      center.addObserver(
        forName: UIApplication.didEnterBackgroundNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.cancel() }
    )
    observers.append(
      center.addObserver(
        forName: UIScreen.capturedDidChangeNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        if UIScreen.main.isCaptured { self?.finish(status: "unavailable") }
      }
    )
  }

  private func finish(status: String) {
    guard !completed else { return }
    completed = true
    timer?.invalidate()
    timer = nil
    secret = nil
    alert?.message = nil
    alert?.dismiss(animated: false)
    for observer in observers {
      NotificationCenter.default.removeObserver(observer)
    }
    observers.removeAll()
    completion([
      "protocolVersion": 1,
      "status": status,
      "nativeCode": NSNull(),
    ])
  }
}
