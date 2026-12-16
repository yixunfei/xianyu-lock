import Cocoa
import FlutterMacOS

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
    case displayProtectionUnavailable
  }

  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/secure_secret"
  private static let protocolVersion = 1
  private static let maximumUtf8Bytes = 64 * 1024
  private static let maximumLabelUnits = 512
  private static let maximumTtlSeconds = 600

  private weak var owner: NSWindow?
  private var activeSession: SecureSecretPromptSession?
  private var activeReveal: MacSecureSecretRevealSession?
  private var clipboardTimer: Timer?
  private var clipboardChangeCount: Int?
  private var applicationObservers: [NSObjectProtocol] = []
  private var ownerWindowObservers: [NSObjectProtocol] = []
  private var workspaceObservers: [NSObjectProtocol] = []
  private var screenLockObserver: NSObjectProtocol?
  private var screenUnlockObserver: NSObjectProtocol?
  private var methodChannel: FlutterMethodChannel?
  private var highRiskMode: Bool?
  private var boundaryConfigurationValid = true
  private var hostActive = false
  private var boundaryGeneration = 0
  private var latestBoundaryKind = SecurityBoundaryKind.none

  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger
    )
    let instance = SecureSecretInputPlugin(owner: registrar.view?.window)
    instance.methodChannel = channel
    registrar.addMethodCallDelegate(instance, channel: channel)
  }

  private init(owner: NSWindow?) {
    self.owner = owner
    super.init()
    hostActive = NSApp.isActive && owner?.isKeyWindow == true
    installLifecycleObservers()
  }

  deinit {
    removeLifecycleObservers()
    clearOwnedClipboard()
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
        && SecureSecretNativeCore.shared.load(),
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
      let owner,
      (highRiskMode == false || allowSystemIme),
      canStartSensitiveAction(),
      let configuration = decodeConfiguration(arguments, payload: allowSystemIme),
      SecureSecretNativeCore.shared.load(),
      MacSecureDisplayGuard.protect(owner)
    else {
      result(response(status: "unavailable"))
      return
    }
    let session = SecureSecretPromptSession(
      configuration: configuration,
      owner: owner
    ) { [weak self] response in
      self?.clearOwnedClipboard()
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
      let owner,
      canStartSensitiveAction(),
      let request = decodeReveal(arguments),
      SecureSecretNativeCore.shared.load(),
      MacSecureDisplayGuard.protect(owner)
    else {
      result(actionResponse(status: "unavailable"))
      return
    }
    var session: MacSecureSecretRevealSession?
    let status = SecureSecretNativeCore.shared.consumeCredentialString(
      handle: request.handle
    ) { [weak self] secret in
      guard let self else { return }
      let created = MacSecureSecretRevealSession(
        owner: owner,
        title: request.title,
        dismissLabel: request.dismissLabel,
        secret: secret,
        ttlSeconds: request.ttlSeconds
      ) { [weak self] response in
        self?.clearOwnedClipboard()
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
    guard
      let owner,
      canStartSensitiveAction(),
      let request = decodeClipboard(arguments),
      SecureSecretNativeCore.shared.load(),
      MacSecureDisplayGuard.protect(owner)
    else {
      result(actionResponse(status: "unavailable"))
      return
    }
    var written = false
    let status = SecureSecretNativeCore.shared.consumeCredentialString(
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
      let owner,
      canStartSensitiveAction(),
      let request = decodePaste(arguments),
      SecureSecretNativeCore.shared.load(),
      MacSecureDisplayGuard.protect(owner)
    else {
      result(pasteResponse(status: "unavailable"))
      return
    }
    let pasteboard = NSPasteboard.general
    guard pasteboard.pasteboardItems?.isEmpty == false else {
      result(pasteResponse(status: "empty"))
      return
    }
    guard pasteboard.availableType(from: [.string]) != nil else {
      result(pasteResponse(status: "nonText"))
      return
    }
    guard let text = pasteboard.string(forType: .string) else {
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
      let invalid = boundedLabel(map["invalidLabel"]),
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
      invalidLabel: invalid,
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
      units.withUnsafeMutableBytes { SecureSecretNativeCore.shared.secureZero($0) }
    }
    var nextUtf16Length = 0
    var nextScalarLength = 0
    var nextCursor = 0
    let status = units.withUnsafeBufferPointer {
      SecureSecretNativeCore.shared.editCredentialScalarRange(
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
      let metadata = SecureSecretNativeCore.shared.credentialMetadata(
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
    recoverSecurityBoundary(publish: false)
    return securityBoundaryResponse()
  }

  private func securityBoundaryBecameUnsafe(
    kind: SecurityBoundaryKind = .hard
  ) {
    if latestBoundaryKind == .none {
      boundaryGeneration += 1
    }
    if kind.rawValue > latestBoundaryKind.rawValue {
      latestBoundaryKind = kind
    }
    hostActive = false
    activeSession?.cancel()
    activeReveal?.cancel()
    clearOwnedClipboard()
    publishSecurityBoundary()
  }

  private func recoverSecurityBoundary(publish: Bool = true) {
    guard
      let owner,
      NSApp.isActive,
      owner.isVisible,
      !owner.isMiniaturized,
      owner.isKeyWindow,
      MacSecureDisplayGuard.protect(owner)
    else {
      return
    }
    hostActive = true
    latestBoundaryKind = .none
    if publish {
      publishSecurityBoundary()
    }
  }

  private func publishSecurityBoundary() {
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
    guard hostActive else { return .hostInactive }
    guard let owner, MacSecureDisplayGuard.protect(owner) else {
      return .displayProtectionUnavailable
    }
    return .none
  }

  private func canStartSensitiveAction() -> Bool {
    currentSecurityBoundaryFailure() == .none
  }

  private func writeClipboard(_ secret: String, ttlSeconds: Int) -> Bool {
    let pasteboard = NSPasteboard.general
    clipboardTimer?.invalidate()
    clipboardChangeCount = nil
    pasteboard.clearContents()
    guard pasteboard.setString(secret, forType: .string) else { return false }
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
    let pasteboard = NSPasteboard.general
    if pasteboard.changeCount == expected {
      pasteboard.clearContents()
    }
  }

  private func installLifecycleObservers() {
    let notificationCenter = NotificationCenter.default
    installApplicationObservers(notificationCenter)
    installOwnerWindowObservers(notificationCenter)
    installWorkspaceObservers()
    installScreenLockObservers()
  }

  private func installApplicationObservers(
    _ notificationCenter: NotificationCenter
  ) {
    applicationObservers.append(
      notificationCenter.addObserver(
        forName: NSApplication.didResignActiveNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        self?.securityBoundaryBecameUnsafe(kind: .soft)
      }
    )
    let applicationInvalidationNotifications = [
      NSApplication.didHideNotification,
      NSApplication.willTerminateNotification,
    ]
    for name in applicationInvalidationNotifications {
      applicationObservers.append(
        notificationCenter.addObserver(
          forName: name,
          object: nil,
          queue: .main
        ) { [weak self] _ in self?.securityBoundaryBecameUnsafe() }
      )
    }
    applicationObservers.append(
      notificationCenter.addObserver(
        forName: NSApplication.didBecomeActiveNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.recoverSecurityBoundary() }
    )
    applicationObservers.append(
      notificationCenter.addObserver(
        forName: NSApplication.didChangeScreenParametersNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.revalidateDisplayProtection() }
    )
  }

  private func installOwnerWindowObservers(
    _ notificationCenter: NotificationCenter
  ) {
    guard let owner else { return }
    ownerWindowObservers.append(
      notificationCenter.addObserver(
        forName: NSWindow.didResignKeyNotification,
        object: owner,
        queue: .main
      ) { [weak self] _ in self?.ownerWindowDidResignKey() }
    )
    for name in [
      NSWindow.didBecomeKeyNotification,
      NSWindow.didDeminiaturizeNotification,
    ] {
      ownerWindowObservers.append(
        notificationCenter.addObserver(
          forName: name,
          object: owner,
          queue: .main
        ) { [weak self] _ in self?.recoverSecurityBoundary() }
      )
    }
    ownerWindowObservers.append(
      notificationCenter.addObserver(
        forName: NSWindow.didChangeScreenNotification,
        object: owner,
        queue: .main
      ) { [weak self] _ in self?.revalidateDisplayProtection() }
    )
    for name in [
      NSWindow.didMiniaturizeNotification,
      NSWindow.willCloseNotification,
    ] {
      ownerWindowObservers.append(
        notificationCenter.addObserver(
          forName: name,
          object: owner,
          queue: .main
        ) { [weak self] _ in self?.securityBoundaryBecameUnsafe() }
      )
    }
  }

  private func installWorkspaceObservers() {
    let workspaceCenter = NSWorkspace.shared.notificationCenter
    for name in [
      NSWorkspace.sessionDidResignActiveNotification,
      NSWorkspace.screensDidSleepNotification,
      NSWorkspace.willSleepNotification,
      NSWorkspace.willPowerOffNotification,
    ] {
      workspaceObservers.append(
        workspaceCenter.addObserver(
          forName: name,
          object: nil,
          queue: .main
        ) { [weak self] _ in self?.securityBoundaryBecameUnsafe() }
      )
    }
    for name in [
      NSWorkspace.sessionDidBecomeActiveNotification,
      NSWorkspace.screensDidWakeNotification,
      NSWorkspace.didWakeNotification,
    ] {
      workspaceObservers.append(
        workspaceCenter.addObserver(
          forName: name,
          object: nil,
          queue: .main
        ) { [weak self] _ in self?.recoverSecurityBoundary() }
      )
    }
  }

  private func installScreenLockObservers() {
    screenLockObserver = DistributedNotificationCenter.default().addObserver(
      forName: Notification.Name("com.apple.screenIsLocked"),
      object: nil,
      queue: .main
    ) { [weak self] _ in self?.securityBoundaryBecameUnsafe() }
    screenUnlockObserver = DistributedNotificationCenter.default().addObserver(
      forName: Notification.Name("com.apple.screenIsUnlocked"),
      object: nil,
      queue: .main
    ) { [weak self] _ in self?.recoverSecurityBoundary() }
  }

  private func invalidateSensitiveState(
    kind: SecurityBoundaryKind = .hard
  ) {
    securityBoundaryBecameUnsafe(kind: kind)
  }

  private func ownerWindowDidResignKey() {
    DispatchQueue.main.async { [weak self] in
      guard let self, let owner = self.owner else { return }
      let sensitiveWindow = self.activeSession?.sensitiveWindow
        ?? self.activeReveal?.sensitiveWindow
      // Opening our own sheet transfers key-window status from its owner.
      if owner.isKeyWindow || owner.attachedSheet === sensitiveWindow {
        return
      }
      self.invalidateSensitiveState(kind: .soft)
    }
  }

  private func revalidateDisplayProtection() {
    guard let owner else {
      securityBoundaryBecameUnsafe()
      return
    }
    guard MacSecureDisplayGuard.protect(owner) else {
      owner.orderOut(nil)
      securityBoundaryBecameUnsafe()
      return
    }
    if let window = activeSession?.sensitiveWindow,
       !MacSecureDisplayGuard.protect(window)
    {
      securityBoundaryBecameUnsafe()
      return
    }
    if let window = activeReveal?.sensitiveWindow,
       !MacSecureDisplayGuard.protect(window)
    {
      securityBoundaryBecameUnsafe()
      return
    }
    recoverSecurityBoundary()
  }

  private func removeLifecycleObservers() {
    let notificationCenter = NotificationCenter.default
    for observer in applicationObservers + ownerWindowObservers {
      notificationCenter.removeObserver(observer)
    }
    let workspaceCenter = NSWorkspace.shared.notificationCenter
    for observer in workspaceObservers {
      workspaceCenter.removeObserver(observer)
    }
    if let screenLockObserver {
      DistributedNotificationCenter.default().removeObserver(screenLockObserver)
    }
    if let screenUnlockObserver {
      DistributedNotificationCenter.default().removeObserver(screenUnlockObserver)
    }
  }

  private func boundedLabel(_ value: Any?) -> String? {
    guard let label = value as? String,
          label.utf16.count <= Self.maximumLabelUnits
    else {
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

private final class MacSecureSecretRevealSession {
  private let owner: NSWindow
  private let title: String
  private let dismissLabel: String
  private var secret: String?
  private let ttlSeconds: Int
  private let completion: ([String: Any]) -> Void
  private var alert: NSAlert?
  private var timer: Timer?
  private var observers: [NSObjectProtocol] = []
  private var completed = false

  init(
    owner: NSWindow,
    title: String,
    dismissLabel: String,
    secret: String,
    ttlSeconds: Int,
    completion: @escaping ([String: Any]) -> Void
  ) {
    self.owner = owner
    self.title = title
    self.dismissLabel = dismissLabel
    self.secret = secret
    self.ttlSeconds = ttlSeconds
    self.completion = completion
  }

  func start() {
    guard let secret else {
      finish(status: "unavailable")
      return
    }
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = secret
    alert.addButton(withTitle: dismissLabel)
    self.alert = alert
    guard
      MacSecureDisplayGuard.protect(owner),
      MacSecureDisplayGuard.protect(alert.window)
    else {
      alert.informativeText = ""
      finish(status: "unavailable")
      return
    }
    installObservers(for: alert.window)
    alert.beginSheetModal(for: owner) { [weak self] _ in
      self?.finish(status: "completed")
    }
    timer = Timer.scheduledTimer(
      withTimeInterval: TimeInterval(ttlSeconds),
      repeats: false
    ) { [weak self] _ in self?.finish(status: "completed") }
  }

  func cancel() {
    finish(status: "cancelled")
  }

  var sensitiveWindow: NSWindow? { alert?.window }

  private func installObservers(for window: NSWindow) {
    let center = NotificationCenter.default
    let notifications: [(Notification.Name, AnyObject?)] = [
      (NSApplication.didResignActiveNotification, nil),
      (NSApplication.didHideNotification, nil),
      (NSWindow.didResignKeyNotification, window),
    ]
    for (name, object) in notifications {
      observers.append(
        center.addObserver(forName: name, object: object, queue: .main) {
          [weak self] _ in self?.cancel()
        }
      )
    }
  }

  private func finish(status: String) {
    guard !completed else { return }
    completed = true
    timer?.invalidate()
    timer = nil
    secret = nil
    alert?.informativeText = ""
    if let window = alert?.window, owner.attachedSheet == window {
      owner.endSheet(window)
    }
    for observer in observers {
      NotificationCenter.default.removeObserver(observer)
    }
    observers.removeAll()
    alert = nil
    completion([
      "protocolVersion": 1,
      "status": status,
      "nativeCode": NSNull(),
    ])
  }
}
