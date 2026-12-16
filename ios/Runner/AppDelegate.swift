import Dispatch
import Darwin
import CryptoKit
import Flutter
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private static let secureClipboardChannelName =
    "app.vocabulary.cipher_vault_toolbox/secure_clipboard"
  private static let secureClipboardProtocolVersion = 1
  private static let maximumClipboardTtlSeconds = 600
  private static let maximumClipboardUtf8Bytes = 10_485_760
  private static let minimumClipboardRequestIdLength = 16
  private static let maximumClipboardRequestIdLength = 128
  private static let clipboardOwnershipByteCount = 32
  private static let clipboardOwnershipBase64UrlLength = 43
  private static let plainTextPasteboardType = "public.utf8-plain-text"
  private static let protectedStorageMigrator = ProtectedStorageMigrator()
  private let rollbackAnchorStore = PasswordVaultRollbackAnchorStore()
  private let secureFileHandleStore = PasswordVaultSecureFileHandleStore()
  private let authenticatorQrScannerPlugin = AuthenticatorQrScannerPlugin()
  private var clipboardOwnership: ClipboardOwnershipRecord?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    guard let protectedDirectories = Self.prepareProtectedStorage() else {
      return false
    }
    let launched = super.application(
      application,
      didFinishLaunchingWithOptions: launchOptions
    )
    if launched {
      Self.protectedStorageMigrator.start(directories: protectedDirectories)
    }
    return launched
  }

  /// Synchronously prepares only the five security roots. Launch remains
  /// fail-closed if any root is redirected, is not a directory, cannot use
  /// complete data protection, or cannot be excluded from backup.
  ///
  /// Existing descendants are migrated by `ProtectedStorageMigrator` after a
  /// successful launch so an attacker-controlled entry count cannot become a
  /// permanent launch denial of service.
  private static func prepareProtectedStorage() -> [URL]? {
    let fileManager = FileManager.default
    guard
      let applicationSupport = fileManager.urls(
        for: .applicationSupportDirectory,
        in: .userDomainMask
      ).first,
      let documents = fileManager.urls(
        for: .documentDirectory,
        in: .userDomainMask
      ).first
    else {
      return nil
    }

    let protectedDirectories = [
      applicationSupport.appendingPathComponent("cipher_vault", isDirectory: true),
      documents.appendingPathComponent("cipher_vault", isDirectory: true),
      documents.appendingPathComponent(
        "cipher_vault_toolbox_exports",
        isDirectory: true
      ),
      documents.appendingPathComponent(
        "cipher_vault_toolbox_stego_exports",
        isDirectory: true
      ),
      documents.appendingPathComponent(
        "cipher_vault_toolbox_veracrypt_exports",
        isDirectory: true
      ),
    ]
    for directory in protectedDirectories {
      guard
        ProtectedStoragePolicy.prepareRoot(
          directory,
          fileManager: fileManager
        )
      else {
        return nil
      }
    }
    return protectedDirectories.map(\.standardizedFileURL)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    RunnerSecurityPluginRegistry.register(
      with: engineBridge.pluginRegistry,
      checkpointStore: rollbackAnchorStore
    )
    let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "SecureClipboardPlugin")
    registerSecureClipboardChannel(
      binaryMessenger: registrar.messenger()
    )
    let rollbackAnchorRegistrar = engineBridge.pluginRegistry.registrar(
      forPlugin: "PasswordVaultRollbackAnchorPlugin"
    )
    registerPasswordVaultRollbackAnchorChannel(
      binaryMessenger: rollbackAnchorRegistrar.messenger()
    )
    let secureFileRegistrar = engineBridge.pluginRegistry.registrar(
      forPlugin: "PasswordVaultSecureFileHandlePlugin"
    )
    registerPasswordVaultSecureFileHandleChannel(
      binaryMessenger: secureFileRegistrar.messenger()
    )
    registerDeviceMemoryChannel(binaryMessenger: engineBridge.pluginRegistry.registrar(
      forPlugin: "ToolboxDeviceMemory"
    ).messenger())
    VeraCryptWorkspacePlugin.register(with: engineBridge.pluginRegistry.registrar(forPlugin: "VeraCryptWorkspacePlugin"))
    let authenticatorScannerRegistrar = engineBridge.pluginRegistry.registrar(
      forPlugin: "AuthenticatorQrScannerPlugin"
    )
    authenticatorQrScannerPlugin.register(
      binaryMessenger: authenticatorScannerRegistrar.messenger()
    )
    SecureCommunicationAttachmentSourcePlugin.register(
      with: engineBridge.pluginRegistry.registrar(
        forPlugin: "SecureCommunicationAttachmentSourcePlugin"
      )
    )
  }

  private func registerDeviceMemoryChannel(binaryMessenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: "app.vocabulary.cipher_vault_toolbox/device_memory",
      binaryMessenger: binaryMessenger
    )
    channel.setMethodCallHandler { call, result in
      guard call.method == "getAvailableMemory" else {
        result(FlutterMethodNotImplemented)
        return
      }
      let total = ProcessInfo.processInfo.physicalMemory
      let available = os_proc_available_memory()
      result(["availableBytes": available, "totalBytes": total])
    }
  }
  private func registerPasswordVaultSecureFileHandleChannel(
    binaryMessenger: FlutterBinaryMessenger
  ) {
    let channel = FlutterMethodChannel(
      name: PasswordVaultSecureFileHandleStore.channelName,
      binaryMessenger: binaryMessenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(PasswordVaultSecureFileHandleStore.unavailableResponse(for: call.method))
        return
      }
      self.secureFileHandleStore.handle(call: call) { response in
        DispatchQueue.main.async {
          if let response {
            result(response)
          } else {
            result(FlutterMethodNotImplemented)
          }
        }
      }
    }
  }

  private func registerPasswordVaultRollbackAnchorChannel(
    binaryMessenger: FlutterBinaryMessenger
  ) {
    let channel = FlutterMethodChannel(
      name: PasswordVaultRollbackAnchorStore.channelName,
      binaryMessenger: binaryMessenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(
          FlutterError(
            code: "secure_storage_unavailable",
            message: nil,
            details: nil
          )
        )
        return
      }
      do {
        switch call.method {
        case "read":
          result(try self.rollbackAnchorStore.read(arguments: call.arguments))
        case "compareAndWrite":
          result(
            try self.rollbackAnchorStore.compareAndWrite(
              arguments: call.arguments
            )
          )
        default:
          result(FlutterMethodNotImplemented)
        }
      } catch {
        result(
          FlutterError(
            code: "secure_storage_unavailable",
            message: nil,
            details: nil
          )
        )
      }
    }
  }

  private func registerSecureClipboardChannel(binaryMessenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: Self.secureClipboardChannelName,
      binaryMessenger: binaryMessenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(Self.unavailableClipboardResult(for: call.method))
        return
      }
      self.handleSecureClipboardCall(call, result: result)
    }
  }

  private func handleSecureClipboardCall(
    _ call: FlutterMethodCall,
    result: FlutterResult
  ) {
    switch call.method {
    case "getCapabilities":
      result(
        Self.clipboardCapabilities(
          requestIsValid: Self.validateCapabilitiesRequest(call.arguments)
        )
      )
    case "copySensitive":
      result(handleClipboardCopy(call.arguments, sensitive: true))
    case "copyOrdinaryOwned":
      result(handleClipboardCopy(call.arguments, sensitive: false))
    case "clearOwned":
      result(handleClearOwnedClipboard(call.arguments))
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private static func validateCapabilitiesRequest(_ arguments: Any?) -> Bool {
    guard
      let arguments = arguments as? [String: Any],
      Set(arguments.keys) == capabilitiesArgumentKeys,
      exactInt(arguments["protocolVersion"]) == secureClipboardProtocolVersion
    else {
      return false
    }
    return true
  }

  private static func clipboardCapabilities(
    requestIsValid: Bool
  ) -> [String: Any] {
    return [
      "protocolVersion": secureClipboardProtocolVersion,
      "sensitiveWriteAvailable": requestIsValid,
      "ordinaryOwnedWriteAvailable": requestIsValid,
      "maximumTtlSeconds": maximumClipboardTtlSeconds,
      "maximumUtf8Bytes": maximumClipboardUtf8Bytes,
    ]
  }

  private func handleClipboardCopy(
    _ arguments: Any?,
    sensitive: Bool
  ) -> [String: Any] {
    guard let request = Self.parseClipboardCopyRequest(arguments) else {
      return Self.clipboardWriteResult(
        status: "knownNotWritten",
        ownershipId: nil,
        cleanupScheduled: false
      )
    }
    guard let ownershipId = Self.generateClipboardOwnershipId() else {
      return Self.clipboardWriteResult(
        status: "knownNotWritten",
        ownershipId: nil,
        cleanupScheduled: false
      )
    }
    if sensitive {
      return copySensitiveToPasteboard(
        request,
        ownershipId: ownershipId
      )
    }
    return copyOrdinaryOwnedToPasteboard(
      request,
      ownershipId: ownershipId
    )
  }

  private func copySensitiveToPasteboard(
    _ request: ClipboardCopyRequest,
    ownershipId: String
  ) -> [String: Any] {
    let pasteboard = UIPasteboard.general
    clipboardOwnership = nil
    let changeCountBeforeWrite = pasteboard.changeCount
    let expirationDate = Date().addingTimeInterval(
      TimeInterval(request.ttlSeconds)
    )
    pasteboard.setItems(
      [[Self.plainTextPasteboardType: request.text]],
      options: [
        .localOnly: true,
        .expirationDate: expirationDate,
      ]
    )
    return finishClipboardWrite(
      pasteboard: pasteboard,
      ownershipId: ownershipId,
      changeCountBeforeWrite: changeCountBeforeWrite,
      writtenStatus: "writtenWithPlatformHints"
    )
  }

  private func copyOrdinaryOwnedToPasteboard(
    _ request: ClipboardCopyRequest,
    ownershipId: String
  ) -> [String: Any] {
    let pasteboard = UIPasteboard.general
    clipboardOwnership = nil
    let changeCountBeforeWrite = pasteboard.changeCount
    let expirationDate = Date().addingTimeInterval(
      TimeInterval(request.ttlSeconds)
    )
    pasteboard.setItems(
      [[Self.plainTextPasteboardType: request.text]],
      options: [
        .expirationDate: expirationDate,
      ]
    )
    return finishClipboardWrite(
      pasteboard: pasteboard,
      ownershipId: ownershipId,
      changeCountBeforeWrite: changeCountBeforeWrite,
      writtenStatus: "writtenOrdinary"
    )
  }

  private func finishClipboardWrite(
    pasteboard: UIPasteboard,
    ownershipId: String,
    changeCountBeforeWrite: Int,
    writtenStatus: String
  ) -> [String: Any] {
    guard changeCountBeforeWrite < Int.max else {
      return Self.clipboardWriteResult(
        status: "indeterminate",
        ownershipId: ownershipId,
        cleanupScheduled: true
      )
    }
    let changeCountAfterWrite = pasteboard.changeCount
    guard changeCountAfterWrite == changeCountBeforeWrite + 1 else {
      // A concurrent pasteboard mutation makes ownership ambiguous. The caller
      // must not perform an ordinary fallback, and this process must not later
      // clear content that may belong to another app.
      return Self.clipboardWriteResult(
        status: "indeterminate",
        ownershipId: ownershipId,
        cleanupScheduled: true
      )
    }
    clipboardOwnership = ClipboardOwnershipRecord(
      ownershipId: ownershipId,
      changeCount: changeCountAfterWrite
    )
    return Self.clipboardWriteResult(
      status: writtenStatus,
      ownershipId: ownershipId,
      cleanupScheduled: true
    )
  }

  private func handleClearOwnedClipboard(_ arguments: Any?) -> [String: Any] {
    guard let ownershipId = Self.parseClearOwnedRequest(arguments) else {
      return Self.clipboardClearResult(
        status: "ownershipMismatch",
        ownershipId: nil
      )
    }
    let pasteboard = UIPasteboard.general
    guard
      let recordedOwnership = clipboardOwnership,
      recordedOwnership.ownershipId == ownershipId,
      pasteboard.changeCount == recordedOwnership.changeCount
    else {
      return Self.clipboardClearResult(
        status: "ownershipMismatch",
        ownershipId: ownershipId
      )
    }

    clipboardOwnership = nil
    let changeCountBeforeClear = recordedOwnership.changeCount
    pasteboard.items = []
    guard
      changeCountBeforeClear < Int.max,
      pasteboard.changeCount == changeCountBeforeClear + 1
    else {
      return Self.clipboardClearResult(
        status: "indeterminate",
        ownershipId: ownershipId
      )
    }
    return Self.clipboardClearResult(
      status: "cleared",
      ownershipId: ownershipId
    )
  }

  private static func parseClipboardCopyRequest(
    _ arguments: Any?
  ) -> ClipboardCopyRequest? {
    guard
      let arguments = arguments as? [String: Any],
      Set(arguments.keys) == copyArgumentKeys,
      exactInt(arguments["protocolVersion"]) == secureClipboardProtocolVersion,
      let requestId = arguments["requestId"] as? String,
      isValidRequestId(requestId),
      let text = arguments["text"] as? String,
      text.utf16.count <= maximumClipboardUtf8Bytes,
      text.lengthOfBytes(using: .utf8) <= maximumClipboardUtf8Bytes,
      let ttlSeconds = exactInt(arguments["ttlSeconds"]),
      (1...maximumClipboardTtlSeconds).contains(ttlSeconds)
    else {
      return nil
    }
    return ClipboardCopyRequest(
      requestId: requestId,
      text: text,
      ttlSeconds: ttlSeconds
    )
  }

  private static func parseClearOwnedRequest(_ arguments: Any?) -> String? {
    guard
      let arguments = arguments as? [String: Any],
      Set(arguments.keys) == clearArgumentKeys,
      exactInt(arguments["protocolVersion"]) == secureClipboardProtocolVersion,
      let requestId = arguments["requestId"] as? String,
      isValidRequestId(requestId),
      let ownershipId = arguments["ownershipId"] as? String,
      isValidClipboardOwnershipId(ownershipId)
    else {
      return nil
    }
    return ownershipId
  }

  private static func exactInt(_ value: Any?) -> Int? {
    guard
      let number = value as? NSNumber,
      CFGetTypeID(number) != CFBooleanGetTypeID(),
      number.doubleValue.isFinite,
      number.doubleValue.rounded(.towardZero) == number.doubleValue,
      number.doubleValue >= Double(Int.min),
      number.doubleValue <= Double(Int.max)
    else {
      return nil
    }
    return number.intValue
  }

  private static func isValidRequestId(_ requestId: String) -> Bool {
    let bytes = requestId.utf8
    guard
      bytes.count >= minimumClipboardRequestIdLength,
      bytes.count <= maximumClipboardRequestIdLength
    else {
      return false
    }
    return bytes.allSatisfy { byte in
      (byte >= 0x30 && byte <= 0x39) ||
        (byte >= 0x41 && byte <= 0x5A) ||
        (byte >= 0x61 && byte <= 0x7A) ||
        byte == 0x2D ||
        byte == 0x5F
    }
  }

  private static func generateClipboardOwnershipId() -> String? {
    var randomBytes = [UInt8](
      repeating: 0,
      count: clipboardOwnershipByteCount
    )
    defer {
      randomBytes.withUnsafeMutableBytes { bytes in
        bytes.initializeMemory(as: UInt8.self, repeating: 0)
      }
    }
    guard
      SecRandomCopyBytes(
        kSecRandomDefault,
        randomBytes.count,
        &randomBytes
      ) == errSecSuccess
    else {
      return nil
    }
    return Data(randomBytes)
      .base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private static func isValidClipboardOwnershipId(
    _ ownershipId: String
  ) -> Bool {
    guard ownershipId.utf8.count == clipboardOwnershipBase64UrlLength else {
      return false
    }
    return ownershipId.utf8.allSatisfy { byte in
      (byte >= 48 && byte <= 57) ||
        (byte >= 65 && byte <= 90) ||
        (byte >= 97 && byte <= 122) ||
        byte == 45 ||
        byte == 95
    }
  }

  private static func clipboardWriteResult(
    status: String,
    ownershipId: String?,
    cleanupScheduled: Bool
  ) -> [String: Any] {
    return [
      "protocolVersion": secureClipboardProtocolVersion,
      "status": status,
      "ownershipId": ownershipId ?? NSNull(),
      "cleanupScheduled": cleanupScheduled,
    ]
  }

  private static func clipboardClearResult(
    status: String,
    ownershipId: String?
  ) -> [String: Any] {
    return [
      "protocolVersion": secureClipboardProtocolVersion,
      "status": status,
      "ownershipId": ownershipId ?? NSNull(),
    ]
  }

  private static func unavailableClipboardResult(for method: String) -> Any {
    switch method {
    case "getCapabilities":
      return clipboardCapabilities(requestIsValid: false)
    case "copySensitive", "copyOrdinaryOwned":
      return clipboardWriteResult(
        status: "knownNotWritten",
        ownershipId: nil,
        cleanupScheduled: false
      )
    case "clearOwned":
      return clipboardClearResult(
        status: "indeterminate",
        ownershipId: nil
      )
    default:
      return FlutterMethodNotImplemented
    }
  }

  private struct ClipboardCopyRequest {
    let requestId: String
    let text: String
    let ttlSeconds: Int
  }

  private struct ClipboardOwnershipRecord {
    let ownershipId: String
    let changeCount: Int
  }

  private static let capabilitiesArgumentKeys: Set<String> = [
    "protocolVersion"
  ]
  private static let copyArgumentKeys: Set<String> = [
    "protocolVersion",
    "requestId",
    "text",
    "ttlSeconds",
  ]
  private static let clearArgumentKeys: Set<String> = [
    "protocolVersion",
    "requestId",
    "ownershipId",
  ]
}

/// Shared fail-closed policy for protected storage roots and descendants.
private enum ProtectedStoragePolicy {
  enum ChildMigrationOutcome {
    case alreadyProtected
    case migrated
    case safelySkipped
    case failed
  }

  private static let rootResourceKeys: Set<URLResourceKey> = [
    .isDirectoryKey,
    .isSymbolicLinkKey,
    .isExcludedFromBackupKey,
  ]
  static let childResourceKeys: Set<URLResourceKey> = [
    .isDirectoryKey,
    .isRegularFileKey,
    .isSymbolicLinkKey,
    .fileResourceIdentifierKey,
  ]

  static func prepareRoot(
    _ requestedURL: URL,
    fileManager: FileManager
  ) -> Bool {
    let requested = requestedURL.standardizedFileURL
    do {
      try fileManager.createDirectory(
        at: requested,
        withIntermediateDirectories: true,
        attributes: [.protectionKey: FileProtectionType.complete]
      )

      guard try isUnredirectedDirectory(requested) else {
        return false
      }
      try fileManager.setAttributes(
        [.protectionKey: FileProtectionType.complete],
        ofItemAtPath: requested.path
      )
      var excludedRoot = requested
      var backupValues = URLResourceValues()
      backupValues.isExcludedFromBackup = true
      try excludedRoot.setResourceValues(backupValues)

      // Complete protection on every directory is also the default inherited
      // by files created beneath it. Existing descendants are migrated later.
      return try isPreparedRoot(requested, fileManager: fileManager)
    } catch {
      return false
    }
  }

  static func isPreparedRoot(
    _ rootURL: URL,
    fileManager: FileManager
  ) throws -> Bool {
    let root = rootURL.standardizedFileURL
    guard try isUnredirectedDirectory(root) else {
      return false
    }
    let values = try root.resourceValues(forKeys: rootResourceKeys)
    guard values.isExcludedFromBackup == true else {
      return false
    }
    guard
      try hasCompleteProtection(root, fileManager: fileManager),
      try isUnredirectedDirectory(root)
    else {
      return false
    }
    let verifiedValues = try root.resourceValues(forKeys: rootResourceKeys)
    guard verifiedValues.isExcludedFromBackup == true else {
      return false
    }
    return try hasCompleteProtection(root, fileManager: fileManager)
  }

  static func migrateChild(
    _ childURL: URL,
    beneath rootURL: URL,
    enumerator: FileManager.DirectoryEnumerator,
    fileManager: FileManager
  ) -> ChildMigrationOutcome {
    let root = rootURL.standardizedFileURL
    let child = childURL.standardizedFileURL
    guard isStrictDescendant(child, of: root) else {
      enumerator.skipDescendants()
      return .failed
    }

    do {
      let initialValues = try child.resourceValues(forKeys: childResourceKeys)
      if initialValues.isSymbolicLink == true {
        enumerator.skipDescendants()
        return .safelySkipped
      }
      let wasDirectory = initialValues.isDirectory == true
      let wasRegularFile = initialValues.isRegularFile == true
      guard wasDirectory || wasRegularFile else {
        enumerator.skipDescendants()
        return .safelySkipped
      }

      let resolved = child.resolvingSymlinksInPath().standardizedFileURL
      guard
        resolved.path == child.path,
        isStrictDescendant(resolved, of: root)
      else {
        enumerator.skipDescendants()
        return .failed
      }
      if try hasCompleteProtection(child, fileManager: fileManager) {
        return .alreadyProtected
      }

      let initialIdentifier = initialValues.fileResourceIdentifier as? AnyHashable
      try fileManager.setAttributes(
        [.protectionKey: FileProtectionType.complete],
        ofItemAtPath: child.path
      )

      let finalValues = try child.resourceValues(forKeys: childResourceKeys)
      let finalResolved = child.resolvingSymlinksInPath().standardizedFileURL
      guard
        finalValues.isSymbolicLink != true,
        finalValues.isDirectory == wasDirectory,
        finalValues.isRegularFile == wasRegularFile,
        finalResolved.path == child.path,
        isStrictDescendant(finalResolved, of: root),
        try hasCompleteProtection(child, fileManager: fileManager)
      else {
        enumerator.skipDescendants()
        return .failed
      }
      if let initialIdentifier {
        guard
          let finalIdentifier = finalValues.fileResourceIdentifier as? AnyHashable,
          finalIdentifier == initialIdentifier
        else {
          enumerator.skipDescendants()
          return .failed
        }
      }
      return .migrated
    } catch {
      enumerator.skipDescendants()
      return .failed
    }
  }

  private static func isUnredirectedDirectory(_ url: URL) throws -> Bool {
    let standardized = url.standardizedFileURL
    let resolved = standardized.resolvingSymlinksInPath().standardizedFileURL
    guard resolved.path == standardized.path else {
      return false
    }
    let values = try standardized.resourceValues(
      forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
    )
    return values.isDirectory == true && values.isSymbolicLink != true
  }

  private static func hasCompleteProtection(
    _ url: URL,
    fileManager: FileManager
  ) throws -> Bool {
    let attributes = try fileManager.attributesOfItem(atPath: url.path)
    let expected = FileProtectionType.complete.rawValue
    if let protection = attributes[.protectionKey] as? FileProtectionType {
      return protection.rawValue == expected
    }
    if let protection = attributes[.protectionKey] as? String {
      return protection == expected
    }
    return false
  }

  private static func isStrictDescendant(_ child: URL, of root: URL) -> Bool {
    let rootComponents = root.standardizedFileURL.pathComponents
    let childComponents = child.standardizedFileURL.pathComponents
    guard childComponents.count > rootComponents.count else {
      return false
    }
    return childComponents
      .prefix(rootComponents.count)
      .elementsEqual(rootComponents)
  }
}

/// Incrementally migrates existing descendants without making their count a
/// launch gate. Work runs on a utility queue and is capped by successful
/// protection changes, not by already-protected prefix entries. Consequently,
/// every completed pass advances even when a new process starts enumeration at
/// the beginning again.
private final class ProtectedStorageMigrator {
  private static let maxMutationsPerDirectoryPass = 64
  private static let maxMutationsPerLaunch = 4096
  private static let continuationDelay = DispatchTimeInterval.milliseconds(25)
  private let queue = DispatchQueue(
    label: "app.vocabulary.cipherVaultToolbox.protectedStorageMigration",
    qos: .utility
  )
  private var isRunning = false
  private var remainingMutationBudget = 0

  func start(directories: [URL]) {
    let roots = directories.map(\.standardizedFileURL)
    queue.async { [weak self] in
      guard let self, !self.isRunning else {
        return
      }
      self.isRunning = true
      self.remainingMutationBudget = Self.maxMutationsPerLaunch
      self.runPass(directories: roots)
    }
  }

  private func runPass(directories: [URL]) {
    var nextPassDirectories: [URL] = []
    for directory in directories {
      guard remainingMutationBudget > 0 else {
        break
      }
      switch migrateDirectory(
        directory,
        remainingMutationBudget: &remainingMutationBudget
      ) {
      case .complete:
        continue
      case .needsAnotherPass:
        nextPassDirectories.append(directory)
      case .failed:
        // A failed root or child is retried on the next launch. Avoid an
        // unbounded in-process retry loop under a hostile filesystem.
        continue
      }
    }

    guard !nextPassDirectories.isEmpty, remainingMutationBudget > 0 else {
      isRunning = false
      return
    }
    queue.asyncAfter(
      deadline: .now() + Self.continuationDelay
    ) { [weak self] in
      self?.runPass(directories: nextPassDirectories)
    }
  }

  private func migrateDirectory(
    _ root: URL,
    remainingMutationBudget: inout Int
  ) -> DirectoryMigrationOutcome {
    let fileManager = FileManager.default
    do {
      guard
        try ProtectedStoragePolicy.isPreparedRoot(
          root,
          fileManager: fileManager
        )
      else {
        NSLog("Protected storage migration rejected an unsafe root.")
        return .failed
      }
    } catch {
      NSLog("Protected storage migration could not verify a root.")
      return .failed
    }

    let status = EnumerationStatus()
    guard
      let enumerator = fileManager.enumerator(
        at: root,
        includingPropertiesForKeys: Array(
          ProtectedStoragePolicy.childResourceKeys
        ),
        options: [],
        errorHandler: { _, _ in
          status.failed = true
          // Continue with siblings so one unreadable subtree cannot starve all
          // later descendants. No failed path is followed or modified.
          return true
        }
      )
    else {
      NSLog("Protected storage migration could not enumerate a root.")
      return .failed
    }

    let mutationLimit = min(
      Self.maxMutationsPerDirectoryPass,
      remainingMutationBudget
    )
    var successfulMutations = 0
    var stoppedAtBatchLimit = false
    while let object = enumerator.nextObject() {
      guard let child = object as? URL else {
        status.failed = true
        continue
      }
      let outcome = autoreleasepool {
        ProtectedStoragePolicy.migrateChild(
          child,
          beneath: root,
          enumerator: enumerator,
          fileManager: fileManager
        )
      }
      switch outcome {
      case .alreadyProtected, .safelySkipped:
        continue
      case .failed:
        status.failed = true
      case .migrated:
        successfulMutations += 1
        remainingMutationBudget -= 1
        if successfulMutations >= mutationLimit {
          stoppedAtBatchLimit = true
        }
      }
      if stoppedAtBatchLimit {
        break
      }
    }

    do {
      guard
        try ProtectedStoragePolicy.isPreparedRoot(
          root,
          fileManager: fileManager
        )
      else {
        NSLog("Protected storage migration detected a changed root.")
        return .failed
      }
    } catch {
      NSLog("Protected storage migration could not reverify a root.")
      return .failed
    }
    if status.failed {
      NSLog("Protected storage migration safely skipped one or more unsafe entries.")
    }
    return stoppedAtBatchLimit ? .needsAnotherPass : .complete
  }

  private final class EnumerationStatus {
    var failed = false
  }

  private enum DirectoryMigrationOutcome {
    case complete
    case needsAnotherPass
    case failed
  }
}

private final class PasswordVaultSecureFileHandleStore {
  static let channelName =
    "app.vocabulary.cipher_vault_toolbox/secure_file_handle"

  private static let protocolVersion = 1
  private static let maximumChunkBytes = 64 * 1024
  private static let maximumFileBytes = 16 * 1024 * 1024
  private static let maximumOpenHandles = 4
  private static let maximumPathCodeUnits = 4096
  private static let handleIdBytes = 32
  private static let minimumOpaqueIdLength = 22
  private static let maximumOpaqueIdLength = 128

  private let queue = DispatchQueue(
    label: "app.vocabulary.cipher_vault_toolbox.secure-file-handle"
  )
  private var handles: [String: OpenHandle] = [:]
  private var sealedFiles: [String: SealedFile] = [:]
  private var capturedFiles: [String: CapturedFile] = [:]

  deinit {
    queue.sync {
      let outstanding = Array(handles.values)
      let captured = Array(capturedFiles.values)
      handles.removeAll()
      sealedFiles.removeAll()
      capturedFiles.removeAll()
      for handle in outstanding {
        closeAndRemoveOwnedFile(handle)
      }
      for capture in captured {
        Darwin.close(capture.descriptor)
      }
    }
  }

  func handle(
    call: FlutterMethodCall,
    completion: @escaping ([String: Any?]?) -> Void
  ) {
    queue.async { [weak self] in
      guard let self else {
        completion(Self.unavailableResponse(for: call.method))
        return
      }
      let response: [String: Any?]?
      switch call.method {
      case "getCapabilities":
        response = self.capabilities(arguments: call.arguments)
      case "createExclusive":
        response = self.createExclusive(arguments: call.arguments)
      case "write":
        response = self.write(arguments: call.arguments)
      case "finalize":
        response = self.finalizeHandle(arguments: call.arguments)
      case "abort":
        response = self.abort(arguments: call.arguments)
      case "renameFinalizedNoReplace":
        response = self.renameFinalizedNoReplace(arguments: call.arguments)
      case "releaseFinalized":
        response = self.releaseFinalized(arguments: call.arguments)
      case "captureExisting":
        response = self.captureExisting(arguments: call.arguments)
      case "captureExistingMetadata":
        response = self.captureExistingMetadata(arguments: call.arguments)
      case "renameCapturedNoReplace":
        response = self.renameCapturedNoReplace(arguments: call.arguments)
      case "unlinkCaptured":
        response = self.unlinkCaptured(arguments: call.arguments)
      case "releaseCaptured":
        response = self.releaseCaptured(arguments: call.arguments)
      default:
        response = nil
      }
      completion(response)
    }
  }

  static func unavailableResponse(for method: String) -> [String: Any?] {
    switch method {
    case "createExclusive":
      return openResponse(status: "unavailable", handleId: nil)
    case "write":
      return writeResponse(status: "unavailable", writtenBytes: 0)
    case "finalize":
      return finalizeResponse(status: "unavailable", length: 0)
    case "abort":
      return abortResponse(status: "unavailable")
    case "renameFinalizedNoReplace":
      return renameResponse(status: "unavailable", consumed: false)
    case "releaseFinalized":
      return abortResponse(status: "unavailable")
    case "captureExisting":
      return captureResponse(status: "unavailable", captureId: nil)
    case "captureExistingMetadata":
      return captureResponse(status: "unavailable", captureId: nil)
    case "renameCapturedNoReplace":
      return renameResponse(status: "unavailable", consumed: false)
    case "unlinkCaptured":
      return renameResponse(status: "unavailable", consumed: false)
    case "releaseCaptured":
      return abortResponse(status: "unavailable")
    default:
      return [:]
    }
  }

  private func capabilities(arguments: Any?) -> [String: Any?] {
    let valid = Self.parseExactDictionary(
      arguments,
      keys: ["protocolVersion", "requestId"]
    ).map { dictionary in
      Self.exactInt(dictionary["protocolVersion"]) == Self.protocolVersion
        && Self.isValidOpaqueId(dictionary["requestId"] as? String)
    } ?? false
    return [
      "protocolVersion": Self.protocolVersion,
      "supported": valid,
      "maximumChunkBytes": Self.maximumChunkBytes,
      "maximumFileBytes": Self.maximumFileBytes,
    ]
  }

  private func createExclusive(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: [
          "protocolVersion",
          "requestId",
          "absolutePath",
          "maximumBytes",
        ]
      ),
      Self.validateCommon(dictionary),
      let absolutePath = dictionary["absolutePath"] as? String,
      let maximumBytes = Self.exactInt(dictionary["maximumBytes"]),
      (1...Self.maximumFileBytes).contains(maximumBytes),
      handles.count + sealedFiles.count + capturedFiles.count
        < Self.maximumOpenHandles,
      let trustedPath = Self.resolveTrustedPath(absolutePath)
    else {
      return Self.openResponse(status: "rejected", handleId: nil)
    }

    let descriptor = Self.openTrustedFile(
      trustedPath,
      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
      S_IRUSR | S_IWUSR
    )
    guard descriptor >= 0 else {
      return Self.openResponse(
        status: Self.isTrustedPathConflict(errno) ? "conflict" : "unavailable",
        handleId: nil
      )
    }
    var fileStat = stat()
    guard fstat(descriptor, &fileStat) == 0 else {
      Darwin.close(descriptor)
      return Self.openResponse(status: "unavailable", handleId: nil)
    }
    let handle = OpenHandle(
      descriptor: descriptor,
      trustedPath: trustedPath,
      device: fileStat.st_dev,
      inode: fileStat.st_ino,
      maximumBytes: maximumBytes,
      offset: 0
    )
    guard Self.isRegularFile(fileStat), fileStat.st_size == 0 else {
      closeAndRemoveOwnedFile(handle)
      return Self.openResponse(status: "unavailable", handleId: nil)
    }
    guard let handleId = newUniqueOpaqueId() else {
      closeAndRemoveOwnedFile(handle)
      return Self.openResponse(status: "unavailable", handleId: nil)
    }
    handles[handleId] = handle
    return Self.openResponse(status: "opened", handleId: handleId)
  }

  private func write(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: [
          "protocolVersion",
          "requestId",
          "handleId",
          "offset",
          "bytes",
        ]
      ),
      Self.validateCommon(dictionary),
      let handleId = dictionary["handleId"] as? String,
      Self.isValidOpaqueId(handleId),
      let requestedOffset = Self.exactInt(dictionary["offset"]),
      let typedBytes = dictionary["bytes"] as? FlutterStandardTypedData,
      var handle = handles[handleId]
    else {
      return Self.writeResponse(status: "rejected", writtenBytes: 0)
    }
    var bytes = [UInt8](typedBytes.data)
    defer {
      bytes.withUnsafeMutableBytes { buffer in
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
      }
    }
    guard
      requestedOffset == handle.offset,
      !bytes.isEmpty,
      bytes.count <= Self.maximumChunkBytes,
      handle.offset <= handle.maximumBytes - bytes.count
    else {
      return Self.writeResponse(status: "rejected", writtenBytes: 0)
    }

    var written = 0
    let succeeded = bytes.withUnsafeBytes { rawBuffer -> Bool in
      guard let base = rawBuffer.baseAddress else { return false }
      while written < bytes.count {
        let count = Darwin.write(
          handle.descriptor,
          base.advanced(by: written),
          bytes.count - written
        )
        if count <= 0 {
          return false
        }
        written += count
      }
      return true
    }
    if written > 0 {
      handle.offset += written
      handles[handleId] = handle
    }
    guard succeeded else {
      return Self.writeResponse(status: "unavailable", writtenBytes: written)
    }
    return Self.writeResponse(status: "written", writtenBytes: written)
  }

  private func finalizeHandle(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: [
          "protocolVersion",
          "requestId",
          "handleId",
          "expectedLength",
        ]
      ),
      Self.validateCommon(dictionary),
      let handleId = dictionary["handleId"] as? String,
      Self.isValidOpaqueId(handleId),
      let expectedLength = Self.exactInt(dictionary["expectedLength"]),
      let handle = handles.removeValue(forKey: handleId)
    else {
      return Self.finalizeResponse(status: "rejected", length: 0)
    }
    var finalized = false
    defer {
      Darwin.close(handle.descriptor)
      if !finalized {
        removeOwnedPath(handle)
      }
    }
    guard expectedLength == handle.offset, expectedLength > 0 else {
      return Self.finalizeResponse(status: "rejected", length: handle.offset)
    }
    var descriptorStat = stat()
    guard
      fsync(handle.descriptor) == 0,
      fstat(handle.descriptor, &descriptorStat) == 0,
      Self.isRegularFile(descriptorStat),
      Self.sameFile(handle, descriptorStat),
      descriptorStat.st_size == expectedLength,
      Self.verifyTrustedIdentity(
        handle.trustedPath,
        device: handle.device,
        inode: handle.inode,
        length: off_t(expectedLength)
      )
    else {
      return Self.finalizeResponse(
        status: "unavailable",
        length: max(0, Int(descriptorStat.st_size))
      )
    }
    guard let sealedId = newUniqueOpaqueId() else {
      finalized = true
      return Self.finalizeResponse(
        status: "unavailable",
        length: expectedLength
      )
    }
    sealedFiles[sealedId] = SealedFile(
      trustedPath: handle.trustedPath,
      device: handle.device,
      inode: handle.inode,
      length: off_t(expectedLength)
    )
    finalized = true
    return Self.finalizeResponse(
      status: "finalized",
      length: expectedLength,
      sealedId: sealedId
    )
  }

  private func abort(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: ["protocolVersion", "requestId", "handleId"]
      ),
      Self.validateCommon(dictionary),
      let handleId = dictionary["handleId"] as? String,
      Self.isValidOpaqueId(handleId)
    else {
      return Self.abortResponse(status: "rejected")
    }
    guard let handle = handles.removeValue(forKey: handleId) else {
      return Self.abortResponse(status: "alreadyClosed")
    }
    closeAndRemoveOwnedFile(handle)
    return Self.abortResponse(status: "aborted")
  }

  private func renameFinalizedNoReplace(
    arguments: Any?
  ) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: [
          "protocolVersion",
          "requestId",
          "sealedId",
          "targetAbsolutePath",
        ]
      ),
      Self.validateCommon(dictionary),
      let sealedId = dictionary["sealedId"] as? String,
      Self.isValidOpaqueId(sealedId),
      let targetAbsolutePath = dictionary["targetAbsolutePath"] as? String,
      let targetTrustedPath = Self.resolveTrustedPath(targetAbsolutePath),
      let sealed = sealedFiles[sealedId]
    else {
      return Self.renameResponse(status: "rejected", consumed: false)
    }

    switch Self.renameNoReplace(
      sealed: sealed,
      targetTrustedPath: targetTrustedPath
    ) {
    case .renamedDurable:
      sealedFiles.removeValue(forKey: sealedId)
      return Self.renameResponse(status: "renamed", consumed: true)
    case .conflict:
      return Self.renameResponse(status: "conflict", consumed: false)
    case .sourceRejected:
      sealedFiles.removeValue(forKey: sealedId)
      return Self.renameResponse(status: "rejected", consumed: true)
    case .renamedIndeterminate:
      sealedFiles.removeValue(forKey: sealedId)
      return Self.renameResponse(
        status: "renamedIndeterminate",
        consumed: true
      )
    case .unavailable:
      return Self.renameResponse(status: "unavailable", consumed: false)
    }
  }

  private func releaseFinalized(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: ["protocolVersion", "requestId", "sealedId"]
      ),
      Self.validateCommon(dictionary),
      let sealedId = dictionary["sealedId"] as? String,
      Self.isValidOpaqueId(sealedId)
    else {
      return Self.abortResponse(status: "rejected")
    }
    if sealedFiles.removeValue(forKey: sealedId) == nil {
      return Self.abortResponse(status: "alreadyClosed")
    }
    return Self.abortResponse(status: "released")
  }

  private func captureExisting(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: [
          "protocolVersion",
          "requestId",
          "absolutePath",
          "expectedLength",
          "expectedSha256Hex",
        ]
      ),
      Self.validateCommon(dictionary),
      let absolutePath = dictionary["absolutePath"] as? String,
      let expectedLength = Self.exactInt(dictionary["expectedLength"]),
      (1...Self.maximumFileBytes).contains(expectedLength),
      let expectedSha256Hex = dictionary["expectedSha256Hex"] as? String,
      Self.isValidSha256Hex(expectedSha256Hex),
      handles.count + sealedFiles.count + capturedFiles.count
        < Self.maximumOpenHandles,
      let trustedPath = Self.resolveTrustedPath(absolutePath)
    else {
      return Self.captureResponse(status: "rejected", captureId: nil)
    }

    let descriptor = Self.openTrustedFile(
      trustedPath,
      O_RDONLY | O_NOFOLLOW | O_CLOEXEC
    )
    guard descriptor >= 0 else {
      return Self.captureResponse(
        status: Self.isTrustedPathConflict(errno) ? "conflict" : "unavailable",
        captureId: nil
      )
    }
    var descriptorTransferred = false
    var scratch = [UInt8](
      repeating: 0,
      count: min(Self.maximumChunkBytes, expectedLength)
    )
    defer {
      scratch.withUnsafeMutableBytes { buffer in
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
      }
      if !descriptorTransferred {
        Darwin.close(descriptor)
      }
    }

    var initialStat = stat()
    guard
      fstat(descriptor, &initialStat) == 0,
      Self.isRegularFile(initialStat),
      initialStat.st_size == off_t(expectedLength),
      Self.verifyTrustedIdentity(
        trustedPath,
        device: initialStat.st_dev,
        inode: initialStat.st_ino,
        length: off_t(expectedLength)
      )
    else {
      return Self.captureResponse(status: "conflict", captureId: nil)
    }
    var hasher = SHA256()
    var offset = 0
    while offset < expectedLength {
      let requested = min(scratch.count, expectedLength - offset)
      let count = scratch.withUnsafeMutableBytes { buffer in
        Darwin.read(descriptor, buffer.baseAddress, requested)
      }
      guard count > 0 else {
        return Self.captureResponse(status: "conflict", captureId: nil)
      }
      scratch.withUnsafeBytes { buffer in
        hasher.update(
          bufferPointer: UnsafeRawBufferPointer(
            start: buffer.baseAddress,
            count: count
          )
        )
      }
      scratch.withUnsafeMutableBytes { buffer in
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
      }
      offset += count
    }
    let trailingCount = scratch.withUnsafeMutableBytes { buffer in
      Darwin.read(descriptor, buffer.baseAddress, 1)
    }
    guard trailingCount == 0 else {
      return Self.captureResponse(status: "conflict", captureId: nil)
    }

    var descriptorStat = stat()
    guard
      fstat(descriptor, &descriptorStat) == 0,
      Self.isRegularFile(descriptorStat),
      descriptorStat.st_dev == initialStat.st_dev,
      descriptorStat.st_ino == initialStat.st_ino,
      descriptorStat.st_size == off_t(expectedLength),
      Self.verifyTrustedIdentity(
        trustedPath,
        device: initialStat.st_dev,
        inode: initialStat.st_ino,
        length: off_t(expectedLength)
      ),
      var expectedDigest = Self.decodeSha256Hex(expectedSha256Hex)
    else {
      return Self.captureResponse(status: "conflict", captureId: nil)
    }
    var actualDigest = Array(hasher.finalize())
    defer {
      expectedDigest.withUnsafeMutableBytes { buffer in
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
      }
      actualDigest.withUnsafeMutableBytes { buffer in
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
      }
    }
    var difference: UInt8 = 0
    for index in actualDigest.indices {
      difference |= actualDigest[index] ^ expectedDigest[index]
    }
    guard difference == 0 else {
      return Self.captureResponse(status: "conflict", captureId: nil)
    }
    guard let captureId = newUniqueOpaqueId() else {
      return Self.captureResponse(status: "unavailable", captureId: nil)
    }
    capturedFiles[captureId] = CapturedFile(
      descriptor: descriptor,
      trustedPath: trustedPath,
      device: initialStat.st_dev,
      inode: initialStat.st_ino,
      length: off_t(expectedLength)
    )
    descriptorTransferred = true
    return Self.captureResponse(status: "captured", captureId: captureId)
  }

  private func captureExistingMetadata(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: [
          "protocolVersion",
          "requestId",
          "absolutePath",
          "expectedLength",
        ]
      ),
      Self.validateCommon(dictionary),
      let absolutePath = dictionary["absolutePath"] as? String,
      let expectedLength = Self.exactInt(dictionary["expectedLength"]),
      handles.count + sealedFiles.count + capturedFiles.count
        < Self.maximumOpenHandles,
      let trustedPath = Self.resolveTrustedPath(absolutePath)
    else {
      return Self.captureResponse(status: "rejected", captureId: nil)
    }

    let descriptor = Self.openTrustedFile(
      trustedPath,
      O_RDONLY | O_NOFOLLOW | O_CLOEXEC
    )
    guard descriptor >= 0 else {
      return Self.captureResponse(
        status: Self.isTrustedPathConflict(errno) ? "conflict" : "unavailable",
        captureId: nil
      )
    }
    var descriptorTransferred = false
    defer {
      if !descriptorTransferred {
        Darwin.close(descriptor)
      }
    }

    var descriptorStat = stat()
    guard
      fstat(descriptor, &descriptorStat) == 0,
      Self.isRegularFile(descriptorStat),
      descriptorStat.st_size == off_t(expectedLength),
      Self.verifyTrustedIdentity(
        trustedPath,
        device: descriptorStat.st_dev,
        inode: descriptorStat.st_ino,
        length: off_t(expectedLength)
      )
    else {
      return Self.captureResponse(status: "conflict", captureId: nil)
    }
    guard let captureId = newUniqueOpaqueId() else {
      return Self.captureResponse(status: "unavailable", captureId: nil)
    }
    capturedFiles[captureId] = CapturedFile(
      descriptor: descriptor,
      trustedPath: trustedPath,
      device: descriptorStat.st_dev,
      inode: descriptorStat.st_ino,
      length: off_t(expectedLength)
    )
    descriptorTransferred = true
    return Self.captureResponse(status: "captured", captureId: captureId)
  }

  private func renameCapturedNoReplace(
    arguments: Any?
  ) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: [
          "protocolVersion",
          "requestId",
          "captureId",
          "targetAbsolutePath",
        ]
      ),
      Self.validateCommon(dictionary),
      let captureId = dictionary["captureId"] as? String,
      Self.isValidOpaqueId(captureId),
      let targetAbsolutePath = dictionary["targetAbsolutePath"] as? String,
      let targetTrustedPath = Self.resolveTrustedPath(targetAbsolutePath),
      let capture = capturedFiles[captureId]
    else {
      return Self.renameResponse(status: "rejected", consumed: false)
    }
    var descriptorStat = stat()
    guard
      fstat(capture.descriptor, &descriptorStat) == 0,
      Self.isRegularFile(descriptorStat),
      descriptorStat.st_dev == capture.device,
      descriptorStat.st_ino == capture.inode,
      descriptorStat.st_size == capture.length
    else {
      removeCaptured(captureId)
      return Self.renameResponse(status: "sourceChanged", consumed: true)
    }

    let sealed = SealedFile(
      trustedPath: capture.trustedPath,
      device: capture.device,
      inode: capture.inode,
      length: capture.length
    )
    switch Self.renameNoReplace(
      sealed: sealed,
      targetTrustedPath: targetTrustedPath
    ) {
    case .renamedDurable:
      removeCaptured(captureId)
      return Self.renameResponse(status: "renamed", consumed: true)
    case .conflict:
      return Self.renameResponse(status: "conflict", consumed: false)
    case .sourceRejected:
      removeCaptured(captureId)
      return Self.renameResponse(status: "sourceChanged", consumed: true)
    case .renamedIndeterminate:
      removeCaptured(captureId)
      return Self.renameResponse(
        status: "renamedIndeterminate",
        consumed: true
      )
    case .unavailable:
      return Self.renameResponse(status: "unavailable", consumed: false)
    }
  }

  private func unlinkCaptured(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: ["protocolVersion", "requestId", "captureId"]
      ),
      Self.validateCommon(dictionary),
      let captureId = dictionary["captureId"] as? String,
      Self.isValidOpaqueId(captureId),
      let capture = capturedFiles[captureId]
    else {
      return Self.renameResponse(status: "rejected", consumed: false)
    }
    var descriptorStat = stat()
    guard
      fstat(capture.descriptor, &descriptorStat) == 0,
      Self.isRegularFile(descriptorStat),
      descriptorStat.st_dev == capture.device,
      descriptorStat.st_ino == capture.inode,
      descriptorStat.st_size == capture.length
    else {
      removeCaptured(captureId)
      return Self.renameResponse(status: "sourceChanged", consumed: true)
    }

    switch Self.unlinkIdentity(capture: capture) {
    case .unlinkedDurable:
      removeCaptured(captureId)
      return Self.renameResponse(status: "unlinked", consumed: true)
    case .sourceRejected:
      removeCaptured(captureId)
      return Self.renameResponse(status: "sourceChanged", consumed: true)
    case .unlinkedIndeterminate:
      removeCaptured(captureId)
      return Self.renameResponse(
        status: "unlinkedIndeterminate",
        consumed: true
      )
    case .unavailable:
      return Self.renameResponse(status: "unavailable", consumed: false)
    }
  }

  private func releaseCaptured(arguments: Any?) -> [String: Any?] {
    guard
      let dictionary = Self.parseExactDictionary(
        arguments,
        keys: ["protocolVersion", "requestId", "captureId"]
      ),
      Self.validateCommon(dictionary),
      let captureId = dictionary["captureId"] as? String,
      Self.isValidOpaqueId(captureId)
    else {
      return Self.abortResponse(status: "rejected")
    }
    if removeCaptured(captureId) {
      return Self.abortResponse(status: "released")
    }
    return Self.abortResponse(status: "alreadyClosed")
  }

  @discardableResult
  private func removeCaptured(_ captureId: String) -> Bool {
    guard let capture = capturedFiles.removeValue(forKey: captureId) else {
      return false
    }
    Darwin.close(capture.descriptor)
    return true
  }

  private func closeAndRemoveOwnedFile(_ handle: OpenHandle) {
    Darwin.close(handle.descriptor)
    removeOwnedPath(handle)
  }

  private func removeOwnedPath(_ handle: OpenHandle) {
    _ = Self.unlinkTrustedIdentity(
      trustedPath: handle.trustedPath,
      device: handle.device,
      inode: handle.inode,
      length: off_t(handle.offset)
    )
  }

  private static func renameNoReplace(
    sealed: SealedFile,
    targetTrustedPath: TrustedPath
  ) -> DirectoryRenameResult {
    guard
      sealed.trustedPath.rootAbsolutePath
        == targetTrustedPath.rootAbsolutePath,
      let source = splitRelativeLeaf(sealed.trustedPath.relativePath),
      let target = splitRelativeLeaf(targetTrustedPath.relativePath),
      source.parents == target.parents,
      source.leaf != target.leaf
    else {
      return .sourceRejected
    }
    let sourceLeaf = source.leaf
    let targetLeaf = target.leaf

    let directory = openTrustedDirectory(
      rootAbsolutePath: sealed.trustedPath.rootAbsolutePath,
      relativeParents: source.parents
    )
    guard directory >= 0 else { return .unavailable }
    defer { Darwin.close(directory) }
    var directoryStat = stat()
    guard
      fstat(directory, &directoryStat) == 0,
      directoryStat.st_mode & S_IFMT == S_IFDIR
    else {
      return .unavailable
    }

    var sourceStat = stat()
    let sourceStatus = sourceLeaf.withCString { leaf in
      fstatat(directory, leaf, &sourceStat, AT_SYMLINK_NOFOLLOW)
    }
    guard
      sourceStatus == 0,
      isRegularFile(sourceStat),
      sourceStat.st_dev == sealed.device,
      sourceStat.st_ino == sealed.inode,
      sourceStat.st_size == sealed.length
    else {
      return .sourceRejected
    }

    var existingTargetStat = stat()
    errno = 0
    let existingTargetStatus = targetLeaf.withCString { leaf in
      fstatat(directory, leaf, &existingTargetStat, AT_SYMLINK_NOFOLLOW)
    }
    if existingTargetStatus == 0 { return .conflict }
    guard errno == ENOENT else { return .unavailable }

    errno = 0
    let renameStatus = sourceLeaf.withCString { source in
      targetLeaf.withCString { target in
        renameatx_np(
          directory,
          source,
          directory,
          target,
          UInt32(RENAME_EXCL)
        )
      }
    }
    if renameStatus != 0 {
      if errno == EEXIST { return .conflict }
      if errno == ENOENT { return .sourceRejected }
      return .unavailable
    }

    var committedStat = stat()
    let committedStatus = targetLeaf.withCString { leaf in
      fstatat(directory, leaf, &committedStat, AT_SYMLINK_NOFOLLOW)
    }
    guard
      committedStatus == 0,
      isRegularFile(committedStat),
      committedStat.st_dev == sealed.device,
      committedStat.st_ino == sealed.inode,
      committedStat.st_size == sealed.length
    else {
      return .renamedIndeterminate
    }
    var staleSourceStat = stat()
    errno = 0
    let staleSourceStatus = sourceLeaf.withCString { leaf in
      fstatat(directory, leaf, &staleSourceStat, AT_SYMLINK_NOFOLLOW)
    }
    guard staleSourceStatus != 0, errno == ENOENT, fsync(directory) == 0 else {
      return .renamedIndeterminate
    }
    return .renamedDurable
  }

  private static func unlinkIdentity(
    capture: CapturedFile
  ) -> DirectoryUnlinkResult {
    return unlinkTrustedIdentity(
      trustedPath: capture.trustedPath,
      device: capture.device,
      inode: capture.inode,
      length: capture.length
    )
  }

  private static func unlinkTrustedIdentity(
    trustedPath: TrustedPath,
    device: dev_t,
    inode: ino_t,
    length: off_t
  ) -> DirectoryUnlinkResult {
    guard
      let source = splitRelativeLeaf(trustedPath.relativePath)
    else {
      return .sourceRejected
    }
    let sourceLeaf = source.leaf

    let directory = openTrustedDirectory(
      rootAbsolutePath: trustedPath.rootAbsolutePath,
      relativeParents: source.parents
    )
    guard directory >= 0 else { return .unavailable }
    defer { Darwin.close(directory) }
    var directoryStat = stat()
    guard
      fstat(directory, &directoryStat) == 0,
      directoryStat.st_mode & S_IFMT == S_IFDIR
    else {
      return .unavailable
    }

    var sourceStat = stat()
    let sourceStatus = sourceLeaf.withCString { leaf in
      fstatat(directory, leaf, &sourceStat, AT_SYMLINK_NOFOLLOW)
    }
    guard
      sourceStatus == 0,
      isRegularFile(sourceStat),
      sourceStat.st_dev == device,
      sourceStat.st_ino == inode,
      sourceStat.st_size == length
    else {
      return .sourceRejected
    }

    errno = 0
    let unlinkStatus = sourceLeaf.withCString { leaf in
      unlinkat(directory, leaf, 0)
    }
    if unlinkStatus != 0 {
      return errno == ENOENT ? .sourceRejected : .unavailable
    }

    var residualStat = stat()
    errno = 0
    let residualStatus = sourceLeaf.withCString { leaf in
      fstatat(directory, leaf, &residualStat, AT_SYMLINK_NOFOLLOW)
    }
    guard residualStatus != 0, errno == ENOENT, fsync(directory) == 0 else {
      return .unlinkedIndeterminate
    }
    return .unlinkedDurable
  }

  private static func resolveTrustedPath(_ value: String) -> TrustedPath? {
    guard
      !value.isEmpty,
      value.utf16.count <= maximumPathCodeUnits,
      !value.utf8.contains(0)
    else {
      return nil
    }
    let fileURL = URL(fileURLWithPath: value).standardizedFileURL
    guard fileURL.path == value else { return nil }
    let leaf = fileURL.lastPathComponent
    guard !leaf.isEmpty, leaf != ".", leaf != ".." else { return nil }
    let parent = fileURL.deletingLastPathComponent().resolvingSymlinksInPath()
    let reconstructed = parent.appendingPathComponent(leaf).standardizedFileURL
    guard reconstructed.path == value else { return nil }
    guard let root = allowedRoots()
      .sorted(by: { $0.path.count > $1.path.count })
      .first(where: { candidate in
        parent.path == candidate.path
          || parent.path.hasPrefix(candidate.path + "/")
      })
    else {
      return nil
    }
    let relativeParent: String
    if parent.path == root.path {
      relativeParent = ""
    } else {
      relativeParent = String(parent.path.dropFirst(root.path.count + 1))
    }
    let relativePath = relativeParent.isEmpty
      ? leaf
      : relativeParent + "/" + leaf
    guard splitRelativeLeaf(relativePath) != nil else { return nil }
    return TrustedPath(
      absolutePath: value,
      rootAbsolutePath: root.path,
      relativePath: relativePath
    )
  }

  private static func splitAbsoluteComponents(_ path: String) -> [String]? {
    guard
      path.first == "/",
      !path.utf8.contains(0),
      path == "/" || !path.hasSuffix("/")
    else {
      return nil
    }
    if path == "/" { return [] }
    let raw = path.split(separator: "/", omittingEmptySubsequences: false)
    guard raw.first?.isEmpty == true else { return nil }
    let components = raw.dropFirst().map(String.init)
    guard components.allSatisfy({ component in
      !component.isEmpty && component != "." && component != ".."
    }) else {
      return nil
    }
    return components
  }

  private static func splitRelativeLeaf(
    _ path: String
  ) -> (parents: [String], leaf: String)? {
    guard
      !path.isEmpty,
      !path.hasPrefix("/"),
      !path.hasSuffix("/"),
      !path.utf8.contains(0)
    else {
      return nil
    }
    let components = path
      .split(separator: "/", omittingEmptySubsequences: false)
      .map(String.init)
    guard components.allSatisfy({ component in
      !component.isEmpty && component != "." && component != ".."
    }), let leaf = components.last else {
      return nil
    }
    return (Array(components.dropLast()), leaf)
  }

  private static func openTrustedDirectory(
    rootAbsolutePath: String,
    relativeParents: [String]
  ) -> Int32 {
    guard let rootComponents = splitAbsoluteComponents(rootAbsolutePath) else {
      errno = EINVAL
      return -1
    }
    let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    var directory = Darwin.open("/", flags)
    guard directory >= 0 else { return -1 }
    for component in rootComponents + relativeParents {
      let next = component.withCString { value in
        Darwin.openat(directory, value, flags)
      }
      let savedErrno = errno
      Darwin.close(directory)
      guard next >= 0 else {
        errno = savedErrno
        return -1
      }
      directory = next
    }
    return directory
  }

  private static func openTrustedFile(
    _ trustedPath: TrustedPath,
    _ flags: Int32,
    _ mode: mode_t = 0
  ) -> Int32 {
    guard let source = splitRelativeLeaf(trustedPath.relativePath) else {
      errno = EINVAL
      return -1
    }
    let directory = openTrustedDirectory(
      rootAbsolutePath: trustedPath.rootAbsolutePath,
      relativeParents: source.parents
    )
    guard directory >= 0 else { return -1 }
    defer { Darwin.close(directory) }
    return source.leaf.withCString { leaf in
      Darwin.openat(directory, leaf, flags, mode)
    }
  }

  private static func verifyTrustedIdentity(
    _ trustedPath: TrustedPath,
    device: dev_t,
    inode: ino_t,
    length: off_t
  ) -> Bool {
    guard let source = splitRelativeLeaf(trustedPath.relativePath) else {
      return false
    }
    let directory = openTrustedDirectory(
      rootAbsolutePath: trustedPath.rootAbsolutePath,
      relativeParents: source.parents
    )
    guard directory >= 0 else { return false }
    defer { Darwin.close(directory) }
    var sourceStat = stat()
    let status = source.leaf.withCString { leaf in
      fstatat(directory, leaf, &sourceStat, AT_SYMLINK_NOFOLLOW)
    }
    return status == 0
      && isRegularFile(sourceStat)
      && sourceStat.st_dev == device
      && sourceStat.st_ino == inode
      && sourceStat.st_size == length
  }

  private static func isTrustedPathConflict(_ value: Int32) -> Bool {
    return value == EEXIST || value == ENOENT || value == ELOOP
      || value == ENOTDIR
  }

  private static func allowedRoots() -> [URL] {
    let manager = FileManager.default
    return [
      manager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first,
      manager.urls(for: .documentDirectory, in: .userDomainMask).first,
      manager.urls(for: .cachesDirectory, in: .userDomainMask).first,
    ].compactMap { $0?.standardizedFileURL.resolvingSymlinksInPath() }
  }

  private static func validateCommon(_ dictionary: [String: Any]) -> Bool {
    return exactInt(dictionary["protocolVersion"]) == protocolVersion
      && isValidOpaqueId(dictionary["requestId"] as? String)
  }

  private static func parseExactDictionary(
    _ arguments: Any?,
    keys: Set<String>
  ) -> [String: Any]? {
    guard let dictionary = arguments as? [String: Any] else { return nil }
    return Set(dictionary.keys) == keys ? dictionary : nil
  }

  private static func exactInt(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber else { return nil }
    if CFGetTypeID(number) == CFBooleanGetTypeID() { return nil }
    let objectiveCType = String(cString: number.objCType)
    if objectiveCType == "f" || objectiveCType == "d" { return nil }
    let integer = number.int64Value
    guard integer >= 0, NSNumber(value: integer) == number else { return nil }
    return Int(exactly: integer)
  }

  private static func isValidOpaqueId(_ value: String?) -> Bool {
    guard
      let value,
      value.count >= minimumOpaqueIdLength,
      value.count <= maximumOpaqueIdLength
    else {
      return false
    }
    return value.utf8.allSatisfy { byte in
      (byte >= 48 && byte <= 57)
        || (byte >= 65 && byte <= 90)
        || (byte >= 97 && byte <= 122)
        || byte == 45
        || byte == 95
    }
  }

  private static func isValidSha256Hex(_ value: String) -> Bool {
    return value.utf8.count == 64 && value.utf8.allSatisfy { byte in
      (byte >= 48 && byte <= 57) || (byte >= 97 && byte <= 102)
    }
  }

  private static func decodeSha256Hex(_ value: String) -> [UInt8]? {
    guard isValidSha256Hex(value) else { return nil }
    var encoded = Array(value.utf8)
    defer {
      encoded.withUnsafeMutableBytes { buffer in
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
      }
    }
    var decoded = [UInt8](repeating: 0, count: 32)
    for index in decoded.indices {
      guard
        let high = hexNibble(encoded[index * 2]),
        let low = hexNibble(encoded[index * 2 + 1])
      else {
        decoded.withUnsafeMutableBytes { buffer in
          buffer.initializeMemory(as: UInt8.self, repeating: 0)
        }
        return nil
      }
      decoded[index] = (high << 4) | low
    }
    return decoded
  }

  private static func hexNibble(_ value: UInt8) -> UInt8? {
    if value >= 48 && value <= 57 { return value - 48 }
    if value >= 97 && value <= 102 { return value - 97 + 10 }
    return nil
  }

  private static func newHandleId() -> String? {
    var bytes = [UInt8](repeating: 0, count: handleIdBytes)
    defer {
      bytes.withUnsafeMutableBytes { buffer in
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
      }
    }
    guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess
    else {
      return nil
    }
    return Data(bytes).base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private func newUniqueOpaqueId() -> String? {
    for _ in 0..<8 {
      guard let candidate = Self.newHandleId() else { return nil }
      if handles[candidate] == nil
        && sealedFiles[candidate] == nil
        && capturedFiles[candidate] == nil
      {
        return candidate
      }
    }
    return nil
  }

  private static func sameFile(_ handle: OpenHandle, _ value: stat) -> Bool {
    return value.st_dev == handle.device && value.st_ino == handle.inode
  }

  private static func isRegularFile(_ value: stat) -> Bool {
    return value.st_mode & S_IFMT == S_IFREG
  }

  private static func openResponse(
    status: String,
    handleId: String?
  ) -> [String: Any?] {
    return [
      "protocolVersion": protocolVersion,
      "status": status,
      "handleId": handleId,
    ]
  }

  private static func writeResponse(
    status: String,
    writtenBytes: Int
  ) -> [String: Any?] {
    return [
      "protocolVersion": protocolVersion,
      "status": status,
      "writtenBytes": max(0, writtenBytes),
    ]
  }

  private static func finalizeResponse(
    status: String,
    length: Int,
    sealedId: String? = nil
  ) -> [String: Any?] {
    return [
      "protocolVersion": protocolVersion,
      "status": status,
      "length": max(0, length),
      "sealedId": sealedId,
    ]
  }

  private static func abortResponse(status: String) -> [String: Any?] {
    return [
      "protocolVersion": protocolVersion,
      "status": status,
    ]
  }

  private static func renameResponse(
    status: String,
    consumed: Bool
  ) -> [String: Any?] {
    return [
      "protocolVersion": protocolVersion,
      "status": status,
      "consumed": consumed,
    ]
  }

  private static func captureResponse(
    status: String,
    captureId: String?
  ) -> [String: Any?] {
    return [
      "protocolVersion": protocolVersion,
      "status": status,
      "captureId": captureId,
    ]
  }

  private struct OpenHandle {
    let descriptor: Int32
    let trustedPath: TrustedPath
    let device: dev_t
    let inode: ino_t
    let maximumBytes: Int
    var offset: Int
  }

  private struct SealedFile {
    let trustedPath: TrustedPath
    let device: dev_t
    let inode: ino_t
    let length: off_t
  }

  private struct CapturedFile {
    let descriptor: Int32
    let trustedPath: TrustedPath
    let device: dev_t
    let inode: ino_t
    let length: off_t
  }

  private struct TrustedPath {
    let absolutePath: String
    let rootAbsolutePath: String
    let relativePath: String
  }

  private enum DirectoryRenameResult {
    case renamedDurable
    case conflict
    case sourceRejected
    case renamedIndeterminate
    case unavailable
  }

  private enum DirectoryUnlinkResult {
    case unlinkedDurable
    case sourceRejected
    case unlinkedIndeterminate
    case unavailable
  }
}
