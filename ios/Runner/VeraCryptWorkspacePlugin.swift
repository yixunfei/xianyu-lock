import Flutter
import UIKit

final class VeraCryptWorkspacePlugin: NSObject,
  FlutterPlugin,
  UIDocumentInteractionControllerDelegate,
  UIDocumentPickerDelegate
{
  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/veracrypt_workspace"
  private static let protocolVersion = 1
  private var documentControllers: [String: UIDocumentInteractionController] = [:]
  private var cacheEntries: [String: VeraCryptWorkspaceCatalogEntry] = [:]
  private var exportPicker: UIDocumentPickerViewController?
  private var exportResult: FlutterResult?

  static func register(with registrar: FlutterPluginRegistrar) {
    let instance = VeraCryptWorkspacePlugin()
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger()
    )
    registrar.addMethodCallDelegate(instance, channel: channel)
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "getCapabilities":
      getCapabilities(call, result: result)
    case "publishWorkspace":
      publishWorkspace(call, result: result)
    case "notifyWorkspaceChanged":
      notifyWorkspaceChanged(call)
      result(nil)
    case "openExternalEditor":
      openExternalEditor(call, result: result)
    case "revealWorkspaceLocation":
      revealWorkspaceLocation(call, result: result)
    case "exportContainer":
      exportContainer(call, result: result)
    case "revokeWorkspace":
      revokeWorkspace(call)
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func getCapabilities(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard validProtocol(call) else {
      result(fallbackCapabilities())
      return
    }
    guard let root = workspaceCacheRoot() else {
      result(fallbackCapabilities())
      return
    }
    result([
      "protocolVersion": Self.protocolVersion,
      "providerKind": "ios-document-interaction",
      "rootPath": root.path,
      "supportsExternalEditing": true,
      "supportsProviderNotifications": false,
    ])
  }

  private func publishWorkspace(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard validProtocol(call), let entry = parseEntry(call) else {
      result(["published": false])
      return
    }
    guard cacheStageURL(entry) != nil else {
      result(["published": false])
      return
    }
    cacheEntries[entry.workspaceId] = entry
    result(["published": true])
  }

  private func notifyWorkspaceChanged(_ call: FlutterMethodCall) {
    guard validProtocol(call), workspaceId(call) != nil else { return }
  }

  private func openExternalEditor(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard
      validProtocol(call),
      let workspaceId = workspaceId(call),
      let entry = cacheEntries[workspaceId],
      !entry.isExpired
    else {
      result(["opened": false])
      return
    }
    DispatchQueue.main.async {
      result(["opened": self.presentDocumentInteraction(entry)])
    }
  }

  private func revealWorkspaceLocation(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard
      validProtocol(call),
      let workspaceId = workspaceId(call),
      let entry = cacheEntries[workspaceId],
      !entry.isExpired
    else {
      result(["revealed": false])
      return
    }
    DispatchQueue.main.async {
      result(["revealed": self.presentDocumentPreview(entry)])
    }
  }

  private func revokeWorkspace(_ call: FlutterMethodCall) {
    guard validProtocol(call), let workspaceId = workspaceId(call) else { return }
    cacheEntries.removeValue(forKey: workspaceId)
  }

  private func exportContainer(
    _ call: FlutterMethodCall,
    result: @escaping FlutterResult
  ) {
    guard
      validProtocol(call),
      exportResult == nil,
      let arguments = call.arguments as? [String: Any],
      let sourcePath = arguments["sourcePath"] as? String,
      let fileName = arguments["fileName"] as? String,
      validLeaf(fileName),
      let sourceURL = validatedCreateCacheURL(sourcePath),
      let presenter = rootViewController()
    else {
      result(FlutterError(code: "export_unavailable", message: "Container export is unavailable.", details: nil))
      return
    }
    let picker = UIDocumentPickerViewController(
      forExporting: [sourceURL],
      asCopy: true
    )
    picker.delegate = self
    exportPicker = picker
    exportResult = result
    presenter.present(picker, animated: true)
  }

  private func validatedCreateCacheURL(_ value: String) -> URL? {
    guard
      let caches = FileManager.default.urls(
        for: .cachesDirectory,
        in: .userDomainMask
      ).first
    else { return nil }
    let root = caches
      .appendingPathComponent("veracrypt_create", isDirectory: true)
      .standardizedFileURL
      .resolvingSymlinksInPath()
    let candidate = URL(fileURLWithPath: value).standardizedFileURL
    let candidateValues = try? candidate.resourceValues(forKeys: [
      .isSymbolicLinkKey,
    ])
    let source = candidate.resolvingSymlinksInPath()
    let sourceValues = try? source.resourceValues(forKeys: [
      .isRegularFileKey,
    ])
    guard
      source.path.hasPrefix(root.path + "/"),
      source.path != root.path,
      candidateValues?.isSymbolicLink != true,
      sourceValues?.isRegularFile == true
    else { return nil }
    return source
  }

  private func validLeaf(_ value: String) -> Bool {
    guard
      !value.isEmpty,
      value.utf16.count <= 255,
      value != ".",
      value != "..",
      !value.contains("/"),
      !value.contains("\\")
    else { return false }
    return value.unicodeScalars.allSatisfy {
      $0.value >= 0x20 && $0.value != 0x7f
    }
  }

  private func rootViewController() -> UIViewController? {
    UIApplication.shared.connectedScenes
      .compactMap({ $0 as? UIWindowScene })
      .flatMap(\.windows)
      .first(where: { $0.isKeyWindow })?.rootViewController
  }

  private func completeExport(_ exported: Bool) {
    let result = exportResult
    exportResult = nil
    exportPicker = nil
    result?(["exported": exported])
  }

  func documentPicker(
    _ controller: UIDocumentPickerViewController,
    didPickDocumentsAt urls: [URL]
  ) {
    completeExport(!urls.isEmpty)
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    completeExport(false)
  }

  private func parseEntry(_ call: FlutterMethodCall)
    -> VeraCryptWorkspaceCatalogEntry?
  {
    guard let arguments = call.arguments as? [String: Any],
      let workspaceId = arguments["workspaceId"] as? String,
      let displayName = arguments["displayName"] as? String,
      let mimeType = arguments["mimeType"] as? String,
      let stageFileName = arguments["stageFileName"] as? String,
      let expires = arguments["expiresMicrosUtc"] as? NSNumber
    else { return nil }
    let entry = VeraCryptWorkspaceCatalogEntry(
      workspaceId: workspaceId,
      displayName: displayName,
      mimeType: mimeType,
      stageFileName: stageFileName,
      expiresMicrosUtc: expires.int64Value
    )
    return VeraCryptWorkspaceShared.isValid(entry) ? entry : nil
  }

  private func validProtocol(_ call: FlutterMethodCall) -> Bool {
    guard let arguments = call.arguments as? [String: Any],
      let version = arguments["protocolVersion"] as? NSNumber
    else { return false }
    return version.intValue == Self.protocolVersion
  }

  private func workspaceId(_ call: FlutterMethodCall) -> String? {
    guard let arguments = call.arguments as? [String: Any],
      let value = arguments["workspaceId"] as? String
    else { return nil }
    return value
  }

  private func presentDocumentInteraction(
    _ entry: VeraCryptWorkspaceCatalogEntry
  ) -> Bool {
    guard
      let rootViewController = UIApplication.shared.connectedScenes
        .compactMap({ $0 as? UIWindowScene })
        .flatMap(\.windows)
        .first(where: { $0.isKeyWindow })?.rootViewController,
      let stageURL = cacheStageURL(entry)
    else { return false }
    let controller = UIDocumentInteractionController(url: stageURL)
    controller.delegate = self
    documentControllers[entry.workspaceId] = controller
    let presented = controller.presentOpenInMenu(
      from: rootViewController.view.bounds,
      in: rootViewController.view,
      animated: true
    )
    if !presented {
      documentControllers.removeValue(forKey: entry.workspaceId)
    }
    return presented
  }

  private func presentDocumentPreview(
    _ entry: VeraCryptWorkspaceCatalogEntry
  ) -> Bool {
    guard let stageURL = cacheStageURL(entry) else { return false }
    let controller = UIDocumentInteractionController(url: stageURL)
    controller.delegate = self
    documentControllers[entry.workspaceId] = controller
    let presented = controller.presentPreview(animated: true)
    if !presented {
      documentControllers.removeValue(forKey: entry.workspaceId)
    }
    return presented
  }

  private func workspaceCacheRoot() -> URL? {
    FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first?
      .appendingPathComponent("veracrypt_workspaces", isDirectory: true)
      .standardizedFileURL
  }

  private func cacheStageURL(_ entry: VeraCryptWorkspaceCatalogEntry) -> URL? {
    guard let root = workspaceCacheRoot() else { return nil }
    let resolvedRoot = root.resolvingSymlinksInPath()
    let candidate = resolvedRoot
      .appendingPathComponent(entry.workspaceId, isDirectory: true)
      .appendingPathComponent(entry.stageFileName, isDirectory: false)
      .standardizedFileURL
    let candidateValues = try? candidate.resourceValues(forKeys: [
      .isSymbolicLinkKey,
    ])
    let stage = candidate.resolvingSymlinksInPath()
    let stageValues = try? stage.resourceValues(forKeys: [
      .isRegularFileKey,
    ])
    guard
      stage.path.hasPrefix(resolvedRoot.path + "/"),
      candidateValues?.isSymbolicLink != true,
      stageValues?.isRegularFile == true
    else { return nil }
    return stage
  }

  private func fallbackCapabilities() -> [String: Any?] {
    [
      "protocolVersion": Self.protocolVersion,
      "providerKind": "none",
      "rootPath": NSNull(),
      "supportsExternalEditing": false,
      "supportsProviderNotifications": false,
    ]
  }

  func documentInteractionControllerViewControllerForPreview(
    _ controller: UIDocumentInteractionController
  ) -> UIViewController {
    UIApplication.shared.connectedScenes
      .compactMap({ $0 as? UIWindowScene })
      .flatMap(\.windows)
      .first(where: { $0.isKeyWindow })?.rootViewController
      ?? UIViewController()
  }

  func documentInteractionControllerDidDismissOpenInMenu(
    _ controller: UIDocumentInteractionController
  ) {
    releaseDocumentController(controller)
  }

  func documentInteractionControllerDidEndPreview(
    _ controller: UIDocumentInteractionController
  ) {
    releaseDocumentController(controller)
  }

  func documentInteractionController(
    _ controller: UIDocumentInteractionController,
    didEndSendingToApplication application: String?
  ) {
    releaseDocumentController(controller)
  }

  private func releaseDocumentController(
    _ controller: UIDocumentInteractionController
  ) {
    documentControllers = documentControllers.filter { _, candidate in
      candidate !== controller
    }
  }
}
