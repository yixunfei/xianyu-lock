import FileProvider
import Foundation

final class VeraCryptFileProviderRootItem: NSObject, NSFileProviderItem {
  var itemIdentifier: NSFileProviderItemIdentifier { .rootContainer }
  var parentItemIdentifier: NSFileProviderItemIdentifier { .rootContainer }
  var filename: String { "VeraCrypt workspaces" }
  var typeIdentifier: String { "public.folder" }
  var capabilities: NSFileProviderItemCapabilities { [.allowsReading] }
}

final class VeraCryptFileProviderExtension: NSFileProviderExtension {
  private let fileManager = FileManager.default

  override func item(
    for identifier: NSFileProviderItemIdentifier
  ) throws -> NSFileProviderItem {
    if identifier == .rootContainer {
      return VeraCryptFileProviderRootItem()
    }
    guard
      let entry = VeraCryptWorkspaceShared.entry(forDocumentIdentifier: identifier.rawValue),
      !entry.isExpired,
      let stage = try? VeraCryptWorkspaceShared.stageURL(for: entry)
    else {
      throw CocoaError(.fileNoSuchFile)
    }
    return VeraCryptFileProviderItem(entry: entry, stageURL: stage)
  }

  override func enumerator(
    for containerItemIdentifier: NSFileProviderItemIdentifier
  ) throws -> NSFileProviderEnumerator {
    guard containerItemIdentifier == .rootContainer else {
      throw CocoaError(.fileNoSuchFile)
    }
    return VeraCryptFileProviderEnumerator(
      containerIdentifier: containerItemIdentifier
    )
  }

  override func persistentIdentifierForItem(at url: URL) -> NSFileProviderItemIdentifier? {
    let name = url.lastPathComponent
    guard name.hasPrefix("workspace-") else { return nil }
    let workspaceId = String(name.dropFirst("workspace-".count))
    guard workspaceId.range(of: "^[A-Za-z0-9_-]{22}$", options: .regularExpression) != nil
    else { return nil }
    return NSFileProviderItemIdentifier("workspace:\(workspaceId)")
  }

  override func urlForItem(
    withPersistentIdentifier identifier: NSFileProviderItemIdentifier
  ) -> URL? {
    guard let workspaceId = workspaceId(for: identifier) else { return nil }
    return documentStorageURL.appendingPathComponent(
      "workspace-\(workspaceId)",
      isDirectory: false
    )
  }

  override func providePlaceholder(
    at url: URL,
    completionHandler: @escaping (Error?) -> Void
  ) {
    // Keep the metadata lookup bounded to the validated catalog entry and
    // never expose the stage path itself.
    do {
      guard let identifier = persistentIdentifierForItem(at: url) else {
        throw CocoaError(.fileNoSuchFile)
      }
      let placeholder = NSFileProviderManager.placeholderURL(for: url)
      let metadata = try item(for: identifier)
      try NSFileProviderManager.writePlaceholder(
        at: placeholder,
        withMetadata: metadata
      )
      completionHandler(nil)
    } catch {
      completionHandler(error)
    }
  }

  override func startProvidingItem(
    at url: URL,
    completionHandler: @escaping (Error?) -> Void
  ) {
    do {
      guard let identifier = persistentIdentifierForItem(at: url),
        let entry = VeraCryptWorkspaceShared.entry(
          forDocumentIdentifier: identifier.rawValue
        ),
        !entry.isExpired
      else { throw CocoaError(.fileNoSuchFile) }
      let stage = try VeraCryptWorkspaceShared.stageURL(for: entry)
      if fileManager.fileExists(atPath: url.path) {
        try fileManager.removeItem(at: url)
      }
      try fileManager.copyItem(at: stage, to: url)
      try applyPrivateFilePolicy(to: url)
      completionHandler(nil)
    } catch {
      completionHandler(error)
    }
  }

  override func stopProvidingItem(at url: URL) {
    switch syncProviderCopy(at: url) {
    case .synchronized, .discardable:
      try? fileManager.removeItem(at: url)
    case .retryRequired:
      // Preserve the provider copy when a transient synchronization failure
      // could otherwise discard the user's only externally edited version.
      break
    }
  }

  override func itemChanged(at url: URL) {
    _ = syncProviderCopy(at: url)
  }

  override func deleteItem(
    withIdentifier itemIdentifier: NSFileProviderItemIdentifier,
    completionHandler: @escaping (Error?) -> Void
  ) {
    completionHandler(CocoaError(.fileWriteNoPermission))
  }

  private func syncProviderCopy(at url: URL) -> ProviderCopySyncResult {
    guard fileManager.fileExists(atPath: url.path) else {
      return .discardable
    }
    guard
      let identifier = persistentIdentifierForItem(at: url),
      let entry = VeraCryptWorkspaceShared.entry(
        forDocumentIdentifier: identifier.rawValue
      ),
      !entry.isExpired
    else { return .discardable }
    do {
      let values = try url.resourceValues(forKeys: [
        .isRegularFileKey,
        .isSymbolicLinkKey,
      ])
      guard values.isRegularFile == true, values.isSymbolicLink != true else {
        return .discardable
      }
      let stage = try VeraCryptWorkspaceShared.stageURL(for: entry)
      let temporary = stage.deletingLastPathComponent()
        .appendingPathComponent(
          ".provider-\(UUID().uuidString).pending",
          isDirectory: false
        )
      defer {
        if fileManager.fileExists(atPath: temporary.path) {
          try? fileManager.removeItem(at: temporary)
        }
      }
      try fileManager.copyItem(at: url, to: temporary)
      try applyPrivateFilePolicy(to: temporary)
      _ = try fileManager.replaceItemAt(stage, withItemAt: temporary)
      try VeraCryptWorkspaceShared.markDirty(for: entry)
      return .synchronized
    } catch {
      // Keep the last known stage untouched; the Flutter manager will report
      // the provider change as a conflict if it cannot be synchronized.
      return .retryRequired
    }
  }

  private func workspaceId(
    for identifier: NSFileProviderItemIdentifier
  ) -> String? {
    guard identifier.rawValue.hasPrefix("workspace:") else { return nil }
    let value = String(identifier.rawValue.dropFirst("workspace:".count))
    return value.range(of: "^[A-Za-z0-9_-]{22}$", options: .regularExpression) == nil
      ? nil
      : value
  }

  private func applyPrivateFilePolicy(to url: URL) throws {
    try fileManager.setAttributes(
      [.protectionKey: FileProtectionType.complete],
      ofItemAtPath: url.path
    )
    var resourceValues = URLResourceValues()
    resourceValues.isExcludedFromBackup = true
    var mutableURL = url
    try mutableURL.setResourceValues(resourceValues)
  }

  private enum ProviderCopySyncResult {
    case synchronized
    case discardable
    case retryRequired
  }

}
