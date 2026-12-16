import Foundation

struct VeraCryptWorkspaceCatalogEntry: Codable, Equatable {
  let workspaceId: String
  let displayName: String
  let mimeType: String
  let stageFileName: String
  let expiresMicrosUtc: Int64

  var documentIdentifier: String { "workspace:\(workspaceId)" }

  var isExpired: Bool {
    Int64(Date().timeIntervalSince1970 * 1_000_000) >= expiresMicrosUtc
  }
}

enum VeraCryptWorkspaceShared {
  private enum ValidationError: Error {
    case invalidCatalogEntry
    case invalidWorkspaceId
  }

  static let appGroupIdentifier =
    "group.app.vocabulary.cipherVaultToolbox.veracrypt"
  static let domainIdentifier =
    "app.vocabulary.cipherVaultToolbox.veracrypt.workspaces"
  static let rootDirectoryName = "veracrypt_workspaces"
  static let catalogDefaultsKey = "veracryptWorkspaceCatalogV1"
  static let maximumWorkspaceCount = 256

  private static let workspaceIdPattern =
    try! NSRegularExpression(pattern: "^[A-Za-z0-9_-]{22}$")

  static func rootDirectory(fileManager: FileManager = .default) throws -> URL {
    guard
      let container = fileManager.containerURL(
        forSecurityApplicationGroupIdentifier: appGroupIdentifier
      )
    else {
      throw CocoaError(.fileNoSuchFile)
    }
    let root = container.appendingPathComponent(rootDirectoryName, isDirectory: true)
    try ensureDirectory(root, fileManager: fileManager)
    return root.standardizedFileURL
  }

  static func loadCatalog() -> [String: VeraCryptWorkspaceCatalogEntry] {
    guard
      let defaults = UserDefaults(suiteName: appGroupIdentifier),
      let data = defaults.data(forKey: catalogDefaultsKey),
      data.count <= 256 * 1024,
      let decoded = try? JSONDecoder().decode(
        [String: VeraCryptWorkspaceCatalogEntry].self,
        from: data
      )
    else {
      return [:]
    }
    let nowMicrosUtc = Int64(Date().timeIntervalSince1970 * 1_000_000)
    return decoded.filter { key, entry in
      key == entry.workspaceId
        && isValid(entry)
        && entry.expiresMicrosUtc > nowMicrosUtc
    }
  }

  @discardableResult
  static func publish(_ entry: VeraCryptWorkspaceCatalogEntry) throws -> Bool {
    guard isValid(entry) else {
      throw ValidationError.invalidCatalogEntry
    }
    _ = try stageURL(for: entry)
    var catalog = loadCatalog()
    if catalog[entry.workspaceId] == nil && catalog.count >= maximumWorkspaceCount {
      throw CocoaError(.fileWriteOutOfSpace)
    }
    catalog[entry.workspaceId] = entry
    return try saveCatalog(catalog)
  }

  @discardableResult
  static func revoke(workspaceId: String) throws -> Bool {
    guard isValidWorkspaceId(workspaceId) else {
      throw ValidationError.invalidWorkspaceId
    }
    var catalog = loadCatalog()
    catalog.removeValue(forKey: workspaceId)
    return try saveCatalog(catalog)
  }

  static func entry(forDocumentIdentifier identifier: String)
    -> VeraCryptWorkspaceCatalogEntry?
  {
    guard identifier.hasPrefix("workspace:") else { return nil }
    let workspaceId = String(identifier.dropFirst("workspace:".count))
    guard isValidWorkspaceId(workspaceId) else { return nil }
    return loadCatalog()[workspaceId]
  }

  static func stageURL(for entry: VeraCryptWorkspaceCatalogEntry) throws -> URL {
    guard isValid(entry) else {
      throw ValidationError.invalidCatalogEntry
    }
    let root = try rootDirectory()
    let workspace = root.appendingPathComponent(
      entry.workspaceId,
      isDirectory: true
    )
    try requireSafeDirectory(workspace, inside: root)
    try applyCompleteProtection(workspace)
    try excludeFromBackup(workspace)
    let stage = workspace.appendingPathComponent(
      entry.stageFileName,
      isDirectory: false
    )
    try requireSafeRegularFile(stage, inside: workspace)
    try applyCompleteProtection(stage)
    try excludeFromBackup(stage)
    return stage.standardizedFileURL
  }

  static func markDirty(for entry: VeraCryptWorkspaceCatalogEntry) throws {
    let stage = try stageURL(for: entry)
    let marker = stage.deletingLastPathComponent()
      .appendingPathComponent(".dirty.v1", isDirectory: false)
    if FileManager.default.fileExists(atPath: marker.path) {
      try applyCompleteProtection(marker)
      try excludeFromBackup(marker)
      return
    }
    let payload = Data(
      String(Int64(Date().timeIntervalSince1970 * 1_000_000)).utf8
    )
    guard FileManager.default.createFile(
      atPath: marker.path,
      contents: payload,
      attributes: [.protectionKey: FileProtectionType.complete]
    ) else {
      throw CocoaError(.fileWriteUnknown)
    }
    try applyCompleteProtection(marker)
    try excludeFromBackup(marker)
  }

  static func isValid(_ entry: VeraCryptWorkspaceCatalogEntry) -> Bool {
    isValidWorkspaceId(entry.workspaceId)
      && isValidLeaf(entry.stageFileName)
      && isValidText(entry.displayName, maximum: 255)
      && isValidMimeType(entry.mimeType)
      && entry.expiresMicrosUtc > 0
  }

  private static func saveCatalog(
    _ catalog: [String: VeraCryptWorkspaceCatalogEntry]
  ) throws -> Bool {
    guard catalog.count <= maximumWorkspaceCount else {
      throw CocoaError(.fileWriteOutOfSpace)
    }
    let data = try JSONEncoder().encode(catalog)
    guard data.count <= 256 * 1024,
      let defaults = UserDefaults(suiteName: appGroupIdentifier)
    else {
      throw CocoaError(.fileWriteOutOfSpace)
    }
    defaults.set(data, forKey: catalogDefaultsKey)
    return defaults.synchronize()
  }

  private static func ensureDirectory(
    _ url: URL,
    fileManager: FileManager
  ) throws {
    var isDirectory: ObjCBool = false
    if fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory) {
      guard isDirectory.boolValue else { throw CocoaError(.fileWriteFileExists) }
    } else {
      try fileManager.createDirectory(
        at: url,
        withIntermediateDirectories: true,
        attributes: [.protectionKey: FileProtectionType.complete]
      )
    }
    try applyCompleteProtection(url, fileManager: fileManager)
    try excludeFromBackup(url)
  }

  private static func applyCompleteProtection(
    _ url: URL,
    fileManager: FileManager = .default
  ) throws {
    try fileManager.setAttributes(
      [.protectionKey: FileProtectionType.complete],
      ofItemAtPath: url.path
    )
  }

  private static func excludeFromBackup(_ url: URL) throws {
    var resourceValues = URLResourceValues()
    resourceValues.isExcludedFromBackup = true
    var mutableURL = url
    try mutableURL.setResourceValues(resourceValues)
  }

  private static func requireSafeDirectory(_ url: URL, inside parent: URL) throws {
    let values = try url.resourceValues(forKeys: [
      .isDirectoryKey,
      .isSymbolicLinkKey,
    ])
    guard values.isDirectory == true, values.isSymbolicLink != true else {
      throw CocoaError(.fileReadUnsupportedScheme)
    }
    try requireContained(url, inside: parent)
  }

  private static func requireSafeRegularFile(_ url: URL, inside parent: URL) throws {
    let values = try url.resourceValues(forKeys: [
      .isRegularFileKey,
      .isSymbolicLinkKey,
    ])
    guard values.isRegularFile == true, values.isSymbolicLink != true else {
      throw CocoaError(.fileReadUnsupportedScheme)
    }
    try requireContained(url, inside: parent)
  }

  private static func requireContained(_ url: URL, inside parent: URL) throws {
    let resolvedParent = parent.resolvingSymlinksInPath().standardizedFileURL
    let resolved = url.resolvingSymlinksInPath().standardizedFileURL
    let prefix = resolvedParent.path.hasSuffix("/")
      ? resolvedParent.path
      : resolvedParent.path + "/"
    guard resolved.path.hasPrefix(prefix) else {
      throw CocoaError(.fileReadUnsupportedScheme)
    }
  }

  private static func isValidWorkspaceId(_ value: String) -> Bool {
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    return workspaceIdPattern.firstMatch(in: value, range: range) != nil
  }

  private static func isValidLeaf(_ value: String) -> Bool {
    !value.isEmpty
      && value.utf16.count <= 255
      && value != "."
      && value != ".."
      && !value.contains("/")
      && !value.contains("\\")
      && !value.contains("\0")
  }

  private static func isValidText(_ value: String, maximum: Int) -> Bool {
    !value.isEmpty
      && value.utf16.count <= maximum
      && value.unicodeScalars.allSatisfy { scalar in
        scalar.value >= 0x20 && scalar.value != 0x7f
      }
  }

  private static func isValidMimeType(_ value: String) -> Bool {
    value.utf8.count >= 3
      && value.utf8.count <= 127
      && value.filter { $0 == "/" }.count == 1
      && value.unicodeScalars.allSatisfy { scalar in
        scalar.value >= 0x21 && scalar.value <= 0x7e && scalar.value != 0x5c
      }
  }
}
