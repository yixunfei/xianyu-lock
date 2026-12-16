import Foundation
import MobileCoreServices
import FileProvider

final class VeraCryptFileProviderItem: NSObject, NSFileProviderItem {
  let entry: VeraCryptWorkspaceCatalogEntry
  let stageURL: URL

  init(entry: VeraCryptWorkspaceCatalogEntry, stageURL: URL) {
    self.entry = entry
    self.stageURL = stageURL
    super.init()
  }

  var itemIdentifier: NSFileProviderItemIdentifier {
    NSFileProviderItemIdentifier(entry.documentIdentifier)
  }

  var parentItemIdentifier: NSFileProviderItemIdentifier {
    .rootContainer
  }

  var filename: String { entry.displayName }

  var typeIdentifier: String {
    if let identifier = UTTypeCreatePreferredIdentifierForTag(
      kUTTagClassMIMEType,
      entry.mimeType as CFString,
      nil
    )?.takeRetainedValue() as String? {
      return identifier
    }
    return "public.data"
  }

  var capabilities: NSFileProviderItemCapabilities {
    [.allowsReading, .allowsWriting]
  }

  var documentSize: NSNumber? {
    let values = try? stageURL.resourceValues(forKeys: [.fileSizeKey])
    guard let size = values?.fileSize else { return nil }
    return NSNumber(value: size)
  }

  var contentModificationDate: Date? {
    guard
      let values = try? stageURL.resourceValues(
        forKeys: [.contentModificationDateKey]
      )
    else { return nil }
    return values.contentModificationDate
  }

  var creationDate: Date? {
    guard
      let values = try? stageURL.resourceValues(forKeys: [.creationDateKey])
    else { return nil }
    return values.creationDate
  }

  var isDownloaded: Bool { true }
  var isUploading: Bool { false }
  var isUploaded: Bool { true }
  var isDownloading: Bool { false }
}
