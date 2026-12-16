import FileProvider
import Foundation

final class VeraCryptFileProviderEnumerator: NSObject, NSFileProviderEnumerator {
  private let containerIdentifier: NSFileProviderItemIdentifier

  init(containerIdentifier: NSFileProviderItemIdentifier) {
    self.containerIdentifier = containerIdentifier
    super.init()
  }

  func enumerateItems(
    for observer: NSFileProviderEnumerationObserver,
    startingAt page: NSFileProviderPage
  ) {
    guard containerIdentifier == .rootContainer else {
      observer.finishEnumerating(upTo: nil)
      return
    }
    let items = currentItems()
    observer.didEnumerate(items)
    observer.finishEnumerating(upTo: nil)
  }

  func enumerateChanges(
    for observer: NSFileProviderChangeObserver,
    from syncAnchor: NSFileProviderSyncAnchor
  ) {
    observer.didUpdate(currentItems())
    observer.finishEnumeratingChanges(
      upTo: NSFileProviderSyncAnchor(rawValue: currentAnchorData()),
      moreComing: false
    )
  }

  func currentSyncAnchor(completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void) {
    completionHandler(NSFileProviderSyncAnchor(rawValue: currentAnchorData()))
  }

  func invalidate() {}

  private func currentItems() -> [NSFileProviderItem] {
    VeraCryptWorkspaceShared.loadCatalog().values.compactMap { entry in
      guard !entry.isExpired,
        let stage = try? VeraCryptWorkspaceShared.stageURL(for: entry)
      else { return nil }
      return VeraCryptFileProviderItem(entry: entry, stageURL: stage)
    }
  }

  private func currentAnchorData() -> Data {
    Data(String(Int64(Date().timeIntervalSince1970 * 1_000_000)).utf8)
  }
}
