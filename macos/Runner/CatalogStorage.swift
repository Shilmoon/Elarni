import Darwin
import Foundation

/// Why the saved catalog did not open, in the desktop core's codes: `storage_corrupt` when what was saved
/// can never be read again, the only failure a reset sets aside, and `storage_unavailable` for a failed
/// read, a permission or a folder that a later open may still get past.
struct StorageFailure: Error, Equatable {
  static let corrupt = "storage_corrupt"
  static let unavailable = "storage_unavailable"
  let code: String
  var resettable: Bool { code == Self.corrupt }

  init(code: String) { self.code = code }

  /// Classifies an error thrown while the stores open.
  static func classify(_ error: Error) -> StorageFailure { StorageFailure(error) }

  init(_ error: Error) {
    if let failure = error as? StorageFailure {
      code = failure.code
      return
    }
    var corrupt = error is DecodingError || (error as? SubscriptionError) == .invalidCatalog
    if case .invalidCatalog? = error as? RoutingStoreError { corrupt = true }
    code = corrupt ? Self.corrupt : Self.unavailable
  }
}

/// The Apple app's saved catalog, and its reset: a file that cannot be read again is renamed in its own
/// folder, never deleted and never over another file, so that the next open starts empty. Keychain items
/// and settings stay.
struct CatalogStorage {
  /// `subscriptions-v1.json` and its journal `refresh-transaction-v1.json` (SubscriptionStore).
  let directory: URL
  /// `routing-v1.json` (RoutingStore).
  let routingDirectory: URL
  var now: () -> Date = Date.init

#if os(macOS)
  /// The folders SubscriptionStore() and RoutingStore() open on macOS when given none.
  static func standard() throws -> CatalogStorage {
    let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                              appropriateFor: nil, create: false)
    guard let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.com.elarni.mac") else {
      throw RoutingStoreError.sharedContainerUnavailable
    }
    return CatalogStorage(directory: support.appendingPathComponent("Elarni", isDirectory: true),
                          routingDirectory: group.appendingPathComponent("Routing", isDirectory: true))
  }
#endif

  /// Opens with `open`, which opens the catalog as the app does, its routing store first, and sets aside
  /// what fails as `storage_corrupt` until it opens: the routing file when it does not open alone, else
  /// the catalog and its journal. Returns the new name of the catalog (of its journal when only that
  /// existed), else of the routing file; nil when it opened at once. Any other failure is thrown.
  @MainActor
  func reset(open: () throws -> Void) throws -> String? {
    var routingName: String?
    var catalogNames: [String]?
    while true {
      let failure: StorageFailure
      do {
        try open()
        return catalogNames?.first ?? routingName
      } catch { failure = StorageFailure(error) }
      guard failure.resettable else { throw failure }
      let routing: StorageFailure?
      do {
        _ = try RoutingStore(directory: routingDirectory)
        routing = nil
      } catch { routing = StorageFailure(error) }
      if let routing {
        guard routing.resettable, routingName == nil else { throw routing }
        routingName = try setAside(routingDirectory.appendingPathComponent("routing-v1.json"))
      } else {
        // The routing store opens alone, so the failure is the catalog's.
        guard catalogNames == nil else { throw failure }
        catalogNames = try ["subscriptions-v1.json", "refresh-transaction-v1.json"].compactMap { name in
          let file = directory.appendingPathComponent(name)
          return FileManager.default.fileExists(atPath: file.path) ? try setAside(file) : nil
        }
      }
    }
  }

  /// Renames `file` to `<stem>.unreadable-<UTC time>[-N].<extension>` in its folder, as the desktop core
  /// names a catalog it sets aside, and returns the new name.
  func setAside(_ file: URL) throws -> String {
    let format = DateFormatter()
    format.locale = Locale(identifier: "en_US_POSIX")
    format.timeZone = TimeZone(identifier: "UTC")
    format.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
    let stamp = format.string(from: now())
    let stem = file.deletingPathExtension().lastPathComponent
    for attempt in 1...100 {
      let name = "\(stem).unreadable-\(stamp)\(attempt > 1 ? "-\(attempt)" : "").\(file.pathExtension)"
      // RENAME_EXCL fails on a name that exists, so no earlier file is ever replaced.
      if renamex_np(file.path, file.deletingLastPathComponent().appendingPathComponent(name).path,
                    UInt32(RENAME_EXCL)) == 0 {
        return name
      }
      guard errno == EEXIST else { break }
    }
    throw StorageFailure(code: StorageFailure.unavailable)
  }
}
