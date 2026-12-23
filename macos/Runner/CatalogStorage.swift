import Darwin
import Foundation

/// Why the saved catalog did not open, in the desktop core's codes: `storage_corrupt` when what was saved
/// can never be read again, the only failure a reset sets aside, and `storage_unavailable` for a failed
/// read, a permission or a folder that a later open may still get past.
struct StorageFailure: Error, Equatable {
  static let corrupt = "storage_corrupt"
  static let unavailable = "storage_unavailable"
  /// Saved by a newer build whose catalog schema this version cannot read; never resettable.
  static let unsupportedVersion = "storage_unsupported_version"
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
    if case .unsupportedSchemaVersion? = error as? RoutingStoreError {
      code = Self.unsupportedVersion
      return
    }
    if case .unsupportedSchemaVersion? = error as? SubscriptionError {
      code = Self.unsupportedVersion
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
  /// the journal first when present and then the catalog if opening still fails as `storage_corrupt`.
  /// Returns the new name of the catalog, else of its journal, else of the routing file; nil when it
  /// opened at once. Any other failure is thrown.
  @MainActor
  func reset(open: () throws -> Void) throws -> String? {
    var routingName: String?
    var journalName: String?
    var catalogName: String?
    while true {
      let failure: StorageFailure
      do {
        try open()
        return catalogName ?? journalName ?? routingName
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
        // The routing store opens alone, so the failure is the catalog's: set aside a corrupt journal
        // first so a valid subscriptions file beside it survives.
        let journal = directory.appendingPathComponent("refresh-transaction-v1.json")
        if journalName == nil, FileManager.default.fileExists(atPath: journal.path) {
          journalName = try setAside(journal)
        } else {
          guard catalogName == nil else { throw failure }
          let catalog = directory.appendingPathComponent("subscriptions-v1.json")
          guard FileManager.default.fileExists(atPath: catalog.path) else { throw failure }
          catalogName = try setAside(catalog)
        }
      }
    }
  }

  /// Renames `file` to `<stem>.unreadable-<UTC time>[-N].<extension>` in its folder, as the desktop core
  /// names a catalog it sets aside, and returns the new name. With `copy` the file stays, and a copy takes that name.
  func setAside(_ file: URL, copy: Bool = false) throws -> String {
    let format = DateFormatter()
    format.locale = Locale(identifier: "en_US_POSIX")
    format.timeZone = TimeZone(identifier: "UTC")
    format.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
    let stamp = format.string(from: now())
    let stem = file.deletingPathExtension().lastPathComponent
    for attempt in 1...100 {
      let name = "\(stem).unreadable-\(stamp)\(attempt > 1 ? "-\(attempt)" : "").\(file.pathExtension)"
      let target = file.deletingLastPathComponent().appendingPathComponent(name).path
      // Both fail on a name that exists, so no earlier file is ever replaced.
      if (copy ? copyfile(file.path, target, nil, copyfile_flags_t(COPYFILE_ALL | COPYFILE_EXCL))
            : renamex_np(file.path, target, UInt32(RENAME_EXCL))) == 0 {
        return name
      }
      guard errno == EEXIST else { break }
    }
    throw StorageFailure(code: StorageFailure.unavailable)
  }
}
