import CryptoKit
import Darwin
import Foundation
import Security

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

/// Keeps the catalog, its journal and the routing file unreadable outside this device, as in a device backup: they
/// are sealed as the Linux core seals its catalog (`RVL1`, then the nonce, ciphertext and tag of AES-256-GCM), with a
/// key that this device's Keychain does not give away.
///
/// Only the app reads these files; the tunnel extension and the widget do not. The key is an item like those of the
/// servers, readable from the first unlock after a start on. iOS opens the files themselves no earlier, so a Keychain
/// that has no key for a file just read has lost it, and any other failure is one that may pass.
final class CatalogSeal {
  /// The key that sealed a file is not in this device's Keychain: the backup of another device.
  private struct KeyMissing: Error {}

  private struct Envelope: Codable {
    /// Above every version that a plain file has. An app from before the encryption opens the routing file first, reads
    /// this beside the lists it expects there, and takes the file for a newer version's, which it offers no reset for.
    static let version = 3
    var schemaVersion = Envelope.version
    var subscriptions: [String]? = []
    var profiles: [String]? = []
    var assignments: [String: String]? = [:]
    /// Tells a damaged file from one that another device's key sealed.
    let key: String
    let sealed: Data
  }

  static let keyRef = "catalog.key"
  private static let header = Data("RVL1".utf8)
  private let access: SubscriptionSecretAccess
  private var known: SymmetricKey?

  init(_ access: SubscriptionSecretAccess) { self.access = access }

  /// What `url` holds and whether it was sealed; nil when there is no file.
  func read(_ url: URL) throws -> (data: Data, sealed: Bool)? {
    guard FileManager.default.fileExists(atPath: url.path) else { return nil }
    let saved = try Data(contentsOf: url)
    guard let envelope = try? JSONDecoder().decode(Envelope.self, from: saved) else { return (saved, false) }
    guard envelope.schemaVersion == Envelope.version else { throw StorageFailure(code: StorageFailure.unsupportedVersion) }
    guard let key = try savedKey() else { throw KeyMissing() }
    guard envelope.sealed.starts(with: Self.header),
          let box = try? AES.GCM.SealedBox(combined: envelope.sealed.dropFirst(Self.header.count)),
          let data = try? AES.GCM.open(box, using: key, authenticating: Self.header) else {
      if envelope.key != Self.name(of: key) { throw KeyMissing() }
      throw StorageFailure(code: StorageFailure.corrupt)
    }
    return (data, true)
  }

  /// `read` for a start: a file without its key moves aside, never deleted, and the app starts without it. Its
  /// `journal` moves first, sealed or not: replayed, now or at a later start, it would bring back what the file held.
  func open(_ url: URL, journal: URL? = nil) throws -> (data: Data, sealed: Bool)? {
    do { return try read(url) } catch is KeyMissing {
      let folder = url.deletingLastPathComponent()
      let storage = CatalogStorage(directory: folder, routingDirectory: folder, secretAccess: access)
      if let journal, FileManager.default.fileExists(atPath: journal.path) { _ = try storage.setAside(journal) }
      _ = try storage.setAside(url)
      return nil
    }
  }

  /// Replaces the file whole, so a write that is cut off leaves the earlier one.
  func write(_ data: Data, to url: URL) throws {
    let key = try savedKey() ?? newKey()
    let sealed = try AES.GCM.seal(data, using: key, authenticating: Self.header)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.withoutEscapingSlashes]
    // The nonce has the usual length, so there is a combined form.
    try encoder.encode(Envelope(key: Self.name(of: key), sealed: Self.header + sealed.combined!)).write(to: url, options: [.atomic])
  }

  /// Seals what an older version left readable: `url`, which the caller has just opened, its copies set aside and the
  /// rest of a write that was cut off. What fails now, as on a full disk, stays as it is until the next start.
  func migrate(_ url: URL, _ saved: (data: Data, sealed: Bool)?) {
    if let saved, !saved.sealed { try? write(saved.data, to: url) }
    let folder = url.deletingLastPathComponent(), aside = CatalogStorage.asidePrefix(of: url)
    for name in (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? [] {
      let file = folder.appendingPathComponent(name)
      if name.hasPrefix(aside) {
        if let copy = try? read(file), !copy.sealed { try? write(copy.data, to: file) }
      } else if name.hasPrefix(url.lastPathComponent + ".sb-") || name.hasPrefix(".dat.nosync"),
                let changed = try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
                changed.timeIntervalSinceNow < -60 {
        // Foundation's temporary file of an atomic write; no write takes a minute.
        try? FileManager.default.removeItem(at: file)
      }
    }
  }

  /// Of the contents, which a file keeps when it is sealed again.
  func digest(of url: URL) -> String? {
    guard let saved = try? read(url) else { return nil }
    return SHA256.hash(data: saved.data).map { String(format: "%02x", $0) }.joined()
  }

  private static func name(of key: SymmetricKey) -> String {
    key.withUnsafeBytes { SHA256.hash(data: Data($0)) }.prefix(8).map { String(format: "%02x", $0) }.joined()
  }

  /// The key, or nil when the Keychain has none; one that cannot be read now throws.
  private func savedKey() throws -> SymmetricKey? {
    if let known { return known }
    guard let data = try access.read(ref: Self.keyRef) else { return nil }
    guard data.count == 32 else { throw SubscriptionError.keychainFailure }
    known = SymmetricKey(data: data)
    return known
  }

  private func newKey() throws -> SymmetricKey {
    let key = SymmetricKey(size: .bits256)
    // An item that is there after all is never replaced.
    guard try access.store(key.withUnsafeBytes { Data($0) }, ref: Self.keyRef) == errSecSuccess else {
      guard let saved = try savedKey() else { throw SubscriptionError.keychainFailure }
      return saved
    }
    known = key
    return key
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
  var secretAccess = SubscriptionSecretAccess()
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
        _ = try RoutingStore(directory: routingDirectory, secretAccess: secretAccess)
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

  static func asidePrefix(of file: URL) -> String { file.deletingPathExtension().lastPathComponent + ".unreadable-" }

  /// Renames `file` to `<stem>.unreadable-<UTC time>[-N].<extension>` in its folder, as the desktop core
  /// names a catalog it sets aside, and returns the new name. With `copy` the file stays, and a copy takes that name.
  func setAside(_ file: URL, copy: Bool = false) throws -> String {
    let format = DateFormatter()
    format.locale = Locale(identifier: "en_US_POSIX")
    format.timeZone = TimeZone(identifier: "UTC")
    format.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
    let stamp = format.string(from: now())
    for attempt in 1...100 {
      let name = "\(Self.asidePrefix(of: file))\(stamp)\(attempt > 1 ? "-\(attempt)" : "").\(file.pathExtension)"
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
