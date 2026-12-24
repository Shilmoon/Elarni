import CryptoKit
import Foundation
import Security

extension SubscriptionSecretAccess {
  /// Every check has the catalog's key, always the same one, and its own Keychain fixture never sees it.
  func withCatalogKey() -> SubscriptionSecretAccess {
    func isKey(_ query: CFDictionary) -> Bool { (query as NSDictionary)[kSecAttrAccount] as? String == CatalogSeal.keyRef }
    var access = self
    let key = Data(repeating: 7, count: 32), copy = self.copy, add = self.add
    access.copy = { query, output in
      guard isKey(query) else { return copy(query, output) }
      output?.pointee = key as CFData
      return errSecSuccess
    }
    access.add = { query, output in isKey(query) ? errSecDuplicateItem : add(query, output) }
    return access
  }

  static let catalogKeyOnly = SubscriptionSecretAccess(
    add: { _, _ in errSecInteractionNotAllowed }, copy: { _, _ in errSecInteractionNotAllowed },
    update: { _, _ in errSecInteractionNotAllowed }, delete: { _ in errSecInteractionNotAllowed },
    accessGroup: { "TEST.com.elarni.mac.shared" }).withCatalogKey()
}

extension RoutingStore {
  convenience init(directory: URL) throws { try self.init(directory: directory, secretAccess: .catalogKeyOnly) }
}

/// What a store of these checks saved in `file`, or the file as it is when it was not sealed.
func savedCatalog(_ file: URL) throws -> Data {
  guard let saved = try CatalogSeal(.catalogKeyOnly).read(file) else { throw CocoaError(.fileNoSuchFile) }
  return saved.data
}
