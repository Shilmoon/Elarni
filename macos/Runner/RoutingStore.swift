import CryptoKit
import Foundation
import Security

enum RoutingStoreError: Error {
  case invalidCatalog
  case invalidImport
  case notFound
  case noSelectedSubscription
  case sharedContainerUnavailable
  // Selectors whose codes the geofiles lack although a Proxy rule or another reference needs them.
  case missingGeodata([String])
  case routeModelTooLarge
  // A geofile the core would load whole is over maxGeofileBytes.
  case geofileTooLarge
}
struct RuntimeRoutingRevision: Equatable {
  let name: String
  let digest: String
  let assetRevision: String?
}
@MainActor
final class RoutingStore {
#if os(iOS)
  // The iOS extension parses and copies the route model several times within about 50 MB.
  // shortcut: estimated, not measured on a device; measure the extension's peak memory at connect and adjust.
  static let maxRouteModelBytes = 2 * 1024 * 1024
#else
  static let maxRouteModelBytes = 8 * 1024 * 1024
#endif
  // The core reads each geofile whole; a downloaded original may be up to libXray's geo.MaxSourceBytes.
  nonisolated static let maxGeofileBytes = 64 * 1024 * 1024
  nonisolated static let maxOriginalGeofileBytes = 256 * 1024 * 1024
  nonisolated static let geofileTooLargeMessage = "A geofile is over 64 MB, which the core cannot load whole. " +
    "Turn on Reduce routing-data size for this profile or use a smaller geofile."
  private var staging = false

  func beginStaging() throws -> Data {
    guard !staging else { throw RoutingStoreError.invalidCatalog }
    let before = try checkpoint()
    staging = true
    return before
  }

  func endStaging(_ before: Data) throws {
    catalog = try JSONDecoder().decode(RoutingCatalog.self, from: before)
    staging = false
  }

  func previewRoutes(subscriptionID: String) throws -> [String: Any]? {
    guard let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id && $0.enabled }) else { return nil }
    return try JSONSerialization.jsonObject(with: record.routeModel) as? [String: Any]
  }

  /// The routes previewRoutes returns, as sorted-key JSON with its digest: what the revisions of a subscription's
  /// servers hash. A route model may be megabytes, so it is parsed and written again only after it changed.
  func previewRouteKey(subscriptionID: String) throws -> (sorted: Data, digest: String) {
    guard let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id && $0.enabled }) else { return Self.noRoutes }
    if let kept = routeKeys[id], kept.model == record.routeModel { return (kept.sorted, kept.digest) }
    let routes = try JSONSerialization.jsonObject(with: record.routeModel) as? [String: Any]
    let sorted = try JSONSerialization.data(withJSONObject: routes ?? [:], options: [.sortedKeys])
    let digest = Data(SHA256.hash(data: sorted)).base64EncodedString()
    routeKeys = routeKeys.filter { key, _ in catalog.profiles.contains { $0.id == key } }
    routeKeys[id] = (record.routeModel, sorted, digest)
    return (sorted, digest)
  }
  private var routeKeys: [String: (model: Data, sorted: Data, digest: String)] = [:]
  private static let noRoutes = (sorted: Data("{}".utf8), digest: Data(SHA256.hash(data: Data("{}".utf8))).base64EncodedString())

  func previewAssetRevision(subscriptionID: String) -> String? {
    guard let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id && $0.enabled }) else { return nil }
    return record.assetRevision
  }
#if os(iOS)
  private static var appGroup: String { IOSPlatform.appGroup }
#else
  private static let appGroup = "group.com.elarni.mac"
#endif
  private var catalog: RoutingCatalog
  private let catalogURL: URL
  private let revisionsURL: URL
  private let assetsURL: URL
  private var refreshingGeofiles = Set<String>()
  // A failed publication restores the old record, which is due again at once;
  // without this backoff maintenance re-downloads the geofiles in a tight loop.
  private var geofileRetryAfter: [String: Date] = [:]
  private var pendingAssetRevisions: [String: Set<String>] = [:]
  private var managedTasks: [String: Task<Void, Error>] = [:]
  var publishManaged: ((ManagedCandidate) async throws -> Void)?
  var now: () -> Date = Date.init
  var jitter: () -> Double = { Double.random(in: -1...1) }
  // Saves the download to the given file. Given the stored file's validators, false means that file is current.
  var fetchGeofile: (URL, GeofileValidators?, URL) async throws -> (downloaded: Bool, validators: GeofileValidators?) = { url, stored, file in
    try await RoutingResourceFetcher.fetchGeofile(url, stored: stored, to: file)
  }
  // The server configs of these subscriptions; their own rules may name geodata codes.
  var serverConfigs: ([String]) throws -> [Any] = { _ in [] }
  // Their secret references, which change whenever a config does; reading them costs nothing.
  var serverRefs: ([String]) -> [String] = { _ in [] }

  init(directory: URL? = nil) throws {
    let root: URL
    if let directory {
      root = directory
    } else {
      guard let container = FileManager.default.containerURL(
        forSecurityApplicationGroupIdentifier: Self.appGroup
      ) else { throw RoutingStoreError.sharedContainerUnavailable }
      root = container.appendingPathComponent("Routing", isDirectory: true)
    }
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    revisionsURL = root.appendingPathComponent("Revisions", isDirectory: true)
    try FileManager.default.createDirectory(at: revisionsURL, withIntermediateDirectories: true)
    assetsURL = root.appendingPathComponent("Assets", isDirectory: true)
    try FileManager.default.createDirectory(at: assetsURL, withIntermediateDirectories: true)
    catalogURL = root.appendingPathComponent("routing-v1.json")
    if FileManager.default.fileExists(atPath: catalogURL.path) {
      let data = try Data(contentsOf: catalogURL, options: [.mappedIfSafe])
      guard let decoded = try? JSONDecoder().decode(RoutingCatalog.self, from: data),
            decoded.schemaVersion == 1 else {
        throw RoutingStoreError.invalidCatalog
      }
      catalog = decoded
    } else {
      catalog = RoutingCatalog(schemaVersion: 1, profiles: [], assignments: [:])
      try save()
    }
  }

  func snapshot() -> [String: Any] {
    [
      "profiles": catalog.profiles.map(profileMap),
      "assignments": catalog.assignments,
    ]
  }

  func checkpoint() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    return try encoder.encode(catalog)
  }

  func backupCatalog() throws -> [String: Any] {
    let routes: [[String: Any]] = try catalog.profiles.map { record in
      var result: [String: Any] = ["id": record.id, "enabled": record.enabled, "edited": record.edited,
        "profile": try JSONSerialization.jsonObject(with: record.workingProfile)]
      if let source = record.providerSubscriptionID, let original = record.providerProfile {
        result["providerSubscriptionId"] = source
        result["providerProfile"] = try JSONSerialization.jsonObject(with: original)
      }
      return result
    }
    return ["routes": routes, "assignments": catalog.assignments]
  }

  func stageBackup(_ routes: [[String: Any]], assignments: [String: String], sourceIDs: [String: String], manual: [String] = []) throws -> Data {
    let previous = catalog
    defer { catalog = previous }
    catalog = RoutingCatalog(schemaVersion: 1, profiles: [], assignments: [:])
    var ids: [String: String] = [:]
    for entry in routes {
      guard let oldID = entry["id"] as? String, let enabled = entry["enabled"] as? Bool,
            let edited = entry["edited"] as? Bool, let raw = entry["profile"] as? [String: Any] else { throw RoutingStoreError.invalidImport }
      let decoded = try RoutingDomainDecoder.decode(String(decoding: JSONSerialization.data(withJSONObject: raw), as: UTF8.self))
      guard let profile = decoded.profile, let model = decoded.routeModel else { throw RoutingStoreError.invalidImport }
      var originalProfile: Data?, originalModel: Data?
      if let raw = entry["providerProfile"] as? [String: Any] {
        let original = try RoutingDomainDecoder.decode(String(decoding: JSONSerialization.data(withJSONObject: raw), as: UTF8.self))
        guard let profile = original.profile, let model = original.routeModel else { throw RoutingStoreError.invalidImport }
        originalProfile = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
        originalModel = try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys])
      }
      let id = UUID().uuidString.lowercased()
      ids[oldID] = id
      let hasGeo = ["Geoipurl", "Geositeurl"].contains { (profile[$0] as? String)?.isEmpty == false }
      catalog.profiles.append(RoutingRecord(id: id, name: profile["Name"] as? String ?? "Routing Profile",
        providerSubscriptionID: (entry["providerSubscriptionId"] as? String).flatMap { sourceIDs[$0] },
        providerProfile: originalProfile, providerRouteModel: originalModel,
        workingProfile: try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys]),
        routeModel: try JSONSerialization.data(withJSONObject: model, options: [.sortedKeys]),
        edited: edited, enabled: enabled, updatedAt: Date(), geofileStatus: hasGeo ? "pending" : "ready",
        geoipURL: profile["Geoipurl"] as? String, geositeURL: profile["Geositeurl"] as? String))
      try rebuildManaged(index: catalog.profiles.count - 1)
    }
    for (source, route) in assignments {
      guard let newSource = sourceIDs[source], let newRoute = ids[route] else { throw RoutingStoreError.invalidImport }
      catalog.assignments[newSource] = newRoute
    }
    catalog.manualAssignments = manual.compactMap { sourceIDs[$0] }
    return try checkpoint()
  }

  func restore(_ checkpoint: Data, publishedRevision: String? = nil) throws {
    var restored = try JSONDecoder().decode(RoutingCatalog.self, from: checkpoint)
    guard restored.schemaVersion == 1 else { throw RoutingStoreError.invalidCatalog }
    if let publishedRevision { restored.publishedRevision = publishedRevision }
    for index in restored.profiles.indices { restored.profiles[index].publicationGeneration = UUID() }
    let previous = catalog
    catalog = restored
    do { try save() } catch { catalog = previous; throw error }
  }

  func stageProvider(_ content: String, subscriptionID: String) throws -> Data {
    let previous = catalog
    defer { catalog = previous }
    try importProvider(content, subscriptionID: subscriptionID, persist: false)
    return try checkpoint()
  }

  /// A repeated import replaces the manual profile that has its name. `asNew` is the editor's "New profile",
  /// whose drafts all start under one name: it takes a free name instead.
  func importContent(_ content: String, selectedSubscriptionID: String?, asNew: Bool = false) throws -> [String: Any] {
    let decoded = try RoutingDomainDecoder.decode(content)
    if decoded.action == "off" {
      guard let selectedSubscriptionID else { throw RoutingStoreError.noSelectedSubscription }
      assignByUser(selectedSubscriptionID, nil)
      try save()
      return snapshot()
    }
    guard var profile = decoded.profile,
          let routeModel = decoded.routeModel else {
      throw RoutingStoreError.invalidImport
    }
    var name = (profile["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      ?? "Routing Profile"
    if asNew {
      let base = name
      var suffix = 2
      while catalog.profiles.contains(where: { $0.name == name }) {
        name = "\(base) \(suffix)"
        suffix += 1
      }
      profile["Name"] = name
    }
    let profileData = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
    let routeData = try JSONSerialization.data(withJSONObject: routeModel, options: [.sortedKeys])
    let id: String
    let previous: RoutingRecord?
    if !asNew, let index = catalog.profiles.firstIndex(where: {
      $0.providerSubscriptionID == nil && $0.name == name
    }) {
      previous = catalog.profiles[index]
      id = catalog.profiles[index].id
      catalog.profiles[index].workingProfile = profileData
      catalog.profiles[index].routeModel = routeData
      catalog.profiles[index].edited = true
      catalog.profiles[index].enabled = true
      catalog.profiles[index].updatedAt = Date()
    } else {
      previous = nil
      id = UUID().uuidString.lowercased()
      catalog.profiles.append(RoutingRecord(
        id: id,
        name: name,
        providerSubscriptionID: nil,
        providerProfile: nil,
        providerRouteModel: nil,
        workingProfile: profileData,
        routeModel: routeData,
        edited: true,
        enabled: true,
        updatedAt: Date(),
        geofileStatus: "pending",
        geoipURL: profile["Geoipurl"] as? String,
        geositeURL: profile["Geositeurl"] as? String,
        lastGeoRefresh: nil,
        assetRevision: nil
      ))
    }
    if decoded.activate {
      guard let selectedSubscriptionID else { throw RoutingStoreError.noSelectedSubscription }
      assignByUser(selectedSubscriptionID, id)
    }
    if let index = catalog.profiles.firstIndex(where: { $0.id == id }) {
      try rebuildManaged(index: index)
      if let previous { invalidateReduction(index: index, profile: profile, previous: previous) }
    }
    try save()
    return snapshot()
  }

  func importProvider(_ content: String, subscriptionID: String, persist: Bool = true) throws {
    let decoded = try RoutingDomainDecoder.decode(content)
    if decoded.action == "off" {
      if !isManual(subscriptionID: subscriptionID) { catalog.assignments.removeValue(forKey: subscriptionID) }
      if persist { try save() }
      return
    }
    guard let profile = decoded.profile,
          let routeModel = decoded.routeModel else {
      throw RoutingStoreError.invalidImport
    }
    let name = (profile["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      ?? "Routing Profile"
    let profileData = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
    let routeData = try JSONSerialization.data(withJSONObject: routeModel, options: [.sortedKeys])
    var previous: RoutingRecord?
    if let index = catalog.profiles.firstIndex(where: {
      $0.providerSubscriptionID == subscriptionID
    }) {
      previous = catalog.profiles[index]
      catalog.profiles[index].name = name
      catalog.profiles[index].providerProfile = profileData
      catalog.profiles[index].providerRouteModel = routeData
      catalog.profiles[index].updatedAt = Date()
      if !catalog.profiles[index].edited {
        catalog.profiles[index].workingProfile = profileData
        catalog.profiles[index].routeModel = routeData
      }
    } else {
      let id = UUID().uuidString.lowercased()
      catalog.profiles.append(RoutingRecord(
        id: id,
        name: name,
        providerSubscriptionID: subscriptionID,
        providerProfile: profileData,
        providerRouteModel: routeData,
        workingProfile: profileData,
        routeModel: routeData,
        edited: false,
        enabled: true,
        updatedAt: Date(),
        geofileStatus: "pending",
        geoipURL: profile["Geoipurl"] as? String,
        geositeURL: profile["Geositeurl"] as? String,
        lastGeoRefresh: nil,
        assetRevision: nil
      ))
      if catalog.assignments[subscriptionID] == nil, !isManual(subscriptionID: subscriptionID) {
        catalog.assignments[subscriptionID] = id
      }
    }
    for index in catalog.profiles.indices where catalog.profiles[index].providerSubscriptionID == subscriptionID {
      try rebuildManaged(index: index)
      if let previous, !previous.edited {
        invalidateReduction(index: index, profile: profile, previous: previous)
      }
    }
    if persist { try save() }
  }

  func update(id: String, content: String) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    let decoded = try RoutingDomainDecoder.decode(content)
    guard decoded.action == "add", let profile = decoded.profile,
          let routeModel = decoded.routeModel else {
      throw RoutingStoreError.invalidImport
    }
    let name = (profile["Name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
      ?? "Routing Profile"
    let previous = catalog.profiles[index]
    catalog.profiles[index].name = name
    catalog.profiles[index].workingProfile = try JSONSerialization.data(
      withJSONObject: profile,
      options: [.sortedKeys]
    )
    catalog.profiles[index].routeModel = try JSONSerialization.data(
      withJSONObject: routeModel,
      options: [.sortedKeys]
    )
    catalog.profiles[index].edited = true
    catalog.profiles[index].updatedAt = Date()
    try rebuildManaged(index: index)
    invalidateReduction(index: index, profile: profile, previous: previous)
    try save()
    return snapshot()
  }

  private func invalidateReduction(index: Int, profile: [String: Any], previous: RoutingRecord) {
    let oldProfile = (try? JSONSerialization.jsonObject(with: previous.workingProfile)) as? [String: Any] ?? [:]
    func reduced(_ value: [String: Any]) -> Bool {
      value["UseChunkFiles"] as? Bool == true || value["UseChunkFiles"] as? String == "true"
    }
    guard catalog.profiles[index].routeModel != previous.routeModel ||
      profile["Geoipurl"] as? String != previous.geoipURL ||
      profile["Geositeurl"] as? String != previous.geositeURL ||
      reduced(profile) != reduced(oldProfile) else { return }
    catalog.profiles[index].publicationGeneration = UUID()
    catalog.profiles[index].geoipURL = profile["Geoipurl"] as? String
    catalog.profiles[index].geositeURL = profile["Geositeurl"] as? String
    catalog.profiles[index].geofileStatus = "pending"
    // The active plan keeps its usable revision until preparation succeeds.
    catalog.profiles[index].reductionStatus = "Awaiting routing data update."
  }

  func duplicate(id: String) throws -> [String: Any] {
    guard let source = catalog.profiles.first(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    var copy = source
    copy.id = UUID().uuidString.lowercased()
    copy.name = "\(source.name) Copy"
    copy.providerSubscriptionID = nil
    copy.providerProfile = nil
    copy.providerRouteModel = nil
    copy.edited = true
    copy.updatedAt = Date()
    let previous = catalog
    catalog.profiles.append(copy)
    do { try save() } catch { catalog = previous; throw error }
    var result = snapshot()
    result["duplicatedId"] = copy.id
    return result
  }

  func delete(id: String) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    catalog.profiles.remove(at: index)
    catalog.assignments = catalog.assignments.filter { $0.value != id }
    try save()
    return snapshot()
  }

  func removeSubscription(id: String) throws {
    let previous = catalog
    let removed = Set(catalog.profiles.filter { $0.providerSubscriptionID == id }.map(\.id))
    catalog.profiles.removeAll { removed.contains($0.id) }
    catalog.assignments = catalog.assignments.filter { $0.key != id && !removed.contains($0.value) }
    catalog.manualAssignments?.removeAll { $0 == id }
    do { try save() } catch { catalog = previous; throw error }
  }

  func reset(id: String) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }),
          let providerProfile = catalog.profiles[index].providerProfile,
          let providerRouteModel = catalog.profiles[index].providerRouteModel else {
      throw RoutingStoreError.notFound
    }
    let previous = catalog.profiles[index]
    catalog.profiles[index].workingProfile = providerProfile
    catalog.profiles[index].routeModel = providerRouteModel
    guard let profile = try JSONSerialization.jsonObject(with: providerProfile) as? [String: Any]
    else { throw RoutingStoreError.invalidCatalog }
    catalog.profiles[index].edited = false
    catalog.profiles[index].updatedAt = Date()
    try rebuildManaged(index: index)
    invalidateReduction(index: index, profile: profile, previous: previous)
    try save()
    return snapshot()
  }

  func setEnabled(id: String, enabled: Bool) throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    catalog.profiles[index].enabled = enabled
    catalog.profiles[index].publicationGeneration = UUID()
    try save()
    return snapshot()
  }

  func assign(subscriptionID: String, profileID: String?, enable: Bool = false) throws -> [String: Any] {
    if let profileID {
      guard let index = catalog.profiles.firstIndex(where: { $0.id == profileID }) else {
        throw RoutingStoreError.notFound
      }
      if enable {
        catalog.profiles[index].enabled = true
        catalog.profiles[index].updatedAt = Date()
      }
    }
    assignByUser(subscriptionID, profileID)
    try save()
    return snapshot()
  }

  func isManual(subscriptionID: String) -> Bool { catalog.manualAssignments?.contains(subscriptionID) == true }

  private func assignByUser(_ subscriptionID: String, _ profileID: String?) {
    catalog.assignments[subscriptionID] = profileID
    if !isManual(subscriptionID: subscriptionID) { catalog.manualAssignments = (catalog.manualAssignments ?? []) + [subscriptionID] }
  }

  func runtimeRevision(subscriptionID: String?) throws -> RuntimeRoutingRevision? {
    guard let subscriptionID,
          let profileID = catalog.assignments[subscriptionID],
          let profile = catalog.profiles.first(where: { $0.id == profileID }),
          profile.enabled else { return nil }
    guard profile.routeModel.count <= Self.maxRouteModelBytes else { throw RoutingStoreError.routeModelTooLarge }
    // Callers ask on every poll and a model may be megabytes: one is hashed again only after it changed.
    let digest: String
    if let kept = modelDigests[profileID], kept.model == profile.routeModel { digest = kept.digest } else {
      digest = SHA256.hash(data: profile.routeModel).map { String(format: "%02x", $0) }.joined()
      modelDigests = modelDigests.filter { key, _ in catalog.profiles.contains { $0.id == key } }
      modelDigests[profileID] = (profile.routeModel, digest)
    }
    let name = "route-model-\(digest).json"
    let url = revisionsURL.appendingPathComponent(name, isDirectory: false)
    if !FileManager.default.fileExists(atPath: url.path) {
      try profile.routeModel.write(to: url, options: [.atomic])
    }
    return RuntimeRoutingRevision(
      name: name,
      digest: digest,
      assetRevision: profile.assetRevision
    )
  }

  /// The profile that is on for a subscription's servers.
  private func enabledProfile(_ subscriptionID: String) -> RoutingRecord? {
    guard let id = catalog.assignments[subscriptionID], let profile = catalog.profiles.first(where: { $0.id == id }),
          profile.enabled else { return nil }
    return profile
  }

  /// The lists of the geofiles a profile's rules and its servers' own name, as its files' preparation reports one it
  /// left empty ("geosite:cn" in `skippedGeodata`), and whether any rule or host key names an external selector
  /// ("ext:", "ext-ip:", "ext-site:", "ext-domain:"), which reads lists that reduced geofiles drop. The servers' are
  /// the ones the last preparation read.
  private nonisolated static func geodataLists(routeModel: Data, servers: [String]) -> (lists: Set<String>, external: Bool) {
    var lists: Set<String> = []
    var external = false
    func collect(_ value: Any) {
      if let values = value as? [String: Any] {
        for (key, item) in values { collect(key); collect(item) }
      } else if let values = value as? [Any] { values.forEach(collect) }
      else if let value = value as? String {
        let bare = value.lowercased().drop(while: { $0 == "!" })
        if ["ext:", "ext-ip:", "ext-site:", "ext-domain:"].contains(where: bare.hasPrefix) {
          external = true
          return
        }
        for file in ["geoip:", "geosite:"] where bare.hasPrefix(file) {
          let code = bare.dropFirst(file.count).drop(while: { $0 == "!" }).split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
          if !code.isEmpty { lists.insert(file + code) }
        }
      }
    }
    if let model = try? JSONSerialization.jsonObject(with: routeModel) { collect(model) }
    collect(servers)
    return (lists, external)
  }

  /// Whether the rules of a server of `subscriptionID` find in the geofiles of `own`'s tunnel what they find in their
  /// own profile's: the core of that tunnel holds the server as a tunnel of its own, under its own rules, and reads
  /// one copy of the geofiles for all it holds. They do when both profiles take the files from the same links, the
  /// server's own were prepared for the lists its rules name now, `own`'s reduced files were made with those lists,
  /// and each of them is in both profiles' files or in neither: a profile's files keep the lists of the others over
  /// the same links (`otherSelectors`), with an empty one for a list the link's file lacks, where a rule matches
  /// nothing and a negated one everything.
  func sameLists(subscriptionID: String, as own: String) -> Bool {
    let held = enabledProfile(own), its = enabledProfile(subscriptionID)
    if held?.id == its?.id { return true }
    func links(_ profile: RoutingRecord?) -> [String] { [profile?.geoipURL ?? "", profile?.geositeURL ?? ""] }
    guard links(held) == links(its) else { return false }
    guard let its else { return true }
    guard its.geofileStatus == "ready" else { return false }
    // Its servers' own rules, as its files' preparation read them: of the servers it has now. Their configs are read
    // only after one changed, as a preparation reads them (prepareAssets).
    guard serverRefs(assignedSubscriptions(its.id)) == (its.serverGeodataRefs ?? []) ||
          (try? serverSelectors(its.id)) == (its.serverGeodata ?? []) else { return false }
    let named = Self.geodataLists(routeModel: its.routeModel, servers: its.serverGeodata ?? [])
    // Without lists to read its rules find the same in any files, and in none.
    if !named.external && named.lists.isEmpty { return true }
    // The files `own`'s tunnel has: made for the rules it has now, and when reduced, holding the lists they were made
    // for and no other, which are the profile's own and the other profiles' of that time.
    guard let held, held.geofileStatus == "ready" else { return false }
    // Files fetched at different times from the same link can hold different entries for the same list name:
    // require matching source-file digests before sharing across different asset revisions.
    let wantedFiles: [String] = [("geoip", held.geoipURL), ("geosite", held.geositeURL)].compactMap { name, url in
      url?.isEmpty == false ? name : nil
    }
    if !wantedFiles.isEmpty {
      let sameOriginal = held.originalAssetRevision != nil && held.originalAssetRevision == its.originalAssetRevision
      if !sameOriginal {
        guard let heldDigests = held.originalGeofileDigests, let itsDigests = its.originalGeofileDigests,
              wantedFiles.allSatisfy({ name in
                guard let a = heldDigests[name], !a.isEmpty, let b = itsDigests[name], !b.isEmpty else { return false }
                return a == b
              }) else { return false }
      }
    }
    if held.reductionStatus == "reduced",
       named.external ||
       !named.lists.isSubset(of: Self.geodataLists(routeModel: held.routeModel, servers: (held.serverGeodata ?? []) + (held.otherGeodata ?? [])).lists) {
      return false
    }
    // The lists only one of the two profiles' files have.
    return named.lists.isDisjoint(with: Set(held.skippedGeodata ?? []).symmetricDifference(its.skippedGeodata ?? []))
  }

  /// The lists the other profiles that are on name over the geofile links of profile `id`: its files keep them, for
  /// the servers of those profiles that a core under this one holds behind its own (`sameLists`). None of them is
  /// needed here, and each is asked for by its name alone: a preparation refuses files that lack a list a rule
  /// negates, and this profile's must not fail for another's rule.
  private func otherSelectors(_ id: String) -> [String] {
#if os(macOS)
    guard let record = catalog.profiles.first(where: { $0.id == id }), record.enabled else { return [] }
    var lists: Set<String> = []
    for other in catalog.profiles where other.enabled && other.id != id &&
      [other.geoipURL ?? "", other.geositeURL ?? ""] == [record.geoipURL ?? "", record.geositeURL ?? ""] {
      lists.formUnion(Self.geodataLists(routeModel: other.routeModel, servers: other.serverGeodata ?? []).lists)
    }
    return lists.sorted()
#else
    // The iPhone's extension holds a backup under other rules only when its rules find in the selected server's
    // files what they find in their own (`sameLists`): lists kept for the others would be read into its memory.
    return []
#endif
  }

  // The caller must first stop the provider and retain its persisted plan.
  func reclaimUnusedFiles(routeNames: Set<String>, assetRevisions: Set<String>) throws {
    let keptRoutes = routeNames.union(catalog.profiles.map {
      "route-model-" + SHA256.hash(data: $0.routeModel).map { String(format: "%02x", $0) }.joined() + ".json"
    })
    let keptAssets = assetRevisions
      .union(catalog.profiles.flatMap { [$0.assetRevision, $0.originalAssetRevision].compactMap { $0 } })
      .union(pendingAssetRevisions.values.flatMap { $0 })
    let keys: Set<URLResourceKey> = [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
    for (directory, kept, assets) in [(revisionsURL, keptRoutes, false), (assetsURL, keptAssets, true)] {
      for url in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]) {
        let name = url.lastPathComponent
        guard !kept.contains(name) else { continue }
        let values = try url.resourceValues(forKeys: keys)
        guard values.isSymbolicLink != true else { continue }
        if assets {
          guard values.isDirectory == true, UUID(uuidString: name)?.uuidString.lowercased() == name else { continue }
        } else {
          guard values.isRegularFile == true, name.hasPrefix("route-model-"), name.hasSuffix(".json") else { continue }
          let digest = name.dropFirst("route-model-".count).dropLast(".json".count)
          guard digest.count == 64, digest.allSatisfy(\.isHexDigit) else { continue }
        }
        try FileManager.default.removeItem(at: url)
      }
    }
  }

  /// Whether the routes a probe would get leave every connection to the proxy, which nested probes need; nil
  /// without routes. Kept per route revision: a status poll asks every few seconds, and the answer otherwise
  /// costs the stored model read, hashed and parsed.
  func runtimeProbeProxiesAll(subscriptionID: String) throws -> Bool? {
    guard let revision = try runtimeRevision(subscriptionID: subscriptionID) else { return nil }
    if let kept = probePolicies[revision.digest] {
      // The answer holds for the model; a probe would still fail without its geofiles.
      if let assets = revision.assetRevision { _ = try assetDirectory(assets) }
      return kept
    }
    guard let routes = try runtimeProbeConfiguration(subscriptionID: subscriptionID).routes else { return nil }
    let proxiesAll = routes["fallbackAction"] as? String == "proxy" && (routes["rules"] as? [[String: Any]])?.isEmpty == true
    if probePolicies.count >= 16 { probePolicies.removeAll() }
    probePolicies[revision.digest] = proxiesAll
    return proxiesAll
  }
  private var probePolicies: [String: Bool] = [:]
  private var modelDigests: [String: (model: Data, digest: String)] = [:]

  private func assetDirectory(_ revision: String) throws -> String {
    guard revision.count <= 64,
          revision.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) })
    else { throw RoutingStoreError.invalidCatalog }
    let url = assetsURL.appendingPathComponent(revision, isDirectory: true)
    var isDirectory: ObjCBool = false
    guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory),
          isDirectory.boolValue else { throw RoutingStoreError.invalidCatalog }
    return url.path
  }

  func runtimeProbeConfiguration(subscriptionID: String) throws
    -> (routes: [String: Any]?, assetDirectory: String?) {
    guard let revision = try runtimeRevision(subscriptionID: subscriptionID) else {
      return (nil, nil)
    }
    let data = try Data(contentsOf: revisionsURL.appendingPathComponent(revision.name))
    guard data.count <= 8 * 1024 * 1024,
          SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == revision.digest,
          let routes = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw RoutingStoreError.invalidCatalog
    }
    let directory = try revision.assetRevision.map { try assetDirectory($0) }
    return (routes, directory)
  }

  func refreshGeofiles(id: String, force: Bool = false, file: String? = nil) async throws -> [String: Any] {
    try await refreshGeofiles(id: id, force: force, file: file, publish: publishManaged)
  }

  // Called inside the existing catalog transaction, before changing the active plan.
  func prepareAssets(subscriptionID: String?) async throws {
    guard let subscriptionID, let id = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == id }), record.enabled else { return }
    // Servers whose own rules name other codes need the geofiles reduced again. Their configs
    // are read only after one changed, so connecting reads no secrets of servers it does not use.
    var reapply = false
    let refs = serverRefs(assignedSubscriptions(id))
    if record.geofileStatus == "ready", record.originalAssetRevision != nil, !refreshingGeofiles.contains(id),
       refs != (record.serverGeodataRefs ?? []) {
      reapply = try serverSelectors(id) != (record.serverGeodata ?? [])
      if !reapply, let index = catalog.profiles.firstIndex(where: { $0.id == id }) {
        catalog.profiles[index].serverGeodataRefs = refs
        try save()
      }
    }
    // The other profiles over the same links name other lists than the files were made for.
    if record.geofileStatus == "ready", record.originalAssetRevision != nil, !refreshingGeofiles.contains(id),
       otherSelectors(id) != (record.otherGeodata ?? []) { reapply = true }
    guard record.geofileStatus == "pending" || reapply else { return }
    guard !refreshingGeofiles.contains(id) else { throw RoutingStoreError.invalidImport }
    _ = try await refreshGeofiles(id: id, force: false, file: nil, reapply: reapply) { candidate in
      try self.publish(candidate)
    }
  }

  private func serverSelectors(_ id: String) throws -> [String] {
    func selectors(_ value: Any) -> Set<String> {
      if let values = value as? [String: Any] {
        return values.reduce(into: []) { $0.formUnion(selectors($1.key)); $0.formUnion(selectors($1.value)) }
      }
      if let values = value as? [Any] { return values.reduce(into: []) { $0.formUnion(selectors($1)) } }
      // Xray reads a leading ! on an IP rule like one before the code, and matches prefixes case-insensitively.
      guard let value = value as? String, ["geoip:", "geosite:", "ext:", "ext-ip:", "ext-site:", "ext-domain:"].contains(where: String(value.lowercased().drop(while: { $0 == "!" })).hasPrefix) else { return [] }
      return [value]
    }
    return try serverConfigs(assignedSubscriptions(id)).reduce(into: Set<String>()) { $0.formUnion(selectors($1)) }.sorted()
  }

  private func assignedSubscriptions(_ id: String) -> [String] {
    catalog.assignments.filter { $0.value == id }.map(\.key).sorted()
  }

  private func refreshGeofiles(id: String, force: Bool, file: String?, reapply: Bool = false,
    publish: ((ManagedCandidate) async throws -> Void)?) async throws -> [String: Any] {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }) else {
      throw RoutingStoreError.notFound
    }
    guard file == nil || file == "geoip" || file == "geosite" else {
      throw RoutingStoreError.invalidImport
    }
    guard refreshingGeofiles.insert(id).inserted else { return snapshot() }
    defer { refreshingGeofiles.remove(id) }
    if catalog.profiles[index].publicationGeneration == nil { catalog.profiles[index].publicationGeneration = UUID() }
    let previous = catalog.profiles[index]
    pendingAssetRevisions[id] = Set([previous.assetRevision, previous.originalAssetRevision].compactMap { $0 })
    defer { pendingAssetRevisions.removeValue(forKey: id) }
    // Fresh until due, by the rule dueGeofiles applies; otherwise a refresh it finds due would do nothing.
    let started = now()
    let fresh = Self.nextGeofileRefresh(last: previous.lastGeoRefresh, now: started).map { $0 > started } ?? false
    // A failed refresh runs again when it is retried, also within the week of an earlier success.
    if !force, !reapply, fresh, previous.geofileStatus == "ready" {
      return snapshot()
    }
    guard let publish else { throw RoutingStoreError.invalidImport }
    let sources = [
      (catalog.profiles[index].geoipURL, "geoip.dat", "geoip", "ip"),
      (catalog.profiles[index].geositeURL, "geosite.dat", "geosite", "domain"),
    ].compactMap { source, filename, name, kind in
      source.flatMap { $0.isEmpty ? nil : ($0, filename, name, kind) }
    }
    if sources.isEmpty {
      var updated = previous
      updated.geofileStatus = "ready"
      updated.lastGeoRefresh = now()
      updated.assetRevision = nil
      updated.originalAssetRevision = nil
      updated.originalGeofileDigests = nil
      updated.reductionStatus = "disabled"
      updated.skippedGeodata = nil
      try await publish(ManagedCandidate(record: updated, generation: previous.publicationGeneration))
      return snapshot()
    }
    let staging = assetsURL.appendingPathComponent(".staging-\(UUID().uuidString)", isDirectory: true)
    do {
      try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
      var updated = previous
      for (source, filename, name, kind) in sources {
        let oldFile = (previous.originalAssetRevision ?? previous.assetRevision).map {
          assetsURL.appendingPathComponent($0).appendingPathComponent(filename)
        }
        let downloadedSource = name == "geoip" ? previous.geoipDownloadedSource : previous.geositeDownloadedSource
        if ((!force && fresh) || (file != nil && file != name)), source == downloadedSource, let oldFile,
           FileManager.default.fileExists(atPath: oldFile.path) {
          try FileManager.default.copyItem(at: oldFile, to: staging.appendingPathComponent(filename))
        } else {
          guard let url = URL(string: source) else { throw RoutingStoreError.invalidImport }
          // The stored file's validators hold only for the link it came from.
          let current = source == downloadedSource ? oldFile.flatMap { FileManager.default.fileExists(atPath: $0.path) ? $0 : nil } : nil
          let stored = current == nil ? nil : (name == "geoip" ? previous.geoipValidators : previous.geositeValidators)
          let download = try await fetchGeofile(url, stored, staging.appendingPathComponent(filename))
          try Task.checkCancellation()
          guard catalog.profiles.first(where: { $0.id == id })?.publicationGeneration == previous.publicationGeneration else {
            throw CancellationError()
          }
          if download.downloaded {
            guard FileManager.default.fileExists(atPath: staging.appendingPathComponent(filename).path) else { throw RoutingStoreError.invalidImport }
          } else if let current, stored != nil {
            try FileManager.default.copyItem(at: current, to: staging.appendingPathComponent(filename))
          } else {
            throw RoutingStoreError.invalidImport
          }
          if name == "geoip" {
            updated.geoipUpdatedAt = now(); updated.geoipDownloadedSource = source; updated.geoipValidators = download.validators
          } else {
            updated.geositeUpdatedAt = now(); updated.geositeDownloadedSource = source; updated.geositeValidators = download.validators
          }
        }
        try await Self.offMain { try Self.validateGeofile(directory: staging, name: name, kind: kind) }
      }
      guard let currentIndex = catalog.profiles.firstIndex(where: { $0.id == id }),
            catalog.profiles[currentIndex].publicationGeneration == previous.publicationGeneration else {
        throw RoutingStoreError.invalidImport
      }
      let beforePublish = catalog.profiles[currentIndex]
      let downloadMetadata = updated
      updated = beforePublish
      updated.geoipUpdatedAt = downloadMetadata.geoipUpdatedAt
      updated.geositeUpdatedAt = downloadMetadata.geositeUpdatedAt
      updated.geoipDownloadedSource = downloadMetadata.geoipDownloadedSource
      updated.geositeDownloadedSource = downloadMetadata.geositeDownloadedSource
      updated.geoipValidators = downloadMetadata.geoipValidators
      updated.geositeValidators = downloadMetadata.geositeValidators
      let revision: String
      let assets = assetsURL
      let retainedOriginal = previous.originalAssetRevision ?? previous.assetRevision
      let unchanged = try await Self.offMain { retainedOriginal.map { Self.sameGeofiles(staging, assets.appendingPathComponent($0)) } ?? false }
      if let retained = retainedOriginal, unchanged {
        revision = retained
        try FileManager.default.removeItem(at: staging)
      } else {
        revision = UUID().uuidString.lowercased()
        pendingAssetRevisions[id, default: []].insert(revision)
        try FileManager.default.moveItem(at: staging, to: assetsURL.appendingPathComponent(revision))
      }
      let destination = assetsURL.appendingPathComponent(revision, isDirectory: true)
      updated.originalAssetRevision = revision
      updated.originalGeofileDigests = try await Self.offMain { try Self.geofileDigests(in: destination) }
      updated.assetRevision = revision
      updated.reductionStatus = "disabled"
      updated.skippedGeodata = nil
      let profile = try JSONSerialization.jsonObject(with: previous.workingProfile) as? [String: Any]
      let chunked = profile?["UseChunkFiles"] as? Bool == true || profile?["UseChunkFiles"] as? String == "true"
      updated.serverGeodataRefs = serverRefs(assignedSubscriptions(id))
      let servers = try serverSelectors(id)
      updated.serverGeodata = servers
      let others = otherSelectors(id)
      updated.otherGeodata = others
      do {
        // Complete files need a derived revision only to hold empty records for skipped codes.
        // Named before its files exist, so that reclaimUnusedFiles leaves them while they are written off the main actor.
        let derivedRevision = UUID().uuidString.lowercased()
        pendingAssetRevisions[id, default: []].insert(derivedRevision)
        let routeModel = previous.routeModel, retainedDerived = previous.assetRevision
        let derived = try await Self.offMain { () -> (skipped: [String], kept: Bool)? in
          guard let skipped = try Self.reduceGeofiles(assets: assets, revision: derivedRevision, original: destination,
            routes: routeModel, servers: servers, others: others, reduce: chunked) else { return nil }
          let kept = retainedDerived.map {
            Self.sameGeofiles(assets.appendingPathComponent(derivedRevision), assets.appendingPathComponent($0))
          } ?? false
          if kept { try FileManager.default.removeItem(at: assets.appendingPathComponent(derivedRevision)) }
          return (skipped, kept)
        }
        if let derived {
          updated.assetRevision = derived.kept ? retainedDerived : derivedRevision
          updated.skippedGeodata = derived.skipped
        }
        if chunked { updated.reductionStatus = "reduced" }
      } catch RoutingStoreError.missingGeodata(let missing) {
        throw RoutingStoreError.missingGeodata(missing)
      } catch RoutingStoreError.geofileTooLarge {
        throw RoutingStoreError.geofileTooLarge
      } catch {
        if chunked { updated.reductionStatus = "Using complete files: reduction could not preserve every reference." }
      }
      // Complete files serve when reduction is off or fails.
      let loaded = assetsURL.appendingPathComponent(updated.assetRevision ?? revision)
      guard ["geoip.dat", "geosite.dat"].allSatisfy({
        ((try? loaded.appendingPathComponent($0).resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0) <= Self.maxGeofileBytes
      }) else { throw RoutingStoreError.geofileTooLarge }
      updated.lastGeoRefresh = now()
      updated.geofileStatus = "ready"
      updated.geofileError = nil
      updated.publicationGeneration = UUID()
      try await publish(ManagedCandidate(record: updated, generation: previous.publicationGeneration))
      geofileRetryAfter.removeValue(forKey: id)
      return snapshot()
    } catch {
      geofileRetryAfter[id] = now().addingTimeInterval(15 * 60)
      try? FileManager.default.removeItem(at: staging)
      if let currentIndex = catalog.profiles.firstIndex(where: { $0.id == id }),
         catalog.profiles[currentIndex].publicationGeneration == previous.publicationGeneration {
        catalog.profiles[currentIndex].geofileStatus = "failed"
        catalog.profiles[currentIndex].geofileError = "Refresh failed; the previous usable revision is retained."
        if case RoutingStoreError.missingGeodata(let missing) = error {
          catalog.profiles[currentIndex].geofileError = "Proxy rules and servers need codes the geofiles lack: " +
            "\(missing.joined(separator: ", ")). Fix the profile or its geofile links."
        }
        if case RoutingStoreError.geofileTooLarge = error { catalog.profiles[currentIndex].geofileError = Self.geofileTooLargeMessage }
        try? save()
      }
      throw error
    }
  }

  /// Reading, comparing and writing geofiles of tens of megabytes runs off the main actor, which draws the window.
  private nonisolated static func offMain<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(priority: .userInitiated, operation: work).value
  }

  private nonisolated static func sameGeofiles(_ first: URL, _ second: URL) -> Bool {
    ["geoip.dat", "geosite.dat"].allSatisfy { name in
      let a = first.appendingPathComponent(name).path, b = second.appendingPathComponent(name).path
      let exists = FileManager.default.fileExists(atPath: a)
      return exists == FileManager.default.fileExists(atPath: b) &&
        (!exists || FileManager.default.contentsEqual(atPath: a, andPath: b))
    }
  }

  private nonisolated static func geofileDigests(in directory: URL) throws -> [String: String] {
    var digests: [String: String] = [:]
    for name in ["geoip", "geosite"] {
      let file = directory.appendingPathComponent(name + ".dat")
      guard FileManager.default.fileExists(atPath: file.path) else { continue }
      let handle = try FileHandle(forReadingFrom: file)
      defer { try? handle.close() }
      var hasher = SHA256()
      while let chunk = try handle.read(upToCount: 65_536), !chunk.isEmpty {
        hasher.update(data: chunk)
      }
      digests[name] = hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
    return digests
  }

  // A failed refresh is due again after its retry delay, like a pending one: one failure (offline at the
  // weekly refresh, a server error) used to end automatic refreshes for the profile.
  func dueGeofiles() -> [String] {
    let current = now()
    return catalog.profiles.filter { record in
      !refreshingGeofiles.contains(record.id) && record.enabled &&
        (geofileRetryAfter[record.id].map { $0 <= current } ?? true) &&
        (record.geofileStatus == "pending" || record.geofileStatus == "failed" || (record.geofileStatus == "ready" &&
          Self.nextGeofileRefresh(last: record.lastGeoRefresh, now: current).map { $0 <= current } == true))
    }.map(\.id)
  }

  func nextGeofileDate() -> Date? {
    let current = now()
    return catalog.profiles.filter { $0.enabled && !refreshingGeofiles.contains($0.id) }.compactMap { record in
      let due = record.geofileStatus == "pending" || record.geofileStatus == "failed" ? current :
        (record.geofileStatus == "ready" ? Self.nextGeofileRefresh(last: record.lastGeoRefresh, now: current) : nil)
      return due.map { max($0, geofileRetryAfter[record.id] ?? $0) }
    }.min()
  }

  // A week after the last success. A last success more than an hour ahead was written while the clock ran ahead.
  private static func nextGeofileRefresh(last: Date?, now: Date) -> Date? {
    RefreshSchedule.deadline(last?.addingTimeInterval(7 * 86400), now: now, longest: 7 * 86400)
  }

  private func managedSources(_ profile: Data) throws -> [ManagedSourceConfiguration] {
    guard let object = try JSONSerialization.jsonObject(with: profile) as? [String: Any] else {
      throw RoutingStoreError.invalidImport
    }
    return try JSONDecoder().decode([ManagedSourceConfiguration].self,
      from: JSONSerialization.data(withJSONObject: object["ManagedSources"] ?? []))
  }

  private func rebuildManaged(index: Int) throws {
    let sources = try managedSources(catalog.profiles[index].workingProfile)
    let previous = catalog.profiles[index].managedSources
    catalog.profiles[index].managedSources = sources.map { source in
      if let unchanged = previous?.first(where: { $0.source == source }) { return unchanged }
      // A URL edit keeps the last downloaded policy until its replacement validates.
      let retained = previous?.first(where: { $0.source.id == source.id &&
        $0.source.destination == source.destination && $0.source.matchMode == source.matchMode })
      return ManagedSourceState(source: source, domains: retained?.domains ?? [], revision: retained?.revision,
        lastSuccessfulFetch: retained?.lastSuccessfulFetch,
        schedule: .initial(last: nil, now: now(), interval: Self.managedInterval))
    }
    catalog.profiles[index].routeModel = try effectiveManagedRoute(catalog.profiles[index])
  }

  private func effectiveManagedRoute(_ record: RoutingRecord) throws -> Data {
    let profile = try JSONSerialization.jsonObject(with: record.workingProfile)
    let lists = Dictionary(uniqueKeysWithValues: (record.managedSources ?? []).map { ($0.source.id, $0.domains) })
    let response = try RoutingDomainDecoder.request("mergeManagedRouting", payload: ["profile": profile, "lists": lists])
    guard let route = response["routeModel"] as? [String: Any] else { throw RoutingStoreError.invalidImport }
    let data = try JSONSerialization.data(withJSONObject: route, options: [.sortedKeys])
    guard data.count <= Self.maxRouteModelBytes else { throw RoutingStoreError.routeModelTooLarge }
    return data
  }

  // Managed lists refresh daily; the due checks need the interval their schedules are written with.
  private static let managedInterval: Double = 86400

  func dueManagedSources() -> [(profileID: String, sourceID: String)] {
    let current = now()
    return catalog.profiles.filter { $0.enabled && managedTasks[$0.id] == nil }.flatMap { record in
      (record.managedSources ?? []).filter { $0.schedule.due(now: current, interval: Self.managedInterval).map { $0 <= current } == true }
        .map { (record.id, $0.source.id) }
    }
  }

  /// The managed lists of a profile, for a refresh of all of them.
  func managedSourceIDs(profileID: String) throws -> [String] {
    guard let record = catalog.profiles.first(where: { $0.id == profileID }) else { throw RoutingStoreError.notFound }
    return (record.managedSources ?? []).map(\.source.id)
  }

  /// The lists that were never downloaded of the profile a connection with this subscription uses, when it is
  /// on: their rules are not in its route model yet. One whose last download needed approval waits for the
  /// user or its two-hour retry: a schedule no longer pauses for it, so its error names it.
  func missingManagedSources(subscriptionID: String?) -> [(profileID: String, sourceID: String)] {
    guard let subscriptionID, let profileID = catalog.assignments[subscriptionID],
          let record = catalog.profiles.first(where: { $0.id == profileID }), record.enabled else { return [] }
    return (record.managedSources ?? []).filter { $0.lastSuccessfulFetch == nil && $0.schedule.errorCategory != "authorization" }
      .map { (record.id, $0.source.id) }
  }

  /// Connect downloads the lists `missingManagedSources` names first, for at most `seconds` in total. A list
  /// still missing fails no connection: a failed download is scheduled again like any other, one cut off by the
  /// bound stays due, so the scheduled refresh downloads it over the connection. Cancelling the caller ends the
  /// wait. Returns whether a list is still missing.
  @discardableResult
  func downloadMissingManaged(subscriptionID: String?, within seconds: Double = 10) async -> Bool {
    let sources = missingManagedSources(subscriptionID: subscriptionID)
    guard !sources.isEmpty else { return false }
    var made: AsyncStream<Void>.Continuation?
    let finished = AsyncStream<Void> { made = $0 }
    guard let finish = made else { return true }
    let work = Task { @MainActor in
      for source in sources {
        if Task.isCancelled { break }
        do { try await self.refreshManaged(id: source.profileID, sourceID: source.sourceID) }
        catch { /* Recorded on the list's schedule; a cancelled one is left as it was. */ }
      }
      finish.finish()
    }
    let bound = Task {
      try? await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
      finish.finish()
    }
    // Ends when the work does, at the bound, or when the caller is cancelled. A list another refresh is
    // already downloading is waited for through that refresh, which a cancellation does not stop at once.
    for await _ in finished {}
    work.cancel(); bound.cancel()
    return !missingManagedSources(subscriptionID: subscriptionID).isEmpty
  }

  func nextManagedDate() -> Date? {
    let current = now()
    return catalog.profiles.filter { $0.enabled && managedTasks[$0.id] == nil }
      .flatMap { $0.managedSources ?? [] }.compactMap { $0.schedule.due(now: current, interval: Self.managedInterval) }.min()
  }

  func cancelManagedRefreshes() {
    managedTasks.values.forEach { $0.cancel() }
    // Advance generations so even a dependency ignoring cancellation cannot publish.
    for index in catalog.profiles.indices { catalog.profiles[index].publicationGeneration = UUID() }
  }

  func refreshManaged(id: String, sourceID: String) async throws {
    if let task = managedTasks[id] { return try await task.value }
    let task = Task { @MainActor in try await self.prepareManaged(id: id, sourceID: sourceID) }
    managedTasks[id] = task
    defer { managedTasks.removeValue(forKey: id) }
    try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() }
  }

  private func prepareManaged(id: String, sourceID: String) async throws {
    guard let index = catalog.profiles.firstIndex(where: { $0.id == id }),
          let sourceIndex = catalog.profiles[index].managedSources?.firstIndex(where: { $0.source.id == sourceID }) else {
      throw RoutingStoreError.notFound
    }
    if catalog.profiles[index].publicationGeneration == nil { catalog.profiles[index].publicationGeneration = UUID() }
    var candidate = catalog.profiles[index]
    let generation = candidate.publicationGeneration
    let previousRevision = candidate.managedRevision
    let source = candidate.managedSources![sourceIndex].source
    do {
      guard let url = URL(string: source.url) else { throw RoutingStoreError.invalidImport }
      let fetched = try await RoutingResourceFetcher.fetch(url, maxBytes: 4 * 1024 * 1024)
      try Task.checkCancellation()
      guard catalog.profiles.first(where: { $0.id == id })?.publicationGeneration == generation else { throw CancellationError() }
      guard let text = String(data: fetched, encoding: .utf8),
            let domains = try RoutingDomainDecoder.request("parseManagedDomains",
              payload: ["text": text, "matchMode": source.matchMode])["domains"] as? [String] else {
        throw RoutingStoreError.invalidImport
      }
      candidate.managedSources![sourceIndex].domains = domains
      candidate.managedSources![sourceIndex].revision = UUID().uuidString.lowercased()
      candidate.managedSources![sourceIndex].lastSuccessfulFetch = now()
      candidate.managedSources![sourceIndex].schedule.succeeded(now: now(), interval: Self.managedInterval, jitter: jitter())
      candidate.routeModel = try effectiveManagedRoute(candidate)
      candidate.managedRevision = UUID().uuidString.lowercased()
      guard let publishManaged else { throw RoutingStoreError.invalidImport }
      try await publishManaged(ManagedCandidate(record: candidate, generation: generation))
    } catch is CancellationError { throw CancellationError() }
    catch {
      try Task.checkCancellation()
      if let index = catalog.profiles.firstIndex(where: { $0.id == id &&
          $0.workingProfile == candidate.workingProfile && $0.managedRevision == previousRevision }),
         let sourceIndex = catalog.profiles[index].managedSources?.firstIndex(where: { $0.source == source }) {
        let prior = catalog
        let authorization = error is SubscriptionApprovalRequirement
        catalog.profiles[index].managedSources![sourceIndex].schedule.failed(now: now(), interval: Self.managedInterval,
          category: authorization ? "authorization" : "refresh", failure: authorization ? .approval : .other)
        do { try save() } catch { catalog = prior; throw error }
      }
      throw error
    }
  }

  func publish(_ candidate: ManagedCandidate) throws {
    try requireCandidate(candidate)
    guard let index = catalog.profiles.firstIndex(where: { $0.id == candidate.record.id }) else {
      throw CancellationError()
    }
    let prior = catalog
    catalog.profiles[index] = candidate.record
    catalog.profiles[index].publicationGeneration = UUID()
    do { try save() } catch { catalog = prior; throw error }
  }

  func requireCandidate(_ candidate: ManagedCandidate) throws {
    try Task.checkCancellation()
    guard catalog.profiles.contains(where: {
      $0.id == candidate.record.id && $0.publicationGeneration == candidate.generation
    }) else { throw CancellationError() }
  }

  // Returns nil when complete files serve unchanged. Direct and Block rules and domestic DNS
  // domains may name codes the geofiles lack: those get empty records, which Xray loads as
  // matching nothing. Every other reference needs its record.
  // The reduced files go to the directory [revision] of [assets]; the result names the skipped codes.
  /// `others`: lists kept when the files have them, and left empty when not ("geosite:cn", `otherSelectors`).
  private nonisolated static func reduceGeofiles(assets: URL, revision: String, original: URL, routes: Data, servers: [String],
    others: [String] = [], reduce: Bool) throws -> [String]? {
    var references: [String: Set<String>] = ["geoip": [], "geosite": []]
    var optional: [String: Set<String>] = ["geoip": [], "geosite": []]
    func collect(_ value: Any, skippable: Bool = false) throws {
      if let values = value as? [String: Any] {
        for (key, value) in values { try collect(key, skippable: skippable); try collect(value, skippable: skippable) }
      } else if let values = value as? [Any] { for value in values { try collect(value, skippable: skippable) } }
      else if let value = value as? String {
        // Xray reads a leading ! on an IP rule like one before the code.
        let bare = String(value.drop(while: { $0 == "!" }))
        let lowered = bare.lowercased()
        // Xray reads ext-site: and ext-domain: from the named file as it does ext:.
        guard !["ext:", "ext-ip:", "ext-site:", "ext-domain:"].contains(where: lowered.hasPrefix) else {
          throw RoutingStoreError.invalidImport
        }
        for kind in ["geoip", "geosite"] where lowered.hasPrefix(kind + ":") {
          let selector = bare.dropFirst(kind.count + 1)
          let code = selector.split(separator: "@", maxSplits: 1).first
            .map { String($0).trimmingCharacters(in: CharacterSet(charactersIn: "!" )).uppercased() } ?? ""
          guard !code.isEmpty else { throw RoutingStoreError.invalidImport }
          // An empty record would make a negated selector match everything.
          if skippable && bare == value && !selector.hasPrefix("!") { optional[kind, default: []].insert(code) }
          else { references[kind, default: []].insert(code) }
        }
      }
    }
    var model = try JSONSerialization.jsonObject(with: routes) as? [String: Any] ?? [:]
    for rule in model.removeValue(forKey: "rules") as? [Any] ?? [] {
      try collect(rule, skippable: ["direct", "block"].contains((rule as? [String: Any])?["action"] as? String ?? ""))
    }
    if var dns = model["dnsPolicy"] as? [String: Any] {
      try collect(dns.removeValue(forKey: "domesticDomains") ?? [], skippable: true)
      model["dnsPolicy"] = dns
    }
    try collect(model)
    try collect(servers)
    for list in others {
      for kind in ["geoip", "geosite"] where list.hasPrefix(kind + ":") {
        optional[kind, default: []].insert(list.dropFirst(kind.count + 1).uppercased())
      }
    }
    var outputs: [(name: String, kind: String, data: Data)] = []
    var skipped: [String] = []
    for (name, kind) in [("geoip", "ip"), ("geosite", "domain")] {
      let file = original.appendingPathComponent(name + ".dat")
      let wanted = references[name, default: []].union(optional[name, default: []])
      guard FileManager.default.fileExists(atPath: file.path) else {
        guard wanted.isEmpty else { throw RoutingStoreError.invalidImport }
        continue
      }
      // Mapped, the original's pages stay file-backed and evictable instead of filling the heap.
      let retained = try Self.retainGeodataRecords(Data(contentsOf: file, options: .alwaysMapped), codes: wanted, keepAll: !reduce)
      guard retained.data.count <= Self.maxGeofileBytes else { throw RoutingStoreError.geofileTooLarge }
      let missing = retained.missing.intersection(references[name, default: []])
      guard missing.isEmpty else {
        throw RoutingStoreError.missingGeodata(missing.sorted().map { "\(name):\($0.lowercased())" })
      }
      var data = retained.data
      for code in retained.missing.sorted() {
        // Field 1 holding a record whose only field is the code; Xray needs one-byte lengths.
        let bytes = Data(code.utf8)
        guard bytes.count < 126 else { throw RoutingStoreError.invalidImport }
        data.append(contentsOf: [10, UInt8(bytes.count + 2), 10, UInt8(bytes.count)])
        data.append(bytes)
        skipped.append("\(name):\(code.lowercased())")
      }
      outputs.append((name: name, kind: kind, data: data))
    }
    guard reduce || !skipped.isEmpty else { return nil }
    let derived = assets.appendingPathComponent(revision, isDirectory: true)
    try FileManager.default.createDirectory(at: derived, withIntermediateDirectories: true)
    do {
      for (name, kind, data) in outputs {
        try data.write(to: derived.appendingPathComponent(name + ".dat"), options: [.atomic])
        try validateGeofile(directory: derived, name: name, kind: kind)
      }
      return skipped
    } catch {
      try? FileManager.default.removeItem(at: derived)
      throw error
    }
  }

  // Keep complete protobuf records for `codes`, or every record with `keepAll`, including
  // attributes and unknown nested fields. Also returns the requested codes the data lacks.
  nonisolated static func retainGeodataRecords(_ data: Data, codes: Set<String>, keepAll: Bool = false) throws -> (data: Data, missing: Set<String>) {
    guard data.count <= maxOriginalGeofileBytes else { throw RoutingStoreError.invalidImport }
    var offset = 0
    func varint(end: Int) throws -> Int {
      var value: UInt64 = 0
      for shift in stride(from: 0, through: 63, by: 7) {
        guard offset < end else { throw RoutingStoreError.invalidImport }
        let byte = data[offset]; offset += 1
        guard shift != 63 || byte <= 1 else { throw RoutingStoreError.invalidImport }
        value |= UInt64(byte & 127) << shift
        if byte & 128 == 0 {
          guard value <= UInt64(Int.max) else { throw RoutingStoreError.invalidImport }
          return Int(value)
        }
      }
      throw RoutingStoreError.invalidImport
    }
    var result = Data()
    var found = Set<String>()
    while offset < data.count {
      let start = offset
      guard try varint(end: data.count) == 10 else { throw RoutingStoreError.invalidImport }
      let length = try varint(end: data.count)
      guard length <= data.count - offset else { throw RoutingStoreError.invalidImport }
      let end = offset + length
      guard try varint(end: end) == 10 else { throw RoutingStoreError.invalidImport }
      let codeLength = try varint(end: end)
      guard codeLength <= end - offset,
            let code = String(data: data[offset..<(offset + codeLength)], encoding: .utf8) else {
        throw RoutingStoreError.invalidImport
      }
      if codes.contains(code.uppercased()) {
        if !keepAll { result.append(data[start..<end]) }
        found.insert(code.uppercased())
      }
      offset = end
    }
    return (keepAll ? data : result, codes.subtracting(found))
  }

  private func profileMap(_ profile: RoutingRecord) -> [String: Any] {
    let json = String(data: profile.workingProfile, encoding: .utf8) ?? "{}"
    return [
      "id": profile.id,
      "name": profile.name,
      "source": profile.providerSubscriptionID == nil ? "manual" : "subscription",
      "providerSubscriptionId": profile.providerSubscriptionID ?? NSNull(),
      "edited": profile.edited,
      "enabled": profile.enabled,
      "updatedAt": ISO8601DateFormatter().string(from: profile.updatedAt),
      "geofileStatus": profile.geofileStatus,
      "geofileError": profile.geofileError ?? NSNull(),
      "reductionStatus": profile.reductionStatus ?? "disabled",
      "skippedGeodata": profile.skippedGeodata ?? [],
      "assetRevision": profile.assetRevision ?? NSNull(),
      "managedStatus": (profile.managedSources ?? []).map { state in
        ["id": state.source.id, "lastSuccessfulFetch": state.lastSuccessfulFetch?.timeIntervalSince1970 ?? NSNull(),
         "error": state.schedule.errorCategory ?? NSNull()] as [String: Any]
      },
      "geofiles": [("geoip", profile.geoipURL, profile.geoipUpdatedAt),
                   ("geosite", profile.geositeURL, profile.geositeUpdatedAt)].map { name, source, updated in
        func bytes(_ revision: String?) -> Int {
          guard let revision else { return 0 }
          let file = assetsURL.appendingPathComponent(revision).appendingPathComponent(name + ".dat")
          return (try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        }
        var url = source.flatMap { URLComponents(string: $0) }
        url?.user = nil; url?.password = nil; url?.query = nil; url?.fragment = nil
        // The interface reads the complete lists from the original.
        let original = (profile.originalAssetRevision ?? profile.assetRevision).map {
          assetsURL.appendingPathComponent($0).appendingPathComponent(name + ".dat").path
        }
        return ["name": name, "source": url?.string ?? "Not configured",
                "bytes": bytes(profile.assetRevision),
                "originalBytes": bytes(profile.originalAssetRevision ?? profile.assetRevision),
                "original": original ?? NSNull(),
                "updatedAt": updated.map { ISO8601DateFormatter().string(from: $0) } ?? "Never"] as [String: Any]
      },
      "json": json,
    ]
  }

  private func save() throws {
    if staging { return }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    try encoder.encode(catalog).write(to: catalogURL, options: [.atomic])
  }

  private nonisolated static func validateGeofile(directory: URL, name: String, kind: String) throws {
    let request: [String: Any] = [
      "apiVersion": 1,
      "method": "countGeoData",
      "payload": ["datDir": directory.path, "name": name, "geoType": kind],
    ]
    let data = try JSONSerialization.data(withJSONObject: request)
    guard let text = String(data: data, encoding: .utf8),
          let pointer = strdup(text) else { throw RoutingStoreError.invalidImport }
    defer { free(pointer) }
    guard let responsePointer = CGoInvoke(pointer) else { throw RoutingStoreError.invalidImport }
    defer { CGoFree(responsePointer) }
    let response = String(cString: responsePointer)
    guard let responseData = response.data(using: .utf8),
          let envelope = try JSONSerialization.jsonObject(with: responseData) as? [String: Any],
          envelope["success"] as? Bool == true else {
      throw RoutingStoreError.invalidImport
    }
  }
}
enum RoutingDomainDecoder {
  // Do not classify a mixed feed by its first line. The strict decoder accepts
  // complete routing JSON, Base64, and links without mutating the saved catalog.
  static func isRoutingInput(_ value: String) -> Bool {
    (try? decode(value)) != nil
  }

  static func isRoutingLink(_ value: String) -> Bool {
    ["happ://routing/", "incy://routing/", "elarni://routing/"].contains(where: value.hasPrefix)
  }
  struct Result {
    let action: String
    let activate: Bool
    let profile: [String: Any]?
    let routeModel: [String: Any]?
  }

  static func decode(_ content: String) throws -> Result {
    let response = try request("decodeRouting", payload: ["content": content])
    guard let decoded = response["import"] as? [String: Any],
          let action = decoded["action"] as? String else { throw RoutingStoreError.invalidImport }
    return Result(action: action, activate: decoded["activate"] as? Bool ?? false,
      profile: decoded["profile"] as? [String: Any], routeModel: decoded["routeModel"] as? [String: Any])
  }

  static func request(_ operation: String, payload: [String: Any]) throws -> [String: Any] {
    let reply = try requestStatus(operation, payload: payload)
    guard reply.status == ELARNI_STATUS_OK, let response = reply.response else { throw RoutingStoreError.invalidImport }
    return response
  }

  /// Dedicated serial queue for routing explanations: reading a geofile can take 100 ms or more,
  /// so requests run off the main actor and never read the same cold file in parallel.
  private static let explainQueue = DispatchQueue(label: "elarni.mac.routing-explain", qos: .userInitiated)

  enum ExplainError: Error, Equatable, Sendable {
    case invalidRouting, notAListRule, nativeUnavailable
    var code: String {
      switch self {
      case .invalidRouting: "invalid_routing"
      case .notAListRule: "not_a_list_rule"
      case .nativeUnavailable: "native_unavailable"
      }
    }
  }

  /// Runs a routing explanation operation on the serial explain queue and maps domain statuses to
  /// the channel error codes shared with Windows and Linux.
  static func explain(_ operation: String, payload: [String: Any]) async throws -> [String: Any] {
    guard JSONSerialization.isValidJSONObject(payload),
          let payloadData = try? JSONSerialization.data(withJSONObject: payload) else {
      throw ExplainError.nativeUnavailable
    }
    let responseData: Data = try await withCheckedThrowingContinuation { continuation in
      explainQueue.async {
        do {
          guard let decodedPayload = try JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            throw ExplainError.nativeUnavailable
          }
          let reply = try requestStatus(operation, payload: decodedPayload)
          if reply.status == ELARNI_STATUS_OK, let response = reply.response,
             JSONSerialization.isValidJSONObject(response) {
            continuation.resume(returning: try JSONSerialization.data(withJSONObject: response))
            return
          }
          throw explainFailure(operation: operation, status: reply.status, response: reply.response)
        } catch let failure as ExplainError {
          continuation.resume(throwing: failure)
        } catch {
          continuation.resume(throwing: ExplainError.nativeUnavailable)
        }
      }
    }
    guard let response = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
      throw ExplainError.nativeUnavailable
    }
    return response
  }

  static func explainFailure(operation: String, status: ElarniStatus, response: [String: Any]?) -> ExplainError {
    guard status == ELARNI_STATUS_PARSE_ERROR else { return .nativeUnavailable }
    let code = response?["code"] as? String
    switch operation {
    case "routingOverview", "routingCheck": return code == "invalidRouting" ? .invalidRouting : .nativeUnavailable
    case "routingEntries": return code == "notAListRule" ? .notAListRule : .nativeUnavailable
    default: return .nativeUnavailable
    }
  }

  /// One request's status with its reply, for a caller that tells its failures apart.
  static func requestStatus(_ operation: String, payload: [String: Any]) throws -> (status: ElarniStatus, response: [String: Any]?) {
    guard elarni_abi_version() == ELARNI_ABI_VERSION,
          JSONSerialization.isValidJSONObject(payload) else {
      throw RoutingStoreError.invalidImport
    }
    let request = try JSONSerialization.data(withJSONObject: [
      "schemaVersion": 1,
      "operation": operation,
      "payload": payload,
    ])
    guard let handle = elarni_handle_new() else { throw RoutingStoreError.invalidImport }
    defer { elarni_handle_free(handle) }
    var output = ElarniBuffer(data: nil, len: 0, capacity: 0)
    let status = request.withUnsafeBytes { bytes in
      elarni_request(
        handle,
        bytes.bindMemory(to: UInt8.self).baseAddress,
        request.count,
        &output
      )
    }
    defer { elarni_buffer_free(output) }
    guard let bytes = output.data else { return (status, nil) }
    let data = Data(bytes: bytes, count: output.len)
    return (status, try? JSONSerialization.jsonObject(with: data) as? [String: Any])
  }

  static func canonicalImport(_ content: String) -> Data? {
    guard let decoded = try? decode(content) else { return nil }
    if decoded.action == "off" { return Data("off".utf8) }
    guard let profile = decoded.profile else { return nil }
    return try? JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
  }
}
private struct RoutingCatalog: Codable {
  let schemaVersion: Int
  var profiles: [RoutingRecord]
  var assignments: [String: String]
  var publishedRevision: String?
  /// Subscriptions whose routing the user chose; the provider's directives no longer change it.
  var manualAssignments: [String]?
}
private struct ManagedSourceConfiguration: Codable, Equatable {
  let id: String
  let url: String
  let destination: String
  let matchMode: String
}
private struct ManagedSourceState: Codable {
  let source: ManagedSourceConfiguration
  var domains: [String]
  var revision: String?
  var lastSuccessfulFetch: Date?
  var schedule: RefreshSchedule
}
struct ManagedCandidate {
  fileprivate let record: RoutingRecord
  fileprivate let generation: UUID?
}
private struct RoutingRecord: Codable {
  var id: String
  var name: String
  var providerSubscriptionID: String?
  var providerProfile: Data?
  var providerRouteModel: Data?
  var workingProfile: Data
  var routeModel: Data
  var edited: Bool
  var enabled: Bool
  var updatedAt: Date
  var geofileStatus: String
  var geoipURL: String?
  var geositeURL: String?
  var lastGeoRefresh: Date?
  var assetRevision: String?
  var originalAssetRevision: String?
  var originalGeofileDigests: [String: String]?
  var geoipUpdatedAt: Date?
  var geositeUpdatedAt: Date?
  var geoipDownloadedSource: String?
  var geositeDownloadedSource: String?
  var geoipValidators: GeofileValidators?
  var geositeValidators: GeofileValidators?
  var geofileError: String?
  var reductionStatus: String?
  // Codes the geofiles lack, which Direct, Block and domestic DNS rules skip.
  var skippedGeodata: [String]?
  // The lists the other profiles over the same links named when the files were made, which they keep.
  var otherGeodata: [String]?
  // Selectors the assigned servers' own configs name; the reduced files keep them.
  var serverGeodata: [String]?
  var serverGeodataRefs: [String]?
  var managedSources: [ManagedSourceState]?
  var managedRevision: String?
  var publicationGeneration: UUID?
}

// Apps that keep each version beside the previous one, such as Claude Code that the Claude app
// installs (~/Library/Application Support/Claude/claude-code/<version>/<build>/claude.app), get a
// new path with every update. Their rule is that folder of versions when it holds nothing else: the
// nearest version among the app's four parents.
enum RoutingApplicationRule {
  static func versionsFolder(of path: String, fileManager: FileManager = .default,
                             home: String = userHome) -> String? {
    var folder = URL(fileURLWithPath: path)
    for _ in 0..<4 {
      folder = folder.deletingLastPathComponent()
      guard folder.path != "/" else { return nil }
      guard isVersion(folder.lastPathComponent) else { continue }
      let root = folder.deletingLastPathComponent()
      // At least two folders deep, so a version never widens to /opt/.
      guard root.pathComponents.count >= 3 else { return nil }
      do {
        let entries = try fileManager.contentsOfDirectory(atPath: root.path)
        guard entries.allSatisfy({ $0.hasPrefix(".") || isVersion($0) }) else { return nil }
      } catch let error as CocoaError where error.code == .fileReadNoPermission {
        // The App Sandbox lists no folder in the user's Library, where the Claude app keeps
        // Claude Code. A folder of versions there belongs to the app that updates it.
        guard root.path.hasPrefix(home + "/Library/") else { return nil }
      } catch {
        return nil
      }
      return root.path + "/"
    }
    return nil
  }

  // For a saved rule that names one version, even one an update removed, the rule that
  // follows updates; otherwise nil.
  static func suggestion(forSaved rule: String, fileManager: FileManager = .default,
                         home: String = userHome) -> String? {
    guard rule.hasPrefix("/") else { return nil }
    let path = rule.hasSuffix("/") ? String(rule.dropLast()) : rule
    guard let folder = versionsFolder(of: path, fileManager: fileManager, home: home), folder != rule else { return nil }
    return folder
  }

  // NSHomeDirectory() names the app's container inside the App Sandbox.
  static let userHome: String = {
    guard let entry = getpwuid(getuid()), let directory = entry.pointee.pw_dir else { return NSHomeDirectory() }
    return String(cString: directory)
  }()

  static func isVersion(_ name: String) -> Bool {
    name.contains(".") && !name.hasPrefix(".") && !name.hasSuffix(".") && !name.contains("..") &&
      name.allSatisfy { $0 == "." || ("0"..."9").contains($0) }
  }
}
