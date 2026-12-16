import Foundation

// The routing profile as the rules editor edits it, and what saving it would change. Ported from the desktop's
// lib/routing_editor.dart and lib/routing_rules_editor.dart (describeChanges, ChangeLine); DNS draft/placement/
// validation/composition run live through Rust `elarni-domain`'s `dnsDraft` and `dnsCompose` FFI operations, while
// every key the profile kept and every key a provider added stay intact.

/// One resolver, in the order the core asks them.
struct DNSRow: Equatable {
  /// Stable local row identity (`r0`, `r1`, ...) tracked across reorder/edit for Rust `implicitOwnerId`.
  var id: String = ""
  /// "DoH", "DoU", or nil when the profile names neither.
  var type: String?
  /// A DoH URL; kept as typed while the row is DoU.
  var url = ""
  /// A DoU address, or a DoH bootstrap address (empty for none).
  var ip = ""
  /// Nil while it answers every name no resolver has as its own; else only these sites and its `lists`' sites.
  var domains: [String]?
  /// The downloaded DNS lists (ManagedSources ids) whose sites it answers.
  var lists: [String] = []
  /// Its sites while it answers every name, back when it answers only some.
  var stash: [String] = []
  var pending = ""

  var general: Bool { domains == nil }

  /// Wire payload for Rust `dnsCompose` (`DraftRow`, which uses `deny_unknown_fields`).
  var wire: [String: Any] {
    var value: [String: Any] = ["id": id, "url": url, "ip": ip, "lists": lists]
    if let type { value["type"] = type }
    if let domains { value["domains"] = domains }
    return value
  }
}

/// A profile's resolvers and the names its network is asked for first (`system`, nil when System DNS is off).
struct DNSLookupsDraft: Equatable {
  var rows: [DNSRow]
  var system: [String]?
  /// The profile named a Remote and a Domestic resolver without DomesticDNSDomains.
  var domesticDomainsAbsent = false
  /// Stable row id that implicitly owns DNS lists while `domesticDomainsAbsent` is true.
  var implicitOwnerID: String?
  /// True when `DnsLookups` uses an unsupported future schema/version or failed to decode via Rust FFI.
  var unsupported = false
}

/// Fixed host entry wire DTO for Rust `dnsDraft` / `dnsCompose` (`DnsHostEntry`).
struct DNSHostWire: Equatable {
  let host: String
  let address: String
}

/// Validation issue reported by Rust `dnsCompose` (`DnsIssue`).
struct DNSIssue: Equatable {
  let code: String
  let rowIndex: Int?
  let value: String?
}

/// Decoded response of Rust v1 `dnsDraft`.
struct DNSDraftResponse {
  let rows: [DNSRow]
  let placedRows: [DNSRow]
  let system: [String]?
  let hosts: [DNSHostWire]
  let importedHosts: [String]
  let fakeDNS: Bool
  let domesticDomainsAbsent: Bool
  let implicitOwnerID: String?
  let unsupported: Bool
}

/// Decoded response of Rust v1 `dnsCompose`.
struct DNSComposeResponse {
  let ok: Bool
  let placedRows: [DNSRow]
  let issues: [DNSIssue]
  let set: [String: Any]
  let remove: [String]
  let previewSet: [String: Any]?
  let previewRemove: [String]?
  let normalizedSystem: [String]?
}

enum DNSDomainError: Error, Equatable {
  case invalidResponse
}

/// Typed synchronous bridge to Rust `elarni-domain`'s `dnsDraft` and `dnsCompose` operations.
enum DNSDomain {
  /// The most resolvers a profile lists (`MAX_DNS_LOOKUPS` in `native/elarni-domain/src/routing.rs`).
  static let maxRows = 4
  /// The most names the network's own resolver is asked for first (`MAX_SYSTEM_DNS_NAMES`).
  static let maxSystemNames = 1024

  /// The ids of `profile`'s downloaded lists whose sites a resolver answers.
  static func listIDs(_ profile: [String: Any]) -> [String] {
    (profile["ManagedSources"] as? [Any] ?? []).compactMap { item in
      guard let source = item as? [String: Any], source["destination"] as? String == "dns" else { return nil }
      return source["id"] as? String
    }
  }

  /// Calls Rust v1 `"dnsDraft"` synchronously via `RoutingDomainDecoder.request`.
  static func draft(profile: [String: Any], managedListIDs: [String]? = nil) throws -> DNSDraftResponse {
    var payload: [String: Any] = ["profile": profile]
    if let managedListIDs { payload["managedListIds"] = managedListIDs }
    let response = try RoutingDomainDecoder.request("dnsDraft", payload: payload)
    return try decodeDraftResponse(response)
  }

  /// Calls Rust v1 `"dnsCompose"` synchronously via `RoutingDomainDecoder.request`.
  static func compose(
    original: [String: Any],
    rows: [DNSRow],
    system: [String]?,
    hosts: [DNSHostWire]? = nil,
    importedHosts: [String]? = nil,
    fakeDNS: Bool? = nil,
    managedListIDs: [String]? = nil,
    domesticDomainsAbsent: Bool = false,
    implicitOwnerID: String? = nil,
    unsupported: Bool = false,
    customDNS: Bool = false,
    previewPatch: Bool = false,
    deduplicateSystem: Bool = false
  ) throws -> DNSComposeResponse {
    var payload: [String: Any] = [
      "original": original,
      "rows": rows.map(\.wire),
      "domesticDomainsAbsent": domesticDomainsAbsent,
      "unsupported": unsupported,
      "customDns": customDNS,
      "previewPatch": previewPatch,
      "deduplicateSystem": deduplicateSystem,
    ]
    if let system { payload["system"] = system }
    if let hosts { payload["hosts"] = hosts.map { ["host": $0.host, "address": $0.address] } }
    if let importedHosts { payload["importedHosts"] = importedHosts }
    if let fakeDNS { payload["fakeDns"] = fakeDNS }
    if let managedListIDs { payload["managedListIds"] = managedListIDs }
    if let implicitOwnerID { payload["implicitOwnerId"] = implicitOwnerID }
    let response = try RoutingDomainDecoder.request("dnsCompose", payload: payload)
    return try decodeComposeResponse(response)
  }

  /// Applies a `dnsCompose` (`set`, `remove`) or (`previewSet`, `previewRemove`) patch onto `target`.
  static func applyPatch(_ target: inout [String: Any], set: [String: Any], remove: [String]) {
    for key in remove { target.removeValue(forKey: key) }
    for (key, value) in set { target[key] = value }
  }

  static func decodeDraftResponse(_ response: [String: Any]) throws -> DNSDraftResponse {
    guard intValue(response["schemaVersion"]) == 1,
          let rawRows = response["rows"] as? [Any],
          let rawPlaced = response["placedRows"] as? [Any],
          let rawHosts = response["hosts"] as? [Any],
          let importedHosts = stringArray(response["importedHosts"]),
          let fakeDNS = boolValue(response["fakeDns"]),
          let domesticDomainsAbsent = boolValue(response["domesticDomainsAbsent"]),
          let unsupported = boolValue(response["unsupported"]) else {
      throw DNSDomainError.invalidResponse
    }
    return DNSDraftResponse(
      rows: try rawRows.map(decodeRow),
      placedRows: try rawPlaced.map(decodeRow),
      system: try optionalStringArray(response["system"]),
      hosts: try rawHosts.map(decodeHost),
      importedHosts: importedHosts,
      fakeDNS: fakeDNS,
      domesticDomainsAbsent: domesticDomainsAbsent,
      implicitOwnerID: try optionalString(response["implicitOwnerId"]),
      unsupported: unsupported
    )
  }

  static func decodeComposeResponse(_ response: [String: Any]) throws -> DNSComposeResponse {
    guard intValue(response["schemaVersion"]) == 1,
          let ok = boolValue(response["ok"]),
          let rawPlaced = response["placedRows"] as? [Any],
          let rawIssues = response["issues"] as? [Any],
          let set = response["set"] as? [String: Any],
          let remove = stringArray(response["remove"]) else {
      throw DNSDomainError.invalidResponse
    }
    let previewSet = try optionalObject(response["previewSet"])
    let previewRemove = try optionalStringArray(response["previewRemove"])
    let normalizedSystem = try optionalStringArray(response["normalizedSystem"])
    return DNSComposeResponse(
      ok: ok,
      placedRows: try rawPlaced.map(decodeRow),
      issues: try rawIssues.map(decodeIssue),
      set: set,
      remove: remove,
      previewSet: previewSet,
      previewRemove: previewRemove,
      normalizedSystem: normalizedSystem
    )
  }

  private static func boolValue(_ value: Any?) -> Bool? {
    guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
    return number.boolValue
  }

  private static func intValue(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
    let double = number.doubleValue
    guard double.isFinite, floor(double) == double, double >= Double(Int.min), double <= Double(Int.max) else { return nil }
    return number.intValue
  }

  private static func optionalString(_ value: Any?) throws -> String? {
    switch value {
    case nil, is NSNull: return nil
    case let text as String: return text
    default: throw DNSDomainError.invalidResponse
    }
  }

  private static func optionalObject(_ value: Any?) throws -> [String: Any]? {
    switch value {
    case nil, is NSNull: return nil
    case let object as [String: Any]: return object
    default: throw DNSDomainError.invalidResponse
    }
  }

  private static func stringArray(_ value: Any?) -> [String]? {
    guard let raw = value as? [Any] else { return nil }
    var items: [String] = []
    items.reserveCapacity(raw.count)
    for element in raw {
      guard let text = element as? String else { return nil }
      items.append(text)
    }
    return items
  }

  private static func optionalStringArray(_ value: Any?) throws -> [String]? {
    switch value {
    case nil, is NSNull: return nil
    default:
      guard let items = stringArray(value) else { throw DNSDomainError.invalidResponse }
      return items
    }
  }

  private static func decodeRow(_ raw: Any) throws -> DNSRow {
    guard let item = raw as? [String: Any],
          let id = item["id"] as? String,
          let url = item["url"] as? String,
          let ip = item["ip"] as? String,
          let lists = stringArray(item["lists"]) else {
      throw DNSDomainError.invalidResponse
    }
    return DNSRow(
      id: id,
      type: try optionalString(item["type"]),
      url: url,
      ip: ip,
      domains: try optionalStringArray(item["domains"]),
      lists: lists
    )
  }

  private static func decodeHost(_ raw: Any) throws -> DNSHostWire {
    guard let item = raw as? [String: Any],
          let host = item["host"] as? String,
          let address = item["address"] as? String else {
      throw DNSDomainError.invalidResponse
    }
    return DNSHostWire(host: host, address: address)
  }

  private static func decodeIssue(_ raw: Any) throws -> DNSIssue {
    guard let item = raw as? [String: Any], let code = item["code"] as? String else {
      throw DNSDomainError.invalidResponse
    }
    let rowIndex: Int?
    if let rawIndex = item["rowIndex"], !(rawIndex is NSNull) {
      guard let index = intValue(rawIndex) else { throw DNSDomainError.invalidResponse }
      rowIndex = index
    } else {
      rowIndex = nil
    }
    return DNSIssue(code: code, rowIndex: rowIndex, value: try optionalString(item["value"]))
  }
}

/// A row of the DNS tab's fixed addresses.
struct DNSHostDraft: Identifiable, Equatable {
  let id = UUID()
  var host: String
  var address: String
}

/// Canonical routing presets and default profile/Custom DNS values owned by Rust `elarni-domain`.
struct RoutingPresets {
  enum Failure: Error, Equatable {
    case invalidResponse
  }

  let russianSites: [String]
  let profileDefaults: [String: Any]
  let customDNSDefaults: [String: Any]
  let customDNSFields: Set<String>
  let customDNSFieldOrder: [String]

  private final class Cache: @unchecked Sendable {
    let lock = NSLock()
    var value: RoutingPresets?
    var loader: (() throws -> [String: Any])?
  }

  private static let cache = Cache()

  static func setLoaderForTest(_ loader: (() throws -> [String: Any])?) {
    cache.lock.lock()
    defer { cache.lock.unlock() }
    cache.value = nil
    cache.loader = loader
  }

  private static func exactInt(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID(),
          let intValue = value as? Int,
          Double(intValue) == number.doubleValue else { return nil }
    return intValue
  }

  /// Strictly decodes a v1 `routingPresets` reply from `elarni-domain`.
  static func decode(_ response: [String: Any]) throws -> RoutingPresets {
    guard exactInt(response["schemaVersion"]) == 1,
          let presets = response["presets"] as? [String: Any],
          let russianSites = presets["russianSites"] as? [String],
          !russianSites.isEmpty,
          russianSites.allSatisfy({ !$0.isEmpty }),
          let defaults = response["defaults"] as? [String: Any],
          let profileDefaults = defaults["profile"] as? [String: Any],
          let customDNSDefaults = defaults["customDns"] as? [String: Any],
          let fieldList = defaults["customDnsFields"] as? [String],
          !fieldList.isEmpty,
          fieldList.allSatisfy({ !$0.isEmpty }) else {
      throw Failure.invalidResponse
    }
    return RoutingPresets(
      russianSites: russianSites,
      profileDefaults: profileDefaults,
      customDNSDefaults: customDNSDefaults,
      customDNSFields: Set(fieldList),
      customDNSFieldOrder: fieldList
    )
  }

  /// Loads and caches presets from Rust `routingPresets` on first successful decode; never caches failures.
  static func load() throws -> RoutingPresets {
    cache.lock.lock()
    defer { cache.lock.unlock() }
    if let cached = cache.value { return cached }
    let raw = try (cache.loader ?? { try RoutingDomainDecoder.request("routingPresets", payload: [:]) })()
    let decoded = try decode(raw)
    cache.value = decoded
    return decoded
  }
}

struct RoutingDraft {
  /// Russian national zones and the other domains these services use (owned by Rust `elarni-domain`).
  static var russianSitesPreset: [String] { (try? RoutingPresets.load().russianSites) ?? [] }
  /// The most downloaded lists the decoder accepts.
  static let maxSources = 125
  /// The most resolvers a profile lists (`MAX_DNS_LOOKUPS`).
  static let maxDNSRows = DNSDomain.maxRows
  /// The most names the network's own resolver is asked for first (`MAX_SYSTEM_DNS_NAMES`).
  static let maxSystemDNSNames = DNSDomain.maxSystemNames
  /// The fields Custom DNS keeps of the DNS tab (owned by Rust `elarni-domain`).
  static var customDNSFields: Set<String> { (try? RoutingPresets.load().customDNSFields) ?? [] }
  /// What Custom DNS starts with: the app's default resolver (owned by Rust `elarni-domain`).
  static var newCustomDNS: [String: Any] { (try? RoutingPresets.load().customDNSDefaults) ?? [:] }
  /// The flags the decoder reads as true or false, written either way.
  static let flags: [String: Bool] = ["GlobalProxy": true, "UseChunkFiles": true, "FakeDNS": false]

  private static let unsupportedDNSMessage = String(localized: "This profile uses a newer DNS lookups format that this version of Elarni cannot edit.")

  private(set) var profile: [String: Any] = [:]
  /// Original DNS snapshot captured on initial load; never mutated on rejected Save.
  private var originalDNS: [String: Any] = [:]
  /// The resolvers and System DNS names, composed via Rust `dnsDraft` / `dnsCompose`.
  private(set) var dns = DNSLookupsDraft(rows: [])
  var hosts: [DNSHostDraft] = []
  private var importedHosts = Set<String>()
  private var hasLoaded = false
  /// True when editing Settings › DNS › Custom DNS (`dnsCompose(customDns: true)`).
  let customDNS: Bool
  /// Next unique local row id suffix (`r0`, `r1`, ...).
  private var nextRowID = 0
  /// True when Rust `dnsDraft` failed on load (fail-closed rather than fabricating empty rows).
  private(set) var dnsBridgeFailed = false

  init(_ profile: RoutingProfile?, customDNS: Bool = false) {
    self.customDNS = customDNS
    load(Self.draft(profile))
  }
  init(object: [String: Any], customDNS: Bool = false) {
    self.customDNS = customDNS
    load(object)
  }

  /// The profile's keys as the editor shows them: a new profile's defaults, Fake DNS under its current key, and the
  /// resolver addresses a stored profile may keep under a legacy key.
  static func draft(_ profile: RoutingProfile?) -> [String: Any] {
    var object = profile.flatMap { try? JSONSerialization.jsonObject(with: Data($0.json.utf8)) as? [String: Any] } ??
      ((try? RoutingPresets.load().profileDefaults) ?? [:])
    object["FakeDNS"] = object["FakeDNS"] ?? object["FakeDns"] ?? "false"
    // A stored profile carries an empty current key beside the legacy one it was imported with.
    for keys in [["RemoteDNSIP", "RemoteDNSIp", "RemoteDns"], ["DomesticDNSIP", "DomesticDNSIp", "DomesticDns"]] {
      let address = keys.lazy.compactMap { object[$0] as? String }.first { !$0.isEmpty }
      object[keys[0]] = address ?? ""
    }
    return object
  }

  private static func cloneJSONObject(_ object: [String: Any]) -> [String: Any] {
    guard JSONSerialization.isValidJSONObject(object),
          let data = try? JSONSerialization.data(withJSONObject: object),
          let cloned = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      return object
    }
    return cloned
  }

  private struct RowExactKey: Hashable {
    let type: String?
    let url: String
    let ip: String
    let domains: [String]?
    let lists: [String]
  }

  private struct RowEndpointKey: Hashable {
    let type: String?
    let url: String
    let ip: String
  }

  /// Restores local `stash` and `pending` text from `previous` rows into `nextRows`: matches using Rust-placed
  /// identities (`previousPlaced` vs `nextPlaced`) for exact `(type, url, ip, domains, lists)` groups first, then
  /// unique `(type, url, ip)` among remaining unmatched rows — never by regenerated row IDs — while retaining raw
  /// `nextRows` for composition.
  private static func restoreLocalRowState(
    from previous: [DNSRow],
    previousPlaced: [DNSRow],
    into nextRows: inout [DNSRow],
    nextPlaced: [DNSRow]
  ) {
    var matchedOld = Set<Int>()
    var matchedNew = Set<Int>()
    func copyLocal(_ old: Int, to new: Int) {
      matchedOld.insert(old)
      matchedNew.insert(new)
      nextRows[new].pending = previous[old].pending
      nextRows[new].stash = nextRows[new].domains ?? previous[old].stash
    }
    if !previous.isEmpty && !nextRows.isEmpty {
      let oldKeys = previousPlaced.count == previous.count ? previousPlaced : previous
      let newKeys = nextPlaced.count == nextRows.count ? nextPlaced : nextRows
      var oldExact: [RowExactKey: [Int]] = [:]
      var newExact: [RowExactKey: [Int]] = [:]
      for (index, row) in oldKeys.enumerated() {
        oldExact[RowExactKey(type: row.type, url: row.url, ip: row.ip, domains: row.domains, lists: row.lists), default: []].append(index)
      }
      for (index, row) in newKeys.enumerated() {
        newExact[RowExactKey(type: row.type, url: row.url, ip: row.ip, domains: row.domains, lists: row.lists), default: []].append(index)
      }
      for (key, oldIndices) in oldExact {
        if let newIndices = newExact[key], oldIndices.count == newIndices.count {
          for (old, new) in zip(oldIndices, newIndices) { copyLocal(old, to: new) }
        }
      }
      var oldEndpoint: [RowEndpointKey: [Int]] = [:]
      var newEndpoint: [RowEndpointKey: [Int]] = [:]
      for (index, row) in oldKeys.enumerated() where !matchedOld.contains(index) {
        oldEndpoint[RowEndpointKey(type: row.type, url: row.url, ip: row.ip), default: []].append(index)
      }
      for (index, row) in newKeys.enumerated() where !matchedNew.contains(index) {
        newEndpoint[RowEndpointKey(type: row.type, url: row.url, ip: row.ip), default: []].append(index)
      }
      for (key, oldIndices) in oldEndpoint where oldIndices.count == 1 {
        if let newIndices = newEndpoint[key], newIndices.count == 1 {
          copyLocal(oldIndices[0], to: newIndices[0])
        }
      }
    }
    for index in nextRows.indices where !matchedNew.contains(index) {
      nextRows[index].stash = nextRows[index].domains ?? []
    }
  }

  /// Shows `object` in the editor: as it opened, or as an undo leaves it. A resolver keeps its local `stash` and
  /// `pending` text when matched by identity, while `importedHosts` and `originalDNS` stay pinned across reloads/undo.
  mutating func load(_ object: [String: Any]) {
    let firstLoad = !hasLoaded
    if originalDNS.isEmpty && !object.isEmpty {
      originalDNS = Self.cloneJSONObject(object)
    }
    let previous = dns.rows
    let previousPlaced = previous.isEmpty ? [] : dnsRows
    profile = object
    do {
      let response = try DNSDomain.draft(profile: object)
      dnsBridgeFailed = false
      if firstLoad {
        importedHosts = Set(response.importedHosts)
        hasLoaded = true
      }
      profile["FakeDNS"] = profile["FakeDNS"] ?? profile["FakeDns"] ?? (response.fakeDNS ? "true" : "false")
      var nextRows = response.rows
      Self.restoreLocalRowState(
        from: previous,
        previousPlaced: previousPlaced,
        into: &nextRows,
        nextPlaced: response.placedRows
      )
      dns = DNSLookupsDraft(
        rows: nextRows,
        system: response.system,
        domesticDomainsAbsent: response.domesticDomainsAbsent,
        implicitOwnerID: response.implicitOwnerID,
        unsupported: response.unsupported
      )
      let maxExisting = nextRows.compactMap { row -> Int? in
        row.id.hasPrefix("r") ? Int(row.id.dropFirst()) : nil
      }.max() ?? -1
      nextRowID = max(nextRowID, maxExisting + 1, nextRows.count)
      hosts = response.hosts.map { DNSHostDraft(host: $0.host, address: $0.address) }
    } catch {
      dnsBridgeFailed = true
      if firstLoad {
        importedHosts = []
        hasLoaded = true
      }
      dns = DNSLookupsDraft(rows: [], system: nil, domesticDomainsAbsent: false, implicitOwnerID: nil, unsupported: true)
      hosts = []
    }
  }

  // MARK: Fields

  subscript(key: String) -> Any? {
    get { profile[key] }
    set { profile[key] = newValue }
  }

  func string(_ key: String, default fallback: String = "") -> String { profile[key] as? String ?? fallback }

  /// A flag as the decoder reads it: true, "true", false or "false"; else its default.
  static func flag(_ key: String, in profile: [String: Any]) -> Bool {
    switch profile[key] {
    case let value as NSNumber where CFGetTypeID(value) == CFBooleanGetTypeID(): value.boolValue
    case let value as String where value == "true" || value == "false": value == "true"
    default: Self.flags[key] ?? false
    }
  }

  func flag(_ key: String) -> Bool { Self.flag(key, in: profile) }

  // MARK: Rule groups

  static func key(_ action: RuleAction, network: Bool) -> String {
    let group = switch action { case .block: "Block"; case .direct: "Direct"; case .proxy: "Proxy" }
    return group + (network ? "Ip" : "Sites")
  }

  /// A list key's rules, one per line as the text editor writes them.
  func lines(_ key: String) -> [String] {
    if let items = profile[key] as? [String] { return items }
    return Elarni.lines(profile[key] as? String ?? "")
  }

  /// Writes a list as the previous editor did: trimmed, each rule once, in order.
  mutating func write(_ key: String, _ items: [String]) { profile[key] = Elarni.lines(items.joined(separator: "\n")) }

  /// A group's rules, site rules first, each once.
  func rules(_ action: RuleAction) -> [String] {
    var seen = Set<String>()
    return (lines(Self.key(action, network: false)) + lines(Self.key(action, network: true))).filter { seen.insert($0).inserted }
  }

  /// A group's site rules as a set: read once per group, it tells which stored field ("sites" or "ips") holds a rule.
  func sites(_ action: RuleAction) -> Set<String> { Set(lines(Self.key(action, network: false))) }

  mutating func add(_ rule: String, to action: RuleAction, network: Bool) {
    let key = Self.key(action, network: network)
    var items = lines(key)
    if !items.contains(rule) { items.append(rule); write(key, items) }
  }

  /// Removes `rule` from the group's site and network rules, wherever the group holds it.
  mutating func remove(_ rule: String, from action: RuleAction) {
    for network in [false, true] {
      let key = Self.key(action, network: network)
      let items = lines(key)
      if items.contains(rule) { write(key, items.filter { $0 != rule }) }
    }
  }

  /// Moves `rule` to another group, into the same kind of rules it was in.
  mutating func move(_ rule: String, from: RuleAction, to: RuleAction) {
    guard from != to else { return }
    for network in [false, true] {
      let source = Self.key(from, network: network)
      let items = lines(source)
      guard items.contains(rule) else { continue }
      write(source, items.filter { $0 != rule })
      add(rule, to: to, network: network)
    }
  }

  /// Puts `next` in place of site rule `rule`, as "Use domain:…" does.
  mutating func replace(_ rule: String, with next: String, in action: RuleAction) {
    let key = Self.key(action, network: false)
    var items = lines(key)
    guard let at = items.firstIndex(of: rule) else { return }
    if items.contains(next) { items.remove(at: at) } else { items[at] = next }
    write(key, items)
  }

  func text(_ action: RuleAction, network: Bool) -> String { lines(Self.key(action, network: network)).joined(separator: "\n") }
  mutating func setText(_ action: RuleAction, network: Bool, _ text: String) { write(Self.key(action, network: network), Elarni.lines(text)) }

  /// Loads the Rust preset and appends it after the group's own rules, each once, throwing if presets cannot be loaded.
  mutating func addRussianSites() throws {
    let sites = try RoutingPresets.load().russianSites
    write("DirectSites", lines("DirectSites") + sites)
  }

  /// The groups in the order the profile checks them, as its RouteOrder names them, else the decoder's default.
  static func order(_ profile: [String: Any]) -> [RuleAction] {
    let names = (profile["RouteOrder"] as? String ?? "").lowercased().split(separator: "-").map(String.init)
    let actions = names.compactMap(RuleAction.init(rawValue:))
    return actions.count == 3 && Set(actions).count == 3 && names.count == 3 ? actions : [.block, .proxy, .direct]
  }
  var order: [RuleAction] { Self.order(profile) }

  /// Moves a group up (-1) or down (1) in the order.
  mutating func shift(_ action: RuleAction, by step: Int) {
    var order = order
    guard let at = order.firstIndex(of: action), order.indices.contains(at + step) else { return }
    order.insert(order.remove(at: at), at: at + step)
    profile["RouteOrder"] = order.map(\.rawValue).joined(separator: "-")
  }

  var proxyFallback: Bool {
    get { flag("GlobalProxy") }
    set { profile["GlobalProxy"] = newValue }
  }

  // MARK: Downloaded lists

  var sources: [[String: Any]] {
    get { profile["ManagedSources"] as? [[String: Any]] ?? [] }
    set { profile["ManagedSources"] = newValue }
  }

  /// Adds a downloaded list whose sites go to `destination`; false when no more fit.
  @discardableResult mutating func addSource(url: String = "", destination: String) -> Bool {
    guard sources.count < Self.maxSources else { return false }
    sources.append(["id": UUID().uuidString.lowercased(), "url": url, "destination": destination, "matchMode": "subdomains"])
    return true
  }

  /// Moves a downloaded list from `from` to `to`, keeping the other lists in order.
  mutating func moveSource(from: Int, to: Int) {
    var items = sources
    guard items.indices.contains(from), items.indices.contains(to), from != to else { return }
    items.insert(items.remove(at: from), at: to)
    sources = items
  }

  // MARK: DNS lookups

  /// True when the profile's DNS lookups use an unsupported format or could not be decoded by Rust `elarni-domain`.
  var isDNSUnsupported: Bool { dnsBridgeFailed || dns.unsupported }

  /// Localized message shown when DNS lookups cannot be edited safely; nil when supported.
  var dnsUnsupportedProblem: String? { isDNSUnsupported ? Self.unsupportedDNSMessage : nil }

  private func composeDNS(
    systemOverride: [String]? = nil,
    previewPatch: Bool = true,
    deduplicateSystem: Bool = false
  ) throws -> DNSComposeResponse {
    try DNSDomain.compose(
      original: originalDNS,
      rows: dns.rows,
      system: systemOverride ?? dns.system,
      hosts: hosts.map { DNSHostWire(host: $0.host, address: $0.address) },
      importedHosts: Array(importedHosts).sorted(),
      fakeDNS: flag("FakeDNS"),
      managedListIDs: DNSDomain.listIDs(profile),
      domesticDomainsAbsent: dns.domesticDomainsAbsent,
      implicitOwnerID: dns.implicitOwnerID,
      unsupported: dns.unsupported,
      customDNS: customDNS,
      previewPatch: previewPatch,
      deduplicateSystem: deduplicateSystem
    )
  }

  /// The resolvers in the order the core asks them, their DNS lists placed by Rust `dnsCompose` (`previewPatch: true`)
  /// with local `stash` and `pending` merged by row `id`.
  var dnsRows: [DNSRow] {
    guard !dnsBridgeFailed, let response = try? composeDNS(previewPatch: true) else { return dns.rows }
    let localByID = Dictionary(dns.rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
    return response.placedRows.map { placed in
      guard let local = localByID[placed.id] else { return placed }
      var merged = local
      merged.domains = placed.domains
      merged.lists = placed.lists
      return merged
    }
  }

  /// The names the network's own resolver is asked for first; nil turns System DNS off.
  var system: [String]? {
    get { dns.system }
    set { dns.system = newValue }
  }

  /// Resolver `index`'s type or addresses, its sites as stored.
  func dnsField(_ index: Int, _ key: WritableKeyPath<DNSRow, String>) -> String { dns.rows.indices.contains(index) ? dns.rows[index][keyPath: key] : "" }
  mutating func setDNSField(_ index: Int, _ key: WritableKeyPath<DNSRow, String>, _ value: String) {
    if dns.rows.indices.contains(index) { dns.rows[index][keyPath: key] = value }
  }
  mutating func setDNSType(_ index: Int, _ type: String) { if dns.rows.indices.contains(index) { dns.rows[index].type = type } }

  /// `change` made to the resolvers as shown: a second resolver that answers the DNS lists' sites because the profile
  /// names none for it keeps them once the resolvers change around it.
  private mutating func editRows(_ change: (inout [DNSRow]) -> Void) {
    var rows = dnsRows
    change(&rows)
    dns.rows = rows
  }

  /// One more resolver (DoU, no address yet), asked after the others; false when no more fit.
  @discardableResult mutating func addDNSRow() -> Bool {
    guard dns.rows.count < Self.maxDNSRows else { return false }
    let id = "r\(nextRowID)"
    nextRowID += 1
    editRows { $0.append(DNSRow(id: id, type: "DoU")) }
    return true
  }

  /// Removes resolver `index`; its DNS lists go to the first resolver left with sites of its own.
  mutating func removeDNSRow(_ index: Int) {
    guard dns.rows.indices.contains(index), dns.rows.count > 1 else { return }
    editRows { $0.remove(at: index) }
  }

  /// Moves resolver `index` by `step`: up is -1.
  mutating func moveDNSRow(_ index: Int, by step: Int) {
    guard dns.rows.indices.contains(index), dns.rows.indices.contains(index + step), step != 0 else { return }
    editRows { $0.insert($0.remove(at: index), at: index + step) }
  }

  /// Resolver `index` answers only its sites (`on`) or every name no resolver has as its own; its sites stay kept
  /// while off.
  mutating func setDNSScope(_ index: Int, _ on: Bool) {
    var rows = dnsRows
    guard rows.indices.contains(index), on == rows[index].general else { return }
    dns.domesticDomainsAbsent = false
    dns.implicitOwnerID = nil
    if on {
      rows[index].domains = rows[index].stash
    } else {
      rows[index].stash = rows[index].domains ?? []
      rows[index].domains = nil
      rows[index].lists = []
    }
    dns.rows = rows
  }

  mutating func setDNSSites(_ index: Int, _ sites: [String]) {
    var rows = dnsRows
    guard rows.indices.contains(index), !rows[index].general else { return }
    rows[index].domains = sites
    rows[index].stash = sites
    dns.rows = rows
  }

  /// DNS list `id` is answered by resolver `to`, which has sites of its own.
  mutating func moveDNSList(_ id: String, to: Int) {
    var rows = dnsRows
    guard rows.indices.contains(to), !rows[to].general else { return }
    for index in rows.indices { rows[index].lists.removeAll { $0 == id } }
    rows[to].lists.append(id)
    dns.rows = rows
  }

  /// Tokenizes `text` and validates/deduplicates it into System DNS via Rust `dnsCompose(deduplicateSystem: true)`.
  /// Returns a localized error without mutating `dns.system` on rejection, or `nil` on success.
  mutating func addSystemNames(_ text: String) -> String? {
    guard let current = dns.system else { return nil }
    let tokens = text.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init)
    if tokens.isEmpty { return nil }
    if dnsBridgeFailed { return Self.unsupportedDNSMessage }
    guard let response = try? composeDNS(
      systemOverride: current + tokens,
      previewPatch: false,
      deduplicateSystem: true
    ) else {
      return IOSAppError.nativeFailure.localizedDescription
    }
    let blocking: Set<String> = ["invalidSystemName", "tooManySystemNames", "unsupportedDnsLookups"]
    for issue in response.issues where blocking.contains(issue.code) {
      return Self.dnsProblemMessage(for: issue) ?? Self.unsupportedDNSMessage
    }
    guard let normalized = response.normalizedSystem else {
      return IOSAppError.nativeFailure.localizedDescription
    }
    dns.system = normalized
    return nil
  }

  private static func dnsProblemMessage(for issue: DNSIssue) -> String? {
    switch issue.code {
    case "unsupportedDnsLookups":
      Self.unsupportedDNSMessage
    case "noGeneralResolver", "emptyResolvers":
      String(localized: "Keep one resolver for every other site: add another before removing this one or giving it only some sites.")
    case "emptySystemNames":
      String(localized: "System DNS needs at least one name.")
    case "tooManySystemNames":
      String(localized: "System DNS takes at most \(Self.maxSystemDNSNames) names.")
    case "invalidSystemName", "duplicateSystemName":
      String(localized: "“\(issue.value ?? "")” is not a site name: use one like nas.home.arpa or *.internal.lan.")
    default:
      nil
    }
  }

  /// Why Save cannot write the resolvers and System DNS as they are; nil when it can. Derived from Rust `dnsCompose`.
  var dnsProblem: String? {
    if dnsBridgeFailed { return Self.unsupportedDNSMessage }
    guard let response = try? composeDNS(previewPatch: true) else { return Self.unsupportedDNSMessage }
    for issue in response.issues {
      if let message = Self.dnsProblemMessage(for: issue) { return message }
    }
    return nil
  }

  // MARK: Save

  /// Non-DNS fields of `profile`, with DNS-owned keys reset to `originalDNS` so a `dnsCompose` patch applies cleanly.
  private func baseProfile() -> [String: Any] {
    var saved = profile
    for key in Self.dnsOwnedFields {
      if let value = originalDNS[key] { saved[key] = value } else { saved.removeValue(forKey: key) }
    }
    return saved
  }

  /// The profile as Save writes it, before its checks: composed via Rust `dnsCompose` (`previewPatch: true`).
  func composed() -> [String: Any] {
    if dnsBridgeFailed {
      return customDNS ? originalDNS.filter { Self.customDNSFields.contains($0.key) } : baseProfile()
    }
    guard let response = try? composeDNS(previewPatch: true) else {
      return customDNS ? originalDNS.filter { Self.customDNSFields.contains($0.key) } : baseProfile()
    }
    if customDNS {
      if response.ok { return response.set }
      if let previewSet = response.previewSet { return previewSet }
      return originalDNS.filter { Self.customDNSFields.contains($0.key) }
    }
    var saved = baseProfile()
    if response.ok {
      DNSDomain.applyPatch(&saved, set: response.set, remove: response.remove)
    } else if let previewSet = response.previewSet, let previewRemove = response.previewRemove {
      DNSDomain.applyPatch(&saved, set: previewSet, remove: previewRemove)
    }
    return saved
  }

  /// The profile Save writes, validated and composed through Rust `dnsCompose`.
  func validated() throws -> [String: Any] {
    if dnsBridgeFailed { throw IOSAppError.invalidDNS(Self.unsupportedDNSMessage) }
    let response: DNSComposeResponse
    do {
      response = try composeDNS(previewPatch: true)
    } catch {
      throw IOSAppError.nativeFailure
    }
    if !response.ok {
      for issue in response.issues {
        if let message = Self.dnsProblemMessage(for: issue) {
          throw IOSAppError.invalidDNS(message)
        }
      }
      throw IOSAppError.invalidSettings
    }
    if customDNS { return response.set }
    var saved = baseProfile()
    DNSDomain.applyPatch(&saved, set: response.set, remove: response.remove)
    return saved
  }

  /// The composed profile as text, for the explanations.
  var json: String { (try? prettyJSON(composed())) ?? "{}" }
}

// MARK: - Changes

/// A change Save makes: "+" added, "−" removed, "→" moved, "~" changed; `revert` gives the profile with this change
/// alone undone.
struct RoutingChange: Identifiable {
  let id: Int
  let sign: String
  let text: String
  let revert: () -> [String: Any]
}

enum RoutingChanges {
  /// Keys whose changes are said rule by rule, not as a setting.
  private static let ruleKeys: Set<String> = ["BlockSites", "BlockIp", "DirectSites", "DirectIp", "ProxySites", "ProxyIp", "RouteOrder", "GlobalProxy", "ManagedSources"]
  /// The keys a profile's resolvers are written in: with DnsLookups on either side, one change, undone together.
  private static let dnsKeys = ["RemoteDNSType", "RemoteDNSIP", "RemoteDNSDomain", "DomesticDNSType", "DomesticDNSIP", "DomesticDNSDomain", "DomesticDNSDomains", "DnsLookups"]

  static func settingLabel(_ key: String) -> String {
    switch key {
    case "Name": String(localized: "Profile name")
    case "RemoteDNSType", "RemoteDNSIP", "RemoteDNSDomain": String(localized: "Remote DNS")
    case "DomesticDNSType", "DomesticDNSIP", "DomesticDNSDomain": String(localized: "Direct DNS")
    case "DomesticDNSDomains": String(localized: "Domains using direct DNS")
    case "DnsLookups": String(localized: "Lookups")
    case "FakeDNS": String(localized: "Keep domain identity for routing")
    case "DnsHosts": String(localized: "Static DNS hosts")
    case "DomainStrategy": String(localized: "Resolve domains for routing")
    case "UseChunkFiles": String(localized: "Reduce routing-data size")
    case "Geoipurl", "GeoipUrl": String(localized: "GeoIP URL")
    case "Geositeurl", "GeositeUrl": String(localized: "GeoSite URL")
    default: key
    }
  }

  /// Whether two values save the same: JSON-equal, a flag written as text equal to the same flag as a Bool.
  static func same(_ a: Any?, _ b: Any?) -> Bool {
    func canonical(_ value: Any?) -> Any {
      switch value {
      case nil: return NSNull()
      case let text as String where text == "true" || text == "false": return text == "true"
      case let value?: return value
      }
    }
    let options: JSONSerialization.WritingOptions = [.sortedKeys, .fragmentsAllowed]
    let left = try? JSONSerialization.data(withJSONObject: [canonical(a)], options: options)
    let right = try? JSONSerialization.data(withJSONObject: [canonical(b)], options: options)
    return left != nil && left == right
  }

  private static func copy(_ profile: [String: Any]) -> [String: Any] {
    (try? JSONSerialization.data(withJSONObject: profile)).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? profile
  }

  private struct Placed: Hashable { let rule: String; let key: String; let action: RuleAction }

  /// Each rule in each list that holds it: one rule may be in several groups.
  private static func placed(_ profile: [String: Any]) -> [Placed] {
    RuleAction.allCases.flatMap { action in
      [false, true].flatMap { network -> [Placed] in
        let key = RoutingDraft.key(action, network: network)
        var seen = Set<String>()
        return (profile[key] as? [String] ?? []).filter { seen.insert($0).inserted }.map { Placed(rule: $0, key: key, action: action) }
      }
    }
  }

  private static func host(_ url: String) -> String { URL(string: url)?.host.flatMap { $0.isEmpty ? nil : $0 } ?? url }

  /// What saving `after` changes in `before`, both as the editor saves a profile, in words, each with how to undo it.
  /// `name` reads a rule as its chip does.
  static func describe(_ before: [String: Any], _ after: [String: Any], name: (String) -> String) -> [RoutingChange] {
    var lines: [(String, String, () -> [String: Any])] = []
    // `after` with `edit` made to a copy of it.
    func undo(_ edit: @escaping (inout [String: Any]) -> Void) -> () -> [String: Any] {
      { var profile = copy(after); edit(&profile); return profile }
    }
    // Puts `rule` back into `key` where `before` had it.
    func restore(_ profile: inout [String: Any], _ key: String, _ rule: String) {
      var rules = profile[key] as? [String] ?? []
      let at = (before[key] as? [String] ?? []).firstIndex(of: rule) ?? 0
      rules.insert(rule, at: min(max(at, 0), rules.count))
      profile[key] = rules
    }
    func drop(_ profile: inout [String: Any], _ key: String, _ rule: String) {
      guard var rules = profile[key] as? [String] else { return }
      if let at = rules.firstIndex(of: rule) { rules.remove(at: at) }
      profile[key] = rules
    }
    let was = placed(before), now = placed(after)
    let wasSet = Set(was), nowSet = Set(now)
    let added = now.filter { !wasSet.contains($0) }
    let removed = was.filter { !nowSet.contains($0) }
    // Index removed entries by rule text so move detection stays O(N) on large profiles.
    var removedByRule: [String: [Int]] = [:]
    removedByRule.reserveCapacity(removed.count)
    for (index, item) in removed.enumerated() { removedByRule[item.rule, default: []].append(index) }
    var matched = Array(repeating: false, count: removed.count)
    for to in added {
      // Taken out of one group and put into another: a move.
      guard let at = removedByRule[to.rule]?.first(where: { !matched[$0] && removed[$0].action != to.action }) else {
        lines.append(("+", String(localized: "\(name(to.rule)), in \(RoutingWords.action(to.action))"),
          undo { drop(&$0, to.key, to.rule) }))
        continue
      }
      matched[at] = true
      let from = removed[at]
      lines.append(("→", String(localized: "\(name(to.rule)): \(RoutingWords.action(from.action)) to \(RoutingWords.action(to.action))"),
        undo { drop(&$0, to.key, to.rule); restore(&$0, from.key, from.rule) }))
    }
    for (index, from) in removed.enumerated() where !matched[index] {
      lines.append(("−", String(localized: "\(name(from.rule)), from \(RoutingWords.action(from.action))"),
        undo { restore(&$0, from.key, from.rule) }))
    }
    // Downloaded lists, by their id.
    func sources(_ profile: [String: Any]) -> [[String: Any]] { profile["ManagedSources"] as? [[String: Any]] ?? [] }
    func destination(_ value: Any?) -> String {
      (value as? String).flatMap(RuleAction.init(rawValue:)).map(RoutingWords.action) ?? String(localized: "Direct DNS")
    }
    func id(_ source: [String: Any]) -> String { "\(source["id"] ?? "")" }
    // The downloaded lists of `profile` with `key`'s as `before` had it, or without it when `before` had none.
    func putBack(_ profile: inout [String: Any], _ key: String) {
      var items = sources(profile)
      let old = sources(before).firstIndex(where: { id($0) == key })
      if let current = items.firstIndex(where: { id($0) == key }) {
        if let old { items[current] = sources(before)[old] } else { items.remove(at: current) }
      } else if let old {
        items.insert(sources(before)[old], at: min(old, items.count))
      }
      profile["ManagedSources"] = items
      guard let beforeDraft = try? DNSDomain.draft(profile: before), !beforeDraft.unsupported else { return }
      let previous = beforeDraft.placedRows
      guard let owner = previous.firstIndex(where: { $0.lists.contains(key) }),
            var lookups = profile["DnsLookups"] as? [String: Any],
            var rows = lookups["Resolvers"] as? [[String: Any]],
            !rows.contains(where: { ($0["Lists"] as? [String] ?? []).contains(key) }) else { return }
      let oldRow = previous[owner]
      // A sibling that did not change cannot be the edited owner, even
      // when the two resolvers previously had the same address.
      var available = rows.indices.filter { rows[$0]["Domains"] != nil }
      func endpoint(_ index: Int, _ row: DNSRow) -> Bool {
        rows[index]["Type"] as? String == row.type &&
          (rows[index]["IP"] as? String ?? "") == row.ip && (rows[index]["Url"] as? String ?? "") == row.url
      }
      for sibling in previous.indices where sibling != owner {
        let row = previous[sibling]
        let unchanged = available.filter {
          endpoint($0, row) && rows[$0]["Domains"] as? [String] == row.domains &&
            (rows[$0]["Lists"] as? [String] ?? []) == row.lists
        }
        if unchanged.count == 1 { available.removeAll { $0 == unchanged[0] } }
      }
      let matches = available.filter { endpoint($0, oldRow) }
      let possible = matches.isEmpty ? available : matches
      let related = possible.filter { (rows[$0]["Lists"] as? [String] ?? []) == oldRow.lists.filter { $0 != key } }
      let scoped = related.isEmpty ? possible : related
      let same = scoped.filter { rows[$0]["Domains"] as? [String] == oldRow.domains }
      let candidates = same.isEmpty ? scoped : same
      guard let index = candidates.contains(owner) ? owner : candidates.first else { return }
      var lists = rows[index]["Lists"] as? [String] ?? []
      lists.insert(key, at: min(oldRow.lists.firstIndex(of: key) ?? lists.count, lists.count))
      rows[index]["Lists"] = lists
      lookups["Resolvers"] = rows
      profile["DnsLookups"] = lookups
    }
    let oldSources = Dictionary(sources(before).map { (id($0), $0) }, uniquingKeysWith: { first, _ in first })
    var seenSources = Set<String>()
    for source in sources(after) where seenSources.insert(id(source)).inserted {
      let key = id(source), host = host(source["url"] as? String ?? "")
      let revert = undo { putBack(&$0, key) }
      if let old = oldSources[key] {
        if !same(old["destination"], source["destination"]) {
          lines.append(("→", String(localized: "\(host): \(destination(old["destination"])) to \(destination(source["destination"]))"), revert))
        } else if !same(old, source) {
          lines.append(("~", String(localized: "\(host) changed"), revert))
        }
      } else {
        lines.append(("+", String(localized: "\(host), in \(destination(source["destination"]))"), revert))
      }
    }
    let newIDs = Set(sources(after).map(id))
    for source in sources(before) where !newIDs.contains(id(source)) {
      let key = id(source)
      lines.append(("−", String(localized: "\(host(source["url"] as? String ?? "")), from \(destination(source["destination"]))"), undo { putBack(&$0, key) }))
    }
    func uniqueIDs(_ items: [[String: Any]]) -> [String] {
      var seen = Set<String>()
      return items.map(id).filter { seen.insert($0).inserted }
    }
    let commonBefore = uniqueIDs(sources(before)).filter { newIDs.contains($0) }
    let commonAfter = uniqueIDs(sources(after)).filter { oldSources[$0] != nil }
    if commonBefore != commonAfter {
      let orderLabel = sources(after).filter { oldSources[id($0)] != nil }.map { source in
        let text = host(source["url"] as? String ?? "")
        return text.isEmpty ? String(localized: "downloaded list") : text
      }.joined(separator: " → ")
      lines.append(("~", String(localized: "Downloaded lists order: \(orderLabel)"), undo { profile in
        let current = sources(profile)
        let byID = Dictionary(current.map { (id($0), $0) }, uniquingKeysWith: { first, _ in first })
        let ordered = commonBefore.compactMap { byID[$0] }
        let originalIDs = Set(commonBefore)
        var nextOriginal = ordered.makeIterator()
        profile["ManagedSources"] = current.compactMap { item in
          originalIDs.contains(id(item)) ? nextOriginal.next() : item
        }
      }))
    }
    // Sets `keys` of a copy of `after` as `before` has them.
    func reset(_ keys: [String]) -> () -> [String: Any] {
      undo { profile in
        for key in keys {
          if let value = before[key] { profile[key] = copy(["v": value])["v"] } else { profile.removeValue(forKey: key) }
        }
      }
    }
    // All three groups, empty or not: the order is saved as it is shown.
    let to = RoutingDraft.order(after)
    if RoutingDraft.order(before) != to {
      lines.append(("~", String(localized: "Order: \(to.map(RoutingWords.action).joined(separator: " → "))"),
        reset(["RouteOrder"])))
    }
    let fallback = RoutingDraft.flag("GlobalProxy", in: after)
    if RoutingDraft.flag("GlobalProxy", in: before) != fallback {
      lines.append(("~", String(localized: "Everything else: \(fallback ? String(localized: "Use proxy") : String(localized: "Connect directly"))"), reset(["GlobalProxy"])))
    }
    // Settings changed, by their name: one name may cover several keys.
    var settings: [(String, [String])] = []
    let lookups = before["DnsLookups"] != nil || after["DnsLookups"] != nil
    for key in Set(before.keys).union(after.keys).sorted() where !ruleKeys.contains(key) && !same(before[key], after[key]) {
      let label = lookups && dnsKeys.contains(key) ? settingLabel("DnsLookups") : settingLabel(key)
      if let at = settings.firstIndex(where: { $0.0 == label }) { settings[at].1.append(key) } else { settings.append((label, [key])) }
    }
    for (label, keys) in settings {
      lines.append(("~", String(localized: "\(label) changed"), reset(lookups && keys.contains(where: dnsKeys.contains) ? dnsKeys : keys)))
    }
    return lines.enumerated().map { RoutingChange(id: $0.offset, sign: $0.element.0, text: $0.element.1, revert: $0.element.2) }
  }
}
