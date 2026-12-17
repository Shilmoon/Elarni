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

/// Resolver row descriptor passed to Rust `routingDraft` `op: "matchPending"`.
struct PendingResolverRow: Equatable {
  let type: String?
  let ip: String
  let url: String
  let domains: [String]?
  let lists: [String]

  init(type: String?, ip: String = "", url: String = "", domains: [String]? = nil, lists: [String] = []) {
    self.type = type
    self.ip = ip
    self.url = url
    self.domains = domains
    self.lists = lists
  }

  init(_ row: DNSRow) {
    type = row.type
    ip = row.ip
    url = row.url
    domains = row.domains
    lists = row.lists
  }

  var wire: [String: Any] {
    var value: [String: Any] = ["ip": ip, "url": url, "lists": lists]
    if let type { value["type"] = type } else { value["type"] = NSNull() }
    if let domains { value["domains"] = domains } else { value["domains"] = NSNull() }
    return value
  }
}

/// Decoded response of Rust `routingDraft` `op: "normalize"`.
struct RoutingDraftNormalizeResponse {
  let profile: [String: Any]
  let routeOrder: [RuleAction]
  let proxyFallback: Bool?
}

/// One decoded change item from Rust `routingDraft` `op: "describe"`.
struct RoutingDraftChange: Equatable {
  enum Detail: Equatable {
    case ruleAdded(rule: String, to: RuleAction, network: Bool)
    case ruleMoved(rule: String, from: RuleAction, to: RuleAction, network: Bool)
    case ruleRemoved(rule: String, from: RuleAction, network: Bool)
    case sourceAdded(sourceID: String, host: String, to: String)
    case sourceMoved(sourceID: String, host: String, from: String, to: String)
    case sourceEdited(sourceID: String, host: String)
    case sourceRemoved(sourceID: String, host: String, from: String)
    case managedSourcesOrder(orderHosts: [String])
    case order([RuleAction])
    case fallback(proxy: Bool)
    case setting(settingID: String, rawKey: Bool)
  }

  let id: String
  let sign: String
  let detail: Detail
}

enum RoutingDraftDomainError: Error, Equatable {
  case invalidResponse
}

/// Typed synchronous bridge to Rust `elarni-domain` `"routingDraft"` v1 with strict `schemaVersion == 1` validation.
enum RoutingDraftDomain {
  private static let destinations: Set<String> = ["block", "direct", "proxy", "dns"]

  /// Injectable in unit tests to verify `schemaVersion != 1` and malformed response handling.
  static var requestDomain: (String, [String: Any]) throws -> [String: Any] = RoutingDomainDecoder.request

  static func normalize(_ profile: [String: Any]) throws -> RoutingDraftNormalizeResponse {
    let response = try requestDomain("routingDraft", ["op": "normalize", "profile": profile])
    return try decodeNormalize(response)
  }

  struct DescribePage {
    let changes: [RoutingDraftChange]
    let total: Int
    let hasMore: Bool
  }

  static func describe(before: [String: Any], after: [String: Any]) throws -> [RoutingDraftChange] {
    do {
      let response = try requestDomain("routingDraft", ["op": "describe", "before": before, "after": after])
      return try decodeDescribe(response)
    } catch RoutingStoreError.responseTooLarge {
      return try describePaged(before: before, after: after)
    }
  }

  private static func describePaged(before: [String: Any], after: [String: Any]) throws -> [RoutingDraftChange] {
    var changes: [RoutingDraftChange] = []
    var offset = 0
    var limit = 10_000
    while true {
      let page: DescribePage
      do {
        let response = try requestDomain("routingDraft", [
          "op": "describe",
          "before": before,
          "after": after,
          "offset": offset,
          "limit": limit,
        ])
        page = try decodeDescribePage(response)
      } catch RoutingStoreError.responseTooLarge where limit > 1 {
        limit /= 2
        continue
      }
      if page.changes.isEmpty && page.hasMore {
        throw RoutingDraftDomainError.invalidResponse
      }
      changes.append(contentsOf: page.changes)
      offset += page.changes.count
      if !page.hasMore { break }
    }
    return changes
  }

  static func undo(before: [String: Any], after: [String: Any], changeID: String) throws -> [String: Any] {
    let response = try requestDomain("routingDraft", [
      "op": "undo",
      "before": before,
      "after": after,
      "changeId": changeID,
    ])
    return try decodeUndo(response)
  }

  static func matchPending(previous: [PendingResolverRow], next: [PendingResolverRow]) throws -> [Int?] {
    let response = try requestDomain("routingDraft", [
      "op": "matchPending",
      "previous": previous.map(\.wire),
      "next": next.map(\.wire),
    ])
    return try decodeMatchPending(response, previousCount: previous.count)
  }

  static func decodeNormalize(_ response: [String: Any]) throws -> RoutingDraftNormalizeResponse {
    guard intValue(response["schemaVersion"]) == 1,
          let profile = response["profile"] as? [String: Any],
          let routeOrder = decodeRouteOrder(response["routeOrder"]) else {
      throw RoutingDraftDomainError.invalidResponse
    }
    let fallback: Bool?
    if let raw = response["proxyFallback"], !(raw is NSNull) {
      guard let flag = boolValue(raw) else { throw RoutingDraftDomainError.invalidResponse }
      fallback = flag
    } else {
      fallback = nil
    }
    return RoutingDraftNormalizeResponse(profile: profile, routeOrder: routeOrder, proxyFallback: fallback)
  }

  static func decodeDescribe(_ response: [String: Any]) throws -> [RoutingDraftChange] {
    guard intValue(response["schemaVersion"]) == 1,
          let rawChanges = response["changes"] as? [Any] else {
      throw RoutingDraftDomainError.invalidResponse
    }
    return try rawChanges.map(decodeChange)
  }

  static func decodeDescribePage(_ response: [String: Any]) throws -> DescribePage {
    guard intValue(response["schemaVersion"]) == 1,
          let total = intValue(response["total"]), total >= 0,
          let hasMore = boolValue(response["hasMore"]),
          let rawChanges = response["changes"] as? [Any] else {
      throw RoutingDraftDomainError.invalidResponse
    }
    return DescribePage(changes: try rawChanges.map(decodeChange), total: total, hasMore: hasMore)
  }

  static func decodeUndo(_ response: [String: Any]) throws -> [String: Any] {
    guard intValue(response["schemaVersion"]) == 1,
          let profile = response["profile"] as? [String: Any] else {
      throw RoutingDraftDomainError.invalidResponse
    }
    return profile
  }

  static func decodeMatchPending(_ response: [String: Any], previousCount: Int) throws -> [Int?] {
    guard intValue(response["schemaVersion"]) == 1,
          let rawMatches = response["matches"] as? [Any] else {
      throw RoutingDraftDomainError.invalidResponse
    }
    return try rawMatches.map { item in
      if item is NSNull { return nil }
      guard let idx = intValue(item), (0..<previousCount).contains(idx) else {
        throw RoutingDraftDomainError.invalidResponse
      }
      return idx
    }
  }

  private static func decodeChange(_ raw: Any) throws -> RoutingDraftChange {
    guard let obj = raw as? [String: Any],
          let id = obj["id"] as? String,
          let sign = obj["sign"] as? String,
          let kind = obj["kind"] as? String else {
      throw RoutingDraftDomainError.invalidResponse
    }
    let detail: RoutingDraftChange.Detail
    switch kind {
    case "ruleAdded":
      guard let rule = obj["rule"] as? String,
            let to = (obj["to"] as? String).flatMap(RuleAction.init(rawValue:)),
            let network = boolValue(obj["network"]) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .ruleAdded(rule: rule, to: to, network: network)
    case "ruleMoved":
      guard let rule = obj["rule"] as? String,
            let from = (obj["from"] as? String).flatMap(RuleAction.init(rawValue:)),
            let to = (obj["to"] as? String).flatMap(RuleAction.init(rawValue:)),
            let network = boolValue(obj["network"]) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .ruleMoved(rule: rule, from: from, to: to, network: network)
    case "ruleRemoved":
      guard let rule = obj["rule"] as? String,
            let from = (obj["from"] as? String).flatMap(RuleAction.init(rawValue:)),
            let network = boolValue(obj["network"]) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .ruleRemoved(rule: rule, from: from, network: network)
    case "sourceAdded":
      guard let sourceID = obj["sourceId"] as? String,
            let host = obj["host"] as? String,
            let to = obj["to"] as? String, destinations.contains(to) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .sourceAdded(sourceID: sourceID, host: host, to: to)
    case "sourceMoved":
      guard let sourceID = obj["sourceId"] as? String,
            let host = obj["host"] as? String,
            let from = obj["from"] as? String, destinations.contains(from),
            let to = obj["to"] as? String, destinations.contains(to) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .sourceMoved(sourceID: sourceID, host: host, from: from, to: to)
    case "sourceEdited":
      guard let sourceID = obj["sourceId"] as? String,
            let host = obj["host"] as? String else { throw RoutingDraftDomainError.invalidResponse }
      detail = .sourceEdited(sourceID: sourceID, host: host)
    case "sourceRemoved":
      guard let sourceID = obj["sourceId"] as? String,
            let host = obj["host"] as? String,
            let from = obj["from"] as? String, destinations.contains(from) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .sourceRemoved(sourceID: sourceID, host: host, from: from)
    case "managedSourcesOrder":
      guard let hosts = stringArray(obj["orderHosts"]) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .managedSourcesOrder(orderHosts: hosts)
    case "order":
      guard let order = decodeRouteOrder(obj["order"]) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .order(order)
    case "fallback":
      guard let proxy = boolValue(obj["proxy"]) else { throw RoutingDraftDomainError.invalidResponse }
      detail = .fallback(proxy: proxy)
    case "setting":
      guard let settingID = obj["settingId"] as? String else { throw RoutingDraftDomainError.invalidResponse }
      let rawKey: Bool
      if let raw = obj["rawKey"], !(raw is NSNull) {
        guard let flag = boolValue(raw) else { throw RoutingDraftDomainError.invalidResponse }
        rawKey = flag
      } else {
        rawKey = false
      }
      detail = .setting(settingID: settingID, rawKey: rawKey)
    default:
      throw RoutingDraftDomainError.invalidResponse
    }
    return RoutingDraftChange(id: id, sign: sign, detail: detail)
  }

  private static func decodeRouteOrder(_ raw: Any?) -> [RuleAction]? {
    guard let names = stringArray(raw), names.count == 3 else { return nil }
    let actions = names.compactMap(RuleAction.init(rawValue:))
    return actions.count == 3 && Set(actions).count == 3 ? actions : nil
  }

  private static func stringArray(_ raw: Any?) -> [String]? {
    guard let items = raw as? [Any] else { return nil }
    var out: [String] = []
    out.reserveCapacity(items.count)
    for item in items {
      guard let text = item as? String else { return nil }
      out.append(text)
    }
    return out
  }

  private static func boolValue(_ raw: Any?) -> Bool? {
    guard let number = raw as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
    return number.boolValue
  }

  private static func intValue(_ raw: Any?) -> Int? {
    guard let number = raw as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID(),
          !CFNumberIsFloatType(number) else { return nil }
    var value: Int64 = 0
    guard CFNumberGetValue(number, .sInt64Type, &value) else { return nil }
    return Int(exactly: value)
  }
}

extension RoutingProfile {
  /// Decoded local policy v1 attached to this profile, or `nil` for pure legacy profiles.
  var policy: RoutingPolicyDocument? {
    guard let rawPolicy = raw["policy"] else { return nil }
    return try? RoutingDomainDecoder.decodeJSONObject(RoutingPolicyDocument.self, from: rawPolicy)
  }
}

/// Snapshot of a routing editor draft's portable profile and optional local policy.
struct RoutingDraftState {
  let profile: [String: Any]
  let policy: RoutingPolicyDocument?
}

struct RoutingDraft {
  /// Maximum logical rules in a local routing policy (MAX_POLICY_RULES in native/elarni-domain/src/policy.rs).
  static let maxPolicyRules = 128
  private static let maxUndoDepth = 64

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
  /// All profile keys owned by Rust `dnsDraft` / `dnsCompose` (including legacy aliases stripped on compose).
  static var dnsOwnedFields: Set<String> {
    customDNSFields.union(["RemoteDNSIp", "RemoteDns", "DomesticDNSIp", "DomesticDns", "FakeDns"])
  }
  /// What Custom DNS starts with: the app's default resolver (owned by Rust `elarni-domain`).
  static var newCustomDNS: [String: Any] { (try? RoutingPresets.load().customDNSDefaults) ?? [:] }
  /// The flags the decoder reads as true or false, written either way.
  static let flags: [String: Bool] = ["GlobalProxy": true, "UseChunkFiles": true, "FakeDNS": false]

  private static let unsupportedDNSMessage = String(localized: "This profile uses a newer DNS lookups format that this version of Elarni cannot edit.")

  private struct UndoEntry {
    let profile: [String: Any]
    let dns: DNSLookupsDraft
    let hosts: [DNSHostDraft]
    let policy: RoutingPolicyDocument?
  }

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
  /// Optional local policy v1 beside the portable profile; stays `nil` for legacy profiles until a policy edit occurs.
  private(set) var policy: RoutingPolicyDocument?
  private var undoStack: [UndoEntry] = []
  private var redoStack: [UndoEntry] = []

  init(_ profile: RoutingProfile?, customDNS: Bool = false, policy: RoutingPolicyDocument? = nil) {
    self.customDNS = customDNS
    load(Self.draft(profile), policy: policy ?? profile?.policy)
  }
  init(object: [String: Any], customDNS: Bool = false, policy: RoutingPolicyDocument? = nil) {
    self.customDNS = customDNS
    load(object, policy: policy)
  }

  var canUndo: Bool { !undoStack.isEmpty }
  var canRedo: Bool { !redoStack.isEmpty }
  var hasLocalPolicyBindings: Bool { policy != nil }

  /// Captures the current draft state on the undo stack before a mutation.
  mutating func recordUndoPoint() {
    undoStack.append(UndoEntry(profile: profile, dns: dns, hosts: hosts, policy: policy))
    if undoStack.count > Self.maxUndoDepth { undoStack.removeFirst(undoStack.count - Self.maxUndoDepth) }
    redoStack.removeAll()
  }

  /// Restores the previous undo snapshot; returns `false` when nothing can be undone.
  @discardableResult mutating func undo() -> Bool {
    guard let entry = undoStack.popLast() else { return false }
    redoStack.append(UndoEntry(profile: profile, dns: dns, hosts: hosts, policy: policy))
    profile = entry.profile
    dns = entry.dns
    hosts = entry.hosts
    policy = entry.policy
    return true
  }

  /// Re-applies the last undone snapshot; returns `false` when nothing can be redone.
  @discardableResult mutating func redo() -> Bool {
    guard let entry = redoStack.popLast() else { return false }
    undoStack.append(UndoEntry(profile: profile, dns: dns, hosts: hosts, policy: policy))
    profile = entry.profile
    dns = entry.dns
    hosts = entry.hosts
    policy = entry.policy
    return true
  }

  /// Clears undo/redo history (for example after an explicit Reload or Save).
  mutating func clearHistory() {
    undoStack.removeAll()
    redoStack.removeAll()
  }

  /// Shows `object` and `policy` in the editor while preserving undo history unless `resetHistory` is set.
  /// Applies a single `RoutingChange` revert onto this draft, recording an undo point and preserving
  /// an intentional `nil` policy restoration (returning to legacy v1) without falling back to `self.policy`.
  mutating func applyRevert(_ change: RoutingChange) {
    recordUndoPoint()
    let nextProfile = change.revert()
    if let revertPolicy = change.revertPolicy {
      load(nextProfile, policy: revertPolicy())
    } else {
      load(nextProfile, policy: policy)
    }
  }

  mutating func load(_ object: [String: Any], policy: RoutingPolicyDocument?, resetHistory: Bool = false) {
    self.policy = policy
    load(object)
    if resetHistory { clearHistory() }
  }

  /// The profile's keys as the editor shows them, normalized via Rust `routingDraft` `op: "normalize"`.
  static func draft(_ profile: RoutingProfile?) -> [String: Any] {
    let raw = profile.flatMap { try? JSONSerialization.jsonObject(with: Data($0.json.utf8)) as? [String: Any] } ??
      ((try? RoutingPresets.load().profileDefaults) ?? [:])
    var object = (try? RoutingDraftDomain.normalize(raw).profile) ?? raw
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

  /// Shows `object` in the editor: as it opened, or as an undo leaves it. DNS rows come from Rust `dnsDraft`,
  /// while resolver pending text and stashed sites are matched onto reloaded placed rows by Rust `routingDraft`
  /// `op: "matchPending"`. `importedHosts` and `originalDNS` stay pinned across reloads/undo.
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
      let oldMatchRows = previousPlaced.count == previous.count ? previousPlaced : previous
      let newMatchRows = response.placedRows.count == nextRows.count ? response.placedRows : nextRows
      if !previous.isEmpty && !nextRows.isEmpty,
         let matches = try? RoutingDraftDomain.matchPending(
           previous: oldMatchRows.map(PendingResolverRow.init),
           next: newMatchRows.map(PendingResolverRow.init)
         ) {
        for index in nextRows.indices {
          if index < matches.count, let match = matches[index], previous.indices.contains(match) {
            nextRows[index].pending = previous[match].pending
            nextRows[index].stash = nextRows[index].domains ?? previous[match].stash
          } else {
            nextRows[index].stash = nextRows[index].domains ?? []
          }
        }
      } else {
        for index in nextRows.indices {
          nextRows[index].stash = nextRows[index].domains ?? []
        }
      }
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
    if !items.contains(rule) {
      recordUndoPoint()
      items.append(rule)
      write(key, items)
    }
  }

  /// Removes `rule` from the group's site and network rules, wherever the group holds it.
  mutating func remove(_ rule: String, from action: RuleAction) {
    let present = [false, true].contains { lines(Self.key(action, network: $0)).contains(rule) }
    guard present else { return }
    recordUndoPoint()
    for network in [false, true] {
      let key = Self.key(action, network: network)
      let items = lines(key)
      if items.contains(rule) { write(key, items.filter { $0 != rule }) }
    }
  }

  /// Moves `rule` to another group, into the same kind of rules it was in.
  mutating func move(_ rule: String, from: RuleAction, to: RuleAction) {
    guard from != to else { return }
    let present = [false, true].contains { lines(Self.key(from, network: $0)).contains(rule) }
    guard present else { return }
    recordUndoPoint()
    for network in [false, true] {
      let source = Self.key(from, network: network)
      let items = lines(source)
      guard items.contains(rule) else { continue }
      write(source, items.filter { $0 != rule })
      let targetKey = Self.key(to, network: network)
      var targetItems = lines(targetKey)
      if !targetItems.contains(rule) { targetItems.append(rule); write(targetKey, targetItems) }
    }
  }

  /// Puts `next` in place of site rule `rule`, as "Use domain:…" does.
  mutating func replace(_ rule: String, with next: String, in action: RuleAction) {
    let key = Self.key(action, network: false)
    var items = lines(key)
    guard let at = items.firstIndex(of: rule) else { return }
    recordUndoPoint()
    if items.contains(next) { items.remove(at: at) } else { items[at] = next }
    write(key, items)
  }

  func text(_ action: RuleAction, network: Bool) -> String { lines(Self.key(action, network: network)).joined(separator: "\n") }
  mutating func setText(_ action: RuleAction, network: Bool, _ text: String) {
    let key = Self.key(action, network: network)
    let next = Elarni.lines(text)
    guard next != lines(key) else { return }
    recordUndoPoint()
    write(key, next)
  }

  /// Loads the Rust preset and appends it after the group's own rules, each once, throwing if presets cannot be loaded.
  mutating func addRussianSites() throws {
    let sites = try RoutingPresets.load().russianSites
    let before = lines("DirectSites")
    let merged = Elarni.lines((before + sites).joined(separator: "\n"))
    guard merged != before else { return }
    recordUndoPoint()
    write("DirectSites", merged)
  }

  /// The groups in the order the profile checks them, resolved by Rust `routingDraft` `op: "normalize"`.
  static func order(_ profile: [String: Any]) -> [RuleAction] {
    (try? RoutingDraftDomain.normalize(profile).routeOrder) ?? [.block, .proxy, .direct]
  }
  var order: [RuleAction] { Self.order(profile) }

  /// Moves a group up (-1) or down (1) in the order.
  mutating func shift(_ action: RuleAction, by step: Int) {
    if let currentPolicy = policy,
       let at = currentPolicy.rules.firstIndex(where: { if case .builtin(action.rawValue) = $0 { return true }; return false }) {
      shiftPolicyRule(at: at, by: step)
      return
    }
    var order = order
    guard let at = order.firstIndex(of: action), order.indices.contains(at + step) else { return }
    recordUndoPoint()
    order.insert(order.remove(at: at), at: at + step)
    profile["RouteOrder"] = order.map(\.rawValue).joined(separator: "-")
  }

  // MARK: Policy rules & targets

  static func builtInTarget(for destination: String?) -> PolicyTarget {
    switch destination {
    case "direct": .direct
    case "proxy": .proxy
    default: .block
    }
  }

  static func builtInAction(for target: PolicyTarget) -> RuleAction? {
    switch target {
    case .block: .block
    case .direct: .direct
    case .proxy: .proxy
    default: nil
    }
  }

  /// Unified ordered traffic rule sequence: explicit `policy.rules` when materialized, else the legacy
  /// three built-in sections in `order` followed by non-DNS managed lists.
  var effectiveSequence: [PolicyRule] {
    if let policy { return policy.rules }
    let builtins = order.map { PolicyRule.builtin(action: $0.rawValue) }
    let managed = sources.compactMap { source -> PolicyRule? in
      guard let id = source["id"] as? String, !id.isEmpty,
            let dest = source["destination"] as? String, dest != "dns" else { return nil }
      return .managed(sourceId: id, target: Self.builtInTarget(for: dest))
    }
    return builtins + managed
  }

  /// Materializes the local policy sequence from the current legacy order + non-DNS managed lists if absent.
  @discardableResult
  private mutating func materializePolicyIfNeeded() -> RoutingPolicyDocument {
    if let policy { return policy }
    let materialized = RoutingPolicyDocument(version: 1, rules: effectiveSequence)
    policy = materialized
    syncProfileWithPolicy()
    return materialized
  }

  /// Synchronizes `RouteOrder` and locally-bound `ManagedSources` base destinations (`block`) with `policy`,
  /// leaving untouched source fields (`url`, `matchMode`, provider metadata) completely preserved.
  private mutating func syncProfileWithPolicy() {
    guard let policy else { return }
    if let routeOrder = policy.builtinRouteOrder {
      profile["RouteOrder"] = routeOrder
    }
    var managedTargets: [String: PolicyTarget] = [:]
    for rule in policy.rules {
      if case .managed(let sid, let target) = rule { managedTargets[sid] = target }
    }
    if var items = profile["ManagedSources"] as? [[String: Any]], !managedTargets.isEmpty {
      var changed = false
      for index in items.indices {
        guard let sid = items[index]["id"] as? String, let target = managedTargets[sid] else { continue }
        let baseDest: String
        switch target {
        case .direct: baseDest = "direct"
        case .proxy: baseDest = "proxy"
        case .block, .server, .group, .unavailable: baseDest = "block"
        }
        if items[index]["destination"] as? String != baseDest {
          items[index]["destination"] = baseDest
          changed = true
        }
      }
      if changed { profile["ManagedSources"] = items }
    }
  }

  /// Effective destination of a non-DNS managed source (`nil` for DNS lists or unknown IDs).
  func managedTarget(for sourceID: String) -> PolicyTarget? {
    guard let source = sources.first(where: { $0["id"] as? String == sourceID }),
          let dest = source["destination"] as? String, dest != "dns" else { return nil }
    if let policy, let rule = policy.rules.first(where: { if case .managed(sourceID, _) = $0 { return true }; return false }),
       case .managed(_, let target) = rule {
      return target
    }
    return Self.builtInTarget(for: dest)
  }

  /// Moves a chip from a built-in section to any `PolicyTarget`. Moving between built-in sections keeps a legacy
  /// profile untouched (`policy == nil`); moving to a fixed server or group materializes `policy` cleanly.
  mutating func moveChip(_ rule: String, from: RuleAction, to target: PolicyTarget) {
    if let builtIn = Self.builtInAction(for: target) {
      move(rule, from: from, to: builtIn)
      return
    }
    let inSites = lines(Self.key(from, network: false)).contains(rule)
    let inIPs = lines(Self.key(from, network: true)).contains(rule)
    guard inSites || inIPs else { return }
    guard effectiveSequence.count < Self.maxPolicyRules else { return }
    recordUndoPoint()
    if inSites {
      let key = Self.key(from, network: false)
      write(key, lines(key).filter { $0 != rule })
    }
    if inIPs {
      let key = Self.key(from, network: true)
      write(key, lines(key).filter { $0 != rule })
    }
    var current = materializePolicyIfNeeded()
    let insertAt = current.rules.firstIndex(where: {
      if case .builtin(from.rawValue) = $0 { return true }; return false
    }) ?? current.rules.count
    let newRule = PolicyRule.custom(
      id: UUID().uuidString.lowercased(),
      domains: inSites ? [rule] : [],
      ips: inIPs ? [rule] : [],
      target: target
    )
    current.rules.insert(newRule, at: insertAt)
    policy = current
    syncProfileWithPolicy()
  }

  /// Adds a custom ordered rule targeting any `PolicyTarget` (including a standalone server with no group).
  /// Returns the new rule ID, or `nil` when empty matchers or the 128-rule cap prevent adding.
  @discardableResult
  mutating func addCustomRule(domains: [String], ips: [String], target: PolicyTarget, at index: Int? = nil) -> String? {
    let cleanDomains = Elarni.lines(domains.joined(separator: "\n"))
    let cleanIPs = Elarni.lines(ips.joined(separator: "\n"))
    guard !cleanDomains.isEmpty || !cleanIPs.isEmpty else { return nil }
    guard effectiveSequence.count < Self.maxPolicyRules else { return nil }
    recordUndoPoint()
    var current = materializePolicyIfNeeded()
    let id = UUID().uuidString.lowercased()
    let rule = PolicyRule.custom(id: id, domains: cleanDomains, ips: cleanIPs, target: target)
    let insertAt: Int
    if let index {
      insertAt = min(max(index, 0), current.rules.count)
    } else if let blockPos = current.rules.firstIndex(where: { if case .builtin("block") = $0 { return true }; return false }) {
      insertAt = min(blockPos + 1, current.rules.count)
    } else {
      insertAt = 0
    }
    current.rules.insert(rule, at: insertAt)
    policy = current
    syncProfileWithPolicy()
    return id
  }

  /// Updates a custom rule's matchers and target in place, preserving its ID and position.
  @discardableResult
  mutating func updateCustomRule(id: String, domains: [String], ips: [String], target: PolicyTarget) -> Bool {
    let cleanDomains = Elarni.lines(domains.joined(separator: "\n"))
    let cleanIPs = Elarni.lines(ips.joined(separator: "\n"))
    guard !cleanDomains.isEmpty || !cleanIPs.isEmpty,
          var current = policy,
          let at = current.rules.firstIndex(where: { if case .custom(id, _, _, _) = $0 { return true }; return false }) else {
      return false
    }
    let next = PolicyRule.custom(id: id, domains: cleanDomains, ips: cleanIPs, target: target)
    guard current.rules[at] != next else { return true }
    recordUndoPoint()
    current.rules[at] = next
    policy = current
    syncProfileWithPolicy()
    return true
  }

  /// Target-only edit on a custom rule: preserves its ID, domains, IPs, and exact position.
  @discardableResult
  mutating func setCustomRuleTarget(id: String, target: PolicyTarget) -> Bool {
    guard var current = policy,
          let at = current.rules.firstIndex(where: { if case .custom(id, _, _, _) = $0 { return true }; return false }),
          case .custom(_, let domains, let ips, let oldTarget) = current.rules[at] else { return false }
    guard oldTarget != target else { return true }
    recordUndoPoint()
    current.rules[at] = .custom(id: id, domains: domains, ips: ips, target: target)
    policy = current
    syncProfileWithPolicy()
    return true
  }

  /// Removes a custom rule by ID.
  mutating func removeCustomRule(id: String) {
    guard var current = policy,
          let at = current.rules.firstIndex(where: { if case .custom(id, _, _, _) = $0 { return true }; return false }) else { return }
    recordUndoPoint()
    current.rules.remove(at: at)
    policy = current
    syncProfileWithPolicy()
  }

  /// Target-only edit on a non-DNS managed list: preserves `url`, `matchMode`, `id`, and all other fields.
  /// Built-in targets on a legacy profile keep `policy == nil`.
  @discardableResult
  mutating func setManagedTarget(sourceID: String, target: PolicyTarget) -> Bool {
    guard let srcIndex = sources.firstIndex(where: { $0["id"] as? String == sourceID }),
          sources[srcIndex]["destination"] as? String != "dns" else { return false }
    if policy == nil, let action = Self.builtInAction(for: target) {
      if sources[srcIndex]["destination"] as? String == action.rawValue { return true }
      recordUndoPoint()
      sources[srcIndex]["destination"] = action.rawValue
      return true
    }
    if managedTarget(for: sourceID) == target && policy != nil { return true }
    recordUndoPoint()
    var current = materializePolicyIfNeeded()
    if let at = current.rules.firstIndex(where: { if case .managed(sourceID, _) = $0 { return true }; return false }) {
      current.rules[at] = .managed(sourceId: sourceID, target: target)
    } else {
      current.rules.append(.managed(sourceId: sourceID, target: target))
    }
    policy = current
    syncProfileWithPolicy()
    return true
  }

  /// Moves a rule (built-in section, custom rule, or managed list) by `step` (-1 up, +1 down) in the unified sequence.
  /// Moving only among the three built-in sections on a legacy profile keeps `policy == nil`.
  mutating func shiftPolicyRule(at index: Int, by step: Int) {
    let sequence = effectiveSequence
    let dest = index + step
    guard step != 0, sequence.indices.contains(index), sequence.indices.contains(dest) else { return }
    if policy == nil,
       case .builtin(let rawAction) = sequence[index],
       let action = RuleAction(rawValue: rawAction),
       case .builtin = sequence[dest] {
      shift(action, by: step)
      return
    }
    recordUndoPoint()
    var current = materializePolicyIfNeeded()
    guard current.rules.indices.contains(index), current.rules.indices.contains(dest) else { return }
    let item = current.rules.remove(at: index)
    current.rules.insert(item, at: dest)
    policy = current
    syncProfileWithPolicy()
  }

  var proxyFallback: Bool {
    get { (try? RoutingDraftDomain.normalize(profile).proxyFallback) ?? true }
    set { profile["GlobalProxy"] = newValue }
  }

  // MARK: Downloaded lists

  var sources: [[String: Any]] {
    get { profile["ManagedSources"] as? [[String: Any]] ?? [] }
    set { profile["ManagedSources"] = newValue }
  }

  /// Adds a downloaded list whose sites go to `destination`; false when no more fit.
  @discardableResult mutating func addSource(url: String = "", destination: String, target: PolicyTarget? = nil) -> Bool {
    guard sources.count < Self.maxSources else { return false }
    let needsPolicy = target.map { Self.builtInAction(for: $0) == nil } ?? false
    if policy != nil || needsPolicy, destination != "dns" {
      guard effectiveSequence.count < Self.maxPolicyRules else { return false }
    }
    recordUndoPoint()
    let id = UUID().uuidString.lowercased()
    let baseDestination: String
    if destination == "dns" {
      baseDestination = "dns"
    } else if let target {
      baseDestination = Self.builtInAction(for: target)?.rawValue ?? "block"
    } else {
      baseDestination = destination
    }
    sources.append(["id": id, "url": url, "destination": baseDestination, "matchMode": "subdomains"])
    if destination != "dns", policy != nil || needsPolicy {
      var current = materializePolicyIfNeeded()
      let resolvedTarget = target ?? Self.builtInTarget(for: baseDestination)
      if let at = current.rules.firstIndex(where: { if case .managed(id, _) = $0 { return true }; return false }) {
        current.rules[at] = .managed(sourceId: id, target: resolvedTarget)
      } else {
        current.rules.append(.managed(sourceId: id, target: resolvedTarget))
      }
      policy = current
      syncProfileWithPolicy()
    }
    return true
  }

  /// Removes a downloaded list and its matching policy rule when materialized.
  mutating func removeSource(at index: Int) {
    guard sources.indices.contains(index) else { return }
    recordUndoPoint()
    let removedID = sources[index]["id"] as? String
    sources.remove(at: index)
    if let removedID, var current = policy {
      current.rules.removeAll { if case .managed(removedID, _) = $0 { return true }; return false }
      policy = current
      syncProfileWithPolicy()
    }
  }

  /// Switches a downloaded list between DNS and a traffic destination, synchronizing `policy.rules` when active.
  mutating func setSourceDestination(at index: Int, destination: String) {
    guard sources.indices.contains(index) else { return }
    let sourceID = sources[index]["id"] as? String
    let previous = sources[index]["destination"] as? String ?? ""
    guard previous != destination || (destination != "dns" && policy != nil) else { return }
    if destination != "dns", previous == "dns", policy != nil, effectiveSequence.count >= Self.maxPolicyRules {
      return
    }
    recordUndoPoint()
    sources[index]["destination"] = destination
    guard let sourceID, var current = policy else { return }
    if destination == "dns" {
      current.rules.removeAll { if case .managed(sourceID, _) = $0 { return true }; return false }
    } else {
      let target = Self.builtInTarget(for: destination)
      if let at = current.rules.firstIndex(where: { if case .managed(sourceID, _) = $0 { return true }; return false }) {
        current.rules[at] = .managed(sourceId: sourceID, target: target)
      } else {
        current.rules.append(.managed(sourceId: sourceID, target: target))
      }
    }
    policy = current
    syncProfileWithPolicy()
  }

  /// Moves a downloaded list from `from` to `to`, keeping the other lists in order.
  mutating func moveSource(from: Int, to: Int) {
    var items = sources
    guard items.indices.contains(from), items.indices.contains(to), from != to else { return }
    recordUndoPoint()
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

/// A change Save makes: "+" added, "−" removed, "→" moved, "~" changed; `revert` delegates to Rust `routingDraft`
/// `op: "undo"` for `changeID`, and `revertPolicy` gives the accompanying policy when local policy rules are present.
struct RoutingChange: Identifiable {
  let id: Int
  let changeID: String
  let sign: String
  let text: String
  let revert: () -> [String: Any]
  var revertPolicy: (() -> RoutingPolicyDocument?)? = nil

  init(
    id: Int,
    changeID: String = "",
    sign: String,
    text: String,
    revert: @escaping () -> [String: Any],
    revertPolicy: (() -> RoutingPolicyDocument?)? = nil
  ) {
    self.id = id
    self.changeID = changeID
    self.sign = sign
    self.text = text
    self.revert = revert
    self.revertPolicy = revertPolicy
  }
}

enum RoutingChanges {
  static func same(_ a: [String: Any], _ b: [String: Any]) -> Bool {
    guard let left = try? JSONSerialization.data(withJSONObject: a, options: [.sortedKeys]),
          let right = try? JSONSerialization.data(withJSONObject: b, options: [.sortedKeys]) else { return false }
    return left == right
  }

  private static func copy(_ object: [String: Any]) -> [String: Any] {
    guard let data = try? JSONSerialization.data(withJSONObject: object),
          let cloned = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return object }
    return cloned
  }

  private static func host(_ text: String) -> String {
    URL(string: text)?.host ?? ""
  }
  private static func destinationLabel(_ value: String) -> String {
    RuleAction(rawValue: value).map(RoutingWords.action) ?? String(localized: "Direct DNS")
  }

  static func settingLabel(_ settingID: String) -> String {
    switch settingID {
    case "profileName": String(localized: "Profile name")
    case "remoteDns": String(localized: "Remote DNS")
    case "directDns": String(localized: "Direct DNS")
    case "domainsUsingDirectDns": String(localized: "Domains using direct DNS")
    case "dnsLookups": String(localized: "Lookups")
    case "keepDomainIdentity": String(localized: "Keep domain identity for routing")
    case "staticDnsHosts": String(localized: "Static DNS hosts")
    case "resolveDomainsForRouting": String(localized: "Resolve domains for routing")
    case "reduceRoutingDataSize": String(localized: "Reduce routing-data size")
    case "geoipUrl": String(localized: "GeoIP URL")
    case "geositeUrl": String(localized: "GeoSite URL")
    default: settingID
    }
  }

  /// Formats a Rust `routingDraft` change into localized text, respecting `rawKey: true` so colliding provider keys
  /// are never mislocalized.
  static func format(_ change: RoutingDraftChange, name: (String, Bool) -> String) -> String {
    switch change.detail {
    case .ruleAdded(let rule, let to, let network):
      return String(localized: "\(name(rule, network)), in \(RoutingWords.action(to))")
    case .ruleMoved(let rule, let from, let to, let network):
      return String(localized: "\(name(rule, network)): \(RoutingWords.action(from)) to \(RoutingWords.action(to))")
    case .ruleRemoved(let rule, let from, let network):
      return String(localized: "\(name(rule, network)), from \(RoutingWords.action(from))")
    case .sourceAdded(_, let host, let to):
      return String(localized: "\(host), in \(destinationLabel(to))")
    case .sourceMoved(_, let host, let from, let to):
      return String(localized: "\(host): \(destinationLabel(from)) to \(destinationLabel(to))")
    case .sourceEdited(_, let host):
      return String(localized: "\(host) changed")
    case .sourceRemoved(_, let host, let from):
      return String(localized: "\(host), from \(destinationLabel(from))")
    case .managedSourcesOrder(let hosts):
      let label = hosts.map { $0.isEmpty ? String(localized: "downloaded list") : $0 }.joined(separator: " → ")
      return String(localized: "Downloaded lists order: \(label)")
    case .order(let order):
      return String(localized: "Order: \(order.map(RoutingWords.action).joined(separator: " → "))")
    case .fallback(let proxy):
      return String(localized: "Everything else: \(proxy ? String(localized: "Use proxy") : String(localized: "Connect directly"))")
    case .setting(let settingID, let rawKey):
      let label = rawKey ? settingID : settingLabel(settingID)
      return String(localized: "\(label) changed")
    }
  }

  /// What saving `after` changes in `before`, computed by Rust `routingDraft` `op: "describe"`, preserving
  /// failures so callers distinguish a failed description from an empty change list.
  static func describeResult(_ before: [String: Any], _ after: [String: Any], name: (String, Bool) -> String) -> Result<[RoutingChange], Error> {
    do {
      let items = try RoutingDraftDomain.describe(before: before, after: after)
      return .success(items.enumerated().map { offset, item in
        RoutingChange(
          id: offset,
          changeID: item.id,
          sign: item.sign,
          text: format(item, name: name),
          revert: { (try? RoutingDraftDomain.undo(before: before, after: after, changeID: item.id)) ?? after }
        )
      })
    } catch {
      return .failure(error)
    }
  }

  /// What saving `after` changes in `before`, computed by Rust `routingDraft` `op: "describe"`, each with independent
  /// undo via Rust `routingDraft` `op: "undo"`. `name` reads a rule as its chip does, disambiguated by `network`.
  static func describe(_ before: [String: Any], _ after: [String: Any], name: (String, Bool) -> String) -> [RoutingChange] {
    (try? describeResult(before, after, name: name).get()) ?? []
  }

  static func describe(_ before: [String: Any], _ after: [String: Any], name: (String) -> String) -> [RoutingChange] {
    describe(before, after, name: { rule, _ in name(rule) })
  }

  /// Policy-aware change list: includes custom rules, managed list policy targets, and unified sequence order
  /// while keeping pure legacy profiles on the exact existing `describe(_:_:name:)` behavior.
  static func describe(
    _ before: [String: Any],
    beforePolicy: RoutingPolicyDocument?,
    _ after: [String: Any],
    afterPolicy: RoutingPolicyDocument?,
    name: (String) -> String,
    targetName: (PolicyTarget) -> String
  ) -> [RoutingChange] {
    guard beforePolicy != nil || afterPolicy != nil else { return describe(before, after, name: name) }

    func ruleSummary(_ domains: [String], _ ips: [String]) -> String {
      let items = (domains + ips).map(name)
      return items.isEmpty ? String(localized: "Custom rule") : RoutingWords.join(items)
    }
    func sourceLabel(_ sourceID: String, in object: [String: Any]) -> String {
      let url = (object["ManagedSources"] as? [[String: Any]] ?? [])
        .first { $0["id"] as? String == sourceID }?["url"] as? String ?? ""
      let hostText = host(url)
      return hostText.isEmpty ? String(localized: "downloaded list") : hostText
    }
    func syncProfile(_ profile: [String: Any], with policy: RoutingPolicyDocument?) -> [String: Any] {
      var draft = RoutingDraft(object: profile, policy: policy)
      if let policy, let routeOrder = policy.builtinRouteOrder { draft["RouteOrder"] = routeOrder }
      return draft.composed()
    }
    func effectiveRules(_ profile: [String: Any], _ policy: RoutingPolicyDocument?) -> [PolicyRule] {
      policy?.rules ?? RoutingDraft(object: profile, policy: nil).effectiveSequence
    }
    func ruleKey(_ rule: PolicyRule) -> String {
      switch rule {
      case .builtin(let a): "builtin:\(a)"
      case .custom(let id, _, _, _): "custom:\(id)"
      case .managed(let sid, _): "managed:\(sid)"
      }
    }

    let oldRules = effectiveRules(before, beforePolicy)
    let newRules = effectiveRules(after, afterPolicy)
    var oldCustomByID: [String: (domains: [String], ips: [String], target: PolicyTarget, index: Int)] = [:]
    var oldManagedByID: [String: PolicyTarget] = [:]
    for (idx, rule) in oldRules.enumerated() {
      switch rule {
      case .custom(let id, let domains, let ips, let target): oldCustomByID[id] = (domains, ips, target, idx)
      case .managed(let sid, let target): oldManagedByID[sid] = target
      case .builtin: break
      }
    }
    let oldKeys = oldRules.map(ruleKey), newKeys = newRules.map(ruleKey)
    let commonOld = oldKeys.filter { Set(newKeys).contains($0) }
    let commonNew = newKeys.filter { Set(oldKeys).contains($0) }
    let policyOrderChanged = commonOld != commonNew

    // Mask policy-owned managed destination projections and policy-owned RouteOrder so baseChanges
    // does not double-report them alongside the policy diff lines below.
    var managedTargetChangedIDs: Set<String> = []
    for rule in newRules {
      if case .managed(let sid, let target) = rule, let oldTarget = oldManagedByID[sid], oldTarget != target {
        managedTargetChangedIDs.insert(sid)
      }
    }
    var afterForBase = copy(after)
    if policyOrderChanged { afterForBase["RouteOrder"] = before["RouteOrder"] }
    if !managedTargetChangedIDs.isEmpty,
       var items = afterForBase["ManagedSources"] as? [[String: Any]],
       let oldItems = before["ManagedSources"] as? [[String: Any]] {
      let oldDestByID = Dictionary(oldItems.compactMap { item -> (String, String)? in
        guard let sid = item["id"] as? String, let dest = item["destination"] as? String else { return nil }
        return (sid, dest)
      }, uniquingKeysWith: { first, _ in first })
      for idx in items.indices {
        if let sid = items[idx]["id"] as? String, managedTargetChangedIDs.contains(sid),
           let oldDest = oldDestByID[sid] {
          items[idx]["destination"] = oldDest
        }
      }
      afterForBase["ManagedSources"] = items
    }

    var changes: [RoutingChange] = describe(before, afterForBase, name: name).map { change in
      RoutingChange(id: change.id, sign: change.sign, text: change.text, revert: {
        let revertedBase = change.revert()
        let nextPolicy = reconcileRevertedPolicy(
          revertedBase: revertedBase,
          beforePolicy: beforePolicy,
          afterPolicy: afterPolicy,
          oldRules: oldRules,
          oldManagedByID: oldManagedByID
        )
        return syncProfile(revertedBase, with: nextPolicy)
      }, revertPolicy: {
        let revertedBase = change.revert()
        return reconcileRevertedPolicy(
          revertedBase: revertedBase,
          beforePolicy: beforePolicy,
          afterPolicy: afterPolicy,
          oldRules: oldRules,
          oldManagedByID: oldManagedByID
        )
      })
    }

    var newCustomIDs: Set<String> = []
    for rule in newRules {
      switch rule {
      case .custom(let id, let domains, let ips, let target):
        newCustomIDs.insert(id)
        if let old = oldCustomByID[id] {
          if old.target != target {
            let reverted: RoutingPolicyDocument? = afterPolicy.map { doc in
              var c = doc
              if let at = c.rules.firstIndex(where: { if case .custom(id, _, _, _) = $0 { return true }; return false }) {
                c.rules[at] = .custom(id: id, domains: domains, ips: ips, target: old.target)
              }
              return c
            }
            changes.append(RoutingChange(
              id: changes.count, sign: "→",
              text: String(localized: "\(ruleSummary(domains, ips)): \(targetName(old.target)) to \(targetName(target))"),
              revert: { syncProfile(after, with: reverted) }, revertPolicy: { reverted }
            ))
          }
          if old.domains != domains || old.ips != ips {
            let reverted: RoutingPolicyDocument? = afterPolicy.map { doc in
              var c = doc
              if let at = c.rules.firstIndex(where: { if case .custom(id, _, _, _) = $0 { return true }; return false }) {
                c.rules[at] = .custom(id: id, domains: old.domains, ips: old.ips, target: target)
              }
              return c
            }
            changes.append(RoutingChange(
              id: changes.count, sign: "~",
              text: String(localized: "\(ruleSummary(domains, ips)) changed"),
              revert: { syncProfile(after, with: reverted) }, revertPolicy: { reverted }
            ))
          }
        } else {
          let reverted: RoutingPolicyDocument? = {
            guard var c = afterPolicy else { return beforePolicy }
            c.rules.removeAll { if case .custom(id, _, _, _) = $0 { return true }; return false }
            return beforePolicy == nil && c.rules == oldRules ? nil : c
          }()
          changes.append(RoutingChange(
            id: changes.count, sign: "+",
            text: String(localized: "\(ruleSummary(domains, ips)), to \(targetName(target))"),
            revert: { syncProfile(after, with: reverted) }, revertPolicy: { reverted }
          ))
        }
      case .managed(let sid, let target):
        if let oldTarget = oldManagedByID[sid], oldTarget != target {
          let label = sourceLabel(sid, in: after)
          let reverted: RoutingPolicyDocument? = {
            guard var c = afterPolicy else { return beforePolicy }
            if let at = c.rules.firstIndex(where: { if case .managed(sid, _) = $0 { return true }; return false }) {
              c.rules[at] = .managed(sourceId: sid, target: oldTarget)
            }
            return beforePolicy == nil && c.rules == oldRules ? nil : c
          }()
          changes.append(RoutingChange(
            id: changes.count, sign: "→",
            text: String(localized: "\(label): \(targetName(oldTarget)) to \(targetName(target))"),
            revert: {
              var next = syncProfile(after, with: reverted)
              if var items = next["ManagedSources"] as? [[String: Any]],
                 let at = items.firstIndex(where: { $0["id"] as? String == sid }) {
                items[at]["destination"] = RoutingDraft.builtInAction(for: oldTarget)?.rawValue ?? "block"
                next["ManagedSources"] = items
              }
              return next
            }, revertPolicy: { reverted }
          ))
        }
      case .builtin: break
      }
    }
    for (id, old) in oldCustomByID.sorted(by: { $0.value.index < $1.value.index }) where !newCustomIDs.contains(id) {
      let reverted: RoutingPolicyDocument? = {
        var c = afterPolicy ?? RoutingPolicyDocument(version: 1, rules: newRules)
        c.rules.insert(.custom(id: id, domains: old.domains, ips: old.ips, target: old.target), at: min(old.index, c.rules.count))
        return c
      }()
      changes.append(RoutingChange(
        id: changes.count, sign: "−",
        text: String(localized: "\(ruleSummary(old.domains, old.ips)), from \(targetName(old.target))"),
        revert: { syncProfile(after, with: reverted) }, revertPolicy: { reverted }
      ))
    }
    if policyOrderChanged {
      let reverted: RoutingPolicyDocument? = {
        guard var c = afterPolicy else { return beforePolicy }
        let byKey = Dictionary(c.rules.map { (ruleKey($0), $0) }, uniquingKeysWith: { first, _ in first })
        var iter = commonOld.compactMap { byKey[$0] }.makeIterator()
        let commonSet = Set(commonOld)
        c.rules = c.rules.compactMap { commonSet.contains(ruleKey($0)) ? iter.next() : $0 }
        return beforePolicy == nil && c.rules == oldRules ? nil : c
      }()
      changes.append(RoutingChange(
        id: changes.count, sign: "~",
        text: String(localized: "Rule order changed"),
        revert: {
          var next = syncProfile(after, with: reverted)
          if reverted == nil { next["RouteOrder"] = before["RouteOrder"] }
          return next
        }, revertPolicy: { reverted }
      ))
    }
    return changes.enumerated().map {
      RoutingChange(id: $0.offset, sign: $0.element.sign, text: $0.element.text,
                    revert: $0.element.revert, revertPolicy: $0.element.revertPolicy)
    }
  }

  private static func reconcileRevertedPolicy(
    revertedBase: [String: Any],
    beforePolicy: RoutingPolicyDocument?,
    afterPolicy: RoutingPolicyDocument?,
    oldRules: [PolicyRule],
    oldManagedByID: [String: PolicyTarget]
  ) -> RoutingPolicyDocument? {
    guard var next = afterPolicy else { return beforePolicy }
    let rawSources = revertedBase["ManagedSources"] as? [[String: Any]] ?? []
    var nonDNSOrder: [String] = []
    var nonDNSDest: [String: String] = [:]
    for entry in rawSources {
      guard let sid = entry["id"] as? String else { continue }
      let dest = entry["destination"] as? String ?? "block"
      if dest != "dns" {
        nonDNSOrder.append(sid)
        nonDNSDest[sid] = dest
      }
    }
    let nonDNSSet = Set(nonDNSOrder)
    // Remove managed policy rules whose source was reverted away (added source undone or reverted back to DNS).
    next.rules.removeAll { rule in
      if case .managed(let sid, _) = rule { return !nonDNSSet.contains(sid) }
      return false
    }
    // Restore managed policy rules whose source was restored by the revert (removed source undone or DNS->routing undone).
    let presentManaged = Set(next.rules.compactMap { rule -> String? in
      if case .managed(let sid, _) = rule { return sid }
      return nil
    })
    for sid in nonDNSOrder where !presentManaged.contains(sid) {
      let target = oldManagedByID[sid] ?? RoutingDraft.builtInTarget(for: nonDNSDest[sid] ?? "block")
      let restoredRule = PolicyRule.managed(sourceId: sid, target: target)
      if let origIdx = oldRules.firstIndex(where: { if case .managed(sid, _) = $0 { return true }; return false }) {
        next.rules.insert(restoredRule, at: min(origIdx, next.rules.count))
      } else {
        next.rules.append(restoredRule)
      }
    }
    return beforePolicy == nil && next.rules == oldRules ? nil : next
  }
}
