import Foundation

// The routing profile as the rules editor edits it, and what saving it would change. Profile normalization,
// change diffing, independent per-change undo, and pending-text resolver matching delegate directly to Rust
// `elarni-domain`'s `"routingDraft"` v1 FFI operation (`native/elarni-domain/src/routing_draft.rs`), while
// UI labels, localization, and SwiftUI binding state remain local.

/// A row of the DNS tab's fixed addresses.
struct DNSHostDraft: Identifiable, Equatable {
  let id = UUID()
  var host: String
  var address: String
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
  case responseTooLarge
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
    } catch RoutingDraftDomainError.responseTooLarge {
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
      } catch RoutingDraftDomainError.responseTooLarge where limit > 1 {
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

struct RoutingDraft {
  /// Russian national zones and the other domains these services use (v2fly domain-list-community); the desktop
  /// editor has the same list.
  static let russianSitesPreset = [
    "domain:ru", "domain:xn--p1ai", "domain:su",
    "domain:ozon.com", "domain:ozonusercontent.com", "domain:ozon.kz",
    "domain:wbstatic.net", "domain:wbcontent.net", "domain:wb.kz", "domain:paywb.com",
    "domain:yandex.net", "domain:yandex.com", "domain:yastatic.net", "domain:yastat.net", "domain:yandexcloud.net",
    "domain:yandex.cloud", "domain:ya.cc", "domain:yadi.sk", "domain:naydex.net",
    "domain:vk.com", "domain:vk.me", "domain:userapi.com", "domain:vkuser.net", "domain:vk-cdn.net", "domain:vkuseraudio.net",
    "domain:vkuservideo.net", "domain:vkuserlive.net", "domain:vkcache.com", "domain:mycdn.me", "domain:mvk.com",
    "domain:sberbank.com", "domain:tbank-online.com", "domain:tinkoff-group.com", "domain:tinkoffmobile.com",
    "domain:vtb.com", "domain:vtb-direct.com", "domain:alfa.me", "domain:alfabank.st",
  ]
  /// The most downloaded lists the decoder accepts.
  static let maxSources = 125
  /// The fields Custom DNS keeps of the DNS tab, as the domain's customDns reads them (compiler.rs CUSTOM_DNS_FIELDS).
  static let customDNSFields: Set<String> = ["DnsLookups", "RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSType",
    "DomesticDNSDomain", "DomesticDNSIP", "DomesticDNSDomains", "DnsHosts", "FakeDNS"]
  /// What Custom DNS starts with: the app's default resolver.
  static let newCustomDNS: [String: Any] = ["RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU",
    "DomesticDNSIP": "1.1.1.1", "FakeDNS": "false"]
  /// The flags the decoder reads as true or false, written either way.
  static let flags: [String: Bool] = ["GlobalProxy": true, "UseChunkFiles": true, "FakeDNS": false]

  private(set) var profile: [String: Any] = [:]
  /// The resolvers and System DNS names, written into the profile on Save (`DNSLookups.write`).
  private(set) var dns = DNSLookupsDraft(rows: [])
  var hosts: [DNSHostDraft] = []
  private var importedHosts = Set<String>()

  init(_ profile: RoutingProfile?) { load(Self.draft(profile)) }
  init(object: [String: Any]) { load(object) }

  /// The profile's keys as the editor shows them, normalized via Rust `routingDraft` `op: "normalize"`.
  static func draft(_ profile: RoutingProfile?) -> [String: Any] {
    let raw = profile.flatMap { try? JSONSerialization.jsonObject(with: Data($0.json.utf8)) as? [String: Any] } ??
      ["Name": "My routing", "GlobalProxy": true, "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "1.1.1.1", "RouteOrder": "block-direct-proxy", "DomainStrategy": "AsIs", "UseChunkFiles": "true"]
    var object = (try? RoutingDraftDomain.normalize(raw).profile) ?? raw
    object["FakeDNS"] = object["FakeDNS"] ?? "false"
    if object["RemoteDNSIP"] as? String == nil { object["RemoteDNSIP"] = "" }
    if object["DomesticDNSIP"] as? String == nil { object["DomesticDNSIP"] = "" }
    return object
  }

  /// Shows `object` in the editor: as it opened, or as an undo leaves it. Resolver pending text and stashed sites
  /// are matched onto the reloaded rows by Rust `routingDraft` `op: "matchPending"`.
  mutating func load(_ object: [String: Any]) {
    if profile.isEmpty { importedHosts = Set((object["DnsHosts"] as? [String: String] ?? [:]).keys) }
    let previous = dns.rows
    profile = object
    profile["FakeDNS"] = profile["FakeDNS"] ?? profile["FakeDns"] ?? "false"
    dns = DNSLookups.read(object)
    if !previous.isEmpty && !dns.rows.isEmpty,
       let matches = try? RoutingDraftDomain.matchPending(
         previous: previous.map(PendingResolverRow.init),
         next: dns.rows.map(PendingResolverRow.init)
       ) {
      for index in dns.rows.indices {
        if index < matches.count, let match = matches[index], previous.indices.contains(match) {
          dns.rows[index].pending = previous[match].pending
          dns.rows[index].stash = dns.rows[index].domains ?? previous[match].stash
        } else {
          dns.rows[index].stash = dns.rows[index].domains ?? []
        }
      }
    } else {
      for index in dns.rows.indices {
        dns.rows[index].stash = dns.rows[index].domains ?? []
      }
    }
    hosts = (object["DnsHosts"] as? [String: String] ?? [:]).sorted { $0.key < $1.key }.map { DNSHostDraft(host: $0.key, address: $0.value) }
  }

  // MARK: Fields

  subscript(key: String) -> Any? {
    get { profile[key] }
    set { profile[key] = newValue }
  }

  func string(_ key: String, default fallback: String = "") -> String { profile[key] as? String ?? fallback }

  /// A flag as the decoder reads it: true, "true", false or "false"; else its default.
  func flag(_ key: String) -> Bool {
    switch profile[key] {
    case let value as Bool: value
    case let value as String where value == "true" || value == "false": value == "true"
    default: Self.flags[key] ?? false
    }
  }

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

  /// Adds the preset after the group's own rules, each once.
  mutating func addRussianSites() { write("DirectSites", lines("DirectSites") + Self.russianSitesPreset) }

  /// The groups in the order the profile checks them, resolved by Rust `routingDraft` `op: "normalize"`.
  static func order(_ profile: [String: Any]) -> [RuleAction] {
    (try? RoutingDraftDomain.normalize(profile).routeOrder) ?? [.block, .proxy, .direct]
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
    get { (try? RoutingDraftDomain.normalize(profile).proxyFallback) ?? true }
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

  /// The resolvers in the order the core asks them, their DNS lists placed as Save writes them.
  var dnsRows: [DNSRow] { DNSLookups.place(dns, DNSLookups.listIDs(profile)) }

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
    guard dns.rows.count < DNSLookups.maxRows else { return false }
    editRows { $0.append(DNSRow(type: "DoU")) }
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
    guard dnsRows.indices.contains(index), on == dnsRows[index].general else { return }
    dns.domesticDomainsAbsent = false
    editRows { rows in
      if on { rows[index].domains = rows[index].stash } else { rows[index].stash = rows[index].domains ?? []; rows[index].domains = nil; rows[index].lists = [] }
    }
  }

  mutating func setDNSSites(_ index: Int, _ sites: [String]) {
    guard dnsRows.indices.contains(index), !dnsRows[index].general else { return }
    editRows { $0[index].domains = sites; $0[index].stash = sites }
  }

  /// DNS list `id` is answered by resolver `to`, which has sites of its own.
  mutating func moveDNSList(_ id: String, to: Int) {
    guard dnsRows.indices.contains(to), !dnsRows[to].general else { return }
    editRows { rows in
      for index in rows.indices { rows[index].lists.removeAll { $0 == id } }
      rows[to].lists.append(id)
    }
  }

  /// Why Save cannot write the resolvers and System DNS as they are; nil when it can. The decoder checks each
  /// resolver's type and addresses.
  var dnsProblem: String? {
    if !dns.rows.contains(where: \.general) {
      return String(localized: "Keep one resolver for every other site: add another before removing this one or giving it only some sites.")
    }
    guard let names = dns.system else { return nil }
    if names.isEmpty { return String(localized: "System DNS needs at least one name.") }
    if names.count > DNSLookups.maxSystemNames { return String(localized: "System DNS takes at most \(DNSLookups.maxSystemNames) names.") }
    var seen = Set<String>()
    if let bad = names.first(where: { name in DNSLookups.nameKey(name).map { !seen.insert($0).inserted } ?? true }) {
      return String(localized: "“\(bad)” is not a site name: use one like nas.home.arpa or *.internal.lan.")
    }
    return nil
  }

  // MARK: Save

  /// The profile as Save writes it, before its checks: the resolvers' addresses and sites trimmed, their sites once each.
  func composed() -> [String: Any] {
    var saved = profile
    let entries = hosts.map { ($0.host.trimmingCharacters(in: .whitespacesAndNewlines), $0.address.trimmingCharacters(in: .whitespacesAndNewlines)) }
    saved["DnsHosts"] = Dictionary(entries, uniquingKeysWith: { first, _ in first })
    for alias in ["FakeDns", "RemoteDNSIp", "DomesticDNSIp", "RemoteDns", "DomesticDns"] { saved.removeValue(forKey: alias) }
    var lookups = dns
    lookups.rows = dns.rows.map { row in
      var row = row
      row.url = row.url.trimmingCharacters(in: .whitespacesAndNewlines)
      row.ip = row.ip.trimmingCharacters(in: .whitespacesAndNewlines)
      row.domains = row.domains.map { Elarni.lines($0.joined(separator: "\n")) }
      return row
    }
    lookups.system = dns.system?.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
    DNSLookups.write(&saved, lookups)
    return saved
  }

  /// The profile Save writes: a resolver for every other site, System DNS names that are names, and each DNS host with
  /// a hostname (once, ignoring case and a final dot; a "*." name that is one) and an address. The store checks the rest.
  func validated() throws -> [String: Any] {
    if let dnsProblem { throw IOSAppError.invalidDNS(dnsProblem) }
    for row in dns.rows {
      if row.type == "DoH" && row.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
        row.type == "DoU" && row.ip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        throw IOSAppError.invalidSettings
      }
    }
    var seen = Set<String>()
    for host in hosts {
      let name = host.host.trimmingCharacters(in: .whitespacesAndNewlines)
      let parsed = importedHosts.contains(name) ? DNSLookups.hostKey(name) : DNSLookups.nameKey(name)
      guard let key = parsed, seen.insert(key).inserted,
            !host.address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw IOSAppError.invalidSettings }
    }
    return composed()
  }

  /// The composed profile as text, for the explanations.
  var json: String { (try? prettyJSON(composed())) ?? "{}" }
}

// MARK: - Changes

/// A change Save makes: "+" added, "−" removed, "→" moved, "~" changed; `revert` delegates to Rust `routingDraft`
/// `op: "undo"` for `changeID`.
struct RoutingChange: Identifiable {
  let id: Int
  let changeID: String
  let sign: String
  let text: String
  let revert: () -> [String: Any]
}

enum RoutingChanges {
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
}
