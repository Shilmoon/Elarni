import Foundation

// The routing profile as the rules editor edits it, and what saving it would change. Ported from the desktop's
// lib/routing_editor.dart (_compose) and lib/routing_rules_editor.dart (describeChanges, ChangeLine); the profile is
// saved as the previous iOS editor saved it, so every key it kept, and every key a provider added, stays.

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
  /// The fields Custom DNS keeps of the DNS tab (owned by Rust `elarni-domain`).
  static var customDNSFields: Set<String> { (try? RoutingPresets.load().customDNSFields) ?? [] }
  /// What Custom DNS starts with: the app's default resolver (owned by Rust `elarni-domain`).
  static var newCustomDNS: [String: Any] { (try? RoutingPresets.load().customDNSDefaults) ?? [:] }
  /// The flags the decoder reads as true or false, written either way.
  static let flags: [String: Bool] = ["GlobalProxy": true, "UseChunkFiles": true, "FakeDNS": false]

  private(set) var profile: [String: Any] = [:]
  /// The resolvers and System DNS names, written into the profile on Save (`DNSLookups.write`).
  private(set) var dns = DNSLookupsDraft(rows: [])
  var hosts: [DNSHostDraft] = []
  private var importedHosts = Set<String>()

  init(_ profile: RoutingProfile?) { load(Self.draft(profile)) }
  init(object: [String: Any]) { load(object) }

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

  /// Shows `object` in the editor: as it opened, or as an undo leaves it. A resolver keeps the sites it had while it
  /// answered every name, as the same row did before.
  mutating func load(_ object: [String: Any]) {
    if profile.isEmpty { importedHosts = Set((object["DnsHosts"] as? [String: String] ?? [:]).keys) }
    let previous = dns.rows
    profile = object
    profile["FakeDNS"] = profile["FakeDNS"] ?? profile["FakeDns"] ?? "false"
    dns = DNSLookups.read(object)
    // Reserve matching scopes first. One previous row can supply at most one draft.
    var available = Set(previous.indices)
    var restored = Set<Int>()
    for exact in [true, false] {
      for index in dns.rows.indices where !restored.contains(index) {
        let row = dns.rows[index]
        let matches = previous.indices.filter { old in
          available.contains(old) && previous[old].type == row.type &&
            previous[old].ip == row.ip && previous[old].url == row.url &&
            (!exact || (previous[old].domains == row.domains && previous[old].lists == row.lists))
        }
        guard let match = matches.contains(index) ? index : matches.first else { continue }
        available.remove(match)
        restored.insert(index)
        dns.rows[index].pending = previous[match].pending
        dns.rows[index].stash = row.domains ?? previous[match].stash
      }
    }
    for index in dns.rows.indices where !restored.contains(index) {
      dns.rows[index].stash = dns.rows[index].domains ?? []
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

  /// Loads the Rust preset and appends it after the group's own rules, throwing if presets cannot be loaded.
  mutating func applyRussianSites() throws {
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
      let previous = DNSLookups.read(before).rows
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
    let fallback = RoutingDraft(object: after).proxyFallback
    if RoutingDraft(object: before).proxyFallback != fallback {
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
