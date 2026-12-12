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
  static let customDNSFields: Set<String> = ["RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP", "DomesticDNSType",
    "DomesticDNSDomain", "DomesticDNSIP", "DomesticDNSDomains", "DnsHosts", "FakeDNS"]
  /// What Custom DNS starts with: the app's default resolver.
  static let newCustomDNS: [String: Any] = ["RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU",
    "DomesticDNSIP": "1.1.1.1", "FakeDNS": "false"]
  /// The flags the decoder reads as true or false, written either way.
  static let flags: [String: Bool] = ["GlobalProxy": true, "UseChunkFiles": true, "FakeDNS": false]

  private(set) var profile: [String: Any] = [:]
  var explicitDNS = false
  var hosts: [DNSHostDraft] = []

  init(_ profile: RoutingProfile?) { load(Self.draft(profile)) }
  init(object: [String: Any]) { load(object) }

  /// The profile's keys as the editor shows them: a new profile's defaults, Fake DNS under its current key, and the
  /// resolver addresses a stored profile may keep under a legacy key.
  static func draft(_ profile: RoutingProfile?) -> [String: Any] {
    var object = profile.flatMap { try? JSONSerialization.jsonObject(with: Data($0.json.utf8)) as? [String: Any] } ??
      ["Name": "My routing", "GlobalProxy": true, "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1", "DomesticDNSType": "DoU", "DomesticDNSIP": "1.1.1.1", "RouteOrder": "block-direct-proxy", "DomainStrategy": "AsIs", "UseChunkFiles": "true"]
    object["FakeDNS"] = object["FakeDNS"] ?? object["FakeDns"] ?? "false"
    // A stored profile carries an empty current key beside the legacy one it was imported with.
    for keys in [["RemoteDNSIP", "RemoteDNSIp", "RemoteDns"], ["DomesticDNSIP", "DomesticDNSIp", "DomesticDns"]] {
      let address = keys.lazy.compactMap { object[$0] as? String }.first { !$0.isEmpty }
      object[keys[0]] = address ?? ""
    }
    return object
  }

  /// Shows `object` in the editor: as it opened, or as an undo leaves it.
  mutating func load(_ object: [String: Any]) {
    profile = object
    profile["FakeDNS"] = profile["FakeDNS"] ?? profile["FakeDns"] ?? "false"
    explicitDNS = object["DomesticDNSDomains"] is [String]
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

  // MARK: Save

  /// The profile as Save writes it, before its checks.
  func composed() -> [String: Any] {
    var saved = profile
    let entries = hosts.map { ($0.host.trimmingCharacters(in: .whitespacesAndNewlines), $0.address.trimmingCharacters(in: .whitespacesAndNewlines)) }
    saved["DnsHosts"] = Dictionary(entries, uniquingKeysWith: { first, _ in first })
    for alias in ["FakeDns", "RemoteDNSIp", "DomesticDNSIp", "RemoteDns", "DomesticDns"] { saved.removeValue(forKey: alias) }
    if explicitDNS {
      if !(saved["DomesticDNSDomains"] is [String]) { saved["DomesticDNSDomains"] = [String]() }
    } else {
      saved.removeValue(forKey: "DomesticDNSDomains")
    }
    return saved
  }

  /// The profile Save writes; each DNS host needs a hostname, once, and an address. The store checks the rest.
  func validated() throws -> [String: Any] {
    let entries = hosts.map { ($0.host.trimmingCharacters(in: .whitespacesAndNewlines), $0.address.trimmingCharacters(in: .whitespacesAndNewlines)) }
    guard Set(entries.map { $0.0.lowercased() }).count == entries.count, entries.allSatisfy({ !$0.0.isEmpty && !$0.1.isEmpty }) else {
      throw IOSAppError.invalidSettings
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

  static func settingLabel(_ key: String) -> String {
    switch key {
    case "Name": String(localized: "Profile name")
    case "RemoteDNSType", "RemoteDNSIP", "RemoteDNSDomain": String(localized: "Remote DNS")
    case "DomesticDNSType", "DomesticDNSIP", "DomesticDNSDomain": String(localized: "Direct DNS")
    case "DomesticDNSDomains": String(localized: "Domains using direct DNS")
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
    for key in Set(before.keys).union(after.keys).sorted() where !ruleKeys.contains(key) && !same(before[key], after[key]) {
      let label = settingLabel(key)
      if let at = settings.firstIndex(where: { $0.0 == label }) { settings[at].1.append(key) } else { settings.append((label, [key])) }
    }
    for (label, keys) in settings {
      lines.append(("~", String(localized: "\(label) changed"), reset(keys)))
    }
    return lines.enumerated().map { RoutingChange(id: $0.offset, sign: $0.element.0, text: $0.element.1, revert: $0.element.2) }
  }
}
