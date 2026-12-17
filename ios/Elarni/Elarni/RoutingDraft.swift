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

  private struct UndoEntry {
    let profile: [String: Any]
    let dns: DNSLookupsDraft
    let hosts: [DNSHostDraft]
    let policy: RoutingPolicyDocument?
  }

  private(set) var profile: [String: Any] = [:]
  /// The resolvers and System DNS names, written into the profile on Save (`DNSLookups.write`).
  private(set) var dns = DNSLookupsDraft(rows: [])
  var hosts: [DNSHostDraft] = []
  private var importedHosts = Set<String>()
  /// Optional local policy v1 beside the portable profile; stays `nil` for legacy profiles until a policy edit occurs.
  private(set) var policy: RoutingPolicyDocument?
  private var undoStack: [UndoEntry] = []
  private var redoStack: [UndoEntry] = []

  init(_ profile: RoutingProfile?, policy: RoutingPolicyDocument? = nil) {
    load(Self.draft(profile), policy: policy ?? profile?.policy)
  }
  init(object: [String: Any], policy: RoutingPolicyDocument? = nil) {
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

  /// Adds the preset after the group's own rules, each once.
  mutating func addRussianSites() {
    let before = lines("DirectSites")
    let merged = Elarni.lines((before + Self.russianSitesPreset).joined(separator: "\n"))
    guard merged != before else { return }
    recordUndoPoint()
    write("DirectSites", merged)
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
    get { flag("GlobalProxy") }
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
/// alone undone, and `revertPolicy` gives the accompanying policy when local policy rules are present.
struct RoutingChange: Identifiable {
  let id: Int
  let sign: String
  let text: String
  let revert: () -> [String: Any]
  var revertPolicy: (() -> RoutingPolicyDocument?)? = nil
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
