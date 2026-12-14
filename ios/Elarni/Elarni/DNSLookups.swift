import Foundation

// The DNS tab's resolvers: a profile's DnsLookups, else its Remote and Domestic pair, as one ordered list, and how Save
// writes them back. Ported from lib/routing_dns_lookups.dart (DnsLookups.kt on Android).

/// One resolver, in the order the core asks them.
struct DNSRow: Equatable {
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

  var json: [String: Any] {
    var value: [String: Any] = ["Type": type ?? NSNull()]
    if type == "DoH" && !url.isEmpty { value["Url"] = url }
    if !ip.isEmpty { value["IP"] = ip }
    if let domains { value["Domains"] = domains }
    if !lists.isEmpty { value["Lists"] = lists }
    return value
  }
}

/// A profile's resolvers and the names its network is asked for first (`system`, nil when System DNS is off).
struct DNSLookupsDraft: Equatable {
  var rows: [DNSRow]
  var system: [String]?
  /// The profile named a Remote and a Domestic resolver without DomesticDNSDomains: while they are the only two, both
  /// answer every name and DNS lists exist, the second answers only the lists' sites (`DNSLookups.place`).
  var domesticDomainsAbsent = false
}

enum DNSLookups {
  /// The most resolvers a profile lists (MAX_DNS_LOOKUPS in native/elarni-domain/src/routing.rs).
  static let maxRows = 4
  /// The most names the network's own resolver is asked for first (MAX_SYSTEM_DNS_NAMES).
  static let maxSystemNames = 1024

  /// The ids of `profile`'s downloaded lists whose sites a resolver answers.
  static func listIDs(_ profile: [String: Any]) -> [String] {
    (profile["ManagedSources"] as? [[String: Any]] ?? []).compactMap { $0["destination"] as? String == "dns" ? $0["id"] as? String : nil }
  }

  private static func text(_ value: Any?) -> String {
    switch value {
    case nil, is NSNull: ""
    case let text as String: text
    case let value?: "\(value)"
    }
  }
  private static func texts(_ value: Any?) -> [String]? { (value as? [Any])?.map { text($0) } }

  /// `profile`'s resolvers as stored: a Remote and Domestic pair without DomesticDNSDomains reads as two resolvers for
  /// every name, `place` giving the second the DNS lists.
  static func read(_ profile: [String: Any]) -> DNSLookupsDraft {
    let ids = listIDs(profile)
    if let lookups = profile["DnsLookups"] as? [String: Any], (lookups["Version"] as? NSNumber)?.doubleValue == 1,
       let resolvers = lookups["Resolvers"] as? [Any], !resolvers.isEmpty {
      let rows = resolvers.compactMap { $0 as? [String: Any] }.map { row in
        DNSRow(type: row["Type"] as? String, url: text(row["Url"]), ip: text(row["IP"]), domains: texts(row["Domains"]), lists: texts(row["Lists"]) ?? [])
      }
      return DNSLookupsDraft(rows: settle(rows, ids), system: texts(lookups["SystemDomains"]))
    }
    func ip(_ role: String) -> String {
      let current = text(profile["\(role)DNSIP"])
      if !current.isEmpty { return current }
      let alias = profile["\(role)DNSIp"]
      return text(alias == nil || alias is NSNull ? profile["\(role)Dns"] : alias)
    }
    let explicit = texts(profile["DomesticDNSDomains"])
    return DNSLookupsDraft(rows: settle([
      DNSRow(type: profile["RemoteDNSType"] as? String, url: text(profile["RemoteDNSDomain"]), ip: ip("Remote")),
      DNSRow(type: profile["DomesticDNSType"] as? String, url: text(profile["DomesticDNSDomain"]), ip: ip("Domestic"), domains: explicit),
    ], ids), domesticDomainsAbsent: explicit == nil)
  }

  /// Each of `ids` once, on the row that names it, else on the first row with sites of its own, as the compiler places
  /// it; a list no longer there, or on a row without sites, is dropped.
  static func settle(_ rows: [DNSRow], _ ids: [String]) -> [DNSRow] {
    var placed = Set<String>()
    var kept = rows.map { row in
      var row = row
      row.lists = row.lists.filter { !row.general && ids.contains($0) && placed.insert($0).inserted }
      return row
    }
    guard let owner = kept.firstIndex(where: { !$0.general }) else { return kept }
    kept[owner].lists += ids.filter { placed.insert($0).inserted }
    return kept
  }

  /// `draft`'s resolvers as the decoder reads them (`to_route_model`), with `ids`' DNS lists placed: a Remote and
  /// Domestic pair without DomesticDNSDomains, both for every name, gives the second the lists' sites alone.
  static func place(_ draft: DNSLookupsDraft, _ ids: [String]) -> [DNSRow] {
    var rows = draft.rows
    if draft.domesticDomainsAbsent && rows.count == 2 && rows.allSatisfy(\.general) && !ids.isEmpty { rows[1].domains = [] }
    return settle(rows, ids)
  }

  /// Writes `draft` into `profile` (whose ManagedSources are as Save writes them): as Remote and Domestic while they
  /// say all of it, so a profile the user did not change this way saves as it came; else as DnsLookups, with a Remote
  /// and Domestic pair older readers can use.
  static func write(_ profile: inout [String: Any], _ draft: DNSLookupsDraft) {
    let ids = listIDs(profile)
    let rows = place(draft, ids)
    guard !rows.isEmpty else { return }
    let legacy = draft.system == nil && rows.count == 2 && rows[0].general && (rows[1].general ? ids.isEmpty : rows[1].lists.count == ids.count)
    // An empty value the profile did not name stays unnamed, so a profile saves as it came.
    func role(_ name: String, _ row: DNSRow) {
      if let type = row.type { profile["\(name)DNSType"] = type } else { profile.removeValue(forKey: "\(name)DNSType") }
      if !row.url.isEmpty || profile["\(name)DNSDomain"] != nil { profile["\(name)DNSDomain"] = row.url }
      if !row.ip.isEmpty || profile["\(name)DNSIP"] != nil { profile["\(name)DNSIP"] = row.ip }
    }
    if legacy {
      profile.removeValue(forKey: "DnsLookups")
      role("Remote", rows[0]); role("Domestic", rows[1])
      if let domains = rows[1].domains, !(domains.isEmpty && !ids.isEmpty && draft.domesticDomainsAbsent) {
        profile["DomesticDNSDomains"] = domains
      } else {
        profile.removeValue(forKey: "DomesticDNSDomains")
      }
      return
    }
    var lookups: [String: Any] = ["Version": 1, "Resolvers": rows.map(\.json)]
    if let system = draft.system { lookups["SystemDomains"] = system }
    profile["DnsLookups"] = lookups
    // An older reader asks the first general resolver for everything, and the second for no site of its own.
    role("Remote", rows.first(where: \.general) ?? rows[0])
    role("Domestic", rows.count > 1 ? rows[1] : rows[0])
    profile["DomesticDNSDomains"] = [String]()
  }

  /// `text` as a name an editor accepts for System DNS or a fixed address: a name, or "*." and a suffix (any depth
  /// below it, not the suffix itself); lower case, without a trailing dot. Nil when it is not one (parse_dns_name in
  /// native/elarni-domain/src/dns_names.rs, which also checks international names on Save).
  static func nameKey(_ text: String) -> String? {
    var name = text.trimmingCharacters(in: .whitespacesAndNewlines)
    if name.hasSuffix(".") { name.removeLast() }
    let wildcard = name.hasPrefix("*.")
    if wildcard { name.removeFirst(2) }
    let prefix = wildcard ? "*." : ""
    guard !name.isEmpty, !name.contains("*"), !name.contains(":"), !name.contains("/"), name.count <= 253,
          !name.unicodeScalars.contains(where: { $0.value <= 0x20 || $0.value == 0x7f }) else { return nil }
    let lower = name.lowercased()
    let labels = lower.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    // An international name: the native parser checks it on Save.
    if name.unicodeScalars.contains(where: { $0.value > 0x7f }) { return labels.contains("") ? nil : prefix + lower }
    let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789_-")
    func digits(_ label: String) -> Bool { !label.isEmpty && label.allSatisfy { $0.isASCII && $0.isNumber } }
    guard labels.allSatisfy({ label in
      !label.isEmpty && label.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-") && label.unicodeScalars.allSatisfy(allowed.contains)
    }), !labels.allSatisfy(digits) else { return nil }
    // All digits is an IPv4 address; an IPv6 one has a colon, refused above.
    return prefix + lower
  }

  /// A fixed address's `host` as Save compares names: a rule ("domain:…") or a plain name as older profiles hold it,
  /// in lower case; else (a "*." name, a final dot, an international name) `nameKey`. Nil when it is no name.
  static func hostKey(_ host: String) -> String? {
    let text = host.trimmingCharacters(in: .whitespacesAndNewlines)
    if text.isEmpty { return nil }
    if text.contains(":") { return text.lowercased() }
    let parsed = text.contains("*") || text.hasSuffix(".") || text.unicodeScalars.contains { $0.value > 0x7f }
    return nameKey(text) ?? (parsed ? nil : text.lowercased())
  }
}
