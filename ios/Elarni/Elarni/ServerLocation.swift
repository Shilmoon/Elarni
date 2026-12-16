import Foundation

/// A provider's label, never measured server geolocation. Parsed by elarni-domain.
struct ServerLocation: Hashable {
  let code: String
  let name: String
  var flag: String { String(String.UnicodeScalarView(code.unicodeScalars.compactMap { UnicodeScalar($0.value - 65 + 0x1F1E6) })) }

  struct Parsed: Decodable {
    let code: String?
    let russianEntry: Bool
    let displayName: String?
  }
  private struct SingleReply: Decodable { let location: Parsed }
  private struct BatchReply: Decodable { let locations: [Parsed] }
  private struct CodesReply: Decodable { let codes: [String] }

  private final class Cached: NSObject {
    let parsed: Parsed
    init(_ parsed: Parsed) { self.parsed = parsed }
  }
  private static let cache: NSCache<NSString, Cached> = {
    let cache = NSCache<NSString, Cached>(); cache.countLimit = 4096; return cache
  }()
  static var requestDomain: (String, [String: Any]) throws -> Data = RoutingExplain.request
  private static let codes: Set<String> = {
    guard let data = try? requestDomain("serverLocation", ["listCodes": true]),
          let reply = try? JSONDecoder().decode(CodesReply.self, from: data) else { return [] }
    return Set(reply.codes)
  }()

  static var locale: Locale = .current

  private static func localizedName(_ code: String) -> String {
    locale.localizedString(forRegionCode: code) ?? code
  }

  private static func formatDisplayName(_ name: String, parsed: Parsed) -> String {
    if let label = parsed.displayName { return label }
    if let code = parsed.code { return localizedName(code) }
    return name
  }

  static func clearCache() { cache.removeAllObjects() }

  /// Reads domain-parsed location metadata attached to a snapshot node dictionary, if present.
  static func parsed(from raw: [String: Any]) -> Parsed? {
    guard let map = raw["location"] as? [String: Any] else { return nil }
    let code = (map["code"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    let russianEntry = map["russianEntry"] as? Bool ?? false
    let displayName = map["displayName"] as? String
    return Parsed(code: code, russianEntry: russianEntry, displayName: displayName)
  }

  static func location(for parsed: Parsed) -> ServerLocation? {
    parsed.code.map { ServerLocation(code: $0, name: localizedName($0)) }
  }

  /// Resolves all distinct names into a local dictionary via cache hits and batched domain calls,
  /// so `NSCache` eviction never drops any name belonging to the current batch.
  static func resolve(_ names: [String]) -> [String: Parsed] {
    var seen = Set<String>()
    let unique = names.filter { seen.insert($0).inserted }
    var result: [String: Parsed] = [:]
    var missing: [String] = []
    for name in unique {
      if let saved = cache.object(forKey: name as NSString) {
        result[name] = saved.parsed
      } else {
        missing.append(name)
      }
    }
    for start in stride(from: 0, to: missing.count, by: 4096) {
      let batch = Array(missing[start..<min(start + 4096, missing.count)])
      guard let data = try? requestDomain("serverLocation", ["names": batch]),
            let reply = try? JSONDecoder().decode(BatchReply.self, from: data),
            reply.locations.count == batch.count else { continue }
      for (name, parsed) in zip(batch, reply.locations) {
        result[name] = parsed
        cache.setObject(Cached(parsed), forKey: name as NSString)
      }
    }
    return result
  }

  /// Parses all distinct uncached names in batched domain calls so list rebuilds pay no per-row FFI cost.
  static func preload(_ names: [String]) { _ = resolve(names) }

  private static func parsed(_ name: String) -> Parsed {
    if let saved = cache.object(forKey: name as NSString) { return saved.parsed }
    if let data = try? requestDomain("serverLocation", ["name": name]),
       let reply = try? JSONDecoder().decode(SingleReply.self, from: data) {
      cache.setObject(Cached(reply.location), forKey: name as NSString)
      return reply.location
    }
    return Parsed(code: nil, russianEntry: false, displayName: name)
  }

  /// An ISO country code, such as the exit country a trace reports.
  static func fromCode(_ code: String) -> ServerLocation? {
    codes.contains(code) ? ServerLocation(code: code, name: localizedName(code)) : nil
  }

  static func fromName(_ name: String) -> ServerLocation? {
    location(for: parsed(name))
  }

  /// Resolves a node's country from its snapshot metadata when present, falling back to `fromName`.
  static func of(_ node: ServerNode) -> ServerLocation? {
    if let entry = parsed(from: node.raw) { return location(for: entry) }
    return fromName(node.name)
  }

  /// A Russian label anywhere, a chain's entry included.
  static func russianEntry(_ name: String) -> Bool { parsed(name).russianEntry }

  static func russianEntry(for node: ServerNode) -> Bool {
    parsed(from: node.raw)?.russianEntry ?? russianEntry(node.name)
  }

  static func displayName(_ name: String) -> String {
    formatDisplayName(name, parsed: parsed(name))
  }

  static func displayName(for node: ServerNode) -> String {
    if let entry = parsed(from: node.raw) { return formatDisplayName(node.name, parsed: entry) }
    return displayName(node.name)
  }
}
