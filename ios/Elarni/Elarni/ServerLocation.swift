import Foundation

/// A provider's label, never measured server geolocation. Parsed by elarni-domain.
struct ServerLocation: Hashable {
  let code: String
  let name: String
  var flag: String { String(String.UnicodeScalarView(code.unicodeScalars.compactMap { UnicodeScalar($0.value - 65 + 0x1F1E6) })) }

  private struct Parsed: Decodable {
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
  private static let codes: Set<String> = {
    guard let data = try? RoutingExplain.request("serverLocation", payload: ["listCodes": true]),
          let reply = try? JSONDecoder().decode(CodesReply.self, from: data) else { return [] }
    return Set(reply.codes)
  }()

  private static func localizedName(_ code: String) -> String {
    Locale.current.localizedString(forRegionCode: code) ?? code
  }

  /// Parses all distinct uncached names in batched domain calls so list rebuilds pay no per-row FFI cost.
  static func preload(_ names: [String]) {
    var seen = Set<String>()
    let missing = names.filter { seen.insert($0).inserted && cache.object(forKey: $0 as NSString) == nil }
    guard !missing.isEmpty else { return }
    for start in stride(from: 0, to: missing.count, by: 4096) {
      let batch = Array(missing[start..<min(start + 4096, missing.count)])
      guard let data = try? RoutingExplain.request("serverLocation", payload: ["names": batch]),
            let reply = try? JSONDecoder().decode(BatchReply.self, from: data),
            reply.locations.count == batch.count else { continue }
      for (name, parsed) in zip(batch, reply.locations) {
        cache.setObject(Cached(parsed), forKey: name as NSString)
      }
    }
  }

  private static func parsed(_ name: String) -> Parsed {
    if let saved = cache.object(forKey: name as NSString) { return saved.parsed }
    if let data = try? RoutingExplain.request("serverLocation", payload: ["name": name]),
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
    parsed(name).code.map { ServerLocation(code: $0, name: localizedName($0)) }
  }

  /// A Russian label anywhere, a chain's entry included.
  static func russianEntry(_ name: String) -> Bool { parsed(name).russianEntry }

  static func displayName(_ name: String) -> String {
    let entry = parsed(name)
    if let label = entry.displayName { return label }
    if let code = entry.code { return localizedName(code) }
    return name
  }
}
