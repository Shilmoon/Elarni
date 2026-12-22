import Foundation
import Security

enum SubscriptionDeviceIdentity {
#if os(iOS)
  static let operatingSystem = "iOS"
  static let model = "iPhone"
#else
  static let operatingSystem = "macOS"
  static let model = "Mac"
#endif
  static var userAgent: String {
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1"
    return "Elarni/\(version) (Xray; \(operatingSystem))"
  }
}
struct ProviderMetadata: Codable {
  var upload: Int64?
  var download: Int64?
  var total: Int64?
  var expire: Int64?
  // Older versions also stored the account's enabled and online status, which decoding now passes over: it is
  // asked live (SubscriptionStore.accountPage, D-4), since it changes by the minute.
  var announcement: String?
  var bannerText: String?
  var bannerButtonText: String?
  var routingEnabled: Bool?
  var hideSettings: Bool?
  var hideURL: Bool?
  var deviceRegistered: Bool?
  var directiveNotice: String?
  var dnsNotice: String?
  /// Servers of the last refresh that were left out because the app cannot read them, and their kinds ("ssh, naive").
  var skippedServers: Int?
  var skippedKinds: String?
  var updateIntervalHours: Int?

  static let unsupportedDirectives = "This provider included Incy directives that Elarni cannot apply. Ask for Xray JSON with the intended routing and DNS settings."
  static let refusedRouting = "This provider sent routing rules that Elarni cannot apply. Its servers were added without them."
  static let systemResolverDNS = "The provider's DNS asks this device's resolver, outside the tunnel. Elarni uses its own DNS for these servers."

  init() {}

  /// What the provider said beside its servers, as the core read it for every app (importClientProfiles'
  /// `provider`): its counters, texts, flags and the notices it calls for. Its links are ProviderLinks'.
  init(provider: [String: Any]) {
    let usage = provider["usage"] as? [String: Any] ?? [:]
    func count(_ key: String) -> Int64? {
      guard let number = usage[key] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
            number.int64Value >= 0 else { return nil }
      return number.int64Value
    }
    upload = count("upload"); download = count("download"); total = count("total"); expire = count("expire")
    if let hours = provider["updateIntervalHours"] as? Int, hours > 0 { updateIntervalHours = hours }
    announcement = provider["announcement"] as? String
    bannerText = provider["bannerText"] as? String
    bannerButtonText = provider["bannerButtonText"] as? String
    routingEnabled = provider["routingEnabled"] as? Bool
    hideSettings = provider["hideSettings"] as? Bool
    deviceRegistered = provider["deviceRegistered"] as? Bool
    hideURL = provider["hideURL"] as? Bool ?? false
    let notices = provider["notices"] as? [String] ?? []
    if notices.contains("unsupported_directives") { directiveNotice = Self.unsupportedDirectives }
    if notices.contains("system_resolver_dns") { dnsNotice = Self.systemResolverDNS }
  }

  var channelMap: [String: Any] {
    ["upload": upload ?? NSNull(), "download": download ?? NSNull(), "total": total ?? NSNull(),
     "expire": expire ?? NSNull(),
     "announcement": announcement ?? NSNull(), "routingEnabled": routingEnabled ?? NSNull(),
     "bannerText": bannerText ?? NSNull(), "bannerButtonText": bannerButtonText ?? NSNull(),
     "hideSettings": hideSettings ?? NSNull(), "hideURL": hideURL ?? NSNull(), "deviceRegistered": deviceRegistered ?? NSNull(),
     "directiveNotice": directiveNotice ?? NSNull(), "dnsNotice": dnsNotice ?? NSNull(),
     "skippedServers": skippedServers ?? NSNull(), "skippedKinds": skippedKinds ?? NSNull(),
     "updateIntervalHours": updateIntervalHours ?? NSNull()]
  }
}
// Provider URLs can contain subscription tokens. Keep them in the existing
// final-URL secret, and expose only action names to the UI/catalog.
struct ProviderLinks: Codable {
  var urls: [String: String] = [:]
  init() {}
  static func safeURL(_ text: String) -> URL? {
    guard text.utf8.count <= 16 * 1024, !text.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
          let url = URL(string: text), ["https", "http"].contains(url.scheme?.lowercased()),
          let host = url.host, !host.isEmpty, url.user == nil, url.password == nil else { return nil }
    return url
  }
  var actions: [String] { urls.keys.filter { ["support", "account", "banner", "raw", "json", "clash"].contains($0) }.sorted() }
}
struct FeedResponse {
  let data: Data
  let finalURL: URL
  var unsafeTargetChain: [String]
  /// The response's headers as fetchSubscription returned them, lowercased; importClientProfiles reads what the
  /// provider said from them, its move hints included.
  var headers: [String: String] = [:]
  /// The feed links (raw, json, clash) of a 3x-ui account page the core followed to this feed (D-4).
  var formatLinks: [String: String] = [:]
}
enum SubscriptionFeedFetcher {
#if !os(iOS)
  fileprivate static let fetchSlotGate = ProbeProcess.SlotGate(limit: 32)
#endif

  static func invokeEnvelope(_ method: String, _ payload: [String: Any], timeout: Int = 30) throws -> [String: Any] {
#if os(iOS)
    let data = try JSONSerialization.data(withJSONObject: ["apiVersion": 1, "method": method, "payload": payload])
    guard let text = String(data: data, encoding: .utf8), let pointer = strdup(text) else { throw SubscriptionError.invalidFeed }
    defer { free(pointer) }
    guard let response = CGoInvoke(pointer) else { throw SubscriptionError.fetchFailed }
    defer { CGoFree(response) }
    guard let bytes = String(cString: response).data(using: .utf8),
          let envelope = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else { throw SubscriptionError.fetchFailed }
    return envelope
#else
    do {
      return try ProbeProcess.invokeEnvelopeSync(method: method, payload: payload, timeout: timeout)
    } catch {
      throw SubscriptionError.fetchFailed
    }
#endif
  }

  /// One core request of an operation's batch.
  struct CoreRequest: @unchecked Sendable {
    let method: String
    let payload: [String: Any]

    /// The envelope now, on the calling thread (on the Mac, one helper launch), or nil when the core gave none.
    func envelopeNow() -> [String: Any]? { try? SubscriptionFeedFetcher.invokeEnvelope(method, payload) }
  }

#if !os(iOS)
  /// Each request's envelope in order, as invokeEnvelope returns it, or nil where the core could not answer that
  /// request. The Mac app starts one helper for the whole operation, off the main actor, instead of one per server.
  static func invokeEnvelopes(_ requests: [CoreRequest]) async throws -> [[String: Any]?] {
    var replies: [[String: Any]?] = []
    replies.reserveCapacity(requests.count)
    var chunk: [[String: Any]] = [], bytes = 0
    for request in requests {
      let item: [String: Any] = ["method": request.method, "payload": request.payload]
      let size = try JSONSerialization.data(withJSONObject: item).count + 1
      // Split only at the core's batch cap, or where the replies could outgrow one helper message.
      if !chunk.isEmpty && (chunk.count == maxBatchRequests || bytes + size > maxBatchBytes) {
        replies += try await invokeBatch(chunk)
        chunk = []; bytes = 0
      }
      chunk.append(item); bytes += size
    }
    if !chunk.isEmpty { replies += try await invokeBatch(chunk) }
    return replies
  }

  /// elarni-core's maxBatchRequests, and a request size whose replies stay far below one helper message (16 MiB):
  /// a reply holds the configuration its request sent.
  private static let maxBatchRequests = 8192
  private static let maxBatchBytes = 4 * 1024 * 1024

  private static func invokeBatch(_ items: [[String: Any]]) async throws -> [[String: Any]?] {
    let envelope = try await invokeEnvelopeAsync("batch", ["requests": items], timeout: 60)
    guard envelope["success"] as? Bool == true,
          let replies = (envelope["data"] as? [String: Any])?["replies"] as? [Any], replies.count == items.count else {
      throw SubscriptionError.fetchFailed
    }
    return replies.map { $0 as? [String: Any] }
  }

  static func invokeEnvelopeAsync(_ method: String, _ payload: [String: Any], timeout: Int = 30) async throws -> [String: Any] {
    do {
      return try await ProbeProcess.invokeEnvelope(method: method, payload: payload, timeout: timeout)
    } catch is CancellationError {
      throw CancellationError()
    } catch {
      throw SubscriptionError.fetchFailed
    }
  }

  static func invokeAsync(_ method: String, _ payload: [String: Any], timeout: Int = 30) async throws -> [String: Any] {
    let envelope = try await invokeEnvelopeAsync(method, payload, timeout: timeout)
    guard envelope["success"] as? Bool == true else { throw error(from: envelope) }
    guard let result = envelope["data"] as? [String: Any] else { throw SubscriptionError.fetchFailed }
    return result
  }
#endif

  static func error(from envelope: [String: Any]) -> Error {
    switch envelope["error"] as? String {
    case "hwid_limit": return SubscriptionError.hwidLimit
    case "hwid_required": return SubscriptionError.hwidRequired
    case "invalid_target", "invalid_fetch_options", "invalid_settings": return SubscriptionError.invalidURL
    case "input_too_large": return SubscriptionError.feedTooLarge
    case "invalid_feed": return SubscriptionError.invalidFeed
    case "unsupported_policy_group_import": return SubscriptionError.incompatibleProfile(
      "This Clash profile contains invalid or unsupported options. Use the provider’s Xray JSON format for advanced groups, rules, or DNS.")
    case "canceled", "fetch_cancelled": return CancellationError()
    case let code? where ["dns_failed", "provider_unreachable", "provider_error", "rate_limited",
                          "subscription_denied", "subscription_unavailable", "encrypted_feed",
                          "invalid_backup", "invalid_backup_password"].contains(code):
      return SubscriptionError.fetchClass(code)
    default: return SubscriptionError.fetchFailed
    }
  }

  static func invoke(_ method: String, _ payload: [String: Any]) throws -> [String: Any] {
    let envelope = try invokeEnvelope(method, payload)
    guard envelope["success"] as? Bool == true else { throw error(from: envelope) }
    guard let result = envelope["data"] as? [String: Any] else { throw SubscriptionError.fetchFailed }
    return result
  }

  static func fetch(_ url: URL, maxBytes: Int, approvedChain: [String], installationID: String? = nil,
                    deviceSalt: String? = nil, fallbackHosts: [String] = [], fallbackURL: String? = nil,
                    options: [String: String] = [:]) async throws -> FeedResponse {
    var request = request(url, approvedChain: approvedChain, installationID: installationID, deviceSalt: deviceSalt,
      fallbackHosts: fallbackHosts, fallbackURL: fallbackURL, options: options)
    // A 3x-ui account page leads the core to the feed it names (D-4).
    request["followAccountPage"] = true
    let result = try await run("fetchSubscription", request)
    if let warning = result["warning"] as? [String: Any],
       let codes = warning["riskCodes"] as? [String], let chain = warning["chain"] as? [String] {
      throw SubscriptionApprovalRequirement(riskCodes: codes.compactMap(SubscriptionRiskCode.init(rawValue:)), candidateChain: chain,
        destinations: warning["destinations"] as? [String] ?? [])
    }
    guard let body = result["body"] as? String, !body.isEmpty, body.utf8.count <= maxBytes,
          let finalText = result["url"] as? String, let finalURL = URL(string: finalText),
          let headers = result["headers"] as? [String: String], let chain = result["approvedChain"] as? [String] else { throw SubscriptionError.invalidFeed }
    return FeedResponse(data: Data(body.utf8), finalURL: finalURL, unsafeTargetChain: chain, headers: headers,
      formatLinks: result["formatLinks"] as? [String: String] ?? [:])
  }

  /// A 3x-ui subscription's account page, asked live (D-4): `{enabled, online?, lastOnline?, usage, formatLinks,
  /// hideURL?}`. Nil when the answer needs the user's approval, which the next refresh asks for, or when the
  /// provider has no account page.
  static func accountInfo(_ url: URL, approvedChain: [String], installationID: String?, deviceSalt: String?,
                          fallbackHosts: [String], fallbackURL: String?, options: [String: String]) async throws -> [String: Any]? {
    let request = request(url, approvedChain: approvedChain, installationID: installationID, deviceSalt: deviceSalt,
      fallbackHosts: fallbackHosts, fallbackURL: fallbackURL, options: options)
    do {
      let result = try await run("subscriptionAccountInfo", request)
      return result["warning"] == nil ? result : nil
    } catch SubscriptionError.invalidFeed { return nil }
  }

  /// Reads the https update feed at `url` through the core and compares it against the running
  /// build and an optional `held` version: `{version, url, newer, newerThanHeld, assets?}`.
  static func checkUpdate(_ url: URL, held: String? = nil) async throws -> [String: Any] {
    var request: [String: Any] = ["url": url.absoluteString]
    if let held, !held.isEmpty { request["held"] = held }
    return try await run("checkUpdate", request)
  }

  /// What every subscription request sends: the URL, its approvals, the device and the subscription's options.
  private static func request(_ url: URL, approvedChain: [String], installationID: String?, deviceSalt: String?,
                              fallbackHosts: [String], fallbackURL: String?, options: [String: String]) -> [String: Any] {
    var request: [String: Any] = options
    request.merge(["url": url.absoluteString, "approvedChain": approvedChain,
      "fallbackHosts": fallbackHosts, "installationId": installationID ?? "",
      "deviceOS": SubscriptionDeviceIdentity.operatingSystem, "deviceModel": SubscriptionDeviceIdentity.model,
      "deviceVersion": ProcessInfo.processInfo.operatingSystemVersionString,
      "userAgent": SubscriptionDeviceIdentity.userAgent]) { _, new in new }
    // As on Android: a provider that checks the client gets the one the user named.
    if let agent = options["userAgent"], !agent.isEmpty { request["userAgent"] = agent }
    if let fallbackURL { request["fallbackURL"] = fallbackURL }
    if let deviceSalt { request["deviceSalt"] = deviceSalt }
    return request
  }

  /// Queries the linked core's declared policy capabilities (Plan §3.6, §3.7).
  /// Missing or unrecognized replies fail closed to nil (caller intersects to 0).
  private static let policyCapabilitiesLock = NSLock()
  private static var cachedCorePolicyCapabilities: [String: Any]?

  static func corePolicyCapabilities() -> [String: Any]? {
    policyCapabilitiesLock.lock()
    if let cached = cachedCorePolicyCapabilities {
      policyCapabilitiesLock.unlock()
      return cached
    }
    policyCapabilitiesLock.unlock()
    guard let queried = try? invoke("policyCapabilities", [:]) else {
      return nil
    }
    policyCapabilitiesLock.lock()
    cachedCorePolicyCapabilities = queried
    policyCapabilitiesLock.unlock()
    return queried
  }

  /// Runs one fetch method under its own operation, which a cancelled task cancels in the core.
  private static func run(_ method: String, _ request: [String: Any]) async throws -> [String: Any] {
#if os(iOS)
    let id = UUID().uuidString.lowercased()
    _ = try invoke("prepareFetch", ["operationId": id])
    defer { _ = try? invoke("releaseFetch", ["operationId": id]) }
    var arguments = request
    arguments["operationId"] = id
    let payload = arguments
    return try await withTaskCancellationHandler {
      try Task.checkCancellation()
      let result = try await Task.detached { try invoke(method, payload) }.value
      try Task.checkCancellation()
      return result
    } onCancel: {
      _ = try? invoke("cancelFetch", ["operationId": id])
    }
#else
    guard fetchSlotGate.acquire() else { throw SubscriptionError.fetchFailed }
    defer { fetchSlotGate.release() }
    try Task.checkCancellation()
    let result = try await invokeAsync(method, request, timeout: 35)
    try Task.checkCancellation()
    return result
#endif
  }
}
/// The ETag and Last-Modified a server sent with a stored geofile.
struct GeofileValidators: Codable, Equatable {
  var etag: String?
  var lastModified: String?
}

// Use the same pinned-address transport as subscriptions and desktop assets.
// No production caller supplies approvals for routing resources.
enum RoutingResourceFetcher {
  static func fetch(_ url: URL, maxBytes: Int, approvedChain: [String] = []) async throws -> Data {
    guard maxBytes == 4 * 1024 * 1024 else { throw SubscriptionError.invalidFeed }
    let result = try await fetchResource(url, kind: "domains", approvedChain: approvedChain, stored: nil, destination: nil)
    guard let body = result["body"] as? String, let data = Data(base64Encoded: body),
          !data.isEmpty, data.count <= maxBytes else { throw SubscriptionError.invalidFeed }
    return data
  }

  /// Saves the geofile to `destination` unread; libXray caps it at geo.MaxSourceBytes.
  /// With the stored copy's validators, false means that copy is current.
  static func fetchGeofile(_ url: URL, stored: GeofileValidators?, to destination: URL,
    approvedChain: [String] = []) async throws -> (downloaded: Bool, validators: GeofileValidators?) {
    let result = try await fetchResource(url, kind: "geofile", approvedChain: approvedChain, stored: stored, destination: destination)
    if stored != nil, result["notModified"] as? Bool == true { return (false, stored) }
    guard (result["bytes"] as? NSNumber)?.int64Value ?? 0 > 0 else { throw SubscriptionError.invalidFeed }
    let validators = GeofileValidators(etag: result["etag"] as? String, lastModified: result["lastModified"] as? String)
    return (true, validators == GeofileValidators() ? nil : validators)
  }

  /// Prepares routing assets in the core under a cancellable fetch operation (420 s budget).
  static func prepareRoutingAssets(_ request: [String: Any]) async throws -> [String: Any] {
#if os(iOS)
    let id = UUID().uuidString.lowercased()
    var arguments = request
    arguments["operationId"] = id
    arguments["resourceKind"] = "routingAssets"
    let payload = arguments
    _ = try SubscriptionFeedFetcher.invoke("prepareFetch", ["operationId": id, "resourceKind": "routingAssets"])
    defer { _ = try? SubscriptionFeedFetcher.invoke("releaseFetch", ["operationId": id]) }
    return try await withTaskCancellationHandler {
      try Task.checkCancellation()
      let envelope = try await Task.detached {
        try SubscriptionFeedFetcher.invokeEnvelope("prepareRoutingAssets", payload)
      }.value
      try Task.checkCancellation()
      return try decodeRoutingAssetsResponse(envelope)
    } onCancel: {
      _ = try? SubscriptionFeedFetcher.invoke("cancelFetch", ["operationId": id])
    }
#else
    guard SubscriptionFeedFetcher.fetchSlotGate.acquire() else { throw SubscriptionError.fetchFailed }
    defer { SubscriptionFeedFetcher.fetchSlotGate.release() }
    var arguments = request
    arguments["resourceKind"] = "routingAssets"
    try Task.checkCancellation()
    let envelope = try await SubscriptionFeedFetcher.invokeEnvelopeAsync("prepareRoutingAssets", arguments, timeout: 430)
    try Task.checkCancellation()
    return try decodeRoutingAssetsResponse(envelope)
#endif
  }

  /// Removes unreferenced 64-hex (and, when enabled, legacy UUID) asset directories in the core.
  static func retireRoutingAssets(root: URL, keep: [String], legacyUUID: Bool = true) throws {
    let envelope = try SubscriptionFeedFetcher.invokeEnvelope("retireRoutingAssets", [
      "root": root.standardizedFileURL.path,
      "keep": keep,
      "legacyUUID": legacyUUID,
    ])
    guard envelope["success"] as? Bool == true else {
      throw RoutingStoreError.invalidCatalog
    }
  }

  private static func decodeRoutingAssetsResponse(_ envelope: [String: Any]) throws -> [String: Any] {
    guard envelope["success"] as? Bool == true else {
      switch envelope["error"] as? String {
      case "canceled", "fetch_cancelled": throw CancellationError()
      case "input_too_large": throw RoutingStoreError.geofileTooLarge
      case "missing_geodata":
        if let data = envelope["data"] as? [String: Any],
           let missing = data["missing"] as? [String], !missing.isEmpty {
          throw RoutingStoreError.missingGeodata(missing)
        }
        throw RoutingStoreError.invalidImport
      case "invalid_assets", "invalid_geodata", "assets_unavailable":
        throw RoutingStoreError.invalidImport
      default:
        throw SubscriptionFeedFetcher.error(from: envelope)
      }
    }
    guard let result = envelope["data"] as? [String: Any] else { throw SubscriptionError.fetchFailed }
    if let warning = result["warning"] as? [String: Any],
       let codes = warning["riskCodes"] as? [String], let chain = warning["chain"] as? [String] {
      throw SubscriptionApprovalRequirement(
        riskCodes: codes.compactMap(SubscriptionRiskCode.init(rawValue:)),
        candidateChain: chain,
        destinations: warning["destinations"] as? [String] ?? []
      )
    }
    return result
  }

  private static func fetchResource(_ url: URL, kind: String, approvedChain: [String], stored: GeofileValidators?,
    destination: URL?) async throws -> [String: Any] {
#if os(iOS)
    let id = UUID().uuidString.lowercased()
    var request: [String: Any] = ["operationId": id, "url": url.absoluteString, "resourceKind": kind,
      "approvedChain": approvedChain, "etag": stored?.etag ?? "", "lastModified": stored?.lastModified ?? ""]
    if let destination { request["destination"] = destination.path }
    let arguments = request
    _ = try SubscriptionFeedFetcher.invoke("prepareFetch", arguments)
    defer { _ = try? SubscriptionFeedFetcher.invoke("releaseFetch", ["operationId": id]) }
    return try await withTaskCancellationHandler {
      try Task.checkCancellation()
      let result = try await Task.detached { try SubscriptionFeedFetcher.invoke("fetchResource", arguments) }.value
      try Task.checkCancellation()
      if let warning = result["warning"] as? [String: Any],
         let codes = warning["riskCodes"] as? [String], let chain = warning["chain"] as? [String] {
        throw SubscriptionApprovalRequirement(riskCodes: codes.compactMap(SubscriptionRiskCode.init(rawValue:)), candidateChain: chain,
          destinations: warning["destinations"] as? [String] ?? [])
      }
      return result
    } onCancel: {
      _ = try? SubscriptionFeedFetcher.invoke("cancelFetch", ["operationId": id])
    }
#else
    guard SubscriptionFeedFetcher.fetchSlotGate.acquire() else { throw SubscriptionError.fetchFailed }
    defer { SubscriptionFeedFetcher.fetchSlotGate.release() }
    var request: [String: Any] = ["url": url.absoluteString, "resourceKind": kind,
      "approvedChain": approvedChain, "etag": stored?.etag ?? "", "lastModified": stored?.lastModified ?? ""]
    if let destination { request["destination"] = destination.path }
    let timeout = kind == "geofile" ? 190 : 35
    try Task.checkCancellation()
    let result = try await SubscriptionFeedFetcher.invokeAsync("fetchResource", request, timeout: timeout)
    try Task.checkCancellation()
    if let warning = result["warning"] as? [String: Any],
       let codes = warning["riskCodes"] as? [String], let chain = warning["chain"] as? [String] {
      throw SubscriptionApprovalRequirement(riskCodes: codes.compactMap(SubscriptionRiskCode.init(rawValue:)), candidateChain: chain,
        destinations: warning["destinations"] as? [String] ?? [])
    }
    return result
#endif
  }
}
