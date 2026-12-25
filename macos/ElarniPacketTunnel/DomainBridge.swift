import Foundation

/// Shared Swift adapter for the `elarni-domain` C FFI envelope (`elarni_request`).
enum DomainBridge {
  static let expectedABIVersion: UInt32 = UInt32(ELARNI_ABI_VERSION)
  static let okStatus: UInt32 = UInt32(ELARNI_STATUS_OK)
  static let parseErrorStatus: UInt32 = UInt32(ELARNI_STATUS_PARSE_ERROR)

  enum BridgeError: Error, Equatable, Sendable {
    case abiMismatch, invalidPayload, handleAllocationFailed
  }

  /// Swift mirror of `ElarniBuffer` so test targets without the C bridging header can inject hooks.
  struct OutputBuffer {
    var data: UnsafeMutablePointer<UInt8>? = nil
    var len: Int = 0
    var capacity: Int = 0
  }

  struct RawReply: Equatable, Sendable {
    let status: UInt32
    let data: Data?

    nonisolated func jsonObject() -> [String: Any]? {
      data.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }
    }
  }

  /// Injectable C FFI hooks, defaulting to the linked `elarni-domain` symbols.
  struct Hooks: Sendable {
    var abiVersion: @Sendable () -> UInt32
    var handleNew: @Sendable () -> OpaquePointer?
    var handleFree: @Sendable (OpaquePointer?) -> Void
    var request: @Sendable (OpaquePointer?, UnsafePointer<UInt8>?, Int, inout OutputBuffer) -> UInt32
    var bufferFree: @Sendable (OutputBuffer) -> Void

    static let live = Hooks(
      abiVersion: { elarni_abi_version() },
      handleNew: { elarni_handle_new() },
      handleFree: { elarni_handle_free($0) },
      request: { handle, bytes, count, out in
        var raw = ElarniBuffer(data: out.data, len: out.len, capacity: out.capacity)
        let status = elarni_request(handle, bytes, count, &raw)
        out = OutputBuffer(data: raw.data, len: raw.len, capacity: raw.capacity)
        return status
      },
      bufferFree: { elarni_buffer_free(ElarniBuffer(data: $0.data, len: $0.len, capacity: $0.capacity)) }
    )
  }

  /// An integer of a reply: neither a float such as `1.0` nor a boolean.
  nonisolated static func int(_ value: Any?) -> Int? {
    guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), !CFNumberIsFloatType(n) else { return nil }
    return n.intValue
  }
  /// A boolean of a reply, not a number.
  nonisolated static func bool(_ value: Any?) -> Bool? {
    guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return nil }
    return n.boolValue
  }

  /// Encodes one JSON envelope, invokes `elarni_request`, and copies output bytes before freeing
  /// the output buffer and handle.
  nonisolated static func request(
    _ operation: String,
    payload: [String: Any],
    schemaVersion: Int = 1,
    checkABI: Bool = true,
    hooks: Hooks = .live
  ) throws -> RawReply {
    if checkABI {
      guard hooks.abiVersion() == expectedABIVersion else { throw BridgeError.abiMismatch }
    }
    guard JSONSerialization.isValidJSONObject(payload),
          let encoded = try? JSONSerialization.data(withJSONObject: [
            "schemaVersion": schemaVersion, "operation": operation, "payload": payload,
          ]) else { throw BridgeError.invalidPayload }
    guard let handle = hooks.handleNew() else { throw BridgeError.handleAllocationFailed }
    defer { hooks.handleFree(handle) }
    var output = OutputBuffer()
    let status = encoded.withUnsafeBytes { bytes in
      hooks.request(handle, bytes.bindMemory(to: UInt8.self).baseAddress, encoded.count, &output)
    }
    defer { hooks.bufferFree(output) }
    return RawReply(status: status, data: output.data.map { Data(bytes: $0, count: output.len) })
  }
}

struct RoutePlanPreview: Decodable, Sendable, Equatable {
  let included: [String]
  let excluded: [String]
  let includeAll: Bool
}

struct RoutePlanResult: Decodable, Sendable, Equatable {
  let schemaVersion: Int
  let ok: Bool
  let error: String?
  let canonicalIncluded: [String]
  let canonicalExcluded: [String]
  let hasEffectiveRoutes: Bool
  let routesIpv6: Bool
  let requiredRoutes: [String]
  let preview: RoutePlanPreview?
}

/// Rust `routePlan` and the persisted-route migrations shared by the packet tunnel and the Apple settings models.
extension DomainBridge {
  static var platformName: String {
#if os(iOS)
    "ios"
#else
    "macos"
#endif
  }

  /// Calls the Rust domain crate's `routePlan` v1 operation; nil unless the reply's `schemaVersion` is the
  /// integer 1 (not `1.0` or `true`).
  static func routePlan(
    platform: String = platformName,
    includedRoutes: [String],
    excludedRoutes: [String] = [],
    includeAllNetworks: Bool = false,
    hideVPNIcon: Bool = false,
    keepDiscovery: Bool = false,
    enforceRoutes: Bool = false,
    extraProtectedDNS: [String] = []
  ) -> RoutePlanResult? {
    autoreleasepool {
      var payload: [String: Any] = [
        "platform": platform,
        "includedRoutes": includedRoutes,
        "excludedRoutes": excludedRoutes,
        "includeAllNetworks": includeAllNetworks,
        "hideVpnIcon": hideVPNIcon,
        "keepDiscovery": keepDiscovery,
        "enforceRoutes": enforceRoutes,
      ]
      if !extraProtectedDNS.isEmpty {
        payload["extraProtectedDns"] = extraProtectedDNS
      }
      guard let reply = try? request("routePlan", payload: payload), reply.status == okStatus, let data = reply.data,
            let version = reply.jsonObject()?["schemaVersion"] as? NSNumber,
            CFGetTypeID(version) != CFBooleanGetTypeID(), !CFNumberIsFloatType(version), version.intValue == 1 else { return nil }
      return try? JSONDecoder().decode(RoutePlanResult.self, from: data)
    }
  }

  /// Normalizes safely equivalent leading-zero decimal prefix lengths (e.g. `10.0.0.0/08` ->
  /// `10.0.0.0/8`) at the persisted-settings load boundary while leaving all other syntax untouched.
  static func normalizeLegacyPersistedRoutes(_ routes: [String]) -> [String] {
    var out: [String] = []
    var seen = Set<String>()
    for raw in routes {
      let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
      let normalized: String
      if let slash = trimmed.firstIndex(of: "/"),
         trimmed.lastIndex(of: "/") == slash {
        let host = trimmed[..<slash]
        let prefix = trimmed[trimmed.index(after: slash)...]
        if prefix.count > 1, prefix.hasPrefix("0"),
           prefix.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) {
          let stripped = prefix.drop(while: { $0 == "0" })
          normalized = "\(host)/\(stripped.isEmpty ? "0" : String(stripped))"
        } else {
          normalized = trimmed
        }
      } else {
        normalized = trimmed
      }
      if seen.insert(normalized).inserted {
        out.append(normalized)
      }
    }
    return out
  }

  /// Identifies legacy IPv4-mapped IPv6 CIDR syntax (both dotted `::ffff:192.0.2.1/128` and
  /// hexadecimal `::ffff:c000:201/128`) accepted by the former `inet_pton` parser so persisted
  /// settings can load intact for correction while strict save and connect still reject it via
  /// Rust `routePlan`.
  static func isLegacyMappedIPv6CIDR(_ entry: String) -> Bool {
    let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.utf8.count <= 64,
          trimmed.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7f }),
          let slash = trimmed.firstIndex(of: "/"),
          trimmed.lastIndex(of: "/") == slash else {
      return false
    }
    let addr = String(trimmed[..<slash])
    let prefix = trimmed[trimmed.index(after: slash)...]
    guard !prefix.isEmpty, prefix.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
          let bits = Int(prefix), (0...128).contains(bits) else {
      return false
    }
    var raw = in6_addr()
    guard inet_pton(AF_INET6, addr, &raw) == 1 else { return false }
    return withUnsafeBytes(of: &raw) { bytes in
      bytes.count == 16 &&
        bytes[0..<10].allSatisfy({ $0 == 0 }) &&
        bytes[10] == 0xff && bytes[11] == 0xff
    }
  }

  /// True when every unsupported route in persisted settings is a recognized legacy IPv4-mapped
  /// IPv6 CIDR and all remaining routes validate cleanly under Rust `routePlan`.
  static func allowLegacyUnsupportedRoutes(
    platform: String = platformName,
    included: [String],
    excluded: [String],
    hideVPNIcon: Bool,
    keepDiscovery: Bool
  ) -> Bool {
    var sawLegacy = false
    func sanitize(_ list: [String]) -> [String] {
      var out: [String] = []
      var seen = Set<String>()
      var index = 0
      for item in list {
        let replacement: String
        if isLegacyMappedIPv6CIDR(item) {
          sawLegacy = true
          index += 1
          replacement = "2001:db8::\(index)/128"
        } else {
          replacement = item
        }
        if seen.insert(replacement).inserted { out.append(replacement) }
      }
      return out
    }
    let safeIncluded = sanitize(included)
    let safeExcluded = sanitize(excluded)
    guard sawLegacy, !safeIncluded.isEmpty,
          let plan = routePlan(
            platform: platform,
            includedRoutes: safeIncluded,
            excludedRoutes: safeExcluded,
            includeAllNetworks: false,
            hideVPNIcon: hideVPNIcon,
            keepDiscovery: keepDiscovery,
            enforceRoutes: false
          ) else {
      return false
    }
    return plan.ok || plan.error == "noEffectiveRoutes"
  }
}
