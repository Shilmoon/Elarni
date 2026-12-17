import Darwin
import Foundation
import NetworkExtension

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

enum TunnelSettingsFactory {
  /// LAN discovery (multicast, the limited broadcast) reaches no device through the tunnel, so it
  /// stays on the physical network unless the kill switch keeps everything inside.
  static let discoveryRoutes = ["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"]
  /// The route exclusions of the hide-VPN-icon workaround.
  static let hideVPNIconRoutes = ["0.0.0.0/8", "::/128"]
  /// The tunnel's own address ranges, as `make` sets them: a connection from them runs through it.
  static let tunnelPrefixes = ["192.0.2.0/30", "2001:db8::/126"]

  /// What a custom route list always carries: the tunnel's DNS addresses (198.18.0.1 is inside the
  /// first range) and the ranges FakeDNS answers from. Without them no name resolves, or every name
  /// resolves to an address that leaves by the physical network.
  static let requiredRoutes = ["198.18.0.0/15", "fc00::/18", "2001:2::1/128"]

  static var platformName: String {
#if os(iOS)
    "ios"
#else
    "macos"
#endif
  }

  /// Calls the Rust domain crate's `routePlan` v1 FFI operation with strict `schemaVersion == 1`
  /// validation and deterministic `defer` cleanup of every native handle and buffer.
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
      guard elarni_abi_version() == ELARNI_ABI_VERSION else { return nil }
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
      let envelope: [String: Any] = [
        "schemaVersion": 1,
        "operation": "routePlan",
        "payload": payload,
      ]
      guard JSONSerialization.isValidJSONObject(envelope),
            let request = try? JSONSerialization.data(withJSONObject: envelope),
            let handle = elarni_handle_new() else { return nil }
      defer { elarni_handle_free(handle) }
      var output = ElarniBuffer(data: nil, len: 0, capacity: 0)
      defer { elarni_buffer_free(output) }
      let status = request.withUnsafeBytes { bytes in
        elarni_request(
          handle,
          bytes.bindMemory(to: UInt8.self).baseAddress,
          request.count,
          &output
        )
      }
      guard status == ELARNI_STATUS_OK, let base = output.data else { return nil }
      let data = Data(bytes: base, count: output.len)
      guard let decoded = try? JSONDecoder().decode(RoutePlanResult.self, from: data),
            decoded.schemaVersion == 1 else { return nil }
      return decoded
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

  /// Extracts built-in discovery and hide-VPN-icon route groups when callers pre-append them to a
  /// user exclusion list, keeping up to 64 user exclusions within Rust's `MAX_ROUTE_ENTRIES` cap.
  private static func splitBuiltins(from excluded: [String]) -> (user: [String], keepDiscovery: Bool, hideVPNIcon: Bool) {
    var remaining = excluded
    func extractAll(_ group: [String]) -> Bool {
      guard group.allSatisfy({ remaining.contains($0) }) else { return false }
      for item in group {
        if let index = remaining.firstIndex(of: item) { remaining.remove(at: index) }
      }
      return true
    }
    let hasDiscovery = extractAll(discoveryRoutes)
    let hasHideIcon = extractAll(hideVPNIconRoutes)
    return (remaining, !hasDiscovery, hasHideIcon)
  }

  /// Whether subtracting `excludedRoutes` from `includedRoutes` leaves at least one IPv6 route.
  static func routesIPv6(includedRoutes: [String], excludedRoutes: [String] = []) -> Bool {
    guard !includedRoutes.isEmpty else { return false }
    let split = splitBuiltins(from: excludedRoutes)
    return routePlan(
      includedRoutes: includedRoutes,
      excludedRoutes: split.user,
      hideVPNIcon: split.hideVPNIcon,
      keepDiscovery: split.keepDiscovery
    )?.routesIpv6 == true
  }

  /// The tunnel DNS resolvers advertised for `includedRoutes` (IPv6 DNS only when IPv6 is routed).
  static func dnsServers(includedRoutes: [String], excludedRoutes: [String] = []) -> [String] {
    routesIPv6(includedRoutes: includedRoutes, excludedRoutes: excludedRoutes) ? ["198.18.0.1", "2001:2::1"] : ["198.18.0.1"]
  }

  /// The included routes with the required ones a list does not cover; the IPv6 ones join a list
  /// that routes IPv6.
  static func routed(_ included: [String], excluded: [String] = []) -> [String] {
    let split = splitBuiltins(from: excluded)
    guard let planned = routePlan(
      includedRoutes: included,
      excludedRoutes: split.user,
      hideVPNIcon: split.hideVPNIcon,
      keepDiscovery: split.keepDiscovery
    ), planned.ok, let preview = planned.preview else {
      return included
    }
    return preview.includeAll ? planned.canonicalIncluded : preview.included
  }

  /// Subtracts required tunnel DNS and FakeDNS prefixes from user `excludedRoutes` so exclusions
  /// (such as `fc00::/7` or `198.18.0.0/15`) cannot carve tunnel DNS or FakeDNS out of the VPN.
  static func protectedExclusions(_ exclusions: [String], routesIPv6: Bool, dnsServers: [String] = []) -> [String] {
    guard !exclusions.isEmpty else { return [] }
    guard let planned = routePlan(
      includedRoutes: routesIPv6 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"],
      excludedRoutes: exclusions,
      keepDiscovery: true,
      extraProtectedDNS: dnsServers
    ), planned.ok, let preview = planned.preview else {
      return exclusions
    }
    return preview.excluded
  }

  /// Whether subtracting `excluded` from `included` (or the dual-stack defaults when `included`
  /// is empty) leaves at least one effective user route.
  static func hasEffectiveUserRoutes(included: [String], excluded: [String]) -> Bool {
    let base = included.isEmpty ? ["0.0.0.0/0", "::/0"] : included
    let split = splitBuiltins(from: excluded)
    return routePlan(
      includedRoutes: base,
      excludedRoutes: split.user,
      hideVPNIcon: split.hideVPNIcon,
      keepDiscovery: split.keepDiscovery
    )?.hasEffectiveRoutes == true
  }

  /// Validates and deduplicates endpoint host exclusions strictly as single-host IPv4 (/32)
  /// or IPv6 (/128) literals. Never widens an endpoint exclusion into a subnet or accepts CIDRs.
  static func normalizedEndpointHostExclusions(_ addresses: [String]) throws -> (ipv4: [String], ipv6: [String]) {
    var v4Seen = Set<String>(), v6Seen = Set<String>()
    var v4: [String] = [], v6: [String] = []
    for raw in addresses {
      guard !raw.isEmpty, !raw.contains("/") else {
        throw SettingsError.invalidEndpointExclusion
      }
      if raw.contains(":") {
        var addr = in6_addr()
        guard inet_pton(AF_INET6, raw, &addr) == 1 else {
          throw SettingsError.invalidEndpointExclusion
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buffer, socklen_t(buffer.count)) != nil else {
          throw SettingsError.invalidEndpointExclusion
        }
        let canonical = String(cString: buffer)
        if v6Seen.insert(canonical).inserted { v6.append(canonical) }
      } else {
        var addr = in_addr()
        guard inet_pton(AF_INET, raw, &addr) == 1 else {
          throw SettingsError.invalidEndpointExclusion
        }
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr, &buffer, socklen_t(buffer.count)) != nil else {
          throw SettingsError.invalidEndpointExclusion
        }
        let canonical = String(cString: buffer)
        if v4Seen.insert(canonical).inserted { v4.append(canonical) }
      }
    }
    return (v4.sorted(), v6.sorted())
  }

  static func make(
    plan: TunnelPlan,
    excludedEndpointAddresses: [String],
    keepDiscovery: Bool = false,
    allowEmptyEndpoints: Bool = false
  ) throws -> NEPacketTunnelNetworkSettings {
    let endpointHosts = try normalizedEndpointHostExclusions(excludedEndpointAddresses)
    let hasEndpointHost = !endpointHosts.ipv4.isEmpty || !endpointHosts.ipv6.isEmpty
    guard hasEndpointHost || allowEmptyEndpoints || plan.outboundFormat == .xrayProfile else {
      throw SettingsError.missingEndpointExclusion
    }
    let runtime = plan.runtimeSettings
    guard let planned = routePlan(
      includedRoutes: runtime.includedRoutes,
      excludedRoutes: runtime.excludedRoutes,
      hideVPNIcon: runtime.hideVPNIcon,
      keepDiscovery: keepDiscovery,
      extraProtectedDNS: plan.dnsServers
    ), planned.ok, let preview = planned.preview else {
      throw SettingsError.noEffectiveRoutes
    }

    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
    settings.mtu = NSNumber(value: plan.mtu)
    let installedIncluded = preview.includeAll ? planned.canonicalIncluded : preview.included
    let ipv4Included = installedIncluded.compactMap(ipv4Route)
    let ipv6Included = installedIncluded.compactMap(ipv6Route)

    let ipv4 = NEIPv4Settings(addresses: ["192.0.2.2"], subnetMasks: ["255.255.255.252"])
    ipv4.includedRoutes = ipv4Included
    // Endpoint exclusions are strictly /32 host routes (never widened into subnets), kept separate from user CIDRs.
    let ipv4EndpointRoutes = endpointHosts.ipv4.map {
      NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
    }
    let ipv4PolicyExclusions = preview.excluded.compactMap { address -> NEIPv4Route? in
      if address.contains("/") { return ipv4Route(address) }
      guard address.contains(".") else { return nil }
      return NEIPv4Route(destinationAddress: address, subnetMask: "255.255.255.255")
    }
    ipv4.excludedRoutes = ipv4EndpointRoutes + ipv4PolicyExclusions
    // Preferred IP only picks the server address family; routing both families
    // keeps the other one from leaking around the tunnel.
    settings.ipv4Settings = ipv4

    if planned.routesIpv6 {
      let ipv6 = NEIPv6Settings(addresses: ["2001:db8::2"], networkPrefixLengths: [126])
      ipv6.includedRoutes = ipv6Included
      // Endpoint exclusions are strictly /128 host routes (never widened into subnets), kept separate from user CIDRs.
      let ipv6EndpointRoutes = endpointHosts.ipv6.map {
        NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128)
      }
      let ipv6PolicyExclusions = preview.excluded.compactMap { address -> NEIPv6Route? in
        if address.contains("/") { return ipv6Route(address) }
        guard address.contains(":") else { return nil }
        return NEIPv6Route(destinationAddress: address, networkPrefixLength: 128)
      }
      ipv6.excludedRoutes = ipv6EndpointRoutes + ipv6PolicyExclusions
      settings.ipv6Settings = ipv6
    }

    // Only advertise DNS resolvers whose address family is actually routed into the tunnel.
    // Never reinstate an unreachable resolver family when all configured servers are filtered out.
    let reachableDNS = plan.dnsServers.filter { server in
      server.contains(":") ? planned.routesIpv6 : !ipv4Included.isEmpty
    }
    guard !reachableDNS.isEmpty else { throw SettingsError.noReachableDNS }
    let dns = NEDNSSettings(servers: reachableDNS)
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    return settings
  }

  static func endpointAddresses(_ candidates: [String], strategy: String, preferredIP: String) -> [String] {
    let ipv4 = candidates.filter { !$0.contains(":") }
    let ipv6 = candidates.filter { $0.contains(":") }
    if preferredIP == "ipv4" { return ipv4 }
    if preferredIP == "ipv6" { return ipv6 }
    switch strategy.lowercased() {
    case "forceipv4": return ipv4
    case "forceipv6": return ipv6
    case "useipv4": return ipv4.isEmpty ? candidates : ipv4
    case "useipv6": return ipv6.isEmpty ? candidates : ipv6
    case "useipv4v6", "forceipv4v6": return ipv4 + ipv6
    case "useipv6v4", "forceipv6v4": return ipv6 + ipv4
    default: return candidates
    }
  }

  private static func ipv4Route(_ cidr: String) -> NEIPv4Route? {
    let parts = cidr.split(separator: "/")
    guard parts.count == 2, parts[0].contains("."),
          let prefix = Int(parts[1]), (0...32).contains(prefix) else { return nil }
    let mask = (0..<4).map { byte -> String in
      let bits = min(8, max(0, prefix - byte * 8))
      return String(bits == 0 ? 0 : 256 - (1 << (8 - bits)))
    }.joined(separator: ".")
    return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: mask)
  }

  private static func ipv6Route(_ cidr: String) -> NEIPv6Route? {
    let parts = cidr.split(separator: "/")
    guard parts.count == 2, parts[0].contains(":"),
          let prefix = Int(parts[1]), (0...128).contains(prefix) else { return nil }
    return NEIPv6Route(destinationAddress: String(parts[0]), networkPrefixLength: NSNumber(value: prefix))
  }
}

enum SettingsError: Error { case missingEndpointExclusion, invalidEndpointExclusion, noReachableDNS, noEffectiveRoutes }
