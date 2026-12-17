import Foundation
import NetworkExtension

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

  /// Whether subtracting `excludedRoutes` from `includedRoutes` leaves at least one IPv6 route.
  static func routesIPv6(includedRoutes: [String], excludedRoutes: [String] = []) -> Bool {
    let v6 = includedRoutes.filter { $0.contains(":") && CIDR(parsing: $0) != nil }
    return !v6.isEmpty && hasEffectiveUserRoutes(
      included: v6,
      excluded: excludedRoutes.filter { $0.contains(":") && CIDR(parsing: $0) != nil }
    )
  }

  /// The tunnel DNS resolvers advertised for `includedRoutes` (IPv6 DNS only when IPv6 is routed).
  static func dnsServers(includedRoutes: [String], excludedRoutes: [String] = []) -> [String] {
    routesIPv6(includedRoutes: includedRoutes, excludedRoutes: excludedRoutes) ? ["198.18.0.1", "2001:2::1"] : ["198.18.0.1"]
  }

  /// The included routes with the required ones a list does not cover; the IPv6 ones join a list
  /// that routes IPv6.
  static func routed(_ included: [String], excluded: [String] = []) -> [String] {
    let hasIPv6 = routesIPv6(includedRoutes: included, excludedRoutes: excluded)
    return included + requiredRoutes.filter { needed in
      (hasIPv6 || !needed.contains(":")) && !included.contains { covers($0, needed) }
    }
  }

  private struct CIDR: Equatable {
    let bytes: [UInt8]
    let bits: Int

    init?(parsing cidr: String) {
      let parts = cidr.split(separator: "/")
      guard parts.count == 2, let bits = Int(parts[1]) else { return nil }
      let ipv6 = parts[0].contains(":")
      var raw = [UInt8](repeating: 0, count: ipv6 ? 16 : 4)
      guard inet_pton(ipv6 ? AF_INET6 : AF_INET, String(parts[0]), &raw) == 1,
            (0...raw.count * 8).contains(bits) else { return nil }
      // Zero host bits so comparisons and subtraction operate on canonical prefixes.
      for bit in bits..<(raw.count * 8) {
        raw[bit / 8] &= ~(0x80 >> UInt8(bit % 8))
      }
      self.bytes = raw
      self.bits = bits
    }

    init?(host address: String) {
      let ipv6 = address.contains(":")
      var raw = [UInt8](repeating: 0, count: ipv6 ? 16 : 4)
      guard inet_pton(ipv6 ? AF_INET6 : AF_INET, address, &raw) == 1 else { return nil }
      self.bytes = raw
      self.bits = raw.count * 8
    }

    var formatted: String? {
      let family = bytes.count == 16 ? AF_INET6 : AF_INET
      var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
      let ok = bytes.withUnsafeBytes { raw -> Bool in
        guard let base = raw.baseAddress else { return false }
        return inet_ntop(family, base, &buffer, socklen_t(buffer.count)) != nil
      }
      guard ok else { return nil }
      return "\(String(cString: buffer))/\(bits)"
    }

    func overlaps(_ other: CIDR) -> Bool {
      guard bytes.count == other.bytes.count else { return false }
      let shared = min(bits, other.bits)
      for bit in 0..<shared {
        let mask: UInt8 = 0x80 >> UInt8(bit % 8)
        let diff: UInt8 = bytes[bit / 8] ^ other.bytes[bit / 8]
        if (diff & mask) != 0 { return false }
      }
      return true
    }

    func covers(_ inner: CIDR) -> Bool {
      bytes.count == inner.bytes.count && bits <= inner.bits && overlaps(inner)
    }

    /// Exact binary prefix difference `self \ removed`.
    func subtracting(_ removed: CIDR) -> [CIDR] {
      guard overlaps(removed) else { return [self] }
      if removed.covers(self) { return [] }
      var remainders: [CIDR] = []
      remainders.reserveCapacity(removed.bits - bits)
      for bit in bits..<removed.bits {
        var sibling = [UInt8](repeating: 0, count: bytes.count)
        for index in 0..<bit {
          let mask: UInt8 = 0x80 >> UInt8(index % 8)
          if (removed.bytes[index / 8] & mask) != 0 { sibling[index / 8] |= mask }
        }
        let flipMask: UInt8 = 0x80 >> UInt8(bit % 8)
        if (removed.bytes[bit / 8] & flipMask) == 0 {
          sibling[bit / 8] |= flipMask
        }
        remainders.append(CIDR(normalizedBytes: sibling, bits: bit + 1))
      }
      return remainders
    }

    private init(normalizedBytes: [UInt8], bits: Int) {
      self.bytes = normalizedBytes
      self.bits = bits
    }
  }

  /// Subtracts required tunnel DNS and FakeDNS prefixes from user `excludedRoutes` so exclusions
  /// (such as `fc00::/7` or `198.18.0.0/15`) cannot carve tunnel DNS or FakeDNS out of the VPN.
  static func protectedExclusions(_ exclusions: [String], routesIPv6: Bool, dnsServers: [String] = []) -> [String] {
    var protected: [CIDR] = requiredRoutes.compactMap { route in
      guard routesIPv6 || !route.contains(":") else { return nil }
      return CIDR(parsing: route)
    }
    for server in dnsServers {
      guard routesIPv6 || !server.contains(":"), let host = CIDR(host: server) else { continue }
      if !protected.contains(where: { $0.covers(host) }) { protected.append(host) }
    }
    var result: [String] = []
    for entry in exclusions {
      guard let parsed = CIDR(parsing: entry) else {
        result.append(entry)
        continue
      }
      guard protected.contains(where: { parsed.overlaps($0) }) else {
        result.append(entry)
        continue
      }
      var remaining = [parsed]
      for keep in protected {
        remaining = remaining.flatMap { $0.subtracting(keep) }
        if remaining.isEmpty { break }
      }
      result.append(contentsOf: remaining.compactMap(\.formatted))
    }
    return result
  }

  /// Whether subtracting `excluded` from `included` (or the dual-stack defaults when `included`
  /// is empty) leaves at least one effective user route.
  static func hasEffectiveUserRoutes(included: [String], excluded: [String]) -> Bool {
    let base = included.isEmpty ? ["0.0.0.0/0", "::/0"] : included
    let parsedIncluded = base.compactMap(CIDR.init(parsing:))
    let parsedExcluded = excluded.compactMap(CIDR.init(parsing:))
    guard parsedIncluded.count == base.count, !parsedIncluded.isEmpty,
          parsedExcluded.count == excluded.count else { return false }
    func hasRemainder(_ prefix: CIDR, from start: Int) -> Bool {
      for index in start..<parsedExcluded.count {
        let removed = parsedExcluded[index]
        guard prefix.overlaps(removed) else { continue }
        if removed.covers(prefix) { return false }
        return prefix.subtracting(removed).contains { hasRemainder($0, from: index + 1) }
      }
      return true
    }
    return parsedIncluded.contains { hasRemainder($0, from: 0) }
  }

  private static func covers(_ outer: String, _ inner: String) -> Bool {
    guard let a = CIDR(parsing: outer), let b = CIDR(parsing: inner) else { return false }
    return a.covers(b)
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
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
    settings.mtu = NSNumber(value: plan.mtu)
    let runtime = plan.runtimeSettings
    let discovery = keepDiscovery ? [] : discoveryRoutes
    let effectiveExclusions = runtime.excludedRoutes + discovery + (runtime.hideVPNIcon ? hideVPNIconRoutes : [])
    guard Self.hasEffectiveUserRoutes(included: runtime.includedRoutes, excluded: effectiveExclusions) else {
      throw SettingsError.noEffectiveRoutes
    }
    let routesIPv6 = Self.routesIPv6(includedRoutes: runtime.includedRoutes, excludedRoutes: effectiveExclusions)
    let included = routed(runtime.includedRoutes, excluded: effectiveExclusions)
    let ipv4Included = included.compactMap(ipv4Route)
    let ipv6Included = included.compactMap(ipv6Route)
    let userExcluded = protectedExclusions(runtime.excludedRoutes, routesIPv6: routesIPv6, dnsServers: plan.dnsServers)

    let ipv4 = NEIPv4Settings(addresses: ["192.0.2.2"], subnetMasks: ["255.255.255.252"])
    ipv4.includedRoutes = ipv4Included
    // Endpoint exclusions are strictly /32 host routes (never widened into subnets), kept separate from user CIDRs.
    let ipv4EndpointRoutes = endpointHosts.ipv4.map {
      NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255")
    }
    let ipv4PolicyExclusions = (userExcluded + (runtime.hideVPNIcon ? ["0.0.0.0/8"] : []) + discovery)
      .compactMap { address -> NEIPv4Route? in
        if address.contains("/") { return ipv4Route(address) }
        guard address.contains(".") else { return nil }
        return NEIPv4Route(destinationAddress: address, subnetMask: "255.255.255.255")
      }
    ipv4.excludedRoutes = ipv4EndpointRoutes + ipv4PolicyExclusions
    // Preferred IP only picks the server address family; routing both families
    // keeps the other one from leaking around the tunnel.
    settings.ipv4Settings = ipv4

    if routesIPv6 {
      let ipv6 = NEIPv6Settings(addresses: ["2001:db8::2"], networkPrefixLengths: [126])
      ipv6.includedRoutes = ipv6Included
      // Endpoint exclusions are strictly /128 host routes (never widened into subnets), kept separate from user CIDRs.
      let ipv6EndpointRoutes = endpointHosts.ipv6.map {
        NEIPv6Route(destinationAddress: $0, networkPrefixLength: 128)
      }
      let ipv6PolicyExclusions = (userExcluded + (runtime.hideVPNIcon ? ["::/128"] : []) + discovery)
        .compactMap { address -> NEIPv6Route? in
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
      server.contains(":") ? routesIPv6 : !ipv4Included.isEmpty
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
