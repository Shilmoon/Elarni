import Darwin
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
    return DomainBridge.routePlan(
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
    guard let planned = DomainBridge.routePlan(
      includedRoutes: included,
      excludedRoutes: split.user,
      hideVPNIcon: split.hideVPNIcon,
      keepDiscovery: split.keepDiscovery
    ), planned.ok, let preview = planned.preview else {
      return included
    }
    return preview.includeAll ? planned.canonicalIncluded : preview.included
  }

  /// Validates and deduplicates endpoint host exclusions strictly as single-host IPv4 (/32)
  /// or IPv6 (/128) literals. Never widens an endpoint exclusion into a subnet or accepts CIDRs.
  static func normalizedEndpointHostExclusions(_ addresses: [String]) throws -> (ipv4: [String], ipv6: [String]) {
    var ipv4 = Set<String>(), ipv6 = Set<String>()
    for raw in addresses {
      let isIPv6 = raw.contains(":")
      let family = isIPv6 ? AF_INET6 : AF_INET
      // Large enough for either family.
      var address = in6_addr()
      var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
      guard inet_pton(family, raw, &address) == 1,
        inet_ntop(family, &address, &text, socklen_t(text.count)) != nil
      else { throw SettingsError.invalidEndpointExclusion }
      let canonical = String(cString: text)
      if isIPv6 { ipv6.insert(canonical) } else { ipv4.insert(canonical) }
    }
    return (ipv4.sorted(), ipv6.sorted())
  }

  /// `excludedEndpointAddresses`: the servers that leave the tunnel's routes, for every app (PreparedXray.routeExclusions).
  /// `allowEmptyEndpoints`: the core has a server although none leaves the routes, or needs none.
  /// `resolversOnly`: the core dials only XDNS resolvers, which never become exclusions (any app could then reach
  /// them directly), so a server's own outbound needs none.
  static func make(
    plan: TunnelPlan,
    excludedEndpointAddresses: [String],
    keepDiscovery: Bool = false,
    allowEmptyEndpoints: Bool = false,
    resolversOnly: Bool = false
  ) throws -> NEPacketTunnelNetworkSettings {
    let endpointHosts = try normalizedEndpointHostExclusions(excludedEndpointAddresses)
    let hasEndpointHost = !endpointHosts.ipv4.isEmpty || !endpointHosts.ipv6.isEmpty
    guard hasEndpointHost || allowEmptyEndpoints || plan.outboundFormat == .xrayProfile || resolversOnly else {
      throw SettingsError.missingEndpointExclusion
    }
    let runtime = plan.runtimeSettings
    guard let planned = DomainBridge.routePlan(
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

  /// A host address's bytes, an IPv4-mapped IPv6 address's as its IPv4 one: each spelling of a host gives the same.
  static func hostBytes(_ address: String) -> [UInt8]? {
    let ipv6 = address.contains(":")
    var bytes = [UInt8](repeating: 0, count: ipv6 ? 16 : 4)
    guard inet_pton(ipv6 ? AF_INET6 : AF_INET, address, &bytes) == 1 else { return nil }
    return bytes.count == 16 && bytes.prefix(12).elementsEqual([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]) ? Array(bytes.suffix(4)) : bytes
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
