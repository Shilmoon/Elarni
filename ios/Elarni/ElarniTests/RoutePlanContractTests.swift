import Foundation
import XCTest
@testable import Elarni

/// Replays `native/elarni-domain/tests/fixtures/route_plans.json` against live Rust FFI
/// (`RoutingDomainDecoder.request("routePlan", ...)`) and the existing Apple host
/// implementations (`TunnelSettingsFactory`, `RoutingNetworkRoutes`, `IOSTunnelSettings`).
@MainActor
final class RoutePlanContractTests: XCTestCase {
  private static func loadFixture() throws -> [String: Any] {
    let url = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent() // ElarniTests
      .deletingLastPathComponent() // Elarni
      .deletingLastPathComponent() // ios
      .deletingLastPathComponent() // repo root
      .appendingPathComponent("native/elarni-domain/tests/fixtures/route_plans.json")
    let data = try Data(contentsOf: url)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw NSError(domain: "RoutePlanContractTests", code: 1)
    }
    return object
  }

  private static func canonicalJSON(_ value: Any) throws -> Data {
    try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
  }

  func testCidrChecksAgainstAppleHostParsers() throws {
    let fixture = try Self.loadFixture()
    let checks = try XCTUnwrap(fixture["cidrChecks"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(checks.count, 20)

    // After cutover onto Rust routePlan, both IOSTunnelSettings.validate and TunnelSettingsFactory
    // enforce strict Rust CIDR parsing with zero permissive divergences.
    for item in checks {
      let input = try XCTUnwrap(item["input"] as? String)
      let expected = item["canonical"] as? String
      var settings = IOSTunnelSettings()
      settings.includedRoutes = [input]
      let validIOS = (try? settings.validate(requireEffectiveRoutes: false)) != nil
      let validFactory = TunnelSettingsFactory.hasEffectiveUserRoutes(included: [input], excluded: [])

      XCTAssertEqual(validIOS, expected != nil, "IOSTunnelSettings.validate mismatch for '\(input)'")
      XCTAssertEqual(validFactory, expected != nil, "TunnelSettingsFactory mismatch for '\(input)'")
    }
  }

  func testLiveRoutePlanFFIMatchesAllFixtureCases() throws {
    let fixture = try Self.loadFixture()
    let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 55)

    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let want = try XCTUnwrap(entry["response"] as? [String: Any])
      let got = try RoutingDomainDecoder.request("routePlan", payload: payload)
      XCTAssertEqual(try Self.canonicalJSON(got), try Self.canonicalJSON(want), "FFI mismatch for \(name)")
    }

    // Malformed payload is rejected at FFI boundary (ELARNI_STATUS_INVALID_ARGUMENT).
    XCTAssertThrowsError(try RoutingDomainDecoder.request("routePlan", payload: [
      "platform": "unknown",
      "includedRoutes": ["0.0.0.0/0"],
    ]))
  }

  func testTunnelSettingsFactoryAndRoutingNetworkRoutesMatchAppleCases() throws {
    let fixture = try Self.loadFixture()
    let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
    var checkedIOS = 0
    var checkedMacOS = 0

    // With includeAllNetworks=true and IPv4-only includedRoutes, Rust routePlan expands baseIncluded
    // to ["0.0.0.0/0", "::/0"] (routesIpv6: true), while TunnelSettingsFactory.routesIPv6 inspects
    // includedRoutes alone (false) because TunnelPlan keeps configured includedRoutes.
    let appleIncludeAllV4OnlyCase = "macos: includeAllNetworks with ipv4-only include captures ipv6"

    for entry in cases {
      let name = try XCTUnwrap(entry["name"] as? String)
      let payload = try XCTUnwrap(entry["payload"] as? [String: Any])
      let platform = try XCTUnwrap(payload["platform"] as? String)
      guard platform == "ios" || platform == "macos" else { continue }
      if platform == "ios" { checkedIOS += 1 } else { checkedMacOS += 1 }

      let response = try XCTUnwrap(entry["response"] as? [String: Any])
      let ok = try XCTUnwrap(response["ok"] as? Bool)
      let included = try XCTUnwrap(payload["includedRoutes"] as? [String])
      let excluded = (payload["excludedRoutes"] as? [String]) ?? []
      let includeAll = (payload["includeAllNetworks"] as? Bool) ?? false
      let keepDiscovery = (payload["keepDiscovery"] as? Bool) ?? false
      let hideVPNIcon = (payload["hideVpnIcon"] as? Bool) ?? false
      let enforceRoutes = (payload["enforceRoutes"] as? Bool) ?? false
      let extraProtectedDNS = (payload["extraProtectedDns"] as? [String]) ?? []
      let effectiveKeepDiscovery = includeAll || keepDiscovery

      let effectiveExcluded = excluded
        + (effectiveKeepDiscovery ? [] : TunnelSettingsFactory.discoveryRoutes)
        + (hideVPNIcon ? TunnelSettingsFactory.hideVPNIconRoutes : [])

      if !ok {
        let error = response["error"] as? String
        if error == "noEffectiveRoutes" {
          XCTAssertFalse(
            TunnelSettingsFactory.hasEffectiveUserRoutes(included: included, excluded: effectiveExcluded),
            "\(name): TunnelSettingsFactory should report no effective routes"
          )
        }
        if !extraProtectedDNS.isEmpty {
          var settings = IOSTunnelSettings()
          settings.includedRoutes = included
          settings.excludedRoutes = excluded
          settings.hideVPNIcon = hideVPNIcon
          let plan = TunnelPlan(
            schemaVersion: 1, secretRef: "fixture", socksPort: 10890, mtu: 1500,
            dnsServers: extraProtectedDNS, controlledRoutes: [], staticHosts: [:],
            outboundFormat: .xrayOutbound, fallbackAction: .proxy,
            routingRevision: nil, routingDigest: nil, assetRevision: nil,
            backend: .nativeTun2Proxy, settings: try settings.runtime()
          )
          XCTAssertThrowsError(
            try TunnelSettingsFactory.make(plan: plan, excludedEndpointAddresses: ["192.0.2.10"], keepDiscovery: effectiveKeepDiscovery),
            "\(name): TunnelSettingsFactory.make should reject malformed extraProtectedDns"
          )
        } else if platform == "ios" {
          var settings = IOSTunnelSettings()
          settings.includedRoutes = included
          settings.excludedRoutes = excluded
          settings.includeAllNetworks = includeAll
          settings.hideVPNIcon = hideVPNIcon
          settings.enforceRoutes = enforceRoutes
          XCTAssertThrowsError(try settings.validate(), "\(name): IOSTunnelSettings.validate should reject")
        }
        continue
      }

      XCTAssertTrue(
        TunnelSettingsFactory.hasEffectiveUserRoutes(included: included, excluded: effectiveExcluded),
        "\(name): expected effective routes"
      )

      let wantRoutesIPv6 = try XCTUnwrap(response["routesIpv6"] as? Bool)
      let gotRoutesIPv6 = TunnelSettingsFactory.routesIPv6(
        includedRoutes: included,
        excludedRoutes: effectiveExcluded
      )
      if name == appleIncludeAllV4OnlyCase {
        XCTAssertTrue(wantRoutesIPv6)
        XCTAssertFalse(gotRoutesIPv6, "Expected TunnelSettingsFactory routesIPv6 semantics for \(name)")
      } else {
        XCTAssertEqual(gotRoutesIPv6, wantRoutesIPv6, "\(name): routesIPv6 mismatch")
      }

      let wantPreview = try XCTUnwrap(response["preview"] as? [String: Any])
      let wantPreviewExcluded = try XCTUnwrap(wantPreview["excluded"] as? [String])
      let factoryExcluded = TunnelSettingsFactory.protectedExclusions(
        excluded,
        routesIPv6: gotRoutesIPv6,
        dnsServers: extraProtectedDNS
      )
        + (effectiveKeepDiscovery ? [] : TunnelSettingsFactory.discoveryRoutes)
        + (hideVPNIcon ? TunnelSettingsFactory.hideVPNIconRoutes : [])
      XCTAssertEqual(factoryExcluded, wantPreviewExcluded, "\(name): protectedExclusions mismatch")

      if platform == "ios" {
        var settings = IOSTunnelSettings()
        settings.includedRoutes = try XCTUnwrap(response["canonicalIncluded"] as? [String])
        settings.excludedRoutes = try XCTUnwrap(response["canonicalExcluded"] as? [String])
        settings.includeAllNetworks = includeAll
        settings.hideVPNIcon = hideVPNIcon
        settings.enforceRoutes = enforceRoutes
        XCTAssertNoThrow(try settings.validate(), "\(name): IOSTunnelSettings.validate should accept")

        let wantIncludeAll = try XCTUnwrap(wantPreview["includeAll"] as? Bool)
        let wantPreviewIncluded = try XCTUnwrap(wantPreview["included"] as? [String])

        if extraProtectedDNS.isEmpty && !keepDiscovery {
          let networkRoutes = RoutingNetworkRoutes(settings)
          let networkPayload = networkRoutes.payload
          XCTAssertEqual(networkRoutes.all, wantIncludeAll, "\(name): RoutingNetworkRoutes.all mismatch")
          XCTAssertEqual(
            networkPayload["includeAll"] as? Bool,
            wantIncludeAll,
            "\(name): RoutingNetworkRoutes.payload[includeAll] mismatch"
          )
          XCTAssertEqual(
            networkPayload["excluded"] as? [String],
            wantPreviewExcluded,
            "\(name): RoutingNetworkRoutes.payload[excluded] mismatch"
          )
          XCTAssertEqual(
            networkPayload["included"] as? [String],
            wantPreviewIncluded,
            "\(name): RoutingNetworkRoutes.payload[included] mismatch"
          )
        }

        // Verify TunnelSettingsFactory.make installs matching IPv4/IPv6 routes and DNS reachability.
        let dns = extraProtectedDNS.isEmpty
          ? TunnelSettingsFactory.dnsServers(includedRoutes: settings.includedRoutes, excludedRoutes: effectiveExcluded)
          : extraProtectedDNS
        let plan = TunnelPlan(
          schemaVersion: 1, secretRef: "fixture", socksPort: 10890, mtu: 1500,
          dnsServers: dns, controlledRoutes: [], staticHosts: [:],
          outboundFormat: .xrayOutbound, fallbackAction: .proxy,
          routingRevision: nil, routingDigest: nil, assetRevision: nil,
          backend: .nativeTun2Proxy, settings: try settings.runtime()
        )
        let network = try TunnelSettingsFactory.make(
          plan: plan,
          excludedEndpointAddresses: ["192.0.2.10", "2001:db8::10"],
          keepDiscovery: effectiveKeepDiscovery
        )
        XCTAssertEqual(network.ipv6Settings != nil, wantRoutesIPv6, "\(name): ipv6Settings presence mismatch")
        let installedIncluded = wantIncludeAll ? settings.includedRoutes : wantPreviewIncluded
        let expectedV4Count = installedIncluded.filter { $0.contains(".") }.count
        XCTAssertEqual(network.ipv4Settings?.includedRoutes?.count, expectedV4Count, "\(name): ipv4 included count mismatch")
        if wantRoutesIPv6 {
          let expectedV6Count = installedIncluded.filter { $0.contains(":") }.count
          XCTAssertEqual(network.ipv6Settings?.includedRoutes?.count, expectedV6Count, "\(name): ipv6 included count mismatch")
        }
      }
    }

    XCTAssertGreaterThanOrEqual(checkedIOS, 10)
    XCTAssertGreaterThanOrEqual(checkedMacOS, 8)
  }

  func testPacketTunnelPreservesExplicitRoutesAlongsideDualStackDefaults() throws {
    var settings = IOSTunnelSettings()
    settings.includedRoutes = ["0.0.0.0/0", "::/0", "10.0.0.0/8", "2001:db8::/32"]
    settings.excludedRoutes = []
    settings.includeAllNetworks = false
    let plan = TunnelPlan(
      schemaVersion: 1, secretRef: "fixture", socksPort: 10890, mtu: 1500,
      dnsServers: ["198.18.0.1", "2001:2::1"], controlledRoutes: [], staticHosts: [:],
      outboundFormat: .xrayOutbound, fallbackAction: .proxy,
      routingRevision: nil, routingDigest: nil, assetRevision: nil,
      backend: .nativeTun2Proxy, settings: try settings.runtime()
    )
    let network = try TunnelSettingsFactory.make(
      plan: plan,
      excludedEndpointAddresses: ["192.0.2.10", "2001:db8::10"],
      keepDiscovery: false
    )
    let v4 = (network.ipv4Settings?.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
    let v6 = (network.ipv6Settings?.includedRoutes ?? []).map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength.intValue)" }
    XCTAssertEqual(v4, ["0.0.0.0/0.0.0.0", "10.0.0.0/255.0.0.0"])
    XCTAssertEqual(v6, ["::/0", "2001:db8::/32"])
  }
}
