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

    // Pre-existing Apple inet_pton + Int(prefix) divergences vs strict Rust:
    // - IPv4-mapped IPv6 literals and IPv6 zone IDs (`%en0`) pass Darwin inet_pton(AF_INET6).
    // - Signed `+8` and leading-zero `08` pass Swift Int(_:).
    let applePermissiveAccepted: Set<String> = [
      "::ffff:192.0.2.1/128",
      "::ffff:0:0/96",
      "::ffff:192.0.2.1/24",
      "10.0.0.0/+8",
      "10.0.0.0/08",
      "fe80::1%en0/64",
    ]

    for item in checks {
      let input = try XCTUnwrap(item["input"] as? String)
      let expected = item["canonical"] as? String
      let validIOS = IOSTunnelSettings.validCIDR(input)
      let validFactory = TunnelSettingsFactory.hasEffectiveUserRoutes(included: [input], excluded: [])

      if applePermissiveAccepted.contains(input) {
        XCTAssertNil(expected, "Rust rejects \(input)")
        XCTAssertTrue(validIOS, "Expected pre-existing IOSTunnelSettings.validCIDR acceptance for \(input)")
        XCTAssertTrue(validFactory, "Expected pre-existing TunnelSettingsFactory acceptance for \(input)")
        continue
      }

      XCTAssertEqual(validIOS, expected != nil, "IOSTunnelSettings.validCIDR mismatch for '\(input)'")
      XCTAssertEqual(validFactory, expected != nil, "TunnelSettingsFactory.CIDR mismatch for '\(input)'")
    }
  }

  func testLiveRoutePlanFFIMatchesAllFixtureCases() throws {
    let fixture = try Self.loadFixture()
    let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
    XCTAssertGreaterThanOrEqual(cases.count, 40)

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

    // Pre-existing Apple divergence: with includeAllNetworks=true and IPv4-only includedRoutes,
    // TunnelSettingsFactory.routesIPv6 inspects includedRoutes alone (false), while Rust
    // routePlan expands baseIncluded to ["0.0.0.0/0", "::/0"] (true).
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
      let hideVPNIcon = (payload["hideVpnIcon"] as? Bool) ?? false
      let enforceRoutes = (payload["enforceRoutes"] as? Bool) ?? false

      let effectiveExcluded = excluded
        + (includeAll ? [] : TunnelSettingsFactory.discoveryRoutes)
        + (hideVPNIcon ? TunnelSettingsFactory.hideVPNIconRoutes : [])

      if !ok {
        let error = response["error"] as? String
        if error == "noEffectiveRoutes" {
          XCTAssertFalse(
            TunnelSettingsFactory.hasEffectiveUserRoutes(included: included, excluded: effectiveExcluded),
            "\(name): TunnelSettingsFactory should report no effective routes"
          )
        }
        if platform == "ios" {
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
        XCTAssertFalse(gotRoutesIPv6, "Expected pre-existing Apple routesIPv6 divergence for \(name)")
      } else {
        XCTAssertEqual(gotRoutesIPv6, wantRoutesIPv6, "\(name): routesIPv6 mismatch")
      }

      let wantPreview = try XCTUnwrap(response["preview"] as? [String: Any])
      let wantPreviewExcluded = try XCTUnwrap(wantPreview["excluded"] as? [String])
      let factoryExcluded = TunnelSettingsFactory.protectedExclusions(excluded, routesIPv6: gotRoutesIPv6)
        + (includeAll ? [] : TunnelSettingsFactory.discoveryRoutes)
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

        let networkRoutes = RoutingNetworkRoutes(settings)
        let networkPayload = networkRoutes.payload
        let wantIncludeAll = try XCTUnwrap(wantPreview["includeAll"] as? Bool)
        let wantPreviewIncluded = try XCTUnwrap(wantPreview["included"] as? [String])

        // RoutingNetworkRoutes.all matches Rust preview.includeAll, whereas pre-existing
        // RoutingNetworkRoutes.payload["includeAll"] only reports includeAllNetworks.
        XCTAssertEqual(networkRoutes.all, wantIncludeAll, "\(name): RoutingNetworkRoutes.all mismatch")
        XCTAssertEqual(
          networkPayload["includeAll"] as? Bool,
          includeAll,
          "\(name): RoutingNetworkRoutes.payload[includeAll] tracks includeAllNetworks"
        )
        XCTAssertEqual(
          networkPayload["excluded"] as? [String],
          wantPreviewExcluded,
          "\(name): RoutingNetworkRoutes.payload[excluded] mismatch"
        )
        let gotIncluded = try XCTUnwrap(networkPayload["included"] as? [String])
        if wantIncludeAll && !includeAll {
          // Pre-existing divergence: when default ["0.0.0.0/0", "::/0"] is listed without
          // includeAllNetworks=true, RoutingNetworkRoutes.payload appends requiredRoutes
          // redundantly (identical covered address set).
          let required = try XCTUnwrap(response["requiredRoutes"] as? [String])
          XCTAssertEqual(gotIncluded, settings.includedRoutes + required, "\(name): payload[included] divergence")
        } else {
          XCTAssertEqual(gotIncluded, wantPreviewIncluded, "\(name): RoutingNetworkRoutes.payload[included] mismatch")
        }
      }
    }

    XCTAssertGreaterThanOrEqual(checkedIOS, 6)
    XCTAssertGreaterThanOrEqual(checkedMacOS, 8)
  }
}
