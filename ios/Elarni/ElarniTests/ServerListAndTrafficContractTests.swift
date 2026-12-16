import Foundation
import XCTest
@testable import Elarni

@MainActor
final class ServerListAndTrafficContractTests: XCTestCase {
  override func setUp() {
    super.setUp()
    ServerLocation.locale = Locale(identifier: "en_US_POSIX")
    ServerLocation.clearCache()
  }

  override func tearDown() {
    ServerLocation.clearCache()
    ServerLocation.locale = .current
    super.tearDown()
  }

  private func loadFixture() throws -> [String: Any] {
    let repoRoot = URL(fileURLWithPath: #filePath)
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
    let url = repoRoot.appendingPathComponent("test/fixtures/server_list_and_traffic.json")
    return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
  }

  private func fnv1a32(_ ids: [String]) -> String {
    var hash: UInt32 = 0x811c9dc5
    for byte in ids.joined(separator: ",").utf8 {
      hash = (hash ^ UInt32(byte)) &* 0x01000193
    }
    return String(format: "%08x", hash)
  }

  func testServerListCasesMatchSharedContract() throws {
    let fixture = try loadFixture()
    let catalogs = try XCTUnwrap(fixture["catalogs"] as? [String: [String: Any]])
    let cases = try XCTUnwrap(fixture["serverListCases"] as? [[String: Any]])
    let now = Date()

    for item in cases {
      let caseName = try XCTUnwrap(item["name"] as? String)
      let catalog = try XCTUnwrap(catalogs[try XCTUnwrap(item["catalog"] as? String)])
      let pinned = try XCTUnwrap(item["pinned"] as? [String])
      var subscriptions: [ServerSubscription] = []
      var revisions: [String: String] = [:]

      for sub in try XCTUnwrap(catalog["subscriptions"] as? [[String: Any]]) {
        let subId = try XCTUnwrap(sub["id"] as? String)
        var rawNodes: [[String: Any]] = []
        for raw in try XCTUnwrap(sub["nodes"] as? [[String: Any]]) {
          let id = try XCTUnwrap(raw["id"] as? String)
          let name = try XCTUnwrap(raw["name"] as? String)
          let rev = raw["revision"] as? String ?? id
          revisions[id] = rev
          var node: [String: Any] = [
            "id": id,
            "name": name,
            "protocol": "vless",
            "favorite": raw["favorite"] as? Bool ?? false,
            "configurationRevision": rev,
          ]
          if raw["omitLocation"] as? Bool != true {
            var location: [String: Any] = ["russianEntry": false, "displayName": name]
            if let code = raw["locationCode"] as? String {
              location["code"] = code
            } else {
              location["code"] = NSNull()
            }
            node["location"] = location
          }
          rawNodes.append(node)
        }
        subscriptions.append(ServerSubscription(raw: [
          "id": subId,
          "name": try XCTUnwrap(sub["name"] as? String),
          "notices": sub["notices"] as? [String] ?? [],
          "nodes": rawNodes,
        ]))
      }

      var probes: [String: ProbeResult] = [:]
      for (nodeId, value) in try XCTUnwrap(catalog["probes"] as? [String: [String: Any]]) {
        let status = try XCTUnwrap(value["status"] as? String)
        let age = (value["ageSec"] as? NSNumber)?.doubleValue ?? 0
        let ms = (value["latencyMs"] as? NSNumber)?.intValue
        let rev = value["revision"] as? String ?? revisions[nodeId] ?? nodeId
        probes[nodeId] = ProbeResult(
          milliseconds: status == "success" ? ms : nil,
          status: status == "success" ? "Passed" : "Failed",
          revision: rev,
          date: now.addingTimeInterval(-age)
        )
      }

      let cache = ServerListCache()
      let key = ServerListCache.Key(
        catalog: 1,
        filter: try XCTUnwrap(item["filter"] as? String),
        order: try XCTUnwrap(item["order"] as? String),
        favoritesFirst: try XCTUnwrap(item["favoritesFirst"] as? Bool),
        pinned: pinned,
        latencies: [:]
      )
      cache.update(key, subscriptions: subscriptions, probes: probes)

      let expected = try XCTUnwrap(item["expected"] as? [String: Any])
      let expectedSources = (expected["sourceIdsByHost"] as? [String: [String]])?["swift"]
        ?? expected["sourceIds"] as? [String]
      if let expectedSources {
        XCTAssertEqual(cache.sources.map(\.id), expectedSources, caseName)
      }
      if let sourceGroupKeys = expected["sourceGroupKeys"] as? [String: [String]] {
        for (subId, keys) in sourceGroupKeys {
          let source = try XCTUnwrap(cache.sources.first { $0.id == subId }, "\(caseName)/\(subId)")
          XCTAssertEqual(source.countries.map(\.id), keys, "\(caseName)/\(subId)")
        }
      }
      if let countryGroupKeys = expected["countryGroupKeys"] as? [String] {
        XCTAssertEqual(cache.countries.map(\.id), countryGroupKeys, caseName)
      }
      let expectedVisible = try XCTUnwrap(
        (expected["visibleIdsByHost"] as? [String: [String]])?["swift"]
          ?? expected["visibleIds"] as? [String]
      )
      XCTAssertEqual(cache.visible.map(\.id), expectedVisible, caseName)
    }
  }

  func testLargeCatalogStabilityMatchesSharedContract() throws {
    let fixture = try loadFixture()
    let spec = try XCTUnwrap(fixture["largeCatalog"] as? [String: Any])
    let subCount = try XCTUnwrap(spec["subscriptionCount"] as? Int)
    let perSub = try XCTUnwrap(spec["serversPerSubscription"] as? Int)
    let pinned = try XCTUnwrap(spec["pinned"] as? [String])
    let countryCycle = try XCTUnwrap(spec["countryCycle"] as? [Any])
    let favEvery = try XCTUnwrap(spec["favoriteEvery"] as? Int)
    let latencyBuckets = try XCTUnwrap(spec["latencyBucketsMs"] as? [Any])
    let staleEvery = try XCTUnwrap(spec["staleEvery"] as? Int)
    let nameBuckets = try XCTUnwrap(spec["nameBuckets"] as? [String])
    let expectedSourceIds = try XCTUnwrap(spec["expectedSourceIds"] as? [String])
    let expectedCountryKeys = try XCTUnwrap(spec["expectedCountryKeys"] as? [String])
    let now = Date()

    var subscriptions: [ServerSubscription] = []
    var probes: [String: ProbeResult] = [:]
    for s in 0..<subCount {
      let sid = "sub-\(s)"
      var rawNodes: [[String: Any]] = []
      for i in 0..<perSub {
        let g = s * perSub + i
        let nid = String(format: "s%d_n%02d", s, i)
        let code = countryCycle[g % countryCycle.count] as? String
        let name = "\(nameBuckets[g % nameBuckets.count]) \(code ?? "Other")"
        var node: [String: Any] = [
          "id": nid,
          "name": name,
          "protocol": "vless",
          "favorite": g % favEvery == 0,
          "configurationRevision": nid,
        ]
        if !(code == nil && s % 2 == 0) {
          var location: [String: Any] = ["russianEntry": false, "displayName": name]
          if let code {
            location["code"] = code
          } else {
            location["code"] = NSNull()
          }
          node["location"] = location
        }
        rawNodes.append(node)
        if let bucket = (latencyBuckets[g % latencyBuckets.count] as? NSNumber)?.intValue {
          let failed = bucket < 0
          let stale = !failed && g % staleEvery == 0
          probes[nid] = ProbeResult(
            milliseconds: failed ? nil : bucket,
            status: failed ? "Failed" : "Passed",
            revision: nid,
            date: now.addingTimeInterval(stale ? -360 : -15)
          )
        }
      }
      subscriptions.append(ServerSubscription(raw: ["id": sid, "name": "Sub \(s)", "nodes": rawNodes]))
    }

    for combo in try XCTUnwrap(spec["combos"] as? [[String: Any]]) {
      let filter = try XCTUnwrap(combo["filter"] as? String)
      let order = try XCTUnwrap(combo["order"] as? String)
      let favFirst = try XCTUnwrap(combo["favoritesFirst"] as? Bool)
      let label = "\(filter)/\(order)/fav=\(favFirst)"
      let cache = ServerListCache()
      let key = ServerListCache.Key(
        catalog: 1,
        filter: filter,
        order: order,
        favoritesFirst: favFirst,
        pinned: pinned,
        latencies: [:]
      )
      cache.update(key, subscriptions: subscriptions, probes: probes)
      let ids = cache.visible.map(\.id)
      XCTAssertEqual(ids.count, try XCTUnwrap(combo["count"] as? Int), label)
      XCTAssertEqual(Set(ids).count, ids.count, label)
      let expectedHash = try XCTUnwrap(
        (combo["fnv1a32ByHost"] as? [String: String])?["swift"] ?? combo["fnv1a32"] as? String
      )
      XCTAssertEqual(fnv1a32(ids), expectedHash, label)
      XCTAssertEqual(Array(ids.prefix(5)), try XCTUnwrap(combo["firstIds"] as? [String]), label)
      XCTAssertEqual(Array(ids.suffix(5)), try XCTUnwrap(combo["lastIds"] as? [String]), label)
      if filter == "all" {
        XCTAssertEqual(cache.sources.map(\.id), expectedSourceIds, label)
        for source in cache.sources {
          XCTAssertEqual(
            source.countries.map(\.id),
            expectedCountryKeys.map { "\(source.id)\($0)" },
            "\(label)/\(source.id)"
          )
        }
      } else if filter == "country" {
        XCTAssertEqual(cache.countries.map(\.id), expectedCountryKeys, label)
      } else {
        XCTAssertTrue(cache.sources.isEmpty && cache.countries.isEmpty, label)
      }
    }
  }

  func testTrafficRateCasesMatchSharedContract() throws {
    let fixture = try loadFixture()
    for item in try XCTUnwrap(fixture["trafficRateCases"] as? [[String: Any]]) {
      if let hosts = item["hosts"] as? [String], !hosts.contains("swift") { continue }
      let caseName = try XCTUnwrap(item["name"] as? String)
      var rate = TrafficRate()
      for (index, step) in try XCTUnwrap(item["steps"] as? [[String: Any]]).enumerated() {
        if step["reset"] as? Bool == true { rate.reset() }
        let at = try XCTUnwrap((step["atMs"] as? NSNumber)?.doubleValue) / 1000.0
        let down = (step["down"] as? NSNumber)?.uint64Value
        let up = (step["up"] as? NSNumber)?.uint64Value
        rate.record(down: down, up: up, at: at)
        if let expected = step["dartSwift"] as? [String: Any] {
          let speed = try XCTUnwrap(rate.speed, "\(caseName)/\(index)")
          XCTAssertEqual(speed.down, try XCTUnwrap((expected["down"] as? NSNumber)?.doubleValue), accuracy: 1e-9, "\(caseName)/\(index) down")
          XCTAssertEqual(speed.up, try XCTUnwrap((expected["up"] as? NSNumber)?.doubleValue), accuracy: 1e-9, "\(caseName)/\(index) up")
        } else {
          XCTAssertNil(rate.speed, "\(caseName)/\(index)")
        }
      }
    }
  }
}
