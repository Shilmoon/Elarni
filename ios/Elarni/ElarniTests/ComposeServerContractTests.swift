import XCTest
@testable import Elarni

@MainActor
final class ComposeServerContractTests: XCTestCase {
  private func loadFixture(filePath: StaticString = #filePath) throws -> [String: Any] {
    let url = URL(fileURLWithPath: "\(filePath)")
      .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
      .appendingPathComponent("Vendor/libXray/share/testdata/compose_server_cases.json")
    return try XCTUnwrap(JSONSerialization.jsonObject(with: try Data(contentsOf: url)) as? [String: Any])
  }

  private func compose(from draft: [String: String]) -> [String: Any] {
    NewServerSheet.composeFields(
      proto: draft["protocol"] ?? "", name: draft["name"] ?? "", host: draft["host"] ?? "", port: draft["port"] ?? "",
      username: draft["username"] ?? "", password: draft["password"] ?? "", uuid: draft["id"] ?? "",
      method: draft["method"] ?? "", flow: draft["flow"] ?? "", transport: draft["transport"] ?? "",
      path: draft["path"] ?? "", hostHeader: draft["hostHeader"] ?? "", serviceName: draft["serviceName"] ?? "",
      security: draft["security"] ?? "", sni: draft["sni"] ?? "", fingerprint: draft["fingerprint"] ?? "",
      publicKey: draft["publicKey"] ?? "", shortID: draft["shortId"] ?? ""
    )
  }

  func testFormSchemaMatchesSharedContract() throws {
    let fixture = try loadFixture()
    XCTAssertEqual(fixture["schemaVersion"] as? Int, 1)
    let protocols = try XCTUnwrap(fixture["protocols"] as? [String])
    XCTAssertEqual(NewServerSheet.protocolOptions.map(\.id), protocols)
    XCTAssertEqual(NewServerSheet.transportOptions.map(\.id), try XCTUnwrap(fixture["transports"] as? [String]))
    XCTAssertEqual(NewServerSheet.ciphers, try XCTUnwrap(fixture["shadowsocksMethods"] as? [String]))

    let securities = try XCTUnwrap(fixture["securities"] as? [String: [String]])
    XCTAssertEqual(Set(securities.keys), Set(protocols))
    for proto in protocols {
      XCTAssertEqual(NewServerSheet.securities(for: proto), securities[proto], proto)
    }
    XCTAssertEqual(NewServerSheet.securities(for: "unknown"), [])

    let flows = try XCTUnwrap(fixture["flows"] as? [String: [String]])
    for proto in protocols {
      XCTAssertEqual(NewServerSheet.flows(for: proto), flows[proto] ?? [], proto)
    }
  }

  func testComposeFieldsMatchesFixturePayloadsAndCoversAllFieldIDs() throws {
    let fixture = try loadFixture()
    let fieldIDs = Set(try XCTUnwrap(fixture["fieldIds"] as? [String]))
    var seenKeys = Set<String>()

    for tc in try XCTUnwrap(fixture["cases"] as? [[String: Any]]) {
      let name = try XCTUnwrap(tc["name"] as? String)
      guard let expected = tc["fields"] as? [String: Any] else { continue }
      if let draft = tc["draft"] as? [String: String] {
        let actual = compose(from: draft)
        XCTAssertTrue(Set(actual.keys).isSubset(of: fieldIDs), "\(name): unknown keys \(Set(actual.keys).subtracting(fieldIDs))")
        XCTAssertEqual(NSDictionary(dictionary: actual), NSDictionary(dictionary: expected), name)
        seenKeys.formUnion(actual.keys)
      } else {
        let actual = compose(from: expected.mapValues { "\($0)" })
        XCTAssertTrue(Set(actual.keys).isSubset(of: fieldIDs), "\(name): unknown keys \(Set(actual.keys).subtracting(fieldIDs))")
      }
    }
    XCTAssertEqual(seenKeys, fieldIDs)
  }

  func testDescribeMapsEveryRejectionField() throws {
    let fixture = try loadFixture()
    let rejectionFields = try XCTUnwrap(fixture["rejectionFields"] as? [String])
    let configMsg = NewServerSheet.describe(field: "config", fields: [:])
    let portMsg = NewServerSheet.describe(field: "port", fields: [:])
    let serverMsg = NewServerSheet.describe(field: "server", fields: [:])
    XCTAssertEqual(Set([configMsg, portMsg, serverMsg]).count, 3)
    XCTAssertFalse(configMsg.isEmpty || portMsg.isEmpty || serverMsg.isEmpty)
    XCTAssertEqual(NewServerSheet.describe(field: "unknown_future_field", fields: [:]), serverMsg)

    let required = ": " + String(localized: "Required")
    let invalid = ": " + String(localized: "Check this value")
    for field in rejectionFields where !["config", "port", "server"].contains(field) {
      let emptyMsg = NewServerSheet.describe(field: field, fields: [:])
      let filledMsg = NewServerSheet.describe(field: field, fields: [field: "bad"])
      XCTAssertNotEqual(emptyMsg, serverMsg, field)
      XCTAssertNotEqual(filledMsg, serverMsg, field)
      XCTAssertTrue(emptyMsg.hasSuffix(required) && emptyMsg.count > required.count, "\(field): \(emptyMsg)")
      XCTAssertTrue(filledMsg.hasSuffix(invalid) && filledMsg.count > invalid.count, "\(field): \(filledMsg)")
    }
  }

  func testLiveNativeAPIComposeServerReplaysAllFixtureCases() throws {
    let fixture = try loadFixture()
    let rejectionFields = Set(try XCTUnwrap(fixture["rejectionFields"] as? [String]))
    var seenRejections = Set<String>()

    for tc in try XCTUnwrap(fixture["cases"] as? [[String: Any]]) {
      let name = try XCTUnwrap(tc["name"] as? String)
      let payload: [String: Any]
      if let fields = tc["fields"] as? [String: Any] {
        payload = ["fields": fields]
      } else if let text = tc["text"] as? String {
        payload = ["text": text]
      } else {
        XCTFail("\(name): case must set fields or text")
        continue
      }
      let response = try NativeAPI.invoke("composeServer", payload)
      let gotText = response["text"] as? String ?? ""
      let gotField = response["field"] as? String ?? ""
      let wantField = tc["wantField"] as? String ?? ""
      if wantField.isEmpty {
        XCTAssertEqual(gotField, "", name)
        XCTAssertEqual(gotText, tc["wantText"] as? String ?? "", name)
      } else {
        XCTAssertTrue(rejectionFields.contains(wantField), "\(name): unknown rejectionField \(wantField)")
        XCTAssertEqual(gotText, "", name)
        XCTAssertEqual(gotField, wantField, name)
        seenRejections.insert(gotField)
      }
    }
    XCTAssertEqual(seenRejections, rejectionFields)
  }
}
