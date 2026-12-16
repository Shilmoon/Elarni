import XCTest
@testable import Elarni

final class DomainBridgeTests: XCTestCase {
  private final class Trace: @unchecked Sendable {
    private let lock = NSLock()
    private var _events: [String] = []
    private var _requestBody: Data?
    var events: [String] { lock.withLock { _events } }
    var requestBody: Data? { lock.withLock { _requestBody } }
    func record(_ event: String) { lock.withLock { _events.append(event) } }
    func setRequestBody(_ data: Data) { lock.withLock { _requestBody = data } }
  }

  private static let fakeHandleBits: UInt = 0x1000

  private static func allocateOutput(_ bytes: [UInt8]) -> DomainBridge.OutputBuffer {
    let cap = max(bytes.count, 1)
    let ptr = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
    if !bytes.isEmpty { bytes.withUnsafeBufferPointer { ptr.initialize(from: $0.baseAddress!, count: bytes.count) } }
    return DomainBridge.OutputBuffer(data: ptr, len: bytes.count, capacity: cap)
  }

  private static func scribbleAndFree(_ buffer: DomainBridge.OutputBuffer) {
    guard let ptr = buffer.data else { return }
    ptr.initialize(repeating: 0x58, count: max(buffer.capacity, 1))
    ptr.deallocate()
  }

  private static func makeHooks(
    trace: Trace,
    abi: UInt32 = DomainBridge.expectedABIVersion,
    handleBits: UInt? = fakeHandleBits,
    status: UInt32 = DomainBridge.okStatus,
    responseBytes: [UInt8]? = nil
  ) -> DomainBridge.Hooks {
    DomainBridge.Hooks(
      abiVersion: { trace.record("abi"); return abi },
      handleNew: { trace.record("new"); return handleBits.flatMap(OpaquePointer.init(bitPattern:)) },
      handleFree: { _ in trace.record("hfree") },
      request: { _, bytes, count, out in
        if let bytes { trace.setRequestBody(Data(bytes: bytes, count: count)) }
        trace.record("req")
        out = responseBytes.map(allocateOutput) ?? DomainBridge.OutputBuffer()
        return status
      },
      bufferFree: { trace.record("bfree"); scribbleAndFree($0) }
    )
  }

  func testHandleAllocationABIMismatchAndInvalidPayload() throws {
    let nilTrace = Trace()
    XCTAssertThrowsError(try DomainBridge.request("op", payload: [:], hooks: Self.makeHooks(trace: nilTrace, handleBits: nil))) {
      XCTAssertEqual($0 as? DomainBridge.BridgeError, .handleAllocationFailed)
    }
    XCTAssertEqual(nilTrace.events, ["abi", "new"])

    let abiTrace = Trace()
    let mismatched = Self.makeHooks(trace: abiTrace, abi: DomainBridge.expectedABIVersion + 1)
    XCTAssertThrowsError(try DomainBridge.request("op", payload: [:], checkABI: true, hooks: mismatched)) {
      XCTAssertEqual($0 as? DomainBridge.BridgeError, .abiMismatch)
    }
    XCTAssertEqual(abiTrace.events, ["abi"])
    let skipped = try DomainBridge.request("op", payload: [:], checkABI: false, hooks: mismatched)
    XCTAssertEqual(skipped.status, DomainBridge.okStatus)
    XCTAssertNil(skipped.data)
    XCTAssertEqual(abiTrace.events, ["abi", "new", "req", "bfree", "hfree"])

    let badPayloadTrace = Trace()
    XCTAssertThrowsError(try DomainBridge.request("op", payload: ["bad": Date()], hooks: Self.makeHooks(trace: badPayloadTrace))) {
      XCTAssertEqual($0 as? DomainBridge.BridgeError, .invalidPayload)
    }
    XCTAssertEqual(badPayloadTrace.events, ["abi"])
  }

  func testNullEmptyInvalidJSONAndNonOKResponsesCopyBeforeFree() throws {
    let errorBody = Array("{\"code\":\"invalidRouting\",\"detail\":\"bad\"}".utf8)
    let cases: [([UInt8]?, UInt32, String?)] = [
      (nil, DomainBridge.okStatus, nil),
      ([], DomainBridge.okStatus, nil),
      (Array("not-json".utf8), DomainBridge.okStatus, nil),
      (Array("[1,2,3]".utf8), DomainBridge.okStatus, nil),
      (errorBody, DomainBridge.parseErrorStatus, "invalidRouting"),
    ]
    for (bytes, status, expectedCode) in cases {
      let trace = Trace()
      let hooks = Self.makeHooks(trace: trace, status: status, responseBytes: bytes)
      let reply = try DomainBridge.request("testOp", payload: ["k": "v"], schemaVersion: 2, hooks: hooks)
      XCTAssertEqual(reply.status, status)
      XCTAssertEqual(reply.data, bytes.map(Data.init))
      XCTAssertEqual(reply.jsonObject()?["code"] as? String, expectedCode)
      XCTAssertEqual(trace.events, ["abi", "new", "req", "bfree", "hfree"])

      let env = try XCTUnwrap(trace.requestBody.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] })
      XCTAssertEqual(env["schemaVersion"] as? Int, 2)
      XCTAssertEqual(env["operation"] as? String, "testOp")
      XCTAssertEqual((env["payload"] as? [String: Any])?["k"] as? String, "v")
    }
  }

  func testAssetRevisionValidationAndDelegation() {
    let hex = String(repeating: "0123456789abcdef", count: 4)
    let uuid = "01234567-89ab-cdef-0123-456789abcdef"
    XCTAssertTrue(AssetRevision.isHex(hex) && !AssetRevision.isLegacyUUID(hex) && AssetRevision.isValid(hex))
    XCTAssertTrue(RoutingStore.isHexAssetRevision(hex) && RoutingStore.isValidAssetRevision(hex) && TunnelPlan.validAssetRevision(hex))
    XCTAssertTrue(!AssetRevision.isHex(uuid) && AssetRevision.isLegacyUUID(uuid) && AssetRevision.isValid(uuid))
    XCTAssertTrue(RoutingStore.isLegacyUUIDAssetRevision(uuid) && RoutingStore.isValidAssetRevision(uuid) && TunnelPlan.validAssetRevision(uuid))

    for bad in [
      "", hex.uppercased(), uuid.uppercased(), String(hex.dropLast()), hex + "0", String(uuid.dropLast()), uuid + "0",
      "0123456-789ab-cdef-0123-456789abcdef", "01234567089ab-cdef-0123-456789abcdef",
      String(hex.dropLast()) + "g", "01234567-89ab-cdef-0123-456789abcdeg", "../01234567-89ab-cdef-0123-456789abc",
    ] {
      XCTAssertFalse(AssetRevision.isValid(bad), bad)
      XCTAssertFalse(RoutingStore.isValidAssetRevision(bad), bad)
      XCTAssertFalse(TunnelPlan.validAssetRevision(bad), bad)
    }
  }
}
