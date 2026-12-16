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
