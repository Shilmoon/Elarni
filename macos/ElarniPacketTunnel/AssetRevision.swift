/// Shared validation for routing asset revision identifiers: either a 64-character lowercase hex
/// digest from `libXray/geo` or a legacy canonical 36-character lowercase UUID.
enum AssetRevision {
  private nonisolated static func isLowerHex(_ byte: UInt8) -> Bool {
    (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
  }

  nonisolated static func isHex(_ value: String) -> Bool {
    let bytes = Array(value.utf8)
    return bytes.count == 64 && bytes.allSatisfy(isLowerHex)
  }

  nonisolated static func isLegacyUUID(_ value: String) -> Bool {
    let bytes = Array(value.utf8)
    guard bytes.count == 36 else { return false }
    return bytes.enumerated().allSatisfy { index, byte in
      (index == 8 || index == 13 || index == 18 || index == 23) ? byte == 0x2d : isLowerHex(byte)
    }
  }

  nonisolated static func isValid(_ value: String) -> Bool { isHex(value) || isLegacyUUID(value) }
}
