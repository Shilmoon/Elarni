import 'dart:io';
import 'dart:typed_data';

/// Canonical IPv4 or IPv6 CIDR prefix for route coverage and subtraction.
final class CidrPrefix {
  CidrPrefix._(this.bytes, this.bits);
  final Uint8List bytes;
  final int bits;
  bool get isIPv6 => bytes.length == 16;

  static CidrPrefix? tryParse(String value) {
    final parts = value.trim().split('/');
    if (parts.length != 2 || !RegExp(r'^\d{1,3}$').hasMatch(parts.last)) return null;
    final ip = InternetAddress.tryParse(parts.first);
    final bits = int.tryParse(parts.last);
    if (ip == null || bits == null) return null;
    final raw = ip.rawAddress;
    if (bits < 0 || bits > raw.length * 8) return null;
    if (raw.length == 16 && raw.take(10).every((b) => b == 0) && raw[10] == 255 && raw[11] == 255) {
      return null;
    }
    final bytes = Uint8List.fromList(raw);
    for (var bit = bits; bit < bytes.length * 8; bit++) {
      bytes[bit ~/ 8] &= ~(1 << (7 - bit % 8));
    }
    return CidrPrefix._(bytes, bits);
  }

  String format() => '${InternetAddress.fromRawAddress(bytes).address}/$bits';

  bool overlaps(CidrPrefix other) {
    if (bytes.length != other.bytes.length) return false;
    final shared = bits < other.bits ? bits : other.bits;
    for (var bit = 0; bit < shared; bit++) {
      final mask = 1 << (7 - bit % 8);
      if (((bytes[bit ~/ 8] ^ other.bytes[bit ~/ 8]) & mask) != 0) return false;
    }
    return true;
  }

  bool covers(CidrPrefix other) =>
      bytes.length == other.bytes.length && bits <= other.bits && overlaps(other);

  /// Exact binary prefix difference `this \ removed`.
  List<CidrPrefix> subtract(CidrPrefix removed) {
    if (!overlaps(removed)) return [this];
    if (removed.covers(this)) return const [];
    return [
      for (var bit = bits; bit < removed.bits; bit++)
        () {
          final sibling = Uint8List(bytes.length);
          for (var i = 0; i < bit; i++) {
            final mask = 1 << (7 - i % 8);
            if ((removed.bytes[i ~/ 8] & mask) != 0) sibling[i ~/ 8] |= mask;
          }
          final flip = 1 << (7 - bit % 8);
          if ((removed.bytes[bit ~/ 8] & flip) == 0) sibling[bit ~/ 8] |= flip;
          return CidrPrefix._(sibling, bit + 1);
        }(),
    ];
  }
}

/// Exact prefix subtraction `included \ excluded`.
List<CidrPrefix> subtractCidrs(Iterable<CidrPrefix> included, Iterable<CidrPrefix> excluded) {
  var remaining = included.toList();
  for (final removed in excluded) {
    if (remaining.isEmpty) break;
    remaining = [for (final prefix in remaining) ...prefix.subtract(removed)];
  }
  return remaining;
}

/// Whether at least one address in [included] survives subtracting [excluded].
bool hasUncoveredCidr(Iterable<CidrPrefix> included, List<CidrPrefix> excluded) {
  bool hasRemainder(CidrPrefix prefix, int start) {
    for (var i = start; i < excluded.length; i++) {
      final removed = excluded[i];
      if (!prefix.overlaps(removed)) continue;
      if (removed.covers(prefix)) return false;
      return prefix.subtract(removed).any((piece) => hasRemainder(piece, i + 1));
    }
    return true;
  }
  return included.any((prefix) => hasRemainder(prefix, 0));
}

/// Whether subtracting [excluded] from [included] (or the dual-stack defaults
/// when [included] is empty) leaves at least one effective user route.
bool hasEffectiveUserRoutes(List<String> included, List<String> excluded) {
  final base = included.isEmpty ? const ['0.0.0.0/0', '::/0'] : included;
  final parsedIncluded = [for (final v in base) if (CidrPrefix.tryParse(v) case final p?) p];
  final parsedExcluded = [for (final v in excluded) if (CidrPrefix.tryParse(v) case final p?) p];
  if (parsedIncluded.length != base.length || parsedIncluded.isEmpty || parsedExcluded.length != excluded.length) {
    return false;
  }
  return hasUncoveredCidr(parsedIncluded, parsedExcluded);
}
