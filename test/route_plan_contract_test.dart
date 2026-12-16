import 'dart:convert';
import 'dart:io';

import 'package:elarni/cidr.dart';
import 'package:elarni/routing_rule_text.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> _loadFixture() {
  final file = File('native/elarni-domain/tests/fixtures/route_plans.json');
  return jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
}

/// Exact address-set equivalence using binary prefix subtraction: A == B iff
/// (A \ B) and (B \ A) are both empty.
bool _sameAddressSet(List<String> a, List<String> b) {
  final parsedA = [for (final s in a) CidrPrefix.tryParse(s)!];
  final parsedB = [for (final s in b) CidrPrefix.tryParse(s)!];
  return subtractCidrs(parsedA, parsedB).isEmpty &&
      subtractCidrs(parsedB, parsedA).isEmpty;
}

void main() {
  final fixture = _loadFixture();
  final cidrChecks = (fixture['cidrChecks']! as List)
      .cast<Map<String, Object?>>();
  final cases = (fixture['cases']! as List).cast<Map<String, Object?>>();

  test('Dart CidrPrefix.tryParse matches route_plans.json cidrChecks', () {
    expect(cidrChecks.length, greaterThanOrEqualTo(20));
    // Pre-existing Dart lib/cidr.dart parser divergences vs strict Rust:
    // - Leading/trailing whitespace is trimmed (`value.trim()`).
    // - Leading-zero prefix length (`08`) passes `^\d{1,3}$`.
    // - `InternetAddress.tryParse` resolves IPv6 zone IDs (`%en0`) via OS
    //   interface lookup: accepted as `fe80::/64` on hosts with `en0` (macOS)
    //   and rejected as `null` on hosts without `en0` (Linux/Windows).
    const dartPermissiveAccepted = {
      ' 10.0.0.0/8 ': '10.0.0.0/8',
      '10.0.0.0/08': '10.0.0.0/8',
    };

    for (final entry in cidrChecks) {
      final input = entry['input']! as String;
      final expected = entry['canonical'] as String?;
      final parsed = CidrPrefix.tryParse(input)?.format();
      if (input == 'fe80::1%en0/64') {
        expect(expected, isNull, reason: 'Rust rejects $input');
        expect(
          parsed,
          InternetAddress.tryParse('fe80::1%en0') != null ? 'fe80::/64' : null,
          reason: 'Expected OS-dependent Dart zone handling for "$input"',
        );
        continue;
      }
      if (dartPermissiveAccepted.containsKey(input)) {
        expect(expected, isNull, reason: 'Rust rejects $input');
        expect(
          parsed,
          dartPermissiveAccepted[input],
          reason: 'Expected pre-existing Dart permissive parse for "$input"',
        );
        continue;
      }
      expect(parsed, expected, reason: 'cidrCheck input="$input"');
    }
  });

  test('Dart effectiveRoutes & CidrPrefix match Windows, Linux, and macOS cases', () {
    final relevant = cases
        .where(
          (c) => const {'windows', 'linux', 'macos'}.contains(
            (c['payload']! as Map)['platform'],
          ),
        )
        .toList();
    expect(relevant.length, greaterThanOrEqualTo(25));

    for (final entry in relevant) {
      final name = entry['name']! as String;
      final payload = (entry['payload']! as Map).cast<String, Object?>();
      final response = (entry['response']! as Map).cast<String, Object?>();
      final platform = payload['platform']! as String;
      final desktopCore = platform != 'macos';
      final linux = platform == 'linux';
      final included = List<String>.from(payload['includedRoutes']! as List);
      final excluded = List<String>.from(
        payload['excludedRoutes'] as List? ?? const [],
      );
      final includeAllNetworks = payload['includeAllNetworks'] as bool? ?? false;
      final blockWithoutVpn = payload['blockWithoutVpn'] as bool? ?? false;
      final hideVpnIcon = payload['hideVpnIcon'] as bool? ?? false;
      final ok = response['ok']! as bool;
      final error = response['error'] as String?;

      final keepDiscovery = desktopCore ? blockWithoutVpn : includeAllNetworks;
      final effectiveExcluded = [
        ...excluded,
        if (!keepDiscovery) ...const ['224.0.0.0/4', '255.255.255.255/32', 'ff00::/8'],
        if (hideVpnIcon && !linux) ...const ['0.0.0.0/8', '::/128'],
      ];
      final baseIncluded =
          (includeAllNetworks || (desktopCore && blockWithoutVpn))
              ? const ['0.0.0.0/0', '::/0']
              : included;

      if (!ok) {
        if (error == 'noEffectiveRoutes') {
          expect(
            hasEffectiveUserRoutes(baseIncluded, effectiveExcluded),
            isFalse,
            reason: name,
          );
        } else if (error == 'invalidCidr') {
          expect(
            [...included, ...excluded].any((r) => CidrPrefix.tryParse(r) == null),
            isTrue,
            reason: name,
          );
        }
        continue;
      }

      expect(
        hasEffectiveUserRoutes(baseIncluded, effectiveExcluded),
        isTrue,
        reason: name,
      );

      final canonicalIncluded = List<String>.from(
        response['canonicalIncluded']! as List,
      );
      final canonicalExcluded = List<String>.from(
        response['canonicalExcluded']! as List,
      );
      // Compare canonicalization through Dart CidrPrefix.
      expect(
        <String>{for (final r in included) CidrPrefix.tryParse(r)!.format()}.toList(),
        canonicalIncluded,
        reason: '$name canonicalIncluded',
      );
      expect(
        <String>{for (final r in excluded) CidrPrefix.tryParse(r)!.format()}.toList(),
        canonicalExcluded,
        reason: '$name canonicalExcluded',
      );

      final settings = TunnelSettings(
        xrayTunEnabled: true,
        includedRoutes: canonicalIncluded,
        excludedRoutes: canonicalExcluded,
        includeAllNetworks: includeAllNetworks,
        blockWithoutVPN: blockWithoutVpn,
        hideVPNIcon: hideVpnIcon,
      );
      final preview = effectiveRoutes(
        settings,
        desktopCore: desktopCore,
        linux: linux,
      );
      expect(preview, isNotNull, reason: name);

      final wantPreview = (response['preview']! as Map).cast<String, Object?>();
      expect(
        preview!.included,
        List<String>.from(wantPreview['included']! as List),
        reason: '$name preview.included',
      );
      expect(
        preview.excluded,
        List<String>.from(wantPreview['excluded']! as List),
        reason: '$name preview.excluded',
      );
      expect(
        preview.includeAll,
        wantPreview['includeAll']! as bool,
        reason: '$name preview.includeAll',
      );

      // Exact IP address-set equivalence between Dart preview (included \ excluded)
      // and Rust installed routes.
      final wantInstalled = List<String>.from(response['installed']! as List);
      final dartEffective = subtractCidrs(
        [for (final r in preview.included) CidrPrefix.tryParse(r)!],
        [for (final r in preview.excluded) CidrPrefix.tryParse(r)!],
      ).map((p) => p.format()).toList();
      expect(
        _sameAddressSet(dartEffective, wantInstalled),
        isTrue,
        reason: '$name effective address set mismatch',
      );
    }

    // Outside TUN mode on desktop core, effectiveRoutes returns null.
    expect(
      effectiveRoutes(
        const TunnelSettings(xrayTunEnabled: false),
        desktopCore: true,
        linux: false,
      ),
      isNull,
    );
  });
}
