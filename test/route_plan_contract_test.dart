import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/platform_services.dart';
import 'package:elarni/routing_explain.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_core.dart';
import 'support/fake_tunnel_control.dart';
import 'support/live_domain.dart';

void main() {
  final cases = fixtureCases('route_plans.json');

  test('decodeRoutePlan validates schemaVersion == 1 and decodes all fixture cases', () {
    expect(cases.length, greaterThanOrEqualTo(53));

    for (final entry in cases) {
      final decoded = decodeRoutePlan(entry.response);
      final raw = entry.response;
      expect(decoded.ok, raw['ok'], reason: entry.name);
      expect(decoded.error, raw['error'], reason: entry.name);
      expect(decoded.canonicalIncluded, raw['canonicalIncluded'], reason: entry.name);
      expect(decoded.canonicalExcluded, raw['canonicalExcluded'], reason: entry.name);
      expect(decoded.hasEffectiveRoutes, raw['hasEffectiveRoutes'], reason: entry.name);
      expect(decoded.installed, raw['installed'], reason: entry.name);
      if (decoded.ok) {
        final wantPreview = raw['preview']! as Map<String, Object?>;
        expect(
          decoded.preview,
          NetworkRoutes(
            included: List<String>.from(wantPreview['included']! as List),
            excluded: List<String>.from(wantPreview['excluded']! as List),
            includeAll: wantPreview['includeAll']! as bool,
          ),
          reason: entry.name,
        );
      } else {
        expect(decoded.preview, isNull, reason: entry.name);
      }
    }

    final valid = Map<String, Object?>.of(
      cases.firstWhere((c) => c.response['ok'] == true).response,
    );
    for (final bad in <Object?>[
      null,
      'not-a-map',
      <String, Object?>{...valid}..remove('schemaVersion'),
      <String, Object?>{...valid, 'schemaVersion': 2},
      <String, Object?>{...valid, 'schemaVersion': '1'},
      <String, Object?>{...valid, 'preview': null},
      <String, Object?>{...valid, 'ok': 'true'},
      <String, Object?>{...valid, 'installed': '10.0.0.0/8'},
    ]) {
      expect(() => decodeRoutePlan(bad), throwsFormatException, reason: '$bad');
    }
  });

  test('RoutingExplainClient replays and caches Windows, Linux, and macOS routePlan cases', () async {
    final control = FakeTunnelControl();
    final client = RoutingExplainClient(control, capacity: 128);
    final relevant = cases
        .where(
          (c) => const {'windows', 'linux', 'macos'}.contains(c.payload['platform']),
        )
        .toList();
    expect(relevant.length, greaterThanOrEqualTo(27));

    for (final entry in relevant) {
      final p = entry.payload;
      final platform = p['platform']! as String;
      final included = List<String>.from(p['includedRoutes']! as List);
      final excluded = List<String>.from(p['excludedRoutes'] as List? ?? const []);
      final includeAll = p['includeAllNetworks'] as bool? ?? false;
      final blockWithoutVpn = p['blockWithoutVpn'] as bool? ?? false;
      final hideVpnIcon = p['hideVpnIcon'] as bool? ?? false;
      final keepDiscovery = p['keepDiscovery'] as bool? ?? false;
      final enforceRoutes = p['enforceRoutes'] as bool? ?? false;

      expect(
        client.peekRoutePlan(
          platform: platform,
          includedRoutes: included,
          excludedRoutes: excluded,
          includeAllNetworks: includeAll,
          blockWithoutVpn: blockWithoutVpn,
          hideVpnIcon: hideVpnIcon,
          keepDiscovery: keepDiscovery,
          enforceRoutes: enforceRoutes,
        ),
        isNull,
        reason: entry.name,
      );

      final got = await client.routePlan(
        platform: platform,
        includedRoutes: included,
        excludedRoutes: excluded,
        includeAllNetworks: includeAll,
        blockWithoutVpn: blockWithoutVpn,
        hideVpnIcon: hideVpnIcon,
        keepDiscovery: keepDiscovery,
        enforceRoutes: enforceRoutes,
      );
      expect(got, decodeRoutePlan(entry.response), reason: entry.name);
      expect(
        client.peekRoutePlan(
          platform: platform,
          includedRoutes: included,
          excludedRoutes: excluded,
          includeAllNetworks: includeAll,
          blockWithoutVpn: blockWithoutVpn,
          hideVpnIcon: hideVpnIcon,
          keepDiscovery: keepDiscovery,
          enforceRoutes: enforceRoutes,
        ),
        got,
        reason: '${entry.name} cached peek',
      );
    }

    final beforeCachedCount = control.explainCalls.length;
    expect(beforeCachedCount, relevant.length);
    final first = relevant.first.payload;
    await client.routePlan(
      platform: first['platform']! as String,
      includedRoutes: List<String>.from(first['includedRoutes']! as List),
      excludedRoutes: List<String>.from(first['excludedRoutes'] as List? ?? const []),
    );
    expect(control.explainCalls.length, beforeCachedCount);
  });

  test('DesktopProxy validates and canonicalizes routes via routePlan across TUN and proxy modes', () async {
    final invalid = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_settings'));
    final unavailable = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable'));

    for (final linux in [false, true]) {
      Object? stored;
      var rev = 0;
      final seenPayloads = <Map<String, Object?>>[];
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        linux: linux,
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') return {'catalog': stored, 'revision': '$rev'};
          if (method == 'saveCatalog') {
            stored = payload['catalog'];
            return {'revision': '${++rev}'};
          }
          return {};
        },
        platformIO: (_, _) async => {},
        // Without the kill switch it asks the core for Block internet until connected.
        startProcess: (_) async => FakeSessionProcess((_) => {'success': true}),
        domainSync: (op, payload) {
          if (op == 'routePlan') seenPayloads.add(Map<String, Object?>.of(payload));
          return liveDomain(op, payload);
        },
      );
      addTearDown(proxy.dispose);

      final base = await proxy.control.tunnelSettings();
      // Proxy mode (xrayTunEnabled == false) sets keepDiscovery: true so discovery-only routes survive.
      final proxySaved = await proxy.control.updateTunnelSettings(
        base.copyWith(xrayTunEnabled: false, includedRoutes: const ['224.0.0.0/4']),
      );
      expect(proxySaved.includedRoutes, const ['224.0.0.0/4']);
      expect(seenPayloads.last['platform'], linux ? 'linux' : 'windows');
      expect(seenPayloads.last['keepDiscovery'], isTrue);
      expect(seenPayloads.last['blockWithoutVpn'], isFalse);

      // TUN mode (xrayTunEnabled == true) drops discovery unless blockWithoutVPN is enabled.
      await expectLater(
        proxy.control.updateTunnelSettings(
          base.copyWith(xrayTunEnabled: true, includedRoutes: const ['224.0.0.0/4']),
        ),
        invalid,
      );
      expect(seenPayloads.last['keepDiscovery'], isFalse);

      final tun = base.copyWith(xrayTunEnabled: true);
      final blocking = await proxy.control.updateTunnelSettings(
        tun.copyWith(blockWithoutVPN: true, includedRoutes: const ['224.0.0.0/4']),
      );
      expect(blocking.blockWithoutVPN, isTrue);
      expect((seenPayloads.last['blockWithoutVpn'], seenPayloads.last['keepDiscovery']), (true, true));
      // Linux has no VPN icon to hide, so ::/128 stays a route there.
      final hiding = tun.copyWith(hideVPNIcon: true, includedRoutes: const ['::/128']);
      await expectLater(proxy.control.updateTunnelSettings(hiding), linux ? completes : invalid);
      expect(seenPayloads.last['hideVpnIcon'], !linux);

      // Canonicalization of host bits and deduplication on Windows (via route_plans.json fixture).
      if (!linux) {
        final canon = await proxy.control.updateTunnelSettings(
          base.copyWith(
            xrayTunEnabled: true,
            includedRoutes: const ['10.1.2.3/8', '10.9.9.9/8'],
            excludedRoutes: const ['10.1.2.3/16'],
          ),
        );
        expect(canon.includedRoutes, const ['10.0.0.0/8']);
        expect(canon.excludedRoutes, const ['10.1.0.0/16']);

        await expectLater(
          proxy.control.updateTunnelSettings(
            base.copyWith(xrayTunEnabled: true, includedRoutes: const ['10.0.0.0/33']),
          ),
          invalid,
        );
      }
    }

    // Unsupported schemaVersion in routePlan reply surfaces as native_unavailable.
    Object? stored;
    var rev = 0;
    final badSchemaProxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      linux: false,
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') return {'catalog': stored, 'revision': '$rev'};
        if (method == 'saveCatalog') {
          stored = payload['catalog'];
          return {'revision': '${++rev}'};
        }
        return {};
      },
      platformIO: (_, _) async => {},
      domainSync: (op, payload) {
        if (op == 'settingsPlan') return liveDomain(op, payload);
        final reply = liveDomain(op, payload);
        return {...reply, 'schemaVersion': 2};
      },
    );
    addTearDown(badSchemaProxy.dispose);
    final base = await badSchemaProxy.control.tunnelSettings();
    await expectLater(
      badSchemaProxy.control.updateTunnelSettings(base.copyWith(xrayTunEnabled: true)),
      unavailable,
    );
  });
}
