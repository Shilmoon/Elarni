import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/platform_services.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';

typedef _FixtureCase = ({
  String name,
  CatalogMap payload,
  CatalogMap response,
});

List<_FixtureCase> _loadFixture() {
  final decoded =
      jsonDecode(
            File(
              'native/elarni-domain/tests/fixtures/settings_plan.json',
            ).readAsStringSync(),
          )
          as Map<String, Object?>;
  if (decoded['schemaVersion'] != 1) {
    throw StateError('Unexpected fixture schemaVersion: ${decoded['schemaVersion']}');
  }
  return [
    for (final item in decoded['cases']! as List<Object?>)
      if (item! as Map<Object?, Object?> case final raw)
        (
          name: raw['name']! as String,
          payload: catalogMap(raw['payload']),
          response: catalogMap(raw['response']),
        ),
  ];
}

void main() {
  final cases = _loadFixture();

  test('replays every settings_plan.json golden case through settingsPlanRequest', () {
    expect(cases.length, greaterThanOrEqualTo(50));
    final byOp = <String, int>{};
    for (final entry in cases) {
      final op = entry.payload['op']! as String;
      byOp[op] = (byOp[op] ?? 0) + 1;
      CatalogMap? seen;
      final reply = DesktopProxy.settingsPlanRequest((operation, payload) {
        expect(operation, 'settingsPlan');
        seen = payload;
        return entry.response;
      }, entry.payload);
      expect(seen, entry.payload, reason: entry.name);
      expect(reply, entry.response, reason: entry.name);
      expect(reply['schemaVersion'], 1, reason: entry.name);
    }
    expect(byOp['defaults'], 1);
    expect(byOp['validate'], greaterThanOrEqualTo(40));
    expect(byOp['runtime'], greaterThanOrEqualTo(8));
  });

  test('shared defaults fixture matches TunnelSettings portable defaults', () {
    final defaultsCase = cases.singleWhere(
      (entry) => entry.payload['op'] == 'defaults',
    );
    final defaults = defaultsCase.response;
    const settings = TunnelSettings();
    expect(defaults['schemaVersion'], settings.schemaVersion);
    expect(defaults['socksPort'], settings.socksPort);
    expect(defaults['httpPort'], settings.httpPort);
    expect(defaults['httpInboundEnabled'], settings.httpInboundEnabled);
    expect(defaults['allowLAN'], settings.allowLAN);
    expect(defaults['inboundAuthEnabled'], settings.inboundAuthEnabled);
    expect(
      defaults['subscriptionAutoUpdateHours'],
      settings.subscriptionAutoUpdateHours,
    );
    expect(defaults['preferredIP'], settings.preferredIP);
    expect(defaults['profilePreferredIP'], settings.profilePreferredIP);
    expect(defaults['profileDNSMode'], settings.profileDNSMode);
    expect(defaults['useDNSFromJSON'], settings.useDNSFromJSON);
    expect(defaults['sniffingEnabled'], settings.sniffingEnabled);
    expect(defaults['fragmentationEnabled'], settings.fragmentationEnabled);
    expect(defaults['fragmentPackets'], settings.fragmentPackets);
    expect(defaults['fragmentLength'], settings.fragmentLength);
    expect(defaults['fragmentInterval'], settings.fragmentInterval);
    expect(defaults['muxEnabled'], settings.muxEnabled);
    expect(defaults['tlsFingerprint'], settings.tlsFingerprint);
    expect(defaults['memoryLimitMB'], settings.memoryLimitMB);
    expect(defaults['idleTimeoutSeconds'], settings.idleTimeoutSeconds);
    expect(defaults['tcpMaxConnections'], settings.tcpMaxConnections);
    expect(defaults['udpMaxConnections'], settings.udpMaxConnections);
    expect(defaults['logLevel'], settings.logLevel);
    expect(defaults['includedRoutes'], settings.includedRoutes);
    expect(defaults['excludedRoutes'], settings.excludedRoutes);
    expect(defaults['trustedWiFiNetworks'], settings.trustedWiFiNetworks);
  });

  test('settingsPlanRequest rejects missing or non-v1 schemaVersion', () {
    for (final bad in <CatalogMap>[
      {'ok': true},
      {'schemaVersion': 0, 'ok': true},
      {'schemaVersion': 2, 'ok': true},
      {'schemaVersion': '1', 'ok': true},
      {'schemaVersion': true, 'ok': true},
      {'schemaVersion': 1.0, 'ok': true},
    ]) {
      expect(
        () => DesktopProxy.settingsPlanRequest((_, _) => bad, {'op': 'defaults'}),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'native_unavailable',
          ),
        ),
        reason: '$bad',
      );
    }
  });

  test('DesktopProxy routes settings validation and runtime projection via settingsPlan without credentials', () async {
    var committed = DesktopCatalog.empty();
    var revision = 1;
    final requests = <CatalogMap>[];
    final validCustomDns = <String, Object?>{
      'RemoteDNSType': 'DoU',
      'RemoteDNSIP': '9.9.9.9',
      'DomesticDNSType': 'DoU',
      'DomesticDNSIP': '77.88.8.8',
      'FakeDNS': 'false',
    };
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      linux: false,
      catalogIO: (method, payload) async => switch (method) {
        'loadCatalog' => {
          'revision': '$revision',
          'catalog': {'version': 1, 'committed': copyCatalog(committed)},
        },
        'saveCatalog' => () {
          committed = copyCatalog(
            catalogMap(catalogMap(payload['catalog'])['committed']),
          );
          return {'revision': '${++revision}'};
        }(),
        _ => {'revision': '$revision'},
      },
      platformIO: (_, _) async => {},
      domainSync: (operation, payload) {
        expect(operation, 'settingsPlan');
        requests.add(copyCatalog(payload));
        final settings = catalogMap(payload['settings']);
        expect(settings.containsKey('inboundCredentialRef'), isFalse);
        expect(settings.containsKey('inboundCredentials'), isFalse);
        expect(settings.containsKey('inboundAuth'), isFalse);
        if (payload['op'] == 'validate') {
          if (settings['socksPort'] == settings['httpPort']) {
            return {
              'schemaVersion': 1,
              'ok': false,
              'error': 'invalid_settings',
            };
          }
          if (settings['customDNS'] case final Map dns
              when dns['RemoteDNSIP'] == 'dns.example') {
            return {
              'schemaVersion': 1,
              'ok': false,
              'error': 'invalid_settings',
            };
          }
          return {
            'schemaVersion': 1,
            'ok': true,
            'migratedMemoryLimit': false,
            'normalized': settings,
          };
        }
        if (payload['op'] == 'runtime') {
          final projected = copyCatalog(settings)
            ..remove('subscriptionAutoUpdateHours')
            ..remove('monitoringEnabled')
            ..remove('logLevel')
            ..remove('onDemandEnabled')
            ..remove('connectOnUntrustedWiFi')
            ..remove('trustedWiFiNetworks')
            ..remove('disconnectOnSleep');
          if (settings['profileDNSMode'] != 'custom') {
            projected.remove('customDNS');
          }
          return {
            'schemaVersion': 1,
            'effectivePreferredIp':
                payload['nodeIpPreference'] ??
                settings['profilePreferredIP'] ??
                settings['preferredIP'] ??
                'ipv4',
            'runtimeSettings': projected,
            'compilerRuntime': {
              'fragmentationEnabled': settings['fragmentationEnabled'] ?? false,
              'fragmentPackets': settings['fragmentPackets'] ?? 'tlshello',
              'fragmentLength': settings['fragmentLength'] ?? '100-200',
              'fragmentInterval': settings['fragmentInterval'] ?? '0-1',
              'muxEnabled': settings['muxEnabled'] ?? false,
              'tlsFingerprint': settings['tlsFingerprint'] ?? 'server',
              'preferredIp':
                  payload['nodeIpPreference'] ??
                  settings['preferredIP'] ??
                  'ipv4',
              'connectionIdleSeconds': settings['idleTimeoutSeconds'] ?? 1800,
              'sniffingEnabled': settings['sniffingEnabled'] ?? true,
              'httpInboundEnabled': settings['httpInboundEnabled'] ?? false,
              'httpPort': settings['httpPort'] ?? 10891,
              'allowLan': settings['allowLAN'] ?? false,
              'useDnsFromJson': settings['profileDNSMode'] != 'default',
              'profileDnsMode': settings['profileDNSMode'] ?? 'inherit',
              if (settings['profileDNSMode'] == 'custom' &&
                  settings['customDNS'] != null)
                'customDns': settings['customDNS'],
            },
          };
        }
        throw StateError('Unexpected op: ${payload['op']}');
      },
      domainIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);

    // Valid inactive Custom DNS draft saves and forwards hasCredentials: true.
    final current = await proxy.control.tunnelSettings();
    final saved = await proxy.control.updateTunnelSettings(
      current.copyWith(profileDNSMode: 'routing', customDNS: validCustomDns),
    );
    expect(saved.profileDNSMode, 'routing');
    expect(saved.customDNS, validCustomDns);
    expect(
      requests.any(
        (req) =>
            req['op'] == 'validate' &&
            req['platform'] == 'windows' &&
            req['hasCredentials'] == true &&
            req['initialLoad'] == false,
      ),
      isTrue,
    );

    // Equal ports rejected even when httpInboundEnabled is false.
    await expectLater(
      proxy.control.updateTunnelSettings(
        saved.copyWith(
          socksPort: 10890,
          httpPort: 10890,
          httpInboundEnabled: false,
        ),
      ),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'invalid_settings',
        ),
      ),
    );

    // Invalid Custom DNS draft rejected even while profileDNSMode is routing.
    await expectLater(
      proxy.control.updateTunnelSettings(
        saved.copyWith(
          profileDNSMode: 'routing',
          customDNS: {...validCustomDns, 'RemoteDNSIP': 'dns.example'},
        ),
      ),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'invalid_settings',
        ),
      ),
    );
  });
}
