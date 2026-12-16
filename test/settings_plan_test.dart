import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/platform_services.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';
import 'support/subscription_domain.dart';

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
        if (operation == 'routePlan') return routePlanTestDomain(payload);
        if (operation == 'perAppRouting') {
          return {
            'schemaVersion': 1,
            'ok': true,
            'ownPortRules': const <String>[],
            'cleanedMode': payload['mode'],
            'cleanedProcesses': payload['processes'],
            'cleanedTargets': payload['targets'],
          };
        }
        expect(operation, 'settingsPlan');
        requests.add(copyCatalog(payload));
        if (payload['op'] == 'defaults') {
          return settingsPlanDomain(operation, payload);
        }
        final settings = catalogMap(payload['settings']);
        expect(settings.containsKey('inboundCredentialRef'), isFalse);
        expect(settings.containsKey('inboundCredentials'), isFalse);
        expect(settings.containsKey('inboundAuth'), isFalse);
        for (final osKey in const [
          'blockWithoutVPN',
          'systemProxyEnabled',
          'xrayTunEnabled',
          'perAppMode',
          'perAppProcesses',
          'perAppTargets',
          'protectOnFailure',
          'onDemandEnabled',
          'connectOnUntrustedWiFi',
          'disconnectOnSleep',
          'monitoringEnabled',
          'recordDiagnostics',
          'hideVPNIcon',
          'answerInbound',
          'enforceRoutes',
          'includeAllNetworks',
          'resolveServer',
        ]) {
          expect(
            settings.containsKey(osKey),
            isFalse,
            reason: 'OS-only key $osKey must not cross into settingsPlan',
          );
        }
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
          final normalized = copyCatalog(settings);
          final mode = normalized['profileDNSMode'] as String? ?? 'inherit';
          normalized['useDNSFromJSON'] = mode != 'default';
          return {
            'schemaVersion': 1,
            'ok': true,
            'migratedMemoryLimit': false,
            'normalized': normalized,
          };
        }
        if (payload['op'] == 'runtime') {
          final projected = copyCatalog(settings)
            ..remove('subscriptionAutoUpdateHours')
            ..remove('logLevel')
            ..remove('trustedWiFiNetworks')
            ..remove('probeMode');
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
    // Headless partial update setting only profileDNSMode: "default" applies
    // Rust's normalized useDNSFromJSON: false before persisting and returning.
    final partial = TunnelSettings.fromMap(
      await proxy.request('updateTunnelSettings', {
        'profileDNSMode': 'default',
      }),
    );
    expect(partial.profileDNSMode, 'default');
    expect(partial.useDNSFromJSON, isFalse);
    final reread = await proxy.control.tunnelSettings();
    expect(reread.profileDNSMode, 'default');
    expect(reread.useDNSFromJSON, isFalse);
  });

  test('DesktopProxy consumes injected settingsPlan defaults on fresh install and omitted-field loads', () async {
    CatalogMap? savedCatalog;
    var revision = 0;
    final defaultsCalls = <CatalogMap>[];
    CatalogMap customDefaults(String op, CatalogMap payload) {
      if (op == 'routePlan') return routePlanTestDomain(payload);
      if (op == 'settingsPlan' && payload['op'] == 'defaults') {
        defaultsCalls.add(copyCatalog(payload));
        return {
          ...settingsPlanDomain(op, payload),
          'socksPort': 10999,
          'idleTimeoutSeconds': 900,
          'memoryLimitMB': 256,
        };
      }
      return settingsPlanDomain(op, payload);
    }

    // Fresh install takes injected portable defaults (including memoryLimitMB) while keeping local fresh-install auth & TUN choices.
    final fresh = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      linux: false,
      catalogIO: (method, payload) async => switch (method) {
        'loadCatalog' => {'revision': '', 'catalog': null},
        'saveCatalog' => () {
          savedCatalog = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': '${++revision}'};
        }(),
        _ => {'revision': '$revision'},
      },
      platformIO: (_, _) async => {},
      domainSync: customDefaults,
      domainIO: (_, _) async => {},
    );
    addTearDown(fresh.dispose);
    final freshSettings = await fresh.control.tunnelSettings();
    expect(defaultsCalls, isNotEmpty);
    expect(freshSettings.socksPort, 10999);
    expect(freshSettings.idleTimeoutSeconds, 900);
    expect(freshSettings.memoryLimitMB, 256);
    expect(freshSettings.xrayTunEnabled, isTrue);
    expect(freshSettings.inboundAuthEnabled, isTrue);
    expect(savedCatalog, isNotNull);

    // Persisted catalog with omitted portable fields falls back to injected Rust defaults in BOTH snapshot and worker compilation.
    final legacyCatalog = DesktopCatalog.empty();
    final legacySettings = catalogMap(legacyCatalog['settings']);
    legacySettings.remove('socksPort');
    legacySettings.remove('idleTimeoutSeconds');
    legacySettings.remove('memoryLimitMB');
    legacyCatalog['settings'] = legacySettings;
    legacyCatalog['subscriptions'] = [
      {
        'id': 'sub-1',
        'name': 'Local',
        'nodes': [
          {
            'id': 'node-1',
            'name': 'One',
            'format': 'xrayProfile',
            'config': {'outbounds': []},
          },
        ],
        'hiddenNodes': <Object?>[],
      },
    ];
    final loaded = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      linux: false,
      catalogIO: (method, _) async => switch (method) {
        'loadCatalog' => {
          'revision': 'rev-1',
          'catalog': {'version': 1, 'committed': copyCatalog(legacyCatalog)},
        },
        _ => {'revision': 'rev-1'},
      },
      platformIO: (_, _) async => {},
      domainSync: customDefaults,
      domainIO: (_, _) async => {},
    );
    addTearDown(loaded.dispose);
    final loadedSettings = await loaded.control.tunnelSettings();
    expect(loadedSettings.socksPort, 10999);
    expect(loadedSettings.idleTimeoutSeconds, 900);
    expect(loadedSettings.memoryLimitMB, 256);

    CatalogMap? compiledPayload;
    final compiled = DesktopProxy.compileWithWorker(
      copyCatalog(legacyCatalog),
      (op, payload) {
        if (op == 'compileProfile') {
          compiledPayload = copyCatalog(payload);
          return {'configUtf8': '{"compiled":true}'};
        }
        return customDefaults(op, payload);
      },
      'node-1',
      portableDefaults: DesktopProxy.portableDefaults(customDefaults),
    );
    expect(compiled, '{"compiled":true}');
    expect(compiledPayload?['socksPort'], 10999);
    expect(catalogMap(compiledPayload?['runtime'])['connectionIdleSeconds'], 900);

    // Legacy saved record with useDNSFromJSON: false and no profileDNSMode must stay 'default' / false on load, compile, and unrelated edits.
    final legacyDnsCatalog = copyCatalog(legacyCatalog);
    final legacyDnsSettings = catalogMap(legacyDnsCatalog['settings']);
    legacyDnsSettings.remove('profileDNSMode');
    legacyDnsSettings['useDNSFromJSON'] = false;
    legacyDnsCatalog['settings'] = legacyDnsSettings;
    CatalogMap? savedAfterEdit;
    final legacyDnsProxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      linux: false,
      catalogIO: (method, payload) async => switch (method) {
        'loadCatalog' => {
          'revision': 'rev-dns-1',
          'catalog': {'version': 1, 'committed': copyCatalog(legacyDnsCatalog)},
        },
        'saveCatalog' => () {
          savedAfterEdit = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-dns-2'};
        }(),
        _ => {'revision': 'rev-dns-1'},
      },
      platformIO: (_, _) async => {},
      domainSync: customDefaults,
      domainIO: (_, _) async => {},
    );
    addTearDown(legacyDnsProxy.dispose);
    final dnsLoaded = await legacyDnsProxy.control.tunnelSettings();
    expect(dnsLoaded.profileDNSMode, 'default');
    expect(dnsLoaded.useDNSFromJSON, isFalse);

    CatalogMap? legacyCompiledPayload;
    DesktopProxy.compileWithWorker(
      copyCatalog(legacyDnsCatalog),
      (op, payload) {
        if (op == 'compileProfile') {
          legacyCompiledPayload = copyCatalog(payload);
          return {'configUtf8': '{"compiled":true}'};
        }
        return customDefaults(op, payload);
      },
      'node-1',
      portableDefaults: DesktopProxy.portableDefaults(customDefaults),
    );
    expect(catalogMap(legacyCompiledPayload?['runtime'])['profileDnsMode'], 'default');

    // Unrelated credentials update must preserve the legacy opt-out instead of reversing it to inherit/true.
    await legacyDnsProxy.control.updateInboundCredentials(
      'user1',
      'password123',
    );
    final persistedSettings = catalogMap(
      catalogMap(savedAfterEdit!['committed'])['settings'],
    );
    expect(persistedSettings['profileDNSMode'], 'default');
    expect(persistedSettings['useDNSFromJSON'], isFalse);
  });

  test('DesktopIntegration migrates legacy activeProxy probe mode through settingsPlan', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final seen = <CatalogMap>[];
    String stored = jsonEncode({'version': 1, 'pingProtocol': 'activeProxy'});
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (call) async {
      if (call.method == 'getPreferences') return stored;
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(DesktopIntegration.channel, null));

    final integration = DesktopIntegration(
      settingsDomain: (op, payload) {
        expect(op, 'settingsPlan');
        seen.add(copyCatalog(payload));
        return settingsPlanDomain(op, payload);
      },
    );
    await integration.load();
    expect(integration.pingProtocol, 'proxy');
    expect(
      seen.any(
        (req) =>
            req['op'] == 'validate' &&
            catalogMap(req['settings'])['probeMode'] == 'activeProxy',
      ),
      isTrue,
    );

    // Unreadable legacy probe mode falls back to desktop's default "tcp".
    stored = jsonEncode({'version': 1, 'pingProtocol': 'bogusMode'});
    await integration.load();
    expect(integration.pingProtocol, 'tcp');
  });
}
