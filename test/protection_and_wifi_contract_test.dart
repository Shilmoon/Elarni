import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> _loadFixture() {
  var dir = Directory.current.absolute;
  for (var i = 0; i < 8; i++) {
    final file = File(
      '${dir.path}/native/elarni-domain/tests/fixtures/protection_and_wifi.json',
    );
    if (file.existsSync()) {
      final decoded = jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
      if (decoded['schemaVersion'] != 1) {
        throw StateError(
          'unexpected protection_and_wifi.json schemaVersion: ${decoded['schemaVersion']}',
        );
      }
      return decoded;
    }
    final parent = dir.parent;
    if (parent.path == dir.path) break;
    dir = parent;
  }
  throw StateError(
    'native/elarni-domain/tests/fixtures/protection_and_wifi.json not found',
  );
}

KillSwitchLevel _parseLevel(String value) => switch (value) {
  'off' => KillSwitchLevel.off,
  'standard' => KillSwitchLevel.standard,
  'strict' => KillSwitchLevel.strict,
  _ => fail('unknown kill switch level: $value'),
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('TunnelSettings replays shared protection_and_wifi.json killSwitchCases', () {
    final fixture = _loadFixture();
    expect(fixture['schemaVersion'], 1);
    final cases = (fixture['killSwitchCases']! as List)
        .cast<Map<String, Object?>>();
    expect(cases, isNotEmpty);

    var deriveCount = 0;
    var transitionCount = 0;
    var downgradeCount = 0;

    for (final testCase in cases) {
      final name = testCase['name']! as String;
      final kind = testCase['kind']! as String;
      final expected = testCase['expect']! as Map<String, Object?>;
      final expectedLevel = _parseLevel(expected['level']! as String);
      final expectedRetains = expected['retainsProtection']! as bool;

      switch (kind) {
        case 'derive':
          deriveCount++;
          final map = <String, Object?>{
            'includeAllNetworks': testCase['includeAllNetworks']! as bool,
          };
          final rawProtect = testCase['protectOnFailure'];
          if (rawProtect != null) {
            map['protectOnFailure'] = rawProtect as bool;
          }
          final settings = TunnelSettings.fromMap(map);
          expect(settings.killSwitchLevel, expectedLevel, reason: name);
          expect(
            settings.includeAllNetworks || settings.protectOnFailure,
            expectedRetains,
            reason: name,
          );
          // Explicit null value in a serialized map behaves identically to an omitted key.
          final withExplicitNull = TunnelSettings.fromMap({
            'includeAllNetworks': testCase['includeAllNetworks']! as bool,
            'protectOnFailure': rawProtect,
          });
          expect(
            withExplicitNull.killSwitchLevel,
            expectedLevel,
            reason: '$name (explicit null)',
          );
        case 'transition':
          transitionCount++;
          final initial = testCase['initial']! as Map<String, Object?>;
          var settings = TunnelSettings.fromMap({
            'includeAllNetworks': initial['includeAllNetworks']! as bool,
            'protectOnFailure': initial['protectOnFailure'],
          });
          for (final rawStep in (testCase['steps']! as List).cast<String>()) {
            settings = settings.withKillSwitchLevel(_parseLevel(rawStep));
          }
          final expectedIncludeAll = expected['includeAllNetworks']! as bool;
          final expectedProtect = expected['protectOnFailure'] == true;
          expect(settings.killSwitchLevel, expectedLevel, reason: name);
          expect(
            settings.includeAllNetworks,
            expectedIncludeAll,
            reason: name,
          );
          expect(settings.protectOnFailure, expectedProtect, reason: name);
          expect(
            settings.includeAllNetworks || settings.protectOnFailure,
            expectedRetains,
            reason: name,
          );
          final roundTripped = TunnelSettings.fromMap(settings.toMap());
          expect(roundTripped.killSwitchLevel, expectedLevel, reason: name);
          expect(
            roundTripped.includeAllNetworks,
            expectedIncludeAll,
            reason: name,
          );
          expect(roundTripped.protectOnFailure, expectedProtect, reason: name);
        case 'versionDowngrade':
          downgradeCount++;
          final chosen = const TunnelSettings().withKillSwitchLevel(
            _parseLevel(testCase['chosenLevel']! as String),
          );
          // Simulate an older release dropping the unknown protectOnFailure key on save.
          final savedByOldBuild = Map<String, Object?>.from(chosen.toMap())
            ..remove('protectOnFailure');
          final reloaded = TunnelSettings.fromMap(savedByOldBuild);
          expect(reloaded.killSwitchLevel, expectedLevel, reason: name);
          expect(
            reloaded.includeAllNetworks,
            expected['includeAllNetworks']! as bool,
            reason: name,
          );
          expect(
            reloaded.protectOnFailure,
            expected['protectOnFailure'] == true,
            reason: name,
          );
          expect(
            reloaded.includeAllNetworks || reloaded.protectOnFailure,
            expectedRetains,
            reason: name,
          );
        default:
          fail('unexpected killSwitchCases kind: $kind');
      }
    }

    expect(deriveCount, 6);
    expect(transitionCount, greaterThanOrEqualTo(6));
    expect(downgradeCount, 3);
  });

  test('DesktopProxy replays shared protection_and_wifi.json wifiTrustCases', () async {
    final fixture = _loadFixture();
    expect(fixture['schemaVersion'], 1);
    final cases = (fixture['wifiTrustCases']! as List)
        .cast<Map<String, Object?>>();
    expect(cases.length, greaterThanOrEqualTo(10));

    Future<Process> noCore(String _) =>
        Future.error(const ProcessException('unused-core', []));

    Future<void> verifyCase(Map<String, Object?> testCase) async {
      final name = testCase['name']! as String;
      final trusted = (testCase['trusted']! as List).cast<String>();
      final ssid = testCase['ssid'] as String?;
      final denied = testCase['desktopDenied']! as bool;
      final expectConnect = testCase['expectConnect']! as bool;

      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (_, _) async => {},
        (_, _) => {},
      );
      catalog.putSource({
        'id': 'source',
        'name': 'source',
        'format': 'source',
        'status': 'ready',
        'nodes': [
          {'id': 'node', 'name': 'node', 'format': 'xrayProfile', 'config': {}},
        ],
      });
      catalog.data['selectedNodeId'] = 'node';
      catalog.data['settings'] = TunnelSettings(
        connectOnUntrustedWiFi: true,
        trustedWiFiNetworks: trusted,
      ).toMap();

      final intents = <bool>[];
      var reads = 0;
      final reading = (name: ssid, denied: denied);
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        startProcess: noCore,
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {
              'revision': '1',
              'catalog': {'version': 1, 'committed': copyCatalog(catalog.data)},
            };
          }
          if (method == 'saveCatalog') {
            intents.add(
              catalogMap(
                    catalogMap(payload['catalog'])['committed'],
                  )['connectionIntent'] ==
                  true,
            );
          }
          return {'revision': '2'};
        },
        platformIO: (_, _) async => {},
        wifiNetwork: () async {
          reads++;
          return reading;
        },
        wifiInterval: const Duration(milliseconds: 10),
      );

      try {
        await proxy.request('state');
        if (expectConnect) {
          for (var i = 0; i < 200 && !intents.contains(true); i++) {
            await Future<void>.delayed(const Duration(milliseconds: 15));
          }
          expect(intents, contains(true), reason: name);
        } else {
          // Wait for at least two full Wi-Fi readings so the first evaluation has settled.
          for (var i = 0; i < 200 && reads < 2; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 15));
          }
          expect(reads, greaterThanOrEqualTo(2), reason: name);
          expect(intents, isNot(contains(true)), reason: name);
        }
      } finally {
        await proxy.dispose();
      }
    }

    await Future.wait(cases.map(verifyCase));
  });
}
