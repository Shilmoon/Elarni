import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/live_domain.dart';

void main() {
  final fixture = catalogMap(jsonDecode(
    File('native/elarni-domain/tests/fixtures/catalog_backup.json').readAsStringSync(),
  ));
  final cases = catalogList(fixture['cases']);

  CatalogMap compilableXrayConfig({int portA = 1081, int portB = 1082, bool withGroup = true}) => {
    'outbounds': [
      {'tag': 'one', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': portA}]}},
      if (withGroup) ...[
        {'tag': 'two', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': portB}]}},
        {'tag': 'PROXY', 'protocol': 'blackhole'},
      ],
    ],
    if (withGroup) ...{
      'elarniGroups': [
        {'name': 'PROXY', 'type': 'select', 'options': ['one', 'two'], 'selected': 'one'},
      ],
      'routing': {
        'rules': [{'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'PROXY'}],
      },
    },
  };
  CatalogMap xrayNode(String id, int port, {String? providerName, bool favorite = false,
      Map<String, String>? groupOverrides, String? ipPreference}) => {
    'id': id, 'name': id, 'format': 'xrayProfile',
    'config': compilableXrayConfig(portA: port, portB: port + 1, withGroup: groupOverrides != null),
    if (providerName != null) 'providerName': providerName,
    if (favorite) 'favorite': true,
    if (groupOverrides != null) 'groupOverrides': groupOverrides,
    if (ipPreference != null) 'ipPreference': ipPreference,
  };
  DesktopCatalog catalogWith(CatalogMap data, DomainRequest domain) => DesktopCatalog(
    {...DesktopCatalog.empty(), ...data}, (_, _) async => throw StateError('native'), domain,
  );
  DomainRequest contractDomain() => (op, payload) => switch (op) {
    'catalogBackup' => liveDomain(op, payload),
    'catalogIdentity' => {'identity': jsonEncode(payload)},
    'decodeRouting' => {'import': {'profile': jsonDecode(payload['content']! as String)}},
    'mergeManagedRouting' => {'routeModel': <String, Object?>{}},
    _ => throw StateError(op),
  };

  test('strict schemaVersion == 1 validation rejects malformed replies', () {
    final validExport = catalogMap(
      cases.firstWhere((c) => catalogMap(c['payload'])['op'] == 'exportPlan' && catalogMap(c['response'])['ok'] == true)['response'],
    );
    final validRestore = catalogMap(
      cases.firstWhere((c) => catalogMap(c['payload'])['op'] == 'restorePlan' && catalogMap(c['response'])['ok'] == true)['response'],
    );
    final invalid = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_backup'));
    for (final bad in [null, 0, 2, '1', true, 1.5]) {
      final catalog = catalogWith({}, (_, p) {
        final base = copyCatalog(p['op'] == 'exportPlan' ? validExport : validRestore);
        if (bad == null) {
          base.remove('schemaVersion');
        } else {
          base['schemaVersion'] = bad;
        }
        return base;
      });
      expect(() => catalog.backup(), invalid, reason: 'backup schemaVersion=$bad');
      expect(() => catalog.restoreBackup({'version': 1, 'subscriptions': <Object?>[], 'routes': <Object?>[], 'assignments': <String, String>{}}),
          invalid, reason: 'restore schemaVersion=$bad');
    }
  });

  test('pinned regression: hidden direct backup ID falls back to shown identity match', () {
    final device = catalogWith({
      'subscriptions': [{'id': 'mine', 'name': 'Mine', 'metadata': {'hideURL': false}, 'nodes': [xrayNode('dev-h', 1081)]}],
      'settings': const TunnelSettings(xrayTunEnabled: true, perAppMode: 'bypass', perAppProcesses: ['app.exe'], perAppTargets: {'app.exe': 'node:dev-h'}).toMap(),
    }, contractDomain());
    device.restoreBackup({
      'version': 1, 'selectedNodeId': 'other-shown', 'routes': <Object?>[], 'assignments': <String, String>{},
      'subscriptions': [
        {'id': 's1', 'name': 'S1', 'nodes': [xrayNode('other-shown', 1085)], 'hiddenNodes': [xrayNode('dev-h', 1086)]},
        {'id': 's2', 'name': 'S2', 'nodes': [xrayNode('shown-1', 1081), xrayNode('shown-2', 1081)], 'hiddenNodes': <Object?>[]},
      ],
    });
    final shown1Id = catalogList(device.sources[1]['nodes']).first['id']! as String;
    expect(device.settings.perAppTargets['app.exe'], 'node:$shown1Id');
    expect(device.missingPerAppTargets(device.settings), isEmpty);
  });

  test('cross-writer round-trip: Desktop, Android, and Apple writers restore group choice, providerProfile, assignments, renames, and hidden nodes', () {
    final writers = catalogList(catalogMap(jsonDecode(
      File('native/elarni-domain/tests/fixtures/catalog_backup_writers.json').readAsStringSync(),
    ))['writers']);
    expect(writers, hasLength(3));

    for (final w in writers) {
      final name = w['name']! as String;
      final catalog = catalogWith({}, contractDomain())..restoreBackup(copyCatalog(catalogMap(w['doc'])))..validate();
      final sub = catalog.sources.single, shown = catalogList(sub['nodes']), hidden = catalogList(sub['hiddenNodes']);
      expect([sub['manualRouting'], sub['status'], shown.length, hidden.length], [true, name == 'desktop' ? 'ready' : 'needsApproval', w['wantNodes'], 1], reason: name);
      expect([shown[0]['manualName'], shown[0]['name'], shown[0]['favorite'], shown[0]['ipPreference']],
          [w['wantName'], w['wantProvider'], true, w['wantIp']], reason: name);
      expect(catalogList(catalogMap(shown[0]['config'])['elarniGroups']).single['selected'], 'two', reason: name);
      expect(catalog.selected, w['wantSelected'] == true ? shown[0]['id'] : isNull, reason: name);
      expect(catalog.routes.length, w['wantRoutes'], reason: name);
      expect(catalog.routes[0]['source'], 'provider', reason: name);
      expect(catalog.routes[0]['original'], isNotNull, reason: name);
      expect(catalog.routes[0]['providerSubscriptionId'], sub['id'], reason: name);
      expect(catalog.assignments[sub['id']], catalog.routes[0]['id'], reason: name);
    }

    final desktopDoc = catalogMap(writers.first['doc']);
    final hiddenSel = catalogWith({}, contractDomain())..restoreBackup(copyCatalog(desktopDoc)..['selectedNodeId'] = 'desk-h1');
    expect(hiddenSel.selected, isNull);

    final baseline = catalogWith({}, contractDomain())..restoreBackup(copyCatalog(desktopDoc));
    final before = jsonEncode(baseline.data);
    expect(() => baseline.restoreBackup(copyCatalog(desktopDoc)..['assignments'] = {'missing': 'desk-r1'}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_backup')));
    expect(jsonEncode(baseline.data), before);
  });
}
