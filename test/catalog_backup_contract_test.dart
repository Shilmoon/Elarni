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

  test('golden fixture has schemaVersion 1, 30+ cases, and parity with fake', () {
    expect(fixture['schemaVersion'], 1);
    expect(cases.length, greaterThanOrEqualTo(30));
    for (final entry in cases) {
      expect(entry['operation'], 'catalogBackup');
      final response = catalogMap(entry['response']);
      expect(response['schemaVersion'], 1, reason: entry['name'] as String?);
      expect(liveDomain('catalogBackup', catalogMap(entry['payload'])), equals(response), reason: entry['name'] as String?);
    }
  });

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
    final xrayCfg = compilableXrayConfig();
    final tgCfg = {'url': 'tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f'};
    final routeProfile = {
      'Name': 'Shared Rules', 'GlobalProxy': true, 'BlockSites': ['example.invalid'],
      'RemoteDNSType': 'DoU', 'DomesticDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1', 'DomesticDNSIP': '1.1.1.1',
    };
    final writers = <String, ({CatalogMap doc, String wantManual, String wantProvider, String? wantSelected, String? wantIp, int wantNodes, int wantRoutes, String wantStatus})>{
      'desktop': (
        doc: {
          'version': 1, 'selectedNodeId': 'desk-n1',
          'subscriptions': [{
            'id': 'desk-local', 'name': 'My servers', 'manualRouting': true,
            'nodes': [
              {'id': 'desk-n1', 'name': 'Custom NL', 'providerName': 'NL-1', 'format': 'xrayProfile', 'config': xrayCfg, 'groupOverrides': {'PROXY': 'two'}, 'ipPreference': 'ipv6', 'favorite': true},
              {'id': 'desk-tg', 'name': 'TG', 'format': 'telegram', 'config': tgCfg},
            ],
            'hiddenNodes': [{'id': 'desk-h1', 'name': 'Hidden NL', 'format': 'xrayProfile', 'config': xrayCfg}],
          }],
          'routes': [{'id': 'desk-r1', 'profile': routeProfile, 'providerProfile': routeProfile, 'providerSubscriptionId': 'desk-local', 'enabled': true, 'edited': true}],
          'assignments': {'desk-local': 'desk-r1'},
        },
        wantManual: 'Custom NL', wantProvider: 'NL-1', wantSelected: 'desk-n1', wantIp: 'ipv6', wantNodes: 2, wantRoutes: 1, wantStatus: 'ready',
      ),
      'android': (
        doc: {
          'version': 1, 'selectedNodeId': null,
          'subscriptions': [{
            'id': 'and-remote', 'name': 'Provider', 'url': 'https://provider.invalid/sub', 'shareLink': 'https://provider.invalid/sub',
            'fallbackHosts': ['fallback.invalid'], 'fetchOptions': {'userAgent': 'Elarni/1.0', 'refreshHours': '12'}, 'manualRouting': true,
            'nodes': [
              {'id': 'and-n1', 'name': 'Renamed', 'providerName': 'Orig', 'format': 'xrayProfile', 'config': xrayCfg, 'groupOverrides': {'PROXY': 'two'}, 'ipPreference': 'ipv4', 'favorite': true},
            ],
            'hiddenNodes': [{'id': 'and-h1', 'name': 'Hidden', 'format': 'xrayProfile', 'config': xrayCfg}],
          }],
          'routes': [
            {'id': 'and-r1', 'profile': routeProfile, 'providerProfile': routeProfile, 'providerSubscriptionId': 'and-remote', 'enabled': true, 'edited': false},
            {'id': 'and-r2', 'profile': routeProfile, 'enabled': false, 'edited': true},
          ],
          'assignments': {'and-remote': 'and-r1'},
        },
        wantManual: 'Renamed', wantProvider: 'Orig', wantSelected: null, wantIp: 'ipv4', wantNodes: 1, wantRoutes: 2, wantStatus: 'needsApproval',
      ),
      'apple': (
        doc: {
          'version': 1, 'selectedNodeId': 'app-n1',
          'subscriptions': [{
            'id': 'app-sub', 'name': 'Apple Sub', 'url': 'https://provider.invalid/feed', 'fallbackHosts': <String>[], 'fetchOptions': <String, String>{}, 'manualRouting': true,
            'nodes': [
              {'id': 'app-n1', 'name': 'My Apple Node', 'providerName': 'NL-Apple', 'format': 'xrayProfile', 'config': xrayCfg, 'groupOverrides': {'PROXY': 'two'}, 'ipPreference': null, 'favorite': true},
              {'id': 'app-tg', 'name': 'TG', 'format': 'telegram', 'config': tgCfg, 'groupOverrides': <String, String>{}, 'ipPreference': null},
            ],
            'hiddenNodes': [{'id': 'app-h1', 'name': 'Hidden Apple', 'format': 'xrayProfile', 'config': xrayCfg, 'groupOverrides': <String, String>{}, 'ipPreference': null}],
          }],
          'routes': [{'id': 'app-r1', 'profile': routeProfile, 'providerProfile': routeProfile, 'providerSubscriptionId': 'app-sub', 'enabled': true, 'edited': true}],
          'assignments': {'app-sub': 'app-r1'},
        },
        wantManual: 'My Apple Node', wantProvider: 'NL-Apple', wantSelected: 'app-n1', wantIp: null, wantNodes: 2, wantRoutes: 1, wantStatus: 'needsApproval',
      ),
    };

    for (final entry in writers.entries) {
      final w = entry.value;
      final catalog = catalogWith({}, contractDomain())..restoreBackup(copyCatalog(w.doc))..validate();
      final sub = catalog.sources.single, shown = catalogList(sub['nodes']), hidden = catalogList(sub['hiddenNodes']);
      expect([sub['manualRouting'], sub['status'], shown.length, hidden.length], [true, w.wantStatus, w.wantNodes, 1], reason: entry.key);
      expect([shown[0]['manualName'], shown[0]['name'], shown[0]['favorite'], shown[0]['ipPreference']],
          [w.wantManual, w.wantProvider, true, w.wantIp], reason: entry.key);
      expect(catalogList(catalogMap(shown[0]['config'])['elarniGroups']).single['selected'], 'two', reason: entry.key);
      expect(catalog.selected, w.wantSelected == null ? isNull : shown[0]['id'], reason: entry.key);
      expect(catalog.routes.length, w.wantRoutes, reason: entry.key);
      expect(catalog.routes[0]['source'], 'provider', reason: entry.key);
      expect(catalog.routes[0]['original'], isNotNull, reason: entry.key);
      expect(catalog.routes[0]['providerSubscriptionId'], sub['id'], reason: entry.key);
      expect(catalog.assignments[sub['id']], catalog.routes[0]['id'], reason: entry.key);
    }

    final desktopDoc = writers['desktop']!.doc;
    final hiddenSel = catalogWith({}, contractDomain())..restoreBackup(copyCatalog(desktopDoc)..['selectedNodeId'] = 'desk-h1');
    expect(hiddenSel.selected, isNull);

    final baseline = catalogWith({}, contractDomain())..restoreBackup(copyCatalog(desktopDoc));
    final before = jsonEncode(baseline.data);
    expect(() => baseline.restoreBackup(copyCatalog(desktopDoc)..['assignments'] = {'missing': 'desk-r1'}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_backup')));
    expect(jsonEncode(baseline.data), before);
  });
}
