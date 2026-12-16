import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

/// Pure Dart stand-in for `catalogBackup` used by unit tests without the native
/// library; verified below against every case in `catalog_backup.json`.
CatalogMap fakeCatalogBackup(CatalogMap payload) {
  final op = payload['op'];
  if (op == 'exportPlan') {
    final includedIds = <String>[], excluded = <CatalogMap>[];
    final includedSet = <String>{}, shownNodes = <String>{}, excludedSet = <String>{};
    for (final sub in catalogList(payload['subscriptions'])) {
      final id = sub['id']! as String, hide = sub['hideUrl'] as bool?;
      final reason = hide == true || sub['hasHiddenLocalNode'] == true
          ? 'sharing_disabled'
          : sub['isLocal'] != true && hide == null
          ? 'sharing_refresh_required'
          : null;
      if (reason != null) {
        excludedSet.add(id);
        excluded.add({'id': id, 'name': sub['name']! as String, 'reason': reason});
      } else {
        includedSet.add(id);
        includedIds.add(id);
        shownNodes.addAll((sub['shownNodeIds']! as List).cast<String>());
      }
    }
    final keptRoutes = <String>[], keptRouteSet = <String>{};
    for (final route in catalogList(payload['routes'])) {
      final p = route['providerSubscriptionId'] as String?;
      if (p != null && p.isNotEmpty && excludedSet.contains(p)) continue;
      keptRouteSet.add(route['id']! as String);
      keptRoutes.add(route['id']! as String);
    }
    if (includedIds.isEmpty && keptRoutes.isEmpty && excluded.isNotEmpty) {
      return {
        'schemaVersion': 1, 'ok': false, 'error': excluded.first['reason'],
        'includedSourceIds': <String>[], 'excluded': excluded,
        'keptRouteIds': <String>[], 'keptAssignments': <String, String>{}, 'selectedNodeId': null,
      };
    }
    final sel = payload['selectedNodeId'] as String?;
    return {
      'schemaVersion': 1, 'ok': true, 'error': null,
      'includedSourceIds': includedIds, 'excluded': excluded, 'keptRouteIds': keptRoutes,
      'keptAssignments': {
        for (final e in catalogMap(payload['assignments'] ?? const {}).entries)
          if (e.value is String && includedSet.contains(e.key) && keptRouteSet.contains(e.value))
            e.key: e.value! as String,
      },
      'selectedNodeId': sel != null && sel.isNotEmpty && shownNodes.contains(sel) ? sel : null,
    };
  }
  if (op != 'restorePlan') throw StateError('unexpected catalogBackup op: $op');
  CatalogMap invalid() => {
    'schemaVersion': 1, 'ok': false, 'error': 'invalid_backup',
    'sourceIdMap': <String, String>{}, 'shownNodeIdMap': <String, String>{},
    'allNodeIdMap': <String, String>{}, 'routeIdMap': <String, String>{},
    'routeProviderMap': <String, String>{}, 'assignments': <String, String>{},
    'manualRoutingSourceIds': <String>[], 'selectedNodeId': null,
    'restoredTargetNodeIds': <String, String>{}, 'remappedPerAppTargets': <String, String>{},
    'movedApps': <String>[],
  };
  final seenHostIds = <String>{};
  bool validIds(List<String> ids, int n) =>
      ids.length == n && ids.every((s) => s.isNotEmpty && seenHostIds.add(s));
  final subs = catalogList(payload['subscriptions']), routes = catalogList(payload['routes']);
  final host = catalogMap(payload['hostIds']);
  final hSrc = (host['sourceIds']! as List).cast<String>();
  final hNode = (host['nodeIds']! as List).cast<String>();
  final hRoute = (host['routeIds']! as List).cast<String>();
  final total = subs.fold<int>(0, (s, e) => s + catalogList(e['nodes']).length + catalogList(e['hiddenNodes']).length);
  if (!validIds(hSrc, subs.length) || !validIds(hNode, total) || !validIds(hRoute, routes.length)) return invalid();
  final srcMap = <String, String>{}, shownMap = <String, String>{}, allMap = <String, String>{};
  final manual = <String>[], shownXray = <String, String>{}, byIdent = <String, String>{};
  var nc = 0;
  for (var i = 0; i < subs.length; i++) {
    final s = subs[i], oid = s['id']! as String;
    if (oid.isEmpty || srcMap.containsKey(oid)) return invalid();
    final nid = srcMap[oid] = hSrc[i];
    if (s['manualRouting'] == true) manual.add(nid);
    for (final n in catalogList(s['nodes'])) {
      final id = n['id']! as String;
      if (id.isEmpty || allMap.containsKey(id)) return invalid();
      final nn = shownMap[id] = allMap[id] = hNode[nc++];
      if (n['format'] == 'xrayProfile') {
        shownXray[id] = nn;
        final ident = n['identity'] as String?;
        if (ident != null && ident.isNotEmpty) byIdent.putIfAbsent(ident, () => nn);
      }
    }
    for (final n in catalogList(s['hiddenNodes'])) {
      final id = n['id']! as String;
      if (id.isEmpty || allMap.containsKey(id)) return invalid();
      allMap[id] = hNode[nc++];
    }
  }
  final routeMap = <String, String>{}, provMap = <String, String>{};
  for (var i = 0; i < routes.length; i++) {
    final r = routes[i], oid = r['id']! as String;
    if (oid.isEmpty || routeMap.containsKey(oid)) return invalid();
    final nid = routeMap[oid] = hRoute[i];
    final p = r['providerSubscriptionId'] as String?;
    if (p != null && p.isNotEmpty && srcMap[p] != null) provMap[nid] = srcMap[p]!;
  }
  final assigns = <String, String>{};
  for (final e in catalogMap(payload['assignments'] ?? const {}).entries) {
    final ns = srcMap[e.key], nr = e.value is String ? routeMap[e.value] : null;
    if (ns == null || nr == null) return invalid();
    assigns[ns] = nr;
  }
  final prevById = <String, CatalogMap>{};
  for (final n in catalogList(payload['previousNodes'])) {
    prevById.putIfAbsent(n['id']! as String, () => n);
  }
  String? resolve(String oldId) {
    if (oldId.isEmpty) return null;
    if (shownXray[oldId] case final direct?) return direct;
    final prev = prevById[oldId];
    final ident = prev?['format'] == 'xrayProfile' ? prev!['identity'] as String? : null;
    return ident != null && ident.isNotEmpty ? byIdent[ident] : null;
  }
  final targetIds = <String, String>{}, remapped = <String, String>{}, moved = <String>[];
  for (final id in (payload['perAppServerIds'] as List? ?? const []).cast<String>()) {
    if (resolve(id) case final found?) targetIds[id] = found;
  }
  if (payload['perAppTargets'] case final Map targets) {
    for (final e in targets.entries) {
      final app = e.key as String, val = e.value as String;
      if (!val.startsWith('node:')) {
        remapped[app] = val;
      } else if (resolve(val.substring(5)) case final found?) {
        targetIds[val.substring(5)] = found;
        remapped[app] = 'node:$found';
      } else {
        remapped[app] = 'routing';
        moved.add(app);
      }
    }
  }
  final rank = <String, int>{};
  for (final (i, p) in (payload['perAppProcesses'] as List? ?? const []).cast<String>().indexed) {
    rank.putIfAbsent(p, () => i);
  }
  moved.sort((a, b) => (rank[a] ?? 1 << 30).compareTo(rank[b] ?? 1 << 30) != 0
      ? (rank[a] ?? 1 << 30).compareTo(rank[b] ?? 1 << 30)
      : a.compareTo(b));
  final sel = payload['selectedNodeId'] as String?;
  return {
    'schemaVersion': 1, 'ok': true, 'error': null,
    'sourceIdMap': srcMap, 'shownNodeIdMap': shownMap, 'allNodeIdMap': allMap,
    'routeIdMap': routeMap, 'routeProviderMap': provMap, 'assignments': assigns,
    'manualRoutingSourceIds': manual,
    'selectedNodeId': sel != null && sel.isNotEmpty ? shownXray[sel] : null,
    'restoredTargetNodeIds': targetIds, 'remappedPerAppTargets': remapped, 'movedApps': moved,
  };
}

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
    'catalogBackup' => fakeCatalogBackup(payload),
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
      expect(fakeCatalogBackup(catalogMap(entry['payload'])), equals(response), reason: entry['name'] as String?);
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
