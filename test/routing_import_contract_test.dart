import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/live_domain.dart';

/// Replays routing_import.json through DesktopCatalog; Android (RoutingImportContractTest.kt)
/// and the Mac (SubscriptionChecks.swift) replay the same cases.
void main() {
  final fixture = catalogMap(
    jsonDecode(File('native/elarni-domain/tests/fixtures/routing_import.json').readAsStringSync()),
  );
  final downloads = catalogMap(fixture['downloads']);
  for (final entry in catalogList(fixture['cases'])) {
    test('a repeated routing import: ${entry['name']}', () {
      final catalog = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, liveDomain);
      final provider = entry['provider']! as bool ? 'sub-1' : null;
      String import(String lists) => catalog.importRouting(
        jsonEncode({...catalogMap(fixture['profile']), 'ManagedSources': entry[lists]}),
        provider: provider,
      )!;

      final id = import('before');
      catalog.putRoute({
        ...catalog.route(id),
        'enabled': entry['enabled'],
        'lists': {
          for (final list in catalogList(entry['before'])) list['id']! as String: downloads[list['id']],
        },
      });
      expect(import('after'), id);

      expect(catalog.route(id)['enabled'], entry['enabled']);
      expect(catalog.route(id)['lists'], {
        for (final list in entry['kept']! as List) list: downloads[list],
      });
    });
  }
  for (final entry in catalogList(fixture['assignments'])) {
    test("a provider's routing: ${entry['name']}", () {
      final catalog = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, liveDomain);
      catalog.putSource({'id': 'sub-1', 'name': 'Feed', 'nodes': <Object?>[]});
      final json = jsonEncode(fixture['profile']);
      final encoded = base64Encode(utf8.encode(json));
      for (final step in entry['steps']! as List) {
        if (step == 'clear') {
          catalog.assignRouting('sub-1', null);
          continue;
        }
        catalog.importRouting(switch (step) {
          'json' => json,
          'off' => 'happ://routing/off',
          _ => 'happ://routing/$step/$encoded',
        }, provider: 'sub-1');
      }
      final own = catalog.routes.singleWhere((route) => route['providerSubscriptionId'] == 'sub-1');
      expect(catalog.assignments['sub-1'], entry['assigned']! as bool ? own['id'] : null);
    });
  }
}
