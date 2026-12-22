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
}
