import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/headless.dart';
import 'package:elarni/tunnel_channel.dart';

import 'support/subscription_domain.dart';

void main() {
  final contract = catalogMap(
    jsonDecode(File('test/fixtures/desktop_snapshot_contract.json').readAsStringSync()),
  );
  final subContract = catalogMap(contract['subscriptions']);
  final routeContract = catalogMap(contract['routingProfiles']);
  final canonicalStatuses = Set<String>.from(subContract['canonicalStatuses']! as List);
  final requiredGroupFields = List<String>.from(subContract['requiredGroupFields']! as List);
  final requiredNodeFields = List<String>.from(subContract['requiredNodeFields']! as List);
  final canonicalSources = Set<String>.from(routeContract['canonicalSources']! as List);
  final requiredProfileFields = List<String>.from(routeContract['requiredProfileFields']! as List);

  DesktopCatalog makeCatalog() => DesktopCatalog(
    DesktopCatalog.empty(),
    (_, _) async => throw StateError('unexpected native call'),
    (operation, payload) =>
        subscriptionDomain(operation, payload) ??
        switch (operation) {
          'profileEndpoints' => {'endpoints': <Object?>[], 'probeLanes': ['example.com']},
          'serverLocation' => {
            'locations': [
              for (final name in payload['names']! as List)
                {'code': name == 'Germany' ? 'DE' : null, 'russianEntry': false, 'displayName': name},
            ],
          },
          _ => throw StateError(operation),
        },
    clock: () => DateTime.fromMillisecondsSinceEpoch(1700000000 * 1000),
  );

  void seedStatuses(DesktopCatalog catalog, List<CatalogMap> statusCases, {bool includeNodes = false}) {
    for (final item in statusCases) {
      final name = item['name']! as String;
      final stored = catalogMap(item['desktopStored']);
      catalog.putSource({
        'id': 'sub-$name',
        'name': 'Sub $name',
        'url': 'https://fixture.invalid/$name',
        'format': 'source',
        'status': stored['status'],
        'refreshError': stored['refreshError'],
        'nodes': includeNodes && name == 'ready'
            ? [
                {
                  'id': 'node-xray',
                  'name': 'Germany',
                  'format': 'xrayProfile',
                  'config': {
                    'outbounds': [
                      {
                        'protocol': 'vless',
                        'settings': {'address': '192.0.2.1', 'port': 443},
                        'streamSettings': {'network': 'tcp', 'security': 'tls'},
                      },
                    ],
                  },
                },
                {
                  'id': 'node-tg',
                  'name': 'Telegram Proxy',
                  'format': 'telegram',
                  'config': {'url': 'tg://proxy?server=192.0.2.2&port=443&secret=00000000000000000000000000000000'},
                },
              ]
            : <Object?>[],
      });
    }
    if (includeNodes) catalog.data['selectedNodeId'] = 'node-xray';
  }

  test('DesktopCatalog.snapshot() emits canonical statuses and required fields while keeping disk format', () {
    final catalog = makeCatalog();
    final statusCases = catalogList(subContract['statusCases']);
    seedStatuses(catalog, statusCases, includeNodes: true);

    final raw = catalog.snapshot();
    final groups = catalogList(raw['subscriptions']);
    expect(groups, hasLength(statusCases.length));
    for (var i = 0; i < statusCases.length; i++) {
      final item = statusCases[i];
      final name = item['name']! as String;
      final group = groups[i];
      expect(group.keys, containsAll(requiredGroupFields), reason: name);
      expect(group['status'], item['expectedStatus'], reason: name);
      expect(canonicalStatuses, contains(group['status']));
      expect(catalog.source('sub-$name')['status'], catalogMap(item['desktopStored'])['status']);
      for (final node in catalogList(group['nodes'])) {
        expect(node.keys, containsAll(requiredNodeFields), reason: '${node['id']}');
      }
    }

    final parsed = SubscriptionSnapshot.fromMap(raw);
    expect([for (final g in parsed.subscriptions) g.status], [for (final c in statusCases) c['expectedStatus']]);
    expect(parsed.subscriptions.first.nodes, hasLength(2));
  });

  test('DesktopCatalog.routingSnapshot() emits canonical source, managedStatus, and managed errors while keeping disk format', () {
    final catalog = makeCatalog();
    final managedCases = catalogList(routeContract['managedCases']);
    for (final item in managedCases) {
      final name = item['name']! as String;
      final owner = item['providerSubscriptionId'] as String?;
      final lists = catalogList(item['lists']);
      catalog.putRoute({
        'id': 'route-$name',
        'name': 'Route $name',
        'source': owner == null ? 'local' : 'provider',
        'providerSubscriptionId': owner,
        'edited': false,
        'enabled': true,
        'profile': {
          'Name': 'Route $name',
          'ManagedSources': [
            for (final list in lists)
              {'id': list['id'], 'url': list['url'], 'destination': 'direct', 'matchMode': 'exact'},
          ],
        },
        'routeModel': <String, Object?>{},
        'managedApprovalRequired': [for (final list in lists) if (list['error'] == 'authorization') list['url']],
        'managedError': item['desktopManagedError'],
        'managedStatus': [
          for (final list in lists)
            if (list['lastSuccessfulFetch'] != null)
              {'id': list['id'], 'lastSuccessfulFetch': list['lastSuccessfulFetch']},
        ],
      });
    }

    final raw = catalog.routingSnapshot();
    final profiles = catalogList(raw['profiles']);
    expect(profiles, hasLength(managedCases.length));
    final parsed = RoutingSnapshot.fromMap(raw);
    for (var i = 0; i < managedCases.length; i++) {
      final item = managedCases[i];
      final name = item['name']! as String;
      final owner = item['providerSubscriptionId'] as String?;
      final wire = profiles[i];
      final parsedProfile = parsed.profiles[i];
      expect(wire.keys, containsAll(requiredProfileFields), reason: name);
      expect(wire['source'], item['expectedSource'], reason: name);
      expect(canonicalSources, contains(wire['source']));
      expect(wire['managedErrorCode'], item['expectedManagedErrorCode'], reason: name);
      expect(wire['managedError'], item['expectedManagedError'], reason: name);
      expect(catalog.route('route-$name')['source'], owner == null ? 'local' : 'provider');

      final statusList = catalogList(wire['managedStatus']);
      final expectedStatus = catalogList(item['expectedManagedStatus']);
      final inputLists = catalogList(item['lists']);
      expect(statusList, hasLength(expectedStatus.length), reason: name);
      expect(parsedProfile.source, item['expectedSource'], reason: name);
      expect(parsedProfile.fromSubscription, item['expectedSource'] == 'subscription', reason: name);
      expect(parsedProfile.managedErrorCode, item['expectedManagedErrorCode'], reason: name);
      expect(parsedProfile.managedError, item['expectedManagedError'], reason: name);
      expect(parsedProfile.managedStatus, hasLength(expectedStatus.length), reason: name);
      for (var j = 0; j < expectedStatus.length; j++) {
        expect(statusList[j]['id'], expectedStatus[j]['id']);
        expect(statusList[j]['error'], expectedStatus[j]['error']);
        expect(statusList[j]['lastSuccessfulFetch'], (inputLists[j]['lastSuccessfulFetch'] as num?)?.toDouble());
        expect(parsedProfile.managedStatus[j].id, expectedStatus[j]['id']);
        expect(parsedProfile.managedStatus[j].error, expectedStatus[j]['error']);
      }
    }
  });

  test('TunnelChannel parsers accept canonical and legacy desktop snapshot inputs', () {
    for (final legacy in catalogList(subContract['legacyInputs'])) {
      expect(
        SubscriptionGroup.fromMap({
          'id': 'legacy', 'name': 'Legacy', 'status': legacy['status'], 'refreshError': legacy['refreshError'],
        }).status,
        legacy['expectedStatus'],
      );
    }
    final legacyOpts = catalogMap(subContract['legacyFetchOptions']);
    expect(
      SubscriptionGroup.fromMap({'id': 'opts', 'name': 'Opts', 'status': 'ready', 'fetchOptions': legacyOpts['input']}).fetchOptions,
      legacyOpts['expected'],
    );
    for (final item in catalogList(routeContract['sourceCases'])) {
      final profile = RoutingProfile.fromMap({
        'id': 'r', 'name': 'R', 'source': item['inputSource'], 'providerSubscriptionId': item['providerSubscriptionId'],
        'edited': false, 'enabled': true, 'geofileStatus': 'ready', 'json': '{}',
      });
      expect(profile.source, item['expectedSource'], reason: '${item['name']}');
      expect(profile.fromSubscription, item['expectedFromSubscription'], reason: '${item['name']}');
    }
    for (final legacy in catalogList(routeContract['legacyInputs'])) {
      final profile = RoutingProfile.fromMap(catalogMap(legacy['profile']));
      final name = legacy['name']! as String;
      expect(profile.source, legacy['expectedSource'], reason: name);
      expect(profile.managedErrorCode, legacy['expectedManagedErrorCode'], reason: name);
      expect(profile.managedError, legacy['expectedManagedError'], reason: name);
      expect(profile.managedStatus, hasLength(legacy['expectedManagedStatusCount']! as int), reason: name);
    }
  });

  test('HeadlessControl profiles() and call() preserve the canonical snapshot contract', () async {
    final projection = catalogMap(contract['cliProfilesProjection']);
    final fixtureControl = HeadlessControl((method, _) async => method == 'subscriptions' ? catalogMap(projection['snapshot']) : throw StateError(method));
    expect(await fixtureControl.profiles(), projection['expected']);

    final catalog = makeCatalog();
    final statusCases = catalogList(subContract['statusCases']);
    seedStatuses(catalog, statusCases);
    catalog.putRoute({
      'id': 'r-managed', 'name': 'Provider route', 'source': 'provider', 'providerSubscriptionId': 'sub-ready',
      'edited': false, 'enabled': true,
      'profile': {
        'Name': 'Provider route',
        'ManagedSources': [{'id': 'gated', 'url': 'https://fixture.invalid/gated.txt', 'destination': 'direct', 'matchMode': 'exact'}],
      },
      'routeModel': <String, Object?>{},
      'managedApprovalRequired': ['https://fixture.invalid/gated.txt'],
      'managedError': 'approval_required',
    });
    final live = HeadlessControl((method, _) async => switch (method) {
      'subscriptions' => catalog.snapshot(),
      'routingProfiles' => catalog.routingSnapshot(),
      _ => throw StateError(method),
    });
    final expectedStatuses = [for (final item in statusCases) item['expectedStatus']];
    expect([for (final g in catalogList((await live.profiles())['subscriptions'])) g['status']], expectedStatuses);
    expect([for (final g in catalogList((await live.call('subscriptions'))['subscriptions'])) g['status']], expectedStatuses);
    final route = catalogList((await live.call('routingProfiles'))['profiles']).single;
    expect(route['source'], 'subscription');
    expect(route['managedErrorCode'], 'approval_required');
    expect(route['managedError'], desktopManagedApprovalMessage);
    expect(route['managedStatus'], [{'id': 'gated', 'lastSuccessfulFetch': null, 'error': 'authorization'}]);
  });
}
