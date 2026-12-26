import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'support/fake_core.dart';
import 'support/live_domain.dart';

Matcher _throwsCode(String code) =>
    throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

Map<String, Object?> _loadFixture() =>
    jsonDecode(
          File(
            'native/elarni-domain/tests/fixtures/subscription_fetch_options.json',
          ).readAsStringSync(),
        )
        as Map<String, Object?>;

void main() {
  test('SubscriptionGroup.validFallbackHost matches shared fixture', () {
    final hostCases = (_loadFixture()['fallbackHostCases']! as List)
        .cast<Map<String, Object?>>();
    expect(hostCases, isNotEmpty);
    for (final item in hostCases) {
      final host = item['host']! as String;
      expect(
        SubscriptionGroup.validFallbackHost(host),
        item['valid']! as bool,
        reason: 'fallbackHost ${jsonEncode(host)}',
      );
    }
  });

  test('DesktopProxy updateSubscriptionFetchOptions replays shared fixture', () async {
    final desktopCases = [
      for (final item in (_loadFixture()['cases']! as List).cast<Map<String, Object?>>())
        if (catalogMap(item['payload'])['requireFallbackHosts'] == false &&
            catalogMap(item['payload'])['deduplicateFallbackHosts'] == true &&
            !catalogMap(item['payload']).containsKey('fallbackHosts'))
          item,
    ];
    expect(desktopCases, isNotEmpty);
    final replies = {
      for (final item in desktopCases)
        canonicalJsonEncode(item['payload']): catalogMap(item['response']),
    };

    const sourceId = 'sub-1';
    const sourceUrl = 'https://provider.example/feed';
    var committed = DesktopCatalog.empty()
      ..['subscriptions'] = [
        {
          'id': sourceId,
          'name': 'Fixture',
          'url': sourceUrl,
          'format': 'source',
          'status': 'ready',
          'nodes': <Object?>[],
          'fallbackHosts': ['kept.example'],
          'fetchOptions': {'userAgent': 'Kept/1.0'},
        },
        {
          'id': 'local-1',
          'name': 'Local',
          'format': 'local',
          'status': 'ready',
          'nodes': <Object?>[],
        },
      ];
    var revision = 1;
    final goValidations = <CatalogMap>[];
    var failGoValidation = false;
    DomainRequest? customDomain;

    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      startProcess: (_) async => FakeSessionProcess((request) {
        // The proxy's own clean-up of routing files asks too.
        if (request['method'] != 'validateSubscriptionFetchOptions') {
          return {'success': false, 'error': 'unexpected_method'};
        }
        goValidations.add(copyCatalog(catalogMap(request['payload'])));
        return failGoValidation
            ? {'success': false, 'error': 'invalid_fetch_options'}
            : {'success': true, 'data': {'valid': true}};
      }),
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
        if (customDomain case final handler?) {
          return operation == 'settingsPlan'
              ? liveDomain(operation, payload)
              : handler(operation, payload);
        }
        if (operation == 'settingsPlan' || operation == 'routePlan') {
          return liveDomain(operation, payload);
        }
        if (operation != 'subscriptionFetchOptions') return {};
        final key = canonicalJsonEncode(payload);
        final reply = replies[key];
        if (reply == null) throw StateError('Unexpected payload: $key');
        return copyCatalog(reply);
      },
      domainIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);
    await proxy.request('state');

    CatalogMap saved() => catalogList(
      committed['subscriptions'],
    ).firstWhere((item) => item['id'] == sourceId);

    for (final item in desktopCases) {
      final name = item['name']! as String;
      final payload = catalogMap(item['payload']);
      final response = catalogMap(item['response']);
      final beforeHosts = List<Object?>.from(saved()['fallbackHosts']! as List);
      final beforeOptions = copyCatalog(catalogMap(saved()['fetchOptions']));
      goValidations.clear();
      final call = proxy.request('updateSubscriptionFetchOptions', {
        'id': sourceId,
        'options': payload['options'],
      });
      if (response['ok'] == true) {
        await call;
        expect(goValidations, [
          {'url': sourceUrl, ...catalogMap(response['transportValidation'])},
        ], reason: name);
        expect(saved()['fallbackHosts'], response['fallbackHosts'], reason: name);
        expect(saved()['fetchOptions'], response['fetchOptions'], reason: name);
      } else {
        await expectLater(call, _throwsCode('invalid_settings'), reason: name);
        expect(goValidations, isEmpty, reason: name);
        expect(saved()['fallbackHosts'], beforeHosts, reason: name);
        expect(saved()['fetchOptions'], beforeOptions, reason: name);
      }
    }

    // Local group rejected before Rust or Go.
    goValidations.clear();
    await expectLater(
      proxy.request('updateSubscriptionFetchOptions', {
        'id': 'local-1',
        'options': <String, Object?>{},
      }),
      _throwsCode('invalid_settings'),
    );
    expect(goValidations, isEmpty);

    // Go transport validation remains authoritative and rolls back on failure.
    final keptHosts = List<Object?>.from(saved()['fallbackHosts']! as List);
    final keptOptions = copyCatalog(catalogMap(saved()['fetchOptions']));
    failGoValidation = true;
    await expectLater(
      proxy.request('updateSubscriptionFetchOptions', {
        'id': sourceId,
        'options': {'fallbackHosts': <String>[], 'refreshHours': '168'},
      }),
      _throwsCode('operation_failed'),
    );
    failGoValidation = false;
    expect(saved()['fallbackHosts'], keptHosts);
    expect(saved()['fetchOptions'], keptOptions);

    // Domain FFI errors map to invalid_settings while native_unavailable rethrows.
    customDomain = (_, _) => throw desktopError('invalid_routing');
    await expectLater(
      proxy.request('updateSubscriptionFetchOptions', {
        'id': sourceId,
        'options': <String, Object?>{},
      }),
      _throwsCode('invalid_settings'),
    );
    customDomain = (_, _) => throw desktopError('native_unavailable');
    await expectLater(
      proxy.request('updateSubscriptionFetchOptions', {
        'id': sourceId,
        'options': <String, Object?>{},
      }),
      _throwsCode('native_unavailable'),
    );
  });
}
