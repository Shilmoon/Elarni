import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'support/subscription_domain.dart';

Object? _sortKeys(Object? value) => switch (value) {
  final Map map => {
    for (final key in map.keys.map((k) => '$k').toList()..sort())
      key: _sortKeys(map[key]),
  },
  final List list => [for (final item in list) _sortKeys(item)],
  _ => value,
};

String _canonical(Object? value) => jsonEncode(_sortKeys(value));

Matcher _throwsCode(String code) =>
    throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

final class _FakeCore implements Process {
  _FakeCore(String Function(Map<String, Object?> request) answer) {
    stdin = _Requests((line) {
      final decoded = catalogMap(jsonDecode(line));
      if (!_exit.isCompleted) _output.add(utf8.encode('${answer(decoded)}\n'));
      kill();
    }, kill);
  }
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();
  @override
  late final IOSink stdin;
  @override
  Stream<List<int>> get stdout => _output.stream;
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  Future<int> get exitCode => _exit.future;
  @override
  int get pid => 1;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exit.isCompleted) {
      _exit.complete(0);
      _output.close();
    }
    return true;
  }
}

final class _Requests implements IOSink {
  _Requests(this._line, this._closed);
  final void Function(String) _line;
  final void Function() _closed;
  @override
  void writeln([Object? object = '']) => _line('$object');
  @override
  Future<void> flush() async {}
  @override
  Future<void> close() async => _closed();
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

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
        _canonical(item['payload']): catalogMap(item['response']),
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
      startProcess: (_) async => _FakeCore((request) {
        expect(request['method'], 'validateSubscriptionFetchOptions');
        goValidations.add(copyCatalog(catalogMap(request['payload'])));
        return jsonEncode(
          failGoValidation
              ? {'success': false, 'error': 'invalid_fetch_options'}
              : {'success': true, 'data': {'valid': true}},
        );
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
              ? settingsPlanDomain(operation, payload)
              : handler(operation, payload);
        }
        if (operation == 'settingsPlan') {
          return settingsPlanDomain(operation, payload);
        }
        if (operation == 'routePlan') {
          return routePlanTestDomain(payload);
        }
        if (operation != 'subscriptionFetchOptions') return {};
        final key = _canonical(payload);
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
