import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/domain_ffi.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/subscription_domain.dart';

Object? _canonical(Object? value) {
  if (value is List) return value.map(_canonical).toList();
  if (value is Map) {
    final keys = value.keys.cast<String>().toList()..sort();
    return {for (final key in keys) key: _canonical(value[key])};
  }
  return value;
}

String _canonicalKey(Map<String, Object?> payload) =>
    jsonEncode(_canonical(payload));

typedef _FixtureCase = ({
  String name,
  String operation,
  CatalogMap payload,
  CatalogMap response,
});

List<_FixtureCase> _loadFixture() {
  final doc =
      jsonDecode(
            File(
              'native/elarni-domain/tests/fixtures/sharing_eligibility.json',
            ).readAsStringSync(),
          )
          as Map<String, Object?>;
  return [
    for (final raw in doc['cases']! as List<Object?>)
      () {
        final item = raw! as Map<String, Object?>;
        return (
          name: item['name']! as String,
          operation: item['operation']! as String,
          payload: catalogMap(item['payload']),
          response: catalogMap(item['response']),
        );
      }(),
  ];
}

CatalogMap _nodeFromSummary(CatalogMap summary) {
  final id = summary['id']! as String;
  final name = summary['name'] as String? ?? id;
  final format = summary['format']! as String;
  final hideUrl = summary['hideUrl'] == true;
  if (format == 'telegram') {
    return {
      'id': id,
      'name': name,
      'format': 'telegram',
      'config': {
        'url':
            'tg://proxy?server=127.0.0.1&port=443&secret=0123456789abcdef0123456789abcdef',
      },
      if (hideUrl) 'hideURL': true,
    };
  }
  final count = summary['outboundCount'] as int? ?? 0;
  final proto = summary['protocol'] as String?;
  return {
    'id': id,
    'name': name,
    'format': format,
    'config': {
      'outbounds': [
        for (var i = 0; i < count; i++)
          {
            if (count == 1 && proto != null) 'protocol': proto,
            if (count != 1) 'protocol': 'socks',
            'tag': 'p$i',
            'settings': {'address': '127.0.0.1', 'port': 1080 + i},
          },
      ],
    },
    if (hideUrl) 'hideURL': true,
  };
}

CatalogMap _sourceFromSummary(
  CatalogMap summary, {
  List<CatalogMap>? nodes,
}) {
  final id = summary['id']! as String;
  final isLocal = summary['isLocal'] == true;
  final hideUrl = summary['metadataHideUrl'];
  final hasHiddenNode = summary['hasHiddenNode'] == true;
  final resolvedNodes =
      nodes ??
      [
        _nodeFromSummary({
          'id': '$id-node',
          'name': '$id-node',
          'format': 'xrayProfile',
          'hideUrl': hasHiddenNode,
          'outboundCount': 1,
          'protocol': 'vless',
        }),
      ];
  return {
    'id': id,
    'name': summary['name'] as String? ?? '',
    if (!isLocal) 'url': 'https://$id.example/sub',
    'status': 'ready',
    'format': 'source',
    'metadata': {if (hideUrl is bool) 'hideURL': hideUrl},
    'nodes': resolvedNodes,
  };
}

final class _FakeCore implements Process {
  _FakeCore(String Function(Map<String, Object?>) handle) {
    stdin = _Requests((line) {
      final request = jsonDecode(line) as Map<String, Object?>;
      if (!_exitCode.isCompleted) {
        _stdoutController.add(utf8.encode('${handle(request)}\n'));
      }
      kill();
    }, kill);
  }

  final _stdoutController = StreamController<List<int>>();
  final _exitCode = Completer<int>();
  @override
  late final IOSink stdin;

  @override
  Future<int> get exitCode => _exitCode.future;
  @override
  int get pid => 1;
  @override
  Stream<List<int>> get stdout => _stdoutController.stream;
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exitCode.isCompleted) {
      _exitCode.complete(0);
      _stdoutController.close();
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

Future<DesktopProxy> _makeProxy(
  CatalogMap committed,
  DomainRequest domainSync,
) async {
  return DesktopProxy(
    corePath: 'unused-core',
    domainPath: 'unused-domain',
    domainSync: domainSync,
    catalogIO: (_, _) async => {
      'revision': 'r',
      'catalog': {'version': 1, 'committed': committed},
    },
    platformIO: (_, _) async => {},
    startProcess: (_) async => _FakeCore((request) {
      return switch (request['method']) {
        'clientQR' => jsonEncode({
          'success': true,
          'data': {'png': 'iVBORw0KGgo='},
        }),
        'convertXrayJsonToShareLinks' => () {
          final json = (request['payload'] as Map)['xrayJson'] as String;
          final config = catalogMap(jsonDecode(json));
          final outbound = catalogList(config['outbounds']).single;
          return jsonEncode({
            'success': true,
            'data': {
              'links':
                  '${outbound['protocol']}://127.0.0.1:1080#${outbound['tag']}',
            },
          });
        }(),
        _ => jsonEncode({'success': false, 'error': 'unexpected_method'}),
      };
    }),
  );
}

void main() {
  final cases = _loadFixture();
  final byKey = <String, _FixtureCase>{
    for (final entry in cases) _canonicalKey(entry.payload): entry,
  };

  DomainRequest strictFixtureDomain(List<CatalogMap> seen) =>
      (operation, payload) {
        expect(operation, 'sharingEligibility');
        seen.add(payload);
        final matched = byKey[_canonicalKey(payload)];
        if (matched == null) {
          fail(
            'Unexpected sharingEligibility payload not in golden fixture: '
            '${jsonEncode(payload)}',
          );
        }
        return copyCatalog(matched.response);
      };

  test('golden fixture loads all 44 cases and test stand-in matches every case', () {
    expect(cases.length, 44);
    expect(byKey.length, cases.length, reason: 'fixture payloads must be unique');
    for (final entry in cases) {
      expect(entry.operation, 'sharingEligibility', reason: entry.name);
      expect(
        subscriptionDomain('sharingEligibility', copyCatalog(entry.payload)),
        entry.response,
        reason: entry.name,
      );
    }
    expect(
      domainFailureCode('sharingEligibility', const ElarniDomainFailure(1, 'bad')),
      'invalid_profile',
    );
  });

  test('replays every shareSubscription and shareNode case through DesktopProxy', () async {
    var replayed = 0;
    for (final entry in cases) {
      final action = entry.payload['action'];
      if (action != 'shareSubscription' && action != 'shareNode') continue;
      replayed++;
      final seen = <CatalogMap>[];
      final sourceSummary = catalogMap(entry.payload['source']);
      final nodeSummary = action == 'shareNode'
          ? catalogMap(entry.payload['node'])
          : null;
      final committed = DesktopCatalog.empty()
        ..['subscriptions'] = [
          _sourceFromSummary(
            sourceSummary,
            nodes: nodeSummary == null ? null : [_nodeFromSummary(nodeSummary)],
          ),
        ];
      final proxy = await _makeProxy(committed, strictFixtureDomain(seen));
      addTearDown(proxy.dispose);

      final allowed = entry.response['allowed'] == true;
      final reason = entry.response['reason'] as String?;
      final Future<CatalogMap> call = action == 'shareSubscription'
          ? proxy.control.shareClient(
              sourceSummary['id']! as String,
              subscription: true,
            )
          : proxy.control.shareClient(nodeSummary!['id']! as String);

      if (allowed) {
        final result = await call;
        expect(result['text'], isA<String>(), reason: entry.name);
        expect(result['png'], 'iVBORw0KGgo=', reason: entry.name);
      } else {
        await expectLater(
          call,
          throwsA(
            isA<PlatformException>().having((e) => e.code, 'code', reason),
          ),
          reason: entry.name,
        );
      }
      expect(seen, hasLength(1), reason: entry.name);
      expect(_canonicalKey(seen.single), _canonicalKey(entry.payload), reason: entry.name);
    }
    expect(replayed, 11);
  });

  test('replays every Desktop nodeConfig case through DesktopProxy and replaceNodeConfig', () async {
    var replayed = 0;
    for (final entry in cases) {
      if (entry.payload['action'] != 'nodeConfig') continue;
      if (entry.payload['formatFirst'] == true) continue;
      replayed++;
      final sourceSummary = catalogMap(entry.payload['source']);
      final nodeSummary = catalogMap(entry.payload['node']);
      final committed = DesktopCatalog.empty()
        ..['subscriptions'] = [
          _sourceFromSummary(sourceSummary, nodes: [_nodeFromSummary(nodeSummary)]),
        ];
      final allowed = entry.response['allowed'] == true;
      final reason = entry.response['reason'] as String?;
      final nodeId = nodeSummary['id']! as String;

      // 1. DesktopProxy.control.nodeConfig
      final proxySeen = <CatalogMap>[];
      final proxy = await _makeProxy(copyCatalog(committed), strictFixtureDomain(proxySeen));
      addTearDown(proxy.dispose);
      if (allowed) {
        final text = await proxy.control.nodeConfig(nodeId);
        expect(jsonDecode(text), isA<Map<Object?, Object?>>(), reason: entry.name);
      } else {
        await expectLater(
          proxy.control.nodeConfig(nodeId),
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', reason)),
          reason: entry.name,
        );
      }
      expect(proxySeen, hasLength(1), reason: entry.name);

      // 2. DesktopCatalog.replaceNodeConfig
      final edited = {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'address': 'edited.example', 'port': 443},
          },
        ],
      };
      final catalogSeen = <CatalogMap>[];
      final catalog = DesktopCatalog(
        copyCatalog(committed),
        (method, _) async => method == 'importClientProfiles'
            ? {
                'profiles': [
                  {'format': 'xrayProfile', 'config': edited},
                ],
              }
            : throw StateError(method),
        strictFixtureDomain(catalogSeen),
      );
      if (allowed) {
        await catalog.replaceNodeConfig(nodeId, '{}');
        expect(catalog.node(nodeId)['config'], edited, reason: entry.name);
      } else {
        await expectLater(
          catalog.replaceNodeConfig(nodeId, '{}'),
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', reason)),
          reason: entry.name,
        );
      }
      expect(catalogSeen, hasLength(1), reason: entry.name);
    }
    expect(replayed, 7);
  });

  test('replays every Desktop shareLinks case through DesktopProxy', () async {
    var replayed = 0;
    for (final entry in cases) {
      if (entry.payload['action'] != 'shareLinks') continue;
      if (entry.payload['checkLinkable'] != true) continue;
      final sourceSummary = catalogMap(entry.payload['source']);
      final nodeSummaries = catalogList(entry.payload['nodes']);
      // Bare outbound fixture cases only exist on legacy Apple catalogs.
      if (nodeSummaries.any((n) => n['format'] == 'xrayOutbound')) continue;
      replayed++;
      final seen = <CatalogMap>[];
      final nodes = [for (final n in nodeSummaries) _nodeFromSummary(n)];
      final committed = DesktopCatalog.empty()
        ..['subscriptions'] = [
          _sourceFromSummary(sourceSummary, nodes: nodes),
        ];
      final proxy = await _makeProxy(committed, strictFixtureDomain(seen));
      addTearDown(proxy.dispose);

      final sourceId = sourceSummary['id']! as String;
      final nodeIds = [for (final n in nodeSummaries) n['id']! as String];
      final allowed = entry.response['allowed'] == true;
      final reason = entry.response['reason'] as String?;

      if (allowed) {
        final links = (await proxy.control.shareLinks(sourceId, nodeIds))
            .split('\n');
        expect(links, hasLength(nodeIds.length), reason: entry.name);
      } else {
        final expectedDetails = reason == 'no_share_link'
            ? entry.response['nodeName'] as String?
            : null;
        await expectLater(
          proxy.control.shareLinks(sourceId, nodeIds),
          throwsA(
            isA<PlatformException>()
                .having((e) => e.code, 'code', reason)
                .having((e) => e.details, 'details', expectedDetails),
          ),
          reason: entry.name,
        );
      }
      expect(seen, hasLength(1), reason: entry.name);
    }
    expect(replayed, 8);
  });

  test('replays every backup case through DesktopCatalog.backup()', () {
    var replayed = 0;
    for (final entry in cases) {
      if (entry.payload['action'] != 'backup') continue;
      replayed++;
      final seen = <CatalogMap>[];
      final sourceSummaries = catalogList(entry.payload['sources']);
      final routeProviders = entry.payload['routeProviderIds']! as List<Object?>;
      final routes = [
        for (var i = 0; i < routeProviders.length; i++)
          {
            'id': 'route-$i',
            'name': 'route-$i',
            'profile': {'Name': 'route-$i'},
            'original': {'Name': 'route-$i'},
            'routeModel': <String, Object?>{},
            'enabled': true,
            'edited': false,
            if (routeProviders[i] case final String provider)
              'providerSubscriptionId': provider,
          },
      ];
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'subscriptions': [for (final s in sourceSummaries) _sourceFromSummary(s)],
          'profiles': routes,
        },
        (method, _) async => throw StateError(method),
        strictFixtureDomain(seen),
      );

      final allowed = entry.response['allowed'] == true;
      final reason = entry.response['reason'] as String?;
      if (allowed) {
        final (:document, :excluded) = catalog.backup();
        final expectedIncluded = [
          for (final id in entry.response['includedIds']! as List<Object?>)
            id! as String,
        ];
        final expectedExcluded = [
          for (final item in catalogList(entry.response['excluded']))
            {'name': item['name'], 'reason': item['reason']},
        ];
        expect(
          catalogList(document['subscriptions']).map((s) => s['id']),
          expectedIncluded,
          reason: entry.name,
        );
        expect(excluded, expectedExcluded, reason: entry.name);
        final excludedIds = {
          for (final item in catalogList(entry.response['excluded'])) item['id'],
        };
        final expectedRouteIds = [
          for (final route in routes)
            if (!excludedIds.contains(route['providerSubscriptionId']))
              route['id'],
        ];
        expect(
          catalogList(document['routes']).map((r) => r['id']),
          expectedRouteIds,
          reason: entry.name,
        );
      } else {
        expect(
          () => catalog.backup(),
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', reason)),
          reason: entry.name,
        );
      }
      expect(seen, hasLength(1), reason: entry.name);
    }
    expect(replayed, 7);
  });
}
