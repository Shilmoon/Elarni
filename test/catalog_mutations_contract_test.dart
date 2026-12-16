import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/subscription_domain.dart';

CatalogMap _vless(String name, String address) => {
  'format': 'xrayProfile',
  'name': name,
  'config': {
    'outbounds': [
      {
        'protocol': 'vless',
        'settings': {'address': address, 'port': 443, 'id': name},
      },
    ],
  },
};

final class _FakeCoreProcess implements Process {
  _FakeCoreProcess(this._handle) {
    _stdin = IOSink(_stdinController.sink);
    _stdinController.stream
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) async {
          if (line.trim().isEmpty) return;
          final request = catalogMap(jsonDecode(line));
          final reply = await _handle(request);
          if (!_stdout.isClosed) {
            _stdout.add(utf8.encode('${jsonEncode(reply)}\n'));
            await _stdout.close();
          }
          if (!_exit.isCompleted) _exit.complete(0);
        });
  }

  final Future<CatalogMap> Function(CatalogMap) _handle;
  final _stdinController = StreamController<List<int>>();
  late final IOSink _stdin;
  final _stdout = StreamController<List<int>>();
  final _stderr = StreamController<List<int>>();
  final _exit = Completer<int>();

  @override
  Future<int> get exitCode => _exit.future;
  @override
  int get pid => 4242;
  @override
  IOSink get stdin => _stdin;
  @override
  Stream<List<int>> get stdout => _stdout.stream;
  @override
  Stream<List<int>> get stderr => _stderr.stream;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_stdout.isClosed) _stdout.close();
    if (!_stderr.isClosed) _stderr.close();
    if (!_exit.isCompleted) _exit.complete(0);
    return true;
  }
}

void main() {
  final fixtureFile = File(
    'native/elarni-domain/tests/fixtures/catalog_mutations.json',
  );

  test(
    'all golden catalog_mutations.json cases replay cleanly and verify schemaVersion == 1',
    () {
      final fixture = catalogMap(jsonDecode(fixtureFile.readAsStringSync()));
      expect(fixture['schemaVersion'], 1);
      final cases = catalogList(fixture['cases']);
      expect(cases.length, greaterThanOrEqualTo(40));

      final ops = <String, int>{};
      for (final entry in cases) {
        final name = entry['name']! as String;
        final payload = catalogMap(entry['payload']);
        final expected = catalogMap(entry['response']);
        final op = payload['op']! as String;
        ops[op] = (ops[op] ?? 0) + 1;

        expect(expected['schemaVersion'], 1, reason: name);
        final actual = subscriptionDomain('catalogMutation', payload);
        expect(actual, expected, reason: name);
      }
      expect(ops.keys, containsAll([
        'refreshPlan',
        'deleteNodes',
        'showNode',
        'reconcileCatalog',
      ]));
    },
  );

  test('DesktopCatalog rejects catalogMutation replies with missing or invalid schemaVersion', () {
    for (final badVersion in <Object?>[null, 0, 2, '1', true, 1.0]) {
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'subscriptions': [
            {
              'id': 's1',
              'name': 'Local',
              'nodes': [
                {..._vless('A', 'a.example'), 'id': 'n1'},
                {..._vless('B', 'b.example'), 'id': 'n2'},
              ],
            },
          ],
        },
        (method, payload) async => throw StateError(method),
        (operation, payload) {
          if (operation == 'catalogMutation') {
            return {
              if (badVersion != null) 'schemaVersion': badVersion,
              'ok': true,
              'action': 'discardCancelled',
              'apply': false,
            };
          }
          throw StateError(operation);
        },
      );
      expect(
        () => catalog.planRefreshOutcome('cancelled'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'invalid_profile',
          ),
        ),
        reason: 'schemaVersion=$badVersion',
      );
      expect(
        () => catalog.deleteNode('n2'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'invalid_profile',
          ),
        ),
        reason: 'deleteNode schemaVersion=$badVersion',
      );
      expect(
        () => catalog.reconcileSelection(),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'invalid_profile',
          ),
        ),
        reason: 'reconcileSelection schemaVersion=$badVersion',
      );
    }
  });

  test('DesktopCatalog delegates deleteNodes, showNode, and reconcileSelection to catalogMutation', () {
    final ops = <String>[];
    final catalog = DesktopCatalog(
      {
        ...DesktopCatalog.empty(),
        'selectedNodeId': 'r1',
        'settings': const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['a.exe', 'b.exe'],
          perAppTargets: {'a.exe': 'node:r2', 'b.exe': 'node:r1'},
        ).toMap(),
        'automation': {
          'schemaVersion': 1,
          'enabled': true,
          'policy': 'orderedFallback',
          'subscriptionID': 'remote',
          'nodeIDs': ['r1', 'r2'],
          'russianEntryNodeIDs': ['r2'],
        },
        'subscriptions': [
          {
            'id': 'remote',
            'name': 'Remote',
            'url': 'https://provider.example/sub',
            'nodes': [
              {..._vless('R1', 'r1.example'), 'id': 'r1'},
              {..._vless('R2', 'r2.example'), 'id': 'r2'},
              {..._vless('R3', 'r3.example'), 'id': 'r3'},
            ],
            'hiddenNodes': <CatalogMap>[],
          },
        ],
        'assignments': {'remote': 'route-1'},
      },
      (method, payload) async => throw StateError(method),
      (operation, payload) {
        if (operation == 'catalogMutation') ops.add(payload['op']! as String);
        return subscriptionDomain(operation, payload) ??
            (throw StateError(operation));
      },
    );

    // Batch attempting to delete selected node fails atomically without mutating anything.
    expect(
      () => catalog.deleteNodes(['r2', 'r1']),
      throwsA(
        isA<PlatformException>().having((e) => e.code, 'code', 'invalid_profile'),
      ),
    );
    expect(catalogList(catalog.source('remote')['nodes']), hasLength(3));
    expect(catalog.settings.perAppTargets['a.exe'], 'node:r2');

    // Valid batch hides r2 and r3, rewrites perAppTargets, and prunes automation.
    catalog.deleteNodes(['r2', 'r3']);
    expect(
      catalogList(catalog.source('remote')['nodes']).map((n) => n['id']),
      ['r1'],
    );
    expect(
      catalogList(catalog.source('remote')['hiddenNodes']).map((n) => n['id']),
      ['r2', 'r3'],
    );
    expect(catalog.settings.perAppTargets, {'a.exe': 'routing', 'b.exe': 'node:r1'});
    expect(catalogMap(catalog.data['automation'])['nodeIDs'], ['r1']);
    expect(catalogMap(catalog.data['automation'])['russianEntryNodeIDs'], isEmpty);

    // showNode restores r2 to shown nodes.
    catalog.showNode('r2');
    expect(
      catalogList(catalog.source('remote')['nodes']).map((n) => n['id']),
      ['r1', 'r2'],
    );
    expect(
      catalogList(catalog.source('remote')['hiddenNodes']).map((n) => n['id']),
      ['r3'],
    );

    // reconcileSelection with removedSourceId clears selection, assignment, perAppTargets, and disables automation.
    catalog.reconcileSelection(removedSourceId: 'remote', rewritePerAppTargets: true);
    expect(catalog.selected, isNull);
    expect(catalog.assignments, isEmpty);
    expect(catalog.settings.perAppTargets['b.exe'], 'routing');
    expect(catalogMap(catalog.data['automation'])['enabled'], isFalse);
    expect(ops, ['deleteNodes', 'deleteNodes', 'showNode', 'reconcileCatalog']);
  });

  test(
    'DesktopCatalog cancelled or stale-revision refresh never replaces a newer catalog or discards the last usable server',
    () {
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'selectedNodeId': 'last-usable',
          'subscriptions': [
            {
              'id': 'feed',
              'name': 'Provider',
              'url': 'https://provider.example/sub',
              'format': 'source',
              'status': 'ready',
              'metadata': {'hideURL': true},
              'nodes': [
                {
                  ..._vless('Last Usable', 'usable.example'),
                  'id': 'last-usable',
                  'favorite': true,
                  'manualName': 'Keep Me',
                },
              ],
            },
          ],
        },
        (method, payload) async => throw StateError(method),
        (operation, payload) =>
            subscriptionDomain(operation, payload) ??
            (throw StateError(operation)),
      );
      final before = jsonEncode(catalog.data);
      final destructiveFeed = <String, Object?>{
        'feed': {
          'url': 'https://provider.example/sub',
          'body': '',
          'headers': <String, Object?>{},
          'approvedChain': <String>[],
        },
        'imported': {
          'profiles': <CatalogMap>[],
          'notices': ['Expired'],
          'provider': {'hideURL': false},
        },
        'format': 'source',
      };

      for (final call in [
        () => catalog.applyFeed(
          'feed',
          destructiveFeed,
          expectedRevision: 3,
          currentRevision: 4,
        ),
        () => catalog.applyFeed(
          'feed',
          destructiveFeed,
          outcome: 'cancelled',
          expectedRevision: 4,
          currentRevision: 4,
        ),
        () => catalog.applyFeed(
          'feed',
          destructiveFeed,
          outcome: 'staleRevision',
          expectedRevision: 4,
          currentRevision: 4,
        ),
      ]) {
        expect(
          call,
          throwsA(
            isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
          ),
        );
        expect(jsonEncode(catalog.data), before);
        expect(catalog.selected, 'last-usable');
        expect(
          catalogList(catalog.source('feed')['nodes']).single['id'],
          'last-usable',
        );
      }
    },
  );

  test(
    'DesktopProxy cancelled refresh never replaces a newer catalog or discards the last usable server',
    () async {
      final initial = DesktopCatalog.empty()
        ..['selectedNodeId'] = 'usable-1'
        ..['subscriptions'] = [
          {
            'id': 'feed',
            'name': 'Provider',
            'url': 'https://provider.example/sub',
            'format': 'source',
            'status': 'ready',
            'metadata': {'hideURL': false},
            'nodes': [
              {
                ..._vless('Usable Server', 'usable.example'),
                'id': 'usable-1',
                'configurationRevision': 'rev-1',
              },
            ],
            'links': {'source': 'https://provider.example/sub'},
          },
        ];
      var committed = copyCatalog(initial);
      var diskRevision = 1;
      final fetchStarted = Completer<void>();
      final releaseFetch = Completer<void>();
      final mutationOps = <String>[];

      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        replyTimeout: const Duration(seconds: 2),
        helperExitGrace: const Duration(milliseconds: 100),
        catalogIO: (method, payload) async => switch (method) {
          'loadCatalog' => {
            'revision': '$diskRevision',
            'catalog': {'version': 1, 'committed': copyCatalog(committed)},
          },
          'saveCatalog' => () {
            final doc = catalogMap(payload['catalog']);
            if (doc['pending'] != true) {
              committed = copyCatalog(catalogMap(doc['committed']));
              diskRevision++;
            }
            return {'revision': '$diskRevision'};
          }(),
          'staleVPNGuard' => {'stale': false},
          _ => {'revision': '$diskRevision'},
        },
        platformIO: (_, _) async => {},
        domainSync: (op, p) {
          if (op == 'catalogMutation') mutationOps.add(p['op']! as String);
          return subscriptionDomain(op, p) ?? {};
        },
        domainIO: (op, p) async => subscriptionDomain(op, p) ?? switch (op) {
          'digests' => {
            for (final id in (p['nodeIds'] as List).cast<String>()) id: '$id-d',
          },
          _ => {},
        },
        startProcess: (_) async => _FakeCoreProcess((request) async {
          final method = request['method'] as String;
          if (method == 'fetchSubscription') {
            if (!fetchStarted.isCompleted) fetchStarted.complete();
            await releaseFetch.future;
            return {
              'success': true,
              'data': {
                'body': 'notices-only',
                'url': 'https://provider.example/sub',
                'headers': <String, Object?>{},
                'approvedChain': <String>[],
              },
            };
          }
          if (method == 'importClientProfiles') {
            return {
              'success': true,
              'data': {
                'profiles': <CatalogMap>[],
                'notices': ['Account expired'],
              },
            };
          }
          return {'success': true, 'data': {}};
        }),
      );
      addTearDown(proxy.dispose);

      // Start a refresh that would return a notices-only empty server list.
      final refreshOutcome = proxy
          .request('refreshSubscription', {'id': 'feed'})
          .then<Object?>((value) => value, onError: (Object error) => error);
      await fetchStarted.future;

      // Cancel in-flight refresh via disconnect before the fetch resolves.
      await proxy.request('disconnect');
      releaseFetch.complete();

      expect(
        await refreshOutcome,
        isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
      );

      // Catalog, selection, subscription status, and last usable server remain intact.
      final snapshot = await proxy.request('subscriptions');
      expect(snapshot['selectedNodeId'], 'usable-1');
      final sub = catalogList(snapshot['subscriptions']).single;
      expect(sub['status'], 'ready');
      expect(sub['refreshError'], isNull);
      expect(catalogList(sub['nodes']).map((n) => n['id']), ['usable-1']);
      expect(mutationOps, contains('refreshPlan'));
    },
  );

  test(
    'DesktopCatalog deleteSubscription keeps unrelated missing perAppTargets while remapping removed source nodes',
    () {
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'selectedNodeId': 'a1',
          'settings': {
            ...catalogMap(DesktopCatalog.empty()['settings']),
            'perAppTargets': {
              'app.missing': 'node:gone',
              'app.removed': 'node:b1',
              'app.kept': 'node:a1',
            },
          },
          'subscriptions': [
            {
              'id': 'sub-a',
              'name': 'A',
              'nodes': [{..._vless('A1', 'a.example'), 'id': 'a1'}],
            },
            {
              'id': 'sub-b',
              'name': 'B',
              'nodes': [{..._vless('B1', 'b.example'), 'id': 'b1'}],
            },
          ],
        },
        (method, payload) async => throw StateError(method),
        (operation, payload) => subscriptionDomain(operation, payload) ?? {},
      );
      catalog.reconcileSelection(
        removedSourceId: 'sub-b',
        rewritePerAppTargets: true,
      );
      final targets = catalogMap(
        catalogMap(catalog.data['settings'])['perAppTargets'],
      );
      expect(targets['app.missing'], 'node:gone');
      expect(targets['app.removed'], 'routing');
      expect(targets['app.kept'], 'node:a1');
    },
  );
}
