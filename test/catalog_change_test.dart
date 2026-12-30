// A change of one server costs that server, not the account: what is known of the other servers is kept, the window is
// told once, and a change that leaves the tunnel alone is one save.
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';

import 'support/connected_proxy.dart' hide failsWith;
import 'support/live_domain.dart';

const _count = 40;

CatalogMap _server(int i, {String? host}) => {
  'name': 'Server $i',
  'format': 'xrayProfile',
  'config': {
    'outbounds': [
      {
        'protocol': 'vless',
        'settings': {
          'vnext': [
            {
              'address': host ?? '198.51.100.${i + 1}',
              'port': 443,
              'users': [
                {
                  'id': '00000000-0000-4000-8000-${'$i'.padLeft(12, '0')}',
                  'encryption': 'none',
                },
              ],
            },
          ],
        },
        'streamSettings': {
          'network': 'tcp',
          'security': 'tls',
          'tlsSettings': {'serverName': 's$i.example.com'},
        },
      },
    ],
  },
};

CatalogMap _stored() {
  final catalog = DesktopCatalog(
    DesktopCatalog.empty(),
    (_, _) async => {},
    liveDomain,
  );
  catalog.putSource({
    'id': 'source',
    'name': 'Provider',
    'format': 'source',
    'status': 'ready',
    'url': 'https://provider.test/sub',
    'nextRefreshAt': catalog.now + 86400,
    'lastSuccessfulFetch': catalog.now,
    'metadata': {'hideURL': false},
    'nodes': [
      for (var i = 0; i < _count; i++)
        {
          ..._server(i),
          'id': 'node-$i',
          'configurationRevision': 'rev-$i',
          'feedIndex': i,
        },
    ],
  });
  catalog.data['selectedNodeId'] = 'node-0';
  return catalog.data;
}

final class _Bench {
  _Bench({CatalogMap? stored}) : disk = {'version': 1, 'committed': stored ?? _stored()} {
    proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      domainSync: (operation, payload) {
        asked.update(operation, (n) => n + 1, ifAbsent: () => 1);
        return liveDomain(operation, payload);
      },
      domainIO: (operation, payload) async => operation == 'digests'
          ? {
              for (final id in (payload['nodeIds'] as List).cast<String>())
                id: 'digest-$id',
            }
          : {},
      platformIO: (_, _) async => {},
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') {
          if (failLoad) throw desktopError('storage_unavailable');
          return {'revision': '$revision', 'catalog': copyCatalog(disk)};
        }
        if (method != 'saveCatalog') return {};
        final document = copyCatalog(catalogMap(payload['catalog']));
        documents.add(document);
        if (await onSave?.call(document) case final fail? when fail)
          throw desktopError('storage_unavailable');
        if (payload['revision'] != '$revision')
          throw desktopError('storage_conflict');
        disk = document;
        return {'revision': '${++revision}'};
      },
      startProcess: (_) => throw StateError('no core here'),
    );
  }
  CatalogMap disk;
  final documents = <CatalogMap>[];
  final asked = <String, int>{};
  var revision = 1, failLoad = false;
  Future<bool> Function(CatalogMap document)? onSave;
  late final DesktopProxy proxy;

  Future<void> start() async {
    addTearDown(proxy.dispose);
    await proxy.request('subscriptions');
    // The first change compiles every server.
    await proxy.request('selectNode', {'id': 'node-1'});
    reset();
  }

  void reset() {
    documents.clear();
    asked.clear();
  }

  CatalogMap get saved => catalogMap(disk['committed']);
}

Matcher _failsWith(String code) =>
    throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

// A map or list that refuses a write, at any depth.
Object? _frozen(Object? value) => switch (value) {
  final Map map => Map<String, Object?>.unmodifiable({
    for (final MapEntry(:key, :value) in map.entries)
      key as String: _frozen(value),
  }),
  final List list => List<Object?>.unmodifiable(list.map(_frozen)),
  _ => value,
};

void main() {
  test('a change of one server asks the library about no server again', () async {
    final bench = _Bench();
    await bench.start();
    for (final (method, args) in <(String, CatalogMap)>[
      ('selectNode', {'id': 'node-2'}),
      ('renameNode', {'nodeId': 'node-3', 'name': 'Mine'}),
      ('setNodeFavorite', {'nodeId': 'node-4', 'favorite': true}),
      ('deleteNode', {'nodeId': 'node-5'}),
    ]) {
      bench.asked.clear();
      await bench.proxy.request(method, args);
      await bench.proxy.request('subscriptions');
      expect(bench.asked['profileEndpoints'], isNull, reason: method);
      // The new name's place, asked once.
      expect(
        bench.asked['serverLocation'],
        method == 'renameNode' ? 1 : null,
        reason: method,
      );
    }
  });

  test('a change builds the server list once for the reply and the window', () async {
    final bench = _Bench();
    await bench.start();
    Future<CatalogMap>? window;
    bench.proxy.control.setImportListener(
      (_) => window = bench.proxy.request('subscriptions'),
    );
    final reply = await bench.proxy.request('selectNode', {'id': 'node-2'});
    // Each list asks when its one subscription is due.
    expect(bench.asked['subscriptionSchedule'], 1);
    final shown = await window!;
    expect(bench.asked['subscriptionSchedule'], 1);
    expect(shown['selectedNodeId'], 'node-2');
    expect(jsonEncode(reply['subscriptions']), jsonEncode(shown));
    // Another change is never answered with that list.
    final renamed = await bench.proxy.request('renameNode', {
      'nodeId': 'node-2',
      'name': 'Mine',
    });
    expect(jsonEncode(renamed), contains('Mine'));
  });

  test('a server with another config is asked about again, its neighbours are not', () async {
    final bench = _Bench();
    await bench.start();
    final catalog = DesktopCatalog(
      copyCatalog(bench.saved),
      (_, _) async => {},
      (operation, payload) {
        bench.asked.update(operation, (n) => n + 1, ifAbsent: () => 1);
        return liveDomain(operation, payload);
      },
    )..snapshot();
    List<Object?> lanes(DesktopCatalog of) => [
      for (final node in catalogList(
        catalogList(of.snapshot()['subscriptions']).single['nodes'],
      ))
        node['probeKeys'],
    ];
    final before = lanes(catalog);
    // The provider sends the same servers, one of them at another address.
    final merged = catalog.copy();
    final fresh = merged.mergeNodes({
      'profiles': [
        for (var i = 0; i < _count; i++)
          _server(i, host: i == 7 ? '203.0.113.9' : null),
      ],
    }, catalogList(merged.source('source')['nodes']));
    merged.putSource({...merged.source('source'), 'nodes': fresh.nodes});
    bench.asked.clear();
    final after = lanes(merged);
    expect(bench.asked['profileEndpoints'], 1);
    expect(jsonEncode(after[7]), contains('203.0.113.9'));
    expect(jsonEncode(before[7]), isNot(contains('203.0.113.9')));
    expect(
      jsonEncode([...after]..removeAt(7)),
      jsonEncode([...before]..removeAt(7)),
    );
  });

  test('a refresh that fails asks the library about no server again', () async {
    final bench = _Bench();
    await bench.start();
    await expectLater(
      bench.proxy.request('refreshSubscription', {'id': 'source'}),
      throwsA(isA<PlatformException>()),
    );
    expect(
      catalogList(bench.saved['subscriptions']).single['refreshError'],
      'native_unavailable',
    );
    expect(bench.asked['profileEndpoints'], isNull);
    expect(bench.asked['serverLocation'], isNull);
  });

  test('no edit writes into a config the catalog before it has', () async {
    final frozen = catalogMap(_frozen(_stored()));
    final before = DesktopCatalog(
      frozen,
      (method, payload) async => {
        'profiles': [_server(3, host: '203.0.113.3')],
      },
      liveDomain,
    );
    final text = jsonEncode(before.data);
    final edits = <String, Future<void> Function(DesktopCatalog)>{
      'favorite': (c) async => c.updateNode('node-1', {'favorite': true}),
      'preference': (c) async => c.setNodeIPPreference('node-1', 'ipv6'),
      'config': (c) => c.replaceNodeConfig('node-3', 'edited'),
      'success': (c) async => c.recordSuccess('node-2'),
      'delete': (c) async => c.deleteNode('node-4'),
      'show': (c) async => c
        ..deleteNode('node-4')
        ..showNode('node-4'),
      'refresh': (c) async => c.mergeNodes({
        'profiles': [
          for (var i = 0; i < _count; i++) _server(i, host: '203.0.113.$i'),
        ],
      }, catalogList(c.source('source')['nodes'])),
      'failed': (c) async => c.refreshFailed('source', 'fetch_failed'),
      'remove': (c) async => c.deleteSubscription('source'),
    };
    for (final MapEntry(key: name, value: edit) in edits.entries) {
      final candidate = before.copy();
      await edit(candidate);
      candidate.snapshot();
      if (name != 'refresh')
        expect(jsonEncode(candidate.data), isNot(text), reason: name);
      expect(jsonEncode(before.data), text, reason: name);
    }
  });

  test('a copy reads as its catalog does', () {
    final data = _stored()..['policyGroups'] = [
      {'id': 'g', 'members': <Object?>[]},
    ];
    final copy = DesktopCatalog(data, (_, _) async => {}, liveDomain).copy();
    expect(jsonEncode(copy.data), jsonEncode(data));
    (copy.data['settings']! as Map)['socksPort'] = 1;
    catalogList(copy.data['policyGroups']).single['id'] = 'other';
    ((copy.data['policyGroups']! as List).single as Map)['id'] = 'other';
    expect(((data['policyGroups']! as List).single as Map)['id'], 'g');
    expect((data['settings']! as Map)['socksPort'], isNot(1));
  });

  group('saves', () {
    test('a change with the tunnel down is one save, without a journal', () async {
      final bench = _Bench();
      await bench.start();
      await bench.proxy.request('selectNode', {'id': 'node-2'});
      expect(bench.documents, hasLength(1));
      expect(bench.documents.single.containsKey('pending'), isFalse);
      expect(bench.saved['selectedNodeId'], 'node-2');
    });

    test('a save that fails leaves the store and the app as they were', () async {
      final bench = _Bench();
      await bench.start();
      bench.onSave = (_) async => true;
      await expectLater(
        bench.proxy.request('selectNode', {'id': 'node-2'}),
        _failsWith('storage_unavailable'),
      );
      expect(bench.documents, hasLength(1));
      expect(bench.saved['selectedNodeId'], 'node-1');
      final shown = await bench.proxy.request('subscriptions');
      expect(shown['selectedNodeId'], 'node-1');
      // The disk has room again.
      bench.onSave = null;
      await bench.proxy.request('selectNode', {'id': 'node-3'});
      expect(bench.saved['selectedNodeId'], 'node-3');
    });

    test('a change cancelled during its one save is taken back from the store', () async {
      final bench = _Bench();
      await bench.start();
      bench.onSave = (_) async {
        bench.onSave = null;
        await bench.proxy.handleSleep(true);
        return false;
      };
      await expectLater(
        bench.proxy.request('selectNode', {'id': 'node-2'}),
        _failsWith('cancelled'),
      );
      expect(
        (await bench.proxy.request('subscriptions'))['selectedNodeId'],
        'node-1',
      );
      expect(bench.saved['selectedNodeId'], 'node-1');
    });

    test('a save whose answer is lost holds when the store has it', () async {
      final bench = _Bench();
      await bench.start();
      bench.onSave = (document) async {
        bench
          ..disk = document
          ..revision += 1;
        return true;
      };
      await bench.proxy.request('selectNode', {'id': 'node-2'});
      expect(
        (await bench.proxy.request('subscriptions'))['selectedNodeId'],
        'node-2',
      );
      expect(bench.documents, hasLength(1));
    });

    test('a store that cannot say whether it has the change ends the run', () async {
      final bench = _Bench();
      await bench.start();
      bench
        ..failLoad = true
        ..onSave = (_) async => true;
      await expectLater(
        bench.proxy.request('selectNode', {'id': 'node-2'}),
        _failsWith('rollback_failed'),
      );
      await expectLater(
        bench.proxy.request('selectNode', {'id': 'node-3'}),
        _failsWith('storage_unavailable'),
      );
    });

    test('a list that cannot be told fails the change before its save', () async {
      final stored = _stored();
      ((catalogList(stored['subscriptions']).single['nodes'] as List)[9]
          as Map)['config'] = <String, Object?>{'outbounds': <Object?>[]};
      final bench = _Bench(stored: stored);
      addTearDown(bench.proxy.dispose);
      await expectLater(
        bench.proxy.request('selectNode', {'id': 'node-2'}),
        throwsA(isA<PlatformException>()),
      );
      expect(bench.documents, isEmpty);
    });

    test('with the tunnel up, only a change that touches it has a journal', () async {
      final documents = <CatalogMap>[];
      String? starting;
      final bench = await connectedProxy(
        livenessTargets: const [],
        transferTargets: const [],
        onDocument: documents.add,
        onCore: (_, _) async => {
          'success': true,
          'data': {'delay': 10},
        },
        onCompile: (_) =>
            starting ??= documents.lastOrNull?['pending'] == null
            ? 'nothing'
            : 'journal',
      );
      await bench.proxy.request('connect');
      expect(bench.runningNode(), 'node-a');
      documents.clear();
      starting = null;
      await bench.proxy.request('setNodeFavorite', {
        'nodeId': 'node-b',
        'favorite': true,
      });
      expect([for (final d in documents) d['pending'] != null], [false]);
      documents.clear();
      await bench.proxy.request('selectNode', {'id': 'node-b'});
      expect(bench.runningNode(), 'node-b');
      expect([for (final d in documents) d['pending'] != null], [true, false]);
      expect(starting, 'journal');
      final [journal, committed] = documents;
      expect(catalogMap(journal['committed'])['selectedNodeId'], 'node-a');
      expect(catalogMap(journal['pending'])['kind'], 'selectNode');
      expect(catalogMap(committed['committed'])['selectedNodeId'], 'node-b');
    });
  });
}
