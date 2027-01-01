// A change of one server costs that server, not the account: what is known of the other servers is kept, the window is
// told once, and a change that leaves the tunnel alone is one save.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/routing_policy.dart' show catalogVersionV2;

import 'support/connected_proxy.dart' hide failsWith;
import 'support/fake_core.dart';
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

/// [stored] with a routing profile of [profile] for its subscription.
CatalogMap _withRoute(
  CatalogMap stored,
  CatalogMap profile, [
  CatalogMap route = const {},
]) {
  final catalog = DesktopCatalog(stored, (_, _) async => {}, liveDomain)
    ..importRouting(
      jsonEncode({
        'Name': 'Route',
        'RemoteDNSType': 'DoH',
        'DomesticDNSType': 'DoH',
        ...profile,
      }),
      asNew: true,
    );
  final parsed = catalog.routes.single;
  catalog
    ..deleteRoute(parsed['id']! as String)
    ..putRoute({...parsed, 'enabled': true, 'id': 'route', ...route})
    ..assignRouting('source', 'route');
  return catalog.data;
}

/// [stored] with a rule to a group of the servers 3 and 5.
CatalogMap _withPolicy(CatalogMap stored) => {
  ..._withRoute(stored, const {}, {
    'policy': {
      'version': 1,
      'rules': [
        for (final action in ['block', 'direct', 'proxy'])
          {'kind': 'builtin', 'action': action},
        {
          'kind': 'custom',
          'id': 'rule',
          'domains': ['full:policy.example'],
          'target': {'kind': 'group', 'groupId': 'group'},
        },
      ],
    },
  }),
  'version': catalogVersionV2,
  'revision': 1,
  'policyBindings': const <Object?>[],
  'policyGroups': [
    {
      'id': 'group',
      'name': 'Group',
      'strategy': 'select',
      'selectedMemberId': 'a',
      'members': [
        for (final (id, node) in [('a', 'node-3'), ('b', 'node-5')])
          {
            'id': id,
            'server': {'subscriptionId': 'source', 'nodeId': node},
          },
      ],
    },
  ],
};

final class _Bench {
  // [programs]: a folder with a core and a library, for the store's stamp.
  _Bench({
    CatalogMap? stored,
    CatalogMap? disk,
    Directory? programs,
    String appVersion = '1.0.0',
    this.fresh = false,
    bool policyGroups = false,
    Duration? refreshInterval,
  }) : disk = disk ?? {'version': 1, 'committed': stored ?? _stored()} {
    proxy = DesktopProxy(
      corePath: '${programs?.path ?? 'unused'}/core',
      domainPath: '${programs?.path ?? 'unused'}/domain',
      appVersion: appVersion,
      policyGroupsEnabled: policyGroups,
      refreshInterval: refreshInterval,
      domainSync: (operation, payload) {
        onAsk?.call(operation, payload);
        asked.update(operation, (n) => n + 1, ifAbsent: () => 1);
        return liveDomain(operation, payload);
      },
      domainIO: (operation, payload) async {
        if (operation != 'digests') return {};
        final ids = (payload['nodeIds'] as List).cast<String>();
        compiled.addAll(ids);
        if (refuses != null && ids.contains(refuses))
          throw desktopError('unsupported_profile');
        final port = ((payload['catalog'] as Map)['settings'] as Map)['socksPort'];
        final catalog = catalogList(
          (payload['catalog'] as Map)['subscriptions'],
        );
        return {
          for (final source in catalog)
            for (final node in catalogList(source['nodes']))
              if (ids.contains(node['id']))
                node['id']! as String:
                    'digest-${node['id']}-$port-${node['ipPreference']}',
        };
      },
      platformIO: (_, _) async => {},
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') {
          if (failLoad) throw desktopError('storage_unavailable');
          return fresh
              ? {'revision': '', 'catalog': null}
              : {'revision': '$revision', 'catalog': copyCatalog(this.disk)};
        }
        if (method != 'saveCatalog') return {};
        final document = copyCatalog(catalogMap(payload['catalog']));
        documents.add(document);
        if (await onSave?.call(document) case final fail? when fail)
          throw desktopError('storage_unavailable');
        if (!fresh && payload['revision'] != '$revision')
          throw desktopError('storage_conflict');
        this.disk = document;
        return {'revision': '${++revision}'};
      },
      startProcess: (_) async => FakeSessionProcess(
        (request) async => switch (core?.call(
          request['method']! as String,
          catalogMap(request['payload'] ?? const {}),
        )) {
          final data? => {'success': true, 'data': data},
          null => {'success': false, 'error': 'fetch_failed'},
        },
      ),
    );
  }
  CatalogMap disk;
  // The store has nothing yet.
  final bool fresh;
  final documents = <CatalogMap>[];
  final asked = <String, int>{};
  // The servers a worker compiled, and one that the compiler refuses.
  final compiled = <String>[];
  String? refuses;
  var revision = 1, failLoad = false;
  Future<bool> Function(CatalogMap document)? onSave;
  void Function(String operation, CatalogMap payload)? onAsk;
  // What the core answers; it fails what has none.
  CatalogMap? Function(String method, CatalogMap payload)? core;

  /// The provider sends [servers] from now on.
  void feed(List<CatalogMap> servers) => core = (method, payload) =>
      switch (method) {
        'fetchSubscription' => {
          'url': payload['url'],
          'body': 'feed',
          'approvedChain': const <String>[],
        },
        'importClientProfiles' => {'profiles': servers},
        _ => null,
      };
  late final DesktopProxy proxy;

  Future<void> start() async {
    addTearDown(proxy.dispose);
    await proxy.request('subscriptions');
    await proxy.request('selectNode', {'id': 'node-1'});
    reset();
  }

  void reset() {
    documents.clear();
    asked.clear();
    compiled.clear();
  }

  Map<String, Object?> get revisions => {
    for (final node in catalogList(
      catalogList(saved['subscriptions']).single['nodes'],
    ))
      node['id']! as String: node['configurationRevision'],
  };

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
      'fetch_failed',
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

  group('the first change after a launch', () {
    late Directory programs;
    setUp(() {
      programs = Directory.systemTemp.createTempSync('elarni-change-');
      for (final name in ['core', 'domain'])
        File('${programs.path}/$name').writeAsStringSync(name);
    });
    tearDown(() => programs.deleteSync(recursive: true));

    // What a run that made one change leaves in the store.
    Future<CatalogMap> used({
      CatalogMap? stored,
      bool policyGroups = false,
    }) async {
      final bench = _Bench(
        stored: stored,
        programs: programs,
        policyGroups: policyGroups,
      );
      addTearDown(bench.proxy.dispose);
      await bench.proxy.request('selectNode', {'id': 'node-1'});
      // Each server, before the change and after it, is one compile.
      expect(bench.compiled.toSet(), hasLength(_count));
      expect(bench.disk['compiled'], isA<String>());
      return bench.disk;
    }

    Future<_Bench> next(
      CatalogMap disk, {
      String appVersion = '1.0.0',
      bool policyGroups = false,
    }) async {
      final bench = _Bench(
        disk: disk,
        programs: programs,
        appVersion: appVersion,
        policyGroups: policyGroups,
      );
      addTearDown(bench.proxy.dispose);
      await bench.proxy.request('subscriptions');
      return bench;
    }

    test('compiles no server it leaves as it is', () async {
      final disk = await used();
      for (final (method, args) in <(String, CatalogMap)>[
        ('selectNode', {'id': 'node-2'}),
        ('renameNode', {'nodeId': 'node-3', 'name': 'Mine'}),
        ('setNodeFavorite', {'nodeId': 'node-4', 'favorite': true}),
        ('deleteNode', {'nodeId': 'node-5'}),
      ]) {
        final bench = await next(copyCatalog(disk));
        final revisions = bench.revisions;
        await bench.proxy.request(method, args);
        expect(bench.compiled, isEmpty, reason: method);
        if (method == 'deleteNode') revisions.remove('node-5');
        expect(bench.revisions, revisions, reason: method);
        // And the run after it knows them too.
        final after = await next(copyCatalog(bench.disk));
        await after.proxy.request('selectNode', {'id': 'node-9'});
        expect(after.compiled, isEmpty, reason: method);
      }
    });

    test('the first run after an install leaves a stamp too', () async {
      final bench = _Bench(programs: programs, fresh: true);
      addTearDown(bench.proxy.dispose);
      final settings = catalogMap(await bench.proxy.request('tunnelSettings'));
      await bench.proxy.request('updateTunnelSettings', {
        ...settings,
        'disconnectOnSleep': settings['disconnectOnSleep'] != true,
      });
      expect(bench.disk['compiled'], isA<String>());
    });

    test('compiles the server it changes, and no other', () async {
      final bench = await next(await used());
      final revisions = bench.revisions;
      await bench.proxy.request('setNodeIPPreference', {
        'nodeId': 'node-7',
        'preference': 'ipv6',
      });
      expect(bench.compiled, ['node-7', 'node-7']);
      final now = bench.revisions;
      expect(now.remove('node-7'), isNot(revisions.remove('node-7')));
      expect(now, revisions);
    });

    test('a setting of every configuration gives each a new revision', () async {
      final bench = await next(await used());
      final revisions = bench.revisions;
      await bench.proxy.request('updateTunnelSettings', {'socksPort': 23456});
      expect(bench.compiled, hasLength(_count * 2));
      final now = bench.revisions;
      expect(now.keys, revisions.keys);
      for (final id in revisions.keys) expect(now[id], isNot(revisions[id]));
    });

    for (final (what, change) in <(String, Future<_Bench> Function(CatalogMap))>[
      ('without a stamp, as an older app leaves it', (disk) => next(disk..remove('compiled'))),
      ('with another stamp', (disk) => next(disk..['compiled'] = 'a' * 64)),
      ('with a damaged stamp', (disk) => next(disk..['compiled'] = 1)),
      ('of another app version', (disk) => next(disk, appVersion: '1.0.1')),
      ('of another core', (disk) {
        File('${programs.path}/core').writeAsStringSync('another');
        return next(disk);
      }),
      ('of another library of the same size', (disk) {
        File('${programs.path}/domain').setLastModifiedSync(DateTime(2026));
        return next(disk);
      }),
      ('with another setting', (disk) {
        ((disk['committed']! as Map)['settings'] as Map)['socksPort'] = 23456;
        return next(disk);
      }),
      ('with another server', (disk) {
        final nodes =
            ((disk['committed']! as Map)['subscriptions'] as List).single['nodes']
                as List;
        nodes[7] = {
          ...nodes[7] as Map,
          'config': _server(7, host: '203.0.113.7')['config'],
        };
        return next(disk);
      }),
    ])
      test('a store $what is compiled again', () async {
        final bench = await change(copyCatalog(await used()));
        bench.refuses = 'node-7';
        await expectLater(
          bench.proxy.request('selectNode', {'id': 'node-2'}),
          _failsWith('unsupported_profile'),
        );
        expect(bench.documents, isEmpty);
        // Nor does the failure count as a check.
        bench
          ..refuses = null
          ..compiled.clear();
        await bench.proxy.request('selectNode', {'id': 'node-2'});
        expect(bench.compiled.toSet(), hasLength(_count));
      });

    test('a refresh compiles only the servers that are not as they were', () async {
      final disk = await used();
      final feed = [for (var i = 0; i < _count; i++) _server(i)];
      final same = await next(copyCatalog(disk));
      same.feed(feed);
      final revisions = same.revisions;
      await same.proxy.request('refreshSubscription', {'id': 'source'});
      expect(same.revisions, revisions);
      expect(same.compiled, isEmpty);

      final other = await next(copyCatalog(disk));
      other.feed([...feed]..[7] = _server(7, host: '203.0.113.7'));
      await other.proxy.request('refreshSubscription', {'id': 'source'});
      expect(other.compiled.toSet(), hasLength(1));
      expect(other.revisions, hasLength(_count));
    });

    // The run after [change] has nothing to compile.
    Future<void> known(
      CatalogMap disk,
      Future<void> Function(_Bench bench) change, {
      bool policyGroups = false,
      String appVersion = '1.0.0',
    }) async {
      final bench = await next(
        copyCatalog(disk),
        policyGroups: policyGroups,
        appVersion: appVersion,
      );
      await change(bench);
      final after = await next(
        copyCatalog(bench.disk),
        policyGroups: policyGroups,
        appVersion: appVersion,
      );
      await after.proxy.request('setNodeFavorite', {
        'nodeId': 'node-9',
        'favorite': true,
      });
      expect(after.compiled, isEmpty);
    }

    test('a feed in another order leaves the stamp of the new order', () async {
      await known(await used(), (bench) async {
        bench.feed([for (var i = _count; i-- > 0;) _server(i)]);
        await bench.proxy.request('refreshSubscription', {'id': 'source'});
        expect(bench.revisions.keys.first, 'node-${_count - 1}');
      });
    });

    test('new geofiles under the same rules leave the stamp of the new ones', () async {
      final stored = _withRoute(_stored(), {
        'Geositeurl': 'https://lists.test/geosite.dat',
      }, {'assetRevision': 'a' * 64});
      await known(await used(stored: stored), (bench) async {
        bench.core = (method, _) => method != 'prepareRoutingAssets'
            ? null
            : {
                'assetRevision': 'b' * 64,
                'geofileStatus': 'ready',
                'reductionStatus': 'disabled',
                'geofiles': const <Object?>[],
                'skippedGeodata': const <Object?>[],
              };
        await bench.proxy.request('refreshRoutingGeofiles', {'id': 'route'});
        expect(
          catalogList(bench.saved['profiles']).single['assetRevision'],
          'b' * 64,
        );
      });
    });

    for (final (what, method, args) in <(String, String, CatalogMap)>[
      (
        'a change that no server reads',
        'setNodeFavorite',
        {'nodeId': 'node-4', 'favorite': true},
      ),
      (
        'a change of a server in a group',
        'setNodeIPPreference',
        {'nodeId': 'node-3', 'preference': 'ipv6'},
      ),
      (
        'a choice in a group',
        'selectPolicyMember',
        {'id': 'group', 'memberId': 'b'},
      ),
    ])
      test('$what under a policy leaves the stamp of its revision', () async {
        final stored = _withPolicy(_stored());
        await known(
          await used(stored: stored, policyGroups: true),
          policyGroups: true,
          (bench) async {
            final before = bench.saved['revision']! as int;
            await bench.proxy.request(method, args);
            expect(bench.saved['revision'], greaterThan(before));
          },
        );
      });

    test('a first change after an update that is not saved leaves no old stamp', () async {
      await known(await used(), appVersion: '1.0.1', (bench) async {
        bench.onSave = (_) async => true;
        await expectLater(
          bench.proxy.request('selectNode', {'id': 'node-2'}),
          _failsWith('storage_unavailable'),
        );
        expect(bench.compiled.toSet(), hasLength(_count));
        bench.onSave = null;
        await bench.proxy.request('selectNode', {'id': 'node-2'});
      });
    });

    test('a change that fails leaves the stamp of what is stored', () async {
      final bench = await next(await used());
      final stamp = bench.disk['compiled'];
      bench.onSave = (_) async {
        bench.onSave = null;
        await bench.proxy.handleSleep(true);
        return false;
      };
      await expectLater(
        bench.proxy.request('setNodeIPPreference', {
          'nodeId': 'node-7',
          'preference': 'ipv6',
        }),
        _failsWith('cancelled'),
      );
      expect(bench.documents.first['compiled'], isNot(stamp));
      expect(bench.disk['compiled'], stamp);
      final after = await next(copyCatalog(bench.disk));
      await after.proxy.request('selectNode', {'id': 'node-9'});
      expect(after.compiled, isEmpty);
    });

    test('a changed server that the compiler refuses fails it', () async {
      final bench = await next(await used())
        ..refuses = 'node-7';
      await expectLater(
        bench.proxy.request('setNodeIPPreference', {
          'nodeId': 'node-7',
          'preference': 'ipv6',
        }),
        _failsWith('unsupported_profile'),
      );
      expect(bench.documents, isEmpty);
    });
  });

  test('a look for what is due asks about each subscription once', () async {
    final bench = _Bench(refreshInterval: const Duration(milliseconds: 20));
    addTearDown(bench.proxy.dispose);
    // The questions of one look come without a pause.
    final looks = <int>[];
    var asked = 0;
    bench.onAsk = (operation, payload) {
      if (operation != 'subscriptionSchedule' || payload['op'] != 'due') return;
      if (asked++ == 0)
        scheduleMicrotask(() {
          looks.add(asked);
          asked = 0;
        });
    };
    await bench.proxy.request('subscriptions');
    await Future<void>.delayed(const Duration(milliseconds: 200));
    expect(looks, isNotEmpty);
    expect(looks, everyElement(1));
  });

  test('an account over 16 MiB is read and saved, and its limit has its own words', () async {
    final stored = _stored();
    ((catalogList(stored['subscriptions']).single['nodes'] as List)[9]
        as Map)['note'] = 'x' * (17 * 1024 * 1024);
    CatalogMap disk = {'version': 1, 'committed': stored};
    var full = false;
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      domainSync: liveDomain,
      domainIO: (_, payload) async => {
        for (final id in (payload['nodeIds'] as List).cast<String>()) id: id,
      },
      platformIO: (_, _) async => {},
      startProcess: (_) async => FakeSessionProcess((request) async {
        switch (request['method']) {
          case 'loadCatalog':
            return {
              'success': true,
              'data': {'revision': '1', 'catalog': disk},
            };
          case 'saveCatalog' when full:
            return {'success': false, 'error': 'catalog_limit'};
          case 'saveCatalog':
            disk = catalogMap(catalogMap(request['payload'])['catalog']);
            return {
              'success': true,
              'data': {'revision': '1'},
            };
        }
        return {'success': true, 'data': <String, Object?>{}};
        // On Windows the core that holds the lease answers the storage requests too.
      }, keepOpen: (request) => Platform.isWindows && '${request['method']}'.endsWith('Catalog')),
    );
    addTearDown(proxy.dispose);
    await proxy.request('selectNode', {'id': 'node-2'});
    expect(catalogMap(disk['committed'])['selectedNodeId'], 'node-2');
    full = true;
    await expectLater(
      proxy.request('selectNode', {'id': 'node-3'}),
      _failsWith('catalog_limit'),
    );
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
