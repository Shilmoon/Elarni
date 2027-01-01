// What the app downloads by itself holds nothing: a change waits only while the result is applied, and a result that no
// longer fits is dropped.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';

import 'support/connected_proxy.dart';
import 'support/fake_core.dart';
import 'support/live_domain.dart';

const _url = 'https://provider.test/sub';
const _routing = 'https://lists.test/domains',
    _geosite = 'https://lists.test/geosite.dat';

typedef _Reply = Map<String, Object?>;
_Reply _ok(CatalogMap data) => {'success': true, 'data': data};
_Reply _failed(String code) => {'success': false, 'error': code};
_Reply _feed([String body = 'feed']) =>
    _ok({'url': _url, 'body': body, 'approvedChain': const <String>[]});

CatalogMap _server(String name, {String? remarks}) => {
  'name': name,
  'format': 'xrayProfile',
  'config': {
    'id': name,
    'remarks': ?remarks,
    'outbounds': [
      {'protocol': 'vless'},
    ],
  },
};

/// A controller whose core answers each download when the test says so.
final class _Bench {
  final downloads =
      <
        ({
          String method,
          CatalogMap payload,
          Completer<_Reply> reply,
          FakeSessionProcess process,
        })
      >[];
  final retired = <List<Object?>>[], notices = <String>[], waits = <bool>[];
  final _arrived = StreamController<void>.broadcast();
  late final DesktopProxy proxy;
  late final CatalogMap Function() stored;
  Future<void> Function()? onSave;
  Duration ahead = Duration.zero;

  Future<void> start({
    String? sourceURL = _url,
    void Function(DesktopCatalog)? catalog,
    Duration refreshInterval = const Duration(milliseconds: 10),
  }) async {
    final fixture = await connectedProxy(
      livenessTargets: const [],
      livenessInterval: const Duration(hours: 1),
      transferTargets: const [],
      sourceURL: sourceURL,
      refreshInterval: refreshInterval,
      stored: catalog,
      onSave: () async => onSave?.call(),
      clock: () => DateTime.now().add(ahead),
      onCore: (request, process) async {
        final method = request['method']! as String,
            payload = catalogMap(request['payload'] ?? const {});
        switch (method) {
          case 'fetchSubscription' || 'prepareRoutingAssets':
            final reply = Completer<_Reply>();
            downloads.add((
              method: method,
              payload: payload,
              reply: reply,
              process: process,
            ));
            _arrived.add(null);
            return reply.future;
          case 'importClientProfiles':
            final [name, ...routing] = (payload['text']! as String).split('|');
            // A server's configuration edited by hand holds one server.
            if (name == 'edit')
              return _ok({
                'profiles': [_server('node-a', remarks: 'mine')],
              });
            return _ok({
              'profiles': [
                _server('node-a'),
                _server('node-b'),
                if (name != 'feed') _server(name),
              ],
              if (routing.isNotEmpty) 'provider': {'routing': routing},
            });
          case 'retireRoutingAssets':
            retired.add(payload['keep']! as List<Object?>);
        }
        return _ok({'delay': 10});
      },
    );
    proxy = fixture.proxy;
    stored = fixture.stored;
    proxy.control
      ..setImportListener((notice) {
        if (notice != null) notices.add(notice);
      })
      ..setWaitingListener(waits.add);
    await proxy.request('state');
  }

  /// The [n]th download, once it is on its way.
  Future<Completer<_Reply>> download(int n) async {
    while (downloads.length <= n)
      await _arrived.stream.first.timeout(const Duration(seconds: 5));
    return downloads[n].reply;
  }

  CatalogMap get source => catalogList(stored()['subscriptions']).first;
  CatalogMap get route => catalogList(stored()['profiles']).first;
  List<Object?> get servers => [
    for (final node in catalogList(source['nodes']))
      node['manualName'] ?? node['name'],
  ];

  /// Long enough for several looks at what is due.
  Future<void> looks() =>
      Future<void>.delayed(const Duration(milliseconds: 120));
}

void Function(DesktopCatalog) _withRoute(
  CatalogMap due, {
  CatalogMap profile = const {},
}) => (catalog) {
  final parsed =
      DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, liveDomain)
        ..importRouting(
          jsonEncode({
            'Name': 'Route',
            'RemoteDNSType': 'DoH',
            'DomesticDNSType': 'DoH',
            ...profile,
          }),
          asNew: true,
        );
  catalog.putRoute({
    ...parsed.routes.single,
    'id': 'route',
    'nextManagedRefreshAt': null,
    'nextGeoRefreshAt': null,
    ...due,
  });
};
final _managed = _withRoute(
  {'nextManagedRefreshAt': 1},
  profile: {
    'ManagedSources': [
      {
        'id': 'list',
        'url': _routing,
        'destination': 'proxy',
        'matchMode': 'exact',
      },
    ],
  },
);
final _geofiles = _withRoute(
  {'nextGeoRefreshAt': 1, 'assetRevision': 'a' * 64},
  profile: {'Geositeurl': _geosite},
);
_Reply _assets(String revision) => _ok({
  'assetRevision': revision * 64,
  'geofileStatus': 'ready',
  'reductionStatus': 'disabled',
  'geofiles': const <Object?>[],
  'skippedGeodata': const <Object?>[],
});

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  Future<_Bench> bench({
    String? sourceURL = _url,
    void Function(DesktopCatalog)? catalog,
    Duration refreshInterval = const Duration(milliseconds: 10),
  }) async {
    final bench = _Bench();
    await bench.start(
      sourceURL: sourceURL,
      catalog: catalog,
      refreshInterval: refreshInterval,
    );
    return bench;
  }

  for (final (what, sourceURL, catalog, reply, applied) in [
    (
      'subscription',
      _url,
      null,
      _feed('node-c'),
      (_Bench b) => b.servers.contains('node-c'),
    ),
    (
      'managed list',
      null,
      _managed,
      _ok({'body': 'one.example'}),
      (_Bench b) => '${b.route['lists']}'.contains('one.example'),
    ),
    (
      'geofile',
      null,
      _geofiles,
      _assets('b'),
      (_Bench b) => b.route['assetRevision'] == 'b' * 64,
    ),
  ])
    test(
      'changes and a Connect do not wait for a scheduled $what download',
      () async {
        final b = await bench(sourceURL: sourceURL, catalog: catalog);
        var fetched = await b.download(0);
        Future<void> now(Future<Object?> change) =>
            change.timeout(const Duration(seconds: 2));
        await now(
          b.proxy.request('renameNode', {'nodeId': 'node-a', 'name': 'New'}),
        );
        await now(b.proxy.request('selectNode', {'id': 'node-b'}));
        await now(
          b.proxy.control.updateTunnelSettings(
            (await b.proxy.control.tunnelSettings()).copyWith(
              disconnectOnSleep: true,
            ),
          ),
        );
        await now(b.proxy.request('connect'));
        expect(b.waits, isEmpty);
        // A list or a geofile on its way around the new tunnel ends, which is
        // no failure, and is asked again through it.
        final asked = what == 'subscription' ? 1 : 2;
        if (asked == 2) {
          expect(b.downloads.first.payload['proxy'], isNull);
          fetched = await b.download(1);
          expect(b.downloads.last.payload['proxy'], startsWith('socks'));
        }
        // Another server behind the same listener ends nothing.
        await now(b.proxy.request('selectNode', {'id': 'node-a'}));
        await now(b.proxy.request('selectNode', {'id': 'node-b'}));
        expect(b.downloads, hasLength(asked));
        fetched.complete(reply);
        await waitUntil(() => applied(b));
        expect(applied(b), isTrue);
        // The changes made meanwhile stay.
        expect(b.stored()['selectedNodeId'], 'node-b');
        expect(b.servers, contains('New'));
        await b.looks();
        expect(b.downloads, hasLength(asked));
        expect(b.notices, isEmpty);
      },
    );

  test('a change waits while a scheduled refresh is applied', () async {
    final b = await bench();
    final fetched = await b.download(0);
    final saving = Completer<void>(), saved = Completer<void>();
    b.onSave = () async {
      if (!saving.isCompleted) {
        saving.complete();
        await saved.future;
      }
    };
    fetched.complete(_feed('node-c'));
    await saving.future;
    final rename = b.proxy.request('renameNode', {
      'nodeId': 'node-a',
      'name': 'New',
    });
    await pumpEventQueue();
    expect(b.waits, [true]);
    saved.complete();
    await rename;
    expect(b.waits, [true, false]);
    expect(b.servers, containsAll(['New', 'node-c']));
  });

  group('several items are due', () {
    // The next look is far away: what one pass leaves waits for it.
    const tick = Duration(milliseconds: 700);
    String url(int i) => '$_url/$i';
    void Function(DesktopCatalog) sources(
      int n, {
      int? failing,
      CatalogMap failure = const {'failures': 1, 'refreshError': 'fetch_failed'},
    }) => (catalog) {
      for (var i = 1; i < n; i++)
        catalog.putSource({
          'id': 'source-$i',
          'name': 'Provider $i',
          'format': 'source',
          'status': 'ready',
          'url': url(i),
          'nodes': <Object?>[],
          if (i == failing) ...{...failure, 'nextRefreshAt': 1},
        });
    };
    int fresh(_Bench b) => catalogList(b.stored()['subscriptions'])
        .where((source) => source['lastSuccessfulFetch'] != null)
        .length;

    test('one pass refreshes them all, one after another', () async {
      final b = await bench(catalog: sources(4), refreshInterval: tick);
      final started = await b.download(0).then((first) {
        first.complete(_feed());
        return DateTime.now();
      });
      for (var n = 1; n < 4; n++) {
        final fetched = await b.download(n);
        // The one before it is applied, and no other one is on its way.
        expect(fresh(b), n);
        expect(b.downloads, hasLength(n + 1));
        fetched.complete(_feed());
      }
      await waitUntil(() => fresh(b) == 4);
      expect(
        DateTime.now().difference(started),
        lessThan(tick * 3),
        reason: 'each waited for a look of its own',
      );
      expect(
        {for (final one in b.downloads) one.payload['url']},
        {_url, url(1), url(2), url(3)},
      );
      await Future<void>.delayed(tick * 2);
      expect(b.downloads, hasLength(4));
    });

    test('a provider that fails holds no other back, and is asked once', () async {
      final b = await bench(catalog: sources(4), refreshInterval: tick);
      (await b.download(0)).complete(_failed('fetch_failed'));
      for (var n = 1; n < 4; n++) (await b.download(n)).complete(_feed());
      await waitUntil(() => fresh(b) == 3);
      expect(b.source['failures'], 1);
      expect(b.downloads, hasLength(4));
      // The retry is a minute away, as before.
      await Future<void>.delayed(tick * 2);
      expect(b.downloads, hasLength(4));
      expect(b.notices, ['scheduled_refresh_failed']);
    });

    test('one that failed last time is asked after the others', () async {
      final b = await bench(
        catalog: sources(4, failing: 1),
        refreshInterval: tick,
      );
      for (var n = 0; n < 4; n++) (await b.download(n)).complete(_feed());
      expect(
        [for (final one in b.downloads) one.payload['url']],
        [_url, url(2), url(3), url(1)],
      );
    });

    test('one that its provider refused for good is asked after the others', () async {
      final b = await bench(
        catalog: sources(
          4,
          failing: 1,
          failure: {
            'status': 'failed',
            'failures': 0,
            'refreshError': 'authentication_failed',
          },
        ),
        refreshInterval: tick,
      );
      for (var n = 0; n < 4; n++) (await b.download(n)).complete(_feed());
      expect(
        [for (final one in b.downloads) one.payload['url']],
        [_url, url(2), url(3), url(1)],
      );
    });

    test('one whose result could not be kept is asked after the others', () async {
      final b = await bench(catalog: sources(3), refreshInterval: tick);
      final first = await b.download(0);
      b.onSave = () async => throw StateError('disk full');
      first.complete(_feed());
      await waitUntil(() => b.notices.isNotEmpty);
      b.onSave = null;
      for (var n = 1; n < 3; n++) (await b.download(n)).complete(_feed());
      await waitUntil(() => fresh(b) == 2);
      // Its retry time is not here yet.
      await Future<void>.delayed(tick * 2);
      expect(b.downloads, hasLength(3));
      b.ahead = const Duration(days: 3);
      for (var n = 3; n < 6; n++) (await b.download(n)).complete(_feed());
      expect(
        [for (final one in b.downloads.skip(3)) one.payload['url']],
        [url(1), url(2), _url],
      );
    });

    test('a pass that waits for a slow provider starts no second one', () async {
      final b = await bench(catalog: sources(3));
      final slow = await b.download(0);
      await b.looks();
      expect(b.downloads, hasLength(1));
      slow.complete(_feed());
      (await b.download(1)).complete(_feed());
      final last = await b.download(2);
      await b.looks();
      expect(b.downloads, hasLength(3));
      last.complete(_feed());
      await waitUntil(() => fresh(b) == 3);
    });

    test('a quit between two of them starts no other', () async {
      final b = await bench(catalog: sources(3), refreshInterval: tick);
      (await b.download(0)).complete(_feed());
      await waitUntil(() => fresh(b) == 1);
      await b.proxy.dispose();
      await Future<void>.delayed(tick);
      expect(b.downloads, hasLength(1));
    });

    test('a subscription, a list and a geofile take one pass', () async {
      final b = await bench(
        refreshInterval: tick,
        catalog: (catalog) {
          _managed(catalog);
          final list = catalog.route('route');
          _geofiles(catalog);
          catalog.putRoute({...list, 'id': 'list'});
        },
      );
      (await b.download(0)).complete(_feed());
      final list = await b.download(1);
      expect(b.downloads.last.payload['url'], _routing);
      list.complete(_ok({'body': 'one.example'}));
      final file = await b.download(2);
      expect(b.downloads.last.method, 'prepareRoutingAssets');
      file.complete(_assets('b'));
      await waitUntil(() => '${b.stored()['profiles']}'.contains('b' * 64));
      expect('${b.stored()['profiles']}', contains('one.example'));
      await Future<void>.delayed(tick * 2);
      expect(b.downloads, hasLength(3));
    });
  });

  test('a failed scheduled download is recorded once', () async {
    final b = await bench();
    (await b.download(0)).complete(_failed('fetch_failed'));
    await waitUntil(() => b.notices.isNotEmpty);
    await b.looks();
    expect(b.source['failures'], 1);
    expect(b.source['refreshError'], 'fetch_failed');
    expect(b.notices, ['scheduled_refresh_failed']);
    expect(b.downloads, hasLength(1));
  });

  for (final (what, sourceURL, catalog, failures) in [
    ('subscription', _url, null, (_Bench b) => b.source['failures']),
    // A list's failure stands on its route, without a notice.
    ('managed list', null, _managed, (_Bench b) => b.route['managedFailures']),
    ('geofile', null, _geofiles, (_Bench b) => b.notices.length),
  ])
    test(
      'a $what provider that never answers holds no click at the first failure or at a retry',
      () async {
        final b = await bench(sourceURL: sourceURL, catalog: catalog);
        for (final (n, wait) in [1, 5, 30, 30].indexed) {
          final fetched = await b.download(n);
          final node = n.isEven ? 'node-b' : 'node-a';
          await b.proxy
              .request('selectNode', {'id': node})
              .timeout(const Duration(seconds: 2));
          fetched.complete(_failed('fetch_failed'));
          await waitUntil(() => failures(b) == n + 1);
          // The failure is recorded without asking the provider again, and
          // nothing is asked before the retry is due.
          b.ahead += Duration(minutes: wait) - const Duration(seconds: 20);
          await b.looks();
          expect(b.downloads, hasLength(n + 1));
          expect(failures(b), n + 1);
          expect(b.waits, isEmpty);
          b.ahead += const Duration(seconds: 21);
        }
        await b.download(4);
      },
    );

  test(
    'a scheduled answer that needs a review is kept for the user, and nothing applies',
    () async {
      final b = await bench();
      (await b.download(0)).complete(
        _ok({
          'warning': {
            'riskCodes': ['crossHost'],
            'chain': ['https://portal.test/'],
            'destinations': const <Object?>[],
          },
        }),
      );
      await waitUntil(() => b.notices.isNotEmpty);
      await b.looks();
      expect(b.notices, ['scheduled_refresh_needs_review']);
      expect(b.source['status'], 'needsApproval');
      expect(b.source['riskCodes'], ['crossHost']);
      expect(b.servers, ['node-a', 'node-b']);
      expect(b.downloads, hasLength(1));
    },
  );

  test(
    'a subscription deleted during its download stays gone, and nothing failed',
    () async {
      final b = await bench();
      final fetched = await b.download(0);
      await b.proxy.request('deleteSubscription', {'id': 'source'});
      fetched.complete(_feed('node-c'));
      await b.looks();
      expect(b.stored()['subscriptions'], isEmpty);
      expect(b.notices, isEmpty);
    },
  );

  test(
    'a download begun with other options is dropped and made again',
    () async {
      final b = await bench();
      final fetched = await b.download(0);
      await b.proxy.request('updateSubscriptionFetchOptions', {
        'id': 'source',
        'options': {'userAgent': 'Fixture'},
        'fallbackHosts': const <String>[],
      });
      fetched.complete(_feed('node-old'));
      (await b.download(1)).complete(_feed('node-new'));
      await waitUntil(() => b.servers.contains('node-new'));
      expect(b.servers, ['node-a', 'node-b', 'node-new']);
      expect(b.downloads.last.payload['userAgent'], 'Fixture');
      expect(b.notices, isEmpty);
    },
  );

  test(
    'an answer asked for before a server configuration was edited is dropped',
    () async {
      final b = await bench(
        catalog: (catalog) => catalog.putSource({
          ...catalog.source('source'),
          'metadata': {'hideURL': false},
        }),
      );
      final fetched = await b.download(0);
      await b.proxy.request('updateNodeConfig', {
        'nodeId': 'node-a',
        'content': 'edit',
      });
      fetched.complete(_feed('node-old'));
      await b.looks();
      final config = catalogMap(catalogList(b.source['nodes']).first['config']);
      expect(config['remarks'], 'mine');
      expect(b.servers, isNot(contains('node-old')));
      expect(b.notices, isEmpty);
      // The subscription is still due and is asked again.
      (await b.download(1)).complete(_feed('node-new'));
      await waitUntil(() => b.servers.contains('node-new'));
    },
  );

  test(
    'an answer to the old device ID is dropped and the new one is sent',
    () async {
      final b = await bench();
      final fetched = await b.download(0);
      await b.proxy.request('resetSubscriptionDeviceID', {'id': 'source'});
      fetched.complete(_failed('device_limit'));
      (await b.download(1)).complete(_feed('node-new'));
      await waitUntil(() => b.servers.contains('node-new'));
      final sent = [for (final d in b.downloads) d.payload['deviceSalt']];
      expect(sent.first, isNot(sent.last));
      expect(sent.last, b.source['deviceSalt']);
      expect(b.source['failures'] ?? 0, 0);
      expect(b.notices, isEmpty);
    },
  );

  test(
    "the user's refresh replaces the scheduled download of the same subscription",
    () async {
      final b = await bench();
      await b.download(0);
      final refresh = b.proxy.request('refreshSubscription', {'id': 'source'});
      final own = await b.download(1);
      // The scheduled one has ended, its process with it.
      expect(
        await b.downloads.first.process.exitCode.timeout(
          const Duration(seconds: 1),
        ),
        0,
      );
      own.complete(_feed('node-c'));
      await refresh;
      await b.looks();
      expect(b.servers, contains('node-c'));
      expect(b.downloads, hasLength(2));
      expect(b.notices, isEmpty);
    },
  );

  test(
    "the user's failed refresh shows its error and is the only failure recorded",
    () async {
      final b = await bench();
      await b.download(0);
      final refresh = expectLater(
        b.proxy.request('refreshSubscription', {'id': 'source'}),
        failsWith('fetch_failed'),
      );
      (await b.download(1)).complete(_failed('fetch_failed'));
      await refresh;
      b.downloads.first.reply.complete(_failed('subscription_denied'));
      await b.looks();
      expect(b.source['failures'], 1);
      expect(b.source['refreshError'], 'fetch_failed');
      expect(b.notices, isEmpty);
    },
  );

  test('a download a Connect breaks is no failure of the provider', () async {
    final b = await bench();
    final fetched = await b.download(0);
    await b.proxy.request('connect');
    fetched.complete(_failed('fetch_failed'));
    (await b.download(1)).complete(_feed('node-c'));
    await waitUntil(() => b.servers.contains('node-c'));
    expect(b.source['failures'] ?? 0, 0);
    expect(b.notices, isEmpty);
  });

  test('a Disconnect ends the download, which is no failure either', () async {
    final b = await bench();
    await b.download(0);
    await b.proxy.request('disconnect').timeout(const Duration(seconds: 2));
    expect(await b.downloads.first.process.exitCode, 0);
    (await b.download(1)).complete(_feed('node-c'));
    await waitUntil(() => b.servers.contains('node-c'));
    expect(b.source['failures'] ?? 0, 0);
    expect(b.notices, isEmpty);
  });

  test('a quit ends the download at once', () async {
    final b = await bench();
    await b.download(0);
    final watch = Stopwatch()..start();
    await b.proxy.dispose();
    expect(watch.elapsed, lessThan(const Duration(seconds: 1)));
    expect(await b.downloads.single.process.exitCode, 0);
    await b.looks();
    expect(b.downloads, hasLength(1));
    expect(b.source['failures'] ?? 0, 0);
  });

  test(
    'a Connect that downloads its own list first is not refused by a refresh that waits to apply',
    () async {
      final b = await bench(
        catalog: (catalog) {
          _managed(catalog);
          catalog.putRoute({
            ...catalog.route('route'),
            'enabled': true,
            'nextManagedRefreshAt': null,
          });
          catalog.assignRouting('source', 'route');
        },
      );
      final feed = await b.download(0);
      final connect = b.proxy.request('connect');
      final list = await b.download(1);
      feed.complete(_feed('node-c'));
      await b.looks();
      expect(b.servers, isNot(contains('node-c')));
      list.complete(_ok({'body': 'one.example'}));
      expect((await connect)['state'], 'connected');
      await waitUntil(() => b.servers.contains('node-c'));
      expect(b.servers, contains('node-c'));
    },
  );

  test(
    'downloaded geofiles are not swept before the profile names them',
    () async {
      final b = await bench(
        sourceURL: null,
        catalog: (catalog) {
          _geofiles(catalog);
          catalog.putRoute({
            ...catalog.route('route'),
            'id': 'other',
            'nextGeoRefreshAt': null,
          });
        },
      );
      final fetched = await b.download(0);
      b.retired.clear();
      // Another profile leaves with its files, which sweeps the folder.
      await b.proxy.request('deleteRoutingProfile', {'id': 'other'});
      expect(b.retired, isEmpty);
      fetched.complete(_assets('b'));
      await waitUntil(() => b.retired.isNotEmpty);
      expect(b.retired, [
        ['b' * 64],
      ]);
    },
    // This backend sweeps the folder where it runs in the app.
    skip: !Platform.isWindows && !Platform.isLinux,
  );

  test(
    "a scheduled refresh downloads the geofiles of the provider's new routing before it takes its turn",
    () async {
      final link =
          'elarni://routing/add/${base64Encode(utf8.encode(jsonEncode({'Name': 'Provider', 'RemoteDNSType': 'DoH', 'DomesticDNSType': 'DoH', 'Geositeurl': _geosite})))}';
      final b = await bench();
      (await b.download(0)).complete(_feed('node-c|$link'));
      final files = await b.download(1);
      expect(b.downloads.last.method, 'prepareRoutingAssets');
      await b.proxy
          .request('renameNode', {'nodeId': 'node-a', 'name': 'New'})
          .timeout(const Duration(seconds: 2));
      expect(b.waits, isEmpty);
      files.complete(_assets('c'));
      await waitUntil(() => b.servers.contains('node-c'));
      expect(b.servers, containsAll(['New', 'node-c']));
      expect(b.route['assetRevision'], 'c' * 64);
      expect(b.downloads, hasLength(2));
    },
  );
}
