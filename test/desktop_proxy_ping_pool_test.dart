import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/tunnel_channel.dart';

import 'elarni_app_test.dart' show desktopPreferences, reveal;
import 'support/fake_core.dart';
import 'support/live_domain.dart';

/// One started core process: what it was asked, and which server each test is of.
class _Core {
  late final FakeSessionProcess process;
  final asked = <String>[];
  final tests = <String, String>{};
  final cancelled = <String>[];
  bool get pool => asked.first == 'servePings';
  bool get alone => asked.first == 'ping';
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // A disconnected controller. [answer] gives the reply of a test, in a pool or alone. With
  // [ready] false a process takes the request to hold many tests and never answers it. With
  // [geofiles] each server has geofiles of its own; [compile] is how long its config takes.
  ({DesktopProxy proxy, List<_Core> cores}) build(
    Future<Map<String, Object?>> Function(_Core core, String node) answer, {
    bool pools = true,
    bool ready = true,
    int servers = 40,
    bool geofiles = false,
    Duration? compile,
  }) {
    final cores = <_Core>[];
    final catalog = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, liveDomain);
    for (var source = 0; source < (geofiles ? servers : 1); source++) catalog.putSource({
      'id': 'source-$source', 'name': 'Provider $source', 'format': 'source', 'status': 'ready',
      'nodes': [
        for (var i = geofiles ? source : 0; i < (geofiles ? source + 1 : servers); i++)
          {'id': 'node-$i', 'name': 'node-$i', 'format': 'xrayProfile', 'configurationRevision': 'rev-$i', 'config': {
            'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '192.0.2.$i', 'port': 1080}]}}],
          }},
      ],
    });
    if (geofiles) for (var i = 0; i < servers; i++) {
      catalog.putRoute({
        'id': 'route-$i', 'name': 'Routes $i', 'enabled': true, 'assetRevision': '$i' * 64, 'profile': <String, Object?>{},
        'routeModel': {'rules': <Object?>[], 'dnsServers': ['1.1.1.1'], 'staticHosts': <String, Object?>{}, 'fallbackAction': 'proxy'},
      });
      catalog.data['assignments'] = {...catalog.assignments, 'source-$i': 'route-$i'};
    }
    var revision = 1, committed = copyCatalog(catalog.data);
    final proxy = DesktopProxy(
      corePath: 'unused-core', domainPath: liveDomainPath, domainSync: liveDomain, livenessTargets: const [],
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') return {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}};
        if (method == 'saveCatalog') committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed']));
        return {'revision': '${++revision}'};
      },
      platformIO: (_, _) async => {},
      domainIO: compile == null ? null : (operation, payload) async {
        if (operation != 'compileProfile') return liveDomain(operation, payload);
        await Future<void>.delayed(compile);
        return {'configUtf8': jsonEncode(catalog.node(payload['nodeId']! as String)['config'])};
      },
      startProcess: (_) async {
        final core = _Core();
        return core.process = FakeSessionProcess((request) async {
          final method = request['method']! as String;
          if (!const {'servePings', 'ping', 'cancelPing'}.contains(method)) return {'success': true, 'data': <String, Object?>{}};
          if (core.asked.isEmpty) cores.add(core);
          core.asked.add(method);
          if (method == 'servePings') return ready ? {'success': true, 'data': <String, Object?>{}} : Completer<Map<String, Object?>>().future;
          final id = request['id'] as String?;
          // The cancelled test itself replies.
          if (method == 'cancelPing') {
            core.cancelled.add(core.tests[id]!);
            return Completer<Map<String, Object?>>().future;
          }
          final config = catalogMap(jsonDecode(catalogMap(request['payload'])['configJSON']! as String));
          final server = catalogList(config['outbounds']).firstWhere((outbound) => outbound['tag'] == 'proxy');
          final address = catalogList(catalogMap(server['settings'])['servers']).single['address']! as String;
          final node = 'node-${address.split('.').last}';
          if (id != null) core.tests[id] = node;
          return {...await answer(core, node), 'id': ?id};
        }, keepOpen: (request) => request['id'] != null || pools && request['method'] == 'servePings');
      },
    );
    addTearDown(proxy.dispose);
    return (proxy: proxy, cores: cores);
  }

  Future<CatalogMap> ping(DesktopProxy proxy, int node, {int timeout = 5, bool bulk = false}) => proxy.request('pingNode', {
    'nodeId': 'node-$node', 'protocol': 'proxy', 'method': 'GET', 'mode': 'default', 'timeout': timeout, 'url': 'http://page.test/',
    if (bulk) 'bulk': true,
  });
  Matcher failsWith(String code) => throwsA(isA<PlatformException>().having((error) => error.code, 'code', code));
  const passed = {'success': true, 'data': {'delay': 5}};
  const failed = {'success': false, 'error': 'ping_failed'};

  test('the tests of many servers share one process, and each keeps its own verdict', () async {
    final all = Completer<void>();
    final waiting = <String>{};
    final lab = build((core, node) async {
      // Every test is in the process before the first one ends.
      waiting.add(node);
      if (waiting.length == 40 && !all.isCompleted) all.complete();
      await all.future;
      return node.endsWith('3') ? failed : passed;
    });
    await Future.wait([
      for (var i = 0; i < 40; i++)
        i % 10 == 3
            ? expectLater(ping(lab.proxy, i), failsWith('ping_failed'))
            : ping(lab.proxy, i).then((result) => expect((result['nodeId'], result['status']), ('node-$i', 'success'))),
    ]);
    expect(lab.cores, hasLength(1));
    // Without a test it does not stay.
    await lab.cores.single.process.exitCode.timeout(const Duration(seconds: 3));
    await ping(lab.proxy, 0);
    expect(lab.cores, hasLength(2));
  });

  test('a test that runs out of time leaves the others alone', () async {
    final late = Completer<void>();
    final lab = build((core, node) async {
      if (node == 'node-1') {
        while (!core.cancelled.contains(node)) await Future<void>.delayed(const Duration(milliseconds: 10));
        return failed;
      }
      await late.future;
      return passed;
    });
    final other = ping(lab.proxy, 0);
    await expectLater(ping(lab.proxy, 1, timeout: 1), failsWith('ping_failed'));
    late.complete();
    expect(await other, containsPair('status', 'success'));
    expect(lab.cores.single.cancelled, ['node-1']);
    expect(lab.cores.single.pool, isTrue);
  });

  test('a cancel ends every test at once, also in a process that does not answer', () async {
    final lab = build((_, _) => Completer<Map<String, Object?>>().future);
    final ended = [for (var i = 0; i < 5; i++) expectLater(ping(lab.proxy, i, timeout: 15), failsWith('cancelled'))];
    while (lab.cores.isEmpty || lab.cores.single.tests.length < 5) await Future<void>.delayed(const Duration(milliseconds: 10));
    final clock = Stopwatch()..start();
    await lab.proxy.handleSleep(true);
    await Future.wait(ended);
    expect(clock.elapsed, lessThan(const Duration(seconds: 1)));
    while (lab.cores.single.cancelled.length < 5) await Future<void>.delayed(const Duration(milliseconds: 10));
    // It never ended them: the process goes instead, with their listeners.
    await lab.cores.single.process.exitCode.timeout(const Duration(seconds: 8));
  });

  test('a process lost in the middle takes no verdict with it', () async {
    final lab = build((core, node) async {
      if (!core.pool) return node == 'node-2' ? failed : passed;
      if (core.tests.length < 4) return Completer<Map<String, Object?>>().future;
      // The last test ends the process, as a config that crashes the core does.
      core.process.kill();
      return failed;
    });
    // The window starts each again, with its whole time and at its turn.
    await Future.wait([for (var i = 0; i < 4; i++) expectLater(ping(lab.proxy, i, bulk: true), failsWith('cancelled'))]);
    expect(lab.cores, hasLength(1));
    await Future.wait([
      for (var i = 0; i < 4; i++)
        i == 2
            ? expectLater(ping(lab.proxy, i, bulk: true), failsWith('ping_failed'))
            : ping(lab.proxy, i, bulk: true).then((result) => expect(result['status'], 'success')),
    ]);
    // Each ran again alone.
    expect([for (final core in lab.cores) core.pool], [true, false, false, false, false]);
  });

  test('a single test whose process is lost runs again by itself', () async {
    final lab = build((core, _) async {
      if (core.pool) core.process.kill();
      return passed;
    });
    expect(await ping(lab.proxy, 0), containsPair('status', 'success'));
    expect([for (final core in lab.cores) core.pool], [true, false]);
  });

  test('a test the process has no room for runs in its own', () async {
    final lab = build((core, node) async {
      while (core.pool && core.tests.length < 3) await Future<void>.delayed(const Duration(milliseconds: 5));
      return core.pool && node == 'node-1'
          ? {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'code': 'probe_busy'}}}
          : passed;
    });
    await Future.wait([
      for (var i = 0; i < 3; i++)
        i == 1
            ? expectLater(ping(lab.proxy, i, bulk: true), failsWith('cancelled'))
            : ping(lab.proxy, i, bulk: true).then((result) => expect(result['status'], 'success')),
    ]);
    expect(await ping(lab.proxy, 1, bulk: true), containsPair('status', 'success'));
    expect(lab.cores.where((core) => !core.pool), hasLength(1));
  });

  test('a process whose core does not close takes no more tests, and ends after its last', () async {
    final slow = Completer<Map<String, Object?>>();
    final lab = build((core, node) async => switch (node) {
      'node-0' => {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'code': 'timeout', 'cleanupState': 'pending'}}},
      'node-1' => await slow.future,
      _ => passed,
    });
    final other = ping(lab.proxy, 1);
    await expectLater(ping(lab.proxy, 0), failsWith('ping_failed'));
    expect(await ping(lab.proxy, 2), containsPair('status', 'success'));
    expect([for (final core in lab.cores) core.pool], [true, true]);
    slow.complete(passed);
    expect(await other, containsPair('status', 'success'));
    await lab.cores.first.process.exitCode.timeout(const Duration(seconds: 3));
  });

  test('a process that never gets ready is ended, and says nothing of the servers', () async {
    final lab = build((_, _) async => passed, ready: false);
    await Future.wait([for (var i = 0; i < 3; i++) expectLater(ping(lab.proxy, i, bulk: true), failsWith('cancelled'))]);
    await lab.cores.single.process.exitCode.timeout(const Duration(seconds: 1));
    expect(await Future.wait([for (var i = 0; i < 3; i++) ping(lab.proxy, i, bulk: true)]), everyElement(containsPair('status', 'success')));
    expect([for (final core in lab.cores) core.pool], [true, false, false, false]);
  });

  test('a core that cannot hold many tests gets a process for each', () async {
    final lab = build((_, _) async => passed, pools: false);
    expect(await Future.wait([for (var i = 0; i < 3; i++) ping(lab.proxy, i)]), everyElement(containsPair('status', 'success')));
    expect(lab.cores, hasLength(3));
    expect(lab.cores, everyElement(isA<_Core>().having((core) => core.alone, 'alone', isTrue)));
  });

  test('a change of the servers ends only the tests of those it changes', () async {
    final answers = <String, Completer<Map<String, Object?>>>{};
    final lab = build((_, node) => (answers[node] = Completer<Map<String, Object?>>()).future);
    final alone = ping(lab.proxy, 0), changed = ping(lab.proxy, 1), deleted = ping(lab.proxy, 2);
    final ended = [expectLater(changed, failsWith('cancelled')), expectLater(deleted, failsWith('cancelled'))];
    while (answers.length < 3) await Future<void>.delayed(const Duration(milliseconds: 10));
    await lab.proxy.request('renameNode', {'nodeId': 'node-0', 'name': 'Home'});
    await lab.proxy.request('renameNode', {'nodeId': 'node-1', 'name': 'Work'});
    await lab.proxy.request('setNodeFavorite', {'nodeId': 'node-2', 'favorite': true});
    await lab.proxy.request('selectNode', {'id': 'node-3'});
    expect(lab.cores.single.cancelled, isEmpty);
    await lab.proxy.request('setNodeIPPreference', {'nodeId': 'node-1', 'preference': 'ipv6'});
    await ended.first;
    while (lab.cores.single.cancelled.isEmpty) await Future<void>.delayed(const Duration(milliseconds: 10));
    expect(lab.cores.single.cancelled, ['node-1']);
    await lab.proxy.request('deleteNode', {'nodeId': 'node-2'});
    await ended.last;
    answers['node-0']!.complete(passed);
    expect(await alone, containsPair('status', 'success'));
    expect(lab.cores.where((core) => !core.pool), isEmpty);
  });

  test('a setting every test reads ends all of them, another none', () async {
    final lab = build((_, _) => Completer<Map<String, Object?>>().future);
    final ended = [for (var i = 0; i < 3; i++) expectLater(ping(lab.proxy, i, timeout: 15), failsWith('cancelled'))];
    while (lab.cores.isEmpty || lab.cores.single.tests.length < 3) await Future<void>.delayed(const Duration(milliseconds: 10));
    final settings = catalogMap(await lab.proxy.request('tunnelSettings'));
    // The second is of the tunnel alone.
    await lab.proxy.request('updateTunnelSettings', {...settings, 'disconnectOnSleep': true});
    await lab.proxy.request('updateTunnelSettings', {...catalogMap(await lab.proxy.request('tunnelSettings')), 'hideVPNIcon': true});
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(lab.cores.single.cancelled, isEmpty);
    await lab.proxy.request('updateTunnelSettings', {...catalogMap(await lab.proxy.request('tunnelSettings')), 'fragmentationEnabled': true});
    await Future.wait(ended);
  });

  // Tests every server in the window, over the real controller and within the window's own deadline.
  Future<void> testAll(WidgetTester tester, DesktopProxy proxy) async {
    desktopPreferences(tester, jsonEncode({'pingProtocol': 'proxy'}));
    await tester.binding.setSurfaceSize(const Size(1200, 1100));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    var launched = false;
    await tester.pumpWidget(ElarniApp(
      tunnelControl: NativeTunnelControl(
        // The run that the window starts by itself does not count.
        invoke: (method, arguments) async => method == 'pingNode' && !launched
            ? throw PlatformException(code: 'ping_failed')
            : await proxy.request(method, arguments ?? {}),
        macOS: false,
      ),
      windows: true,
    ));
    // The controller works in real time, and the window's clock follows it.
    Future<void> until(bool Function() done, int seconds) async {
      final clock = Stopwatch()..start();
      var shown = Duration.zero;
      while (!done() && clock.elapsed < Duration(seconds: seconds)) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        final now = clock.elapsed;
        await tester.pump(now - shown);
        shown = now;
      }
    }

    await until(() => false, 1);
    await reveal(tester, find.byKey(const Key('ping-all')));
    launched = true;
    await tester.tap(find.byKey(const Key('ping-all')));
    final tested = find.textContaining(RegExp(r'^Tested \d'));
    await until(() => tested.evaluate().isNotEmpty, 20);
    final shown = [for (final text in tester.widgetList<Text>(tested)) text.data];
    await tester.pumpWidget(const SizedBox());
    // It started in the test's clock, so it ends there too.
    var disposed = false;
    unawaited(proxy.dispose().then((_) => disposed = true));
    await until(() => disposed, 5);
    await tester.pump(const Duration(seconds: 9));
    expect(shown, ['Tested 2 of 2 nodes.']);
  }

  testWidgets('servers with geofiles of their own are tested again when their processes are lost', (tester) async {
    final lab = build(servers: 2, geofiles: true, (core, _) async {
      await Future<void>.delayed(Duration(seconds: core.pool ? 3 : 5));
      if (core.pool) core.process.kill();
      return passed;
    });
    await testAll(tester, lab.proxy);
    expect([for (final core in lab.cores) core.pool], [true, true, false, false]);
  });

  // The second leaves less than the process may take: a slow name lookup alone may take 4 seconds.
  for (final seconds in [1, 4]) testWidgets('a process that never gets ready leaves the window time to test again, after $seconds s of preparation', (tester) async {
    final lab = build(servers: 2, ready: false, compile: Duration(seconds: seconds), (_, _) async => passed);
    await testAll(tester, lab.proxy);
    expect([for (final core in lab.cores) core.pool], [true, false, false]);
  });
}
