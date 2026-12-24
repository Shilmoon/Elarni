import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/system_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'elarni_app_test.dart' show reveal, selectCategory;
import 'support/fake_tunnel_control.dart';
import 'support/subscription_domain.dart';

// An OS setting that is either the user's own or a port Elarni pointed it at.
final class _FakeOS implements SystemProxy {
  ProxySettings current = {'user': 'pac'};

  @override
  Future<ProxySettings> read() async => {...current};

  @override
  Future<void> point(int port, List<String> direct) async =>
      current = {'port': port};

  @override
  Future<void> write(ProxySettings settings) async => current = {...settings};

  @override
  bool pointsAt(ProxySettings settings, int port) => settings['port'] == port;

  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) =>
      settings['port'] == port;
}

// A selected server whose core never starts, so every Connect ends failed:
// the state an unexpected stop leaves too.
Future<({DesktopProxy proxy, _FakeOS os, File backup})> failing(
  TunnelSettings settings,
) async {
  final temporary = await Directory.systemTemp.createTemp('elarni-kill-');
  addTearDown(() => temporary.delete(recursive: true));
  final catalog = DesktopCatalog(
    DesktopCatalog.empty(),
    (_, _) async => {},
    (_, _) => {},
  );
  catalog.putSource({
    'id': 'source',
    'name': 'source',
    'format': 'source',
    'status': 'ready',
    'nodes': [
      {'id': 'node', 'name': 'node', 'format': 'xrayProfile', 'config': {}},
    ],
  });
  catalog.data['selectedNodeId'] = 'node';
  catalog.data['settings'] = settings.toMap();
  final os = _FakeOS();
  final backup = File('${temporary.path}/Elarni/system-proxy.json');
  final proxy = DesktopProxy(
    corePath: 'unused-core',
    domainPath: 'unused-domain',
    startProcess: (_) =>
        Future.error(const ProcessException('unused-core', [])),
    catalogIO: (method, _) async => switch (method) {
      'loadCatalog' => {
        'revision': '1',
        'catalog': {'version': 1, 'committed': copyCatalog(catalog.data)},
      },
      'staleVPNGuard' => {'stale': false},
      _ => {'revision': '2'},
    },
    platformIO: (_, _) async => {},
    systemProxy: SystemProxySession(os, backup),
  );
  addTearDown(proxy.dispose);
  await proxy.request('state');
  return (proxy: proxy, os: os, backup: backup);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const user = {'user': 'pac'};

  test(
    'the kill switch keeps the system proxy on Elarni after a failed connection',
    () async {
      const settings = TunnelSettings(
        systemProxyEnabled: true,
        blockWithoutVPN: true,
      );
      final (:proxy, :os, :backup) = await failing(settings);
      expect(os.current, user, reason: 'nothing is held before a connect');
      await expectLater(proxy.request('connect'), throwsA(anything));
      expect(await proxy.request('state'), {'state': 'failed'});
      // Apps that follow the setting reach a closed port, not the network.
      expect(os.current, {'port': settings.httpPort});
      expect(await backup.exists(), isTrue);
      // A second failure keeps it there.
      await expectLater(proxy.request('connect'), throwsA(anything));
      expect(os.current, {'port': settings.httpPort});

      // Disconnecting lifts the block.
      expect(await proxy.request('disconnect'), {'state': 'disconnected'});
      expect(os.current, user);
      expect(await backup.exists(), isFalse);
    },
  );

  test('quitting gives the proxy setting back from a held block', () async {
    final (:proxy, :os, backup: _) = await failing(
      const TunnelSettings(systemProxyEnabled: true, blockWithoutVPN: true),
    );
    await expectLater(proxy.request('connect'), throwsA(anything));
    expect(os.current, isNot(user));
    await proxy.releaseSystemProxy();
    expect(os.current, user);
  });

  // The setting is kept when the mode changes, so each mode must read it.
  for (final (name, settings) in const [
    ('the kill switch off', TunnelSettings(systemProxyEnabled: true)),
    ('Local proxy only', TunnelSettings(blockWithoutVPN: true)),
    (
      'System-wide VPN',
      TunnelSettings(
        systemProxyEnabled: true,
        xrayTunEnabled: true,
        blockWithoutVPN: true,
      ),
    ),
  ])
    test(
      'a failed connection leaves the proxy setting alone with $name',
      () async {
        final (:proxy, :os, :backup) = await failing(settings);
        await expectLater(proxy.request('connect'), throwsA(anything));
        expect(await proxy.request('state'), {'state': 'failed'});
        expect(os.current, user);
        expect(await backup.exists(), isFalse);
      },
    );

  group('window', () {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    Future<FakeTunnelControl> open(
      WidgetTester tester,
      TunnelSettings settings, {
      String phase = 'disconnected',
    }) async {
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'getPreferences' ? '{}' : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      await tester.binding.setSurfaceSize(const Size(1200, 2800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final control = FakeTunnelControl()
        ..phase = phase
        ..settings = settings;
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      return control;
    }

    Future<void> tapKillSwitch(WidgetTester tester) async {
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await selectCategory(tester, SettingsCategory.connection);
      await reveal(tester, find.text('Kill switch'));
      await tester.tap(find.text('Kill switch'));
      await tester.pumpAndSettle();
    }

    testWidgets('the kill switch can be turned on in System proxy mode', (
      tester,
    ) async {
      final control = await open(
        tester,
        const TunnelSettings(systemProxyEnabled: true),
      );
      await tapKillSwitch(tester);
      expect(control.settings.blockWithoutVPN, isTrue);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('Local proxy only has no kill switch to turn on', (
      tester,
    ) async {
      final control = await open(tester, const TunnelSettings());
      await tapKillSwitch(tester);
      expect(control.settings.blockWithoutVPN, isFalse);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets(
      'Home says a failed System proxy connection is blocked, and Lift block disconnects',
      (tester) async {
        const banner = 'Traffic blocked until you reconnect';
        final control = await open(
          tester,
          const TunnelSettings(systemProxyEnabled: true, blockWithoutVPN: true),
          phase: 'failed',
        );
        expect(find.text(banner), findsOneWidget);
        await tester.tap(find.text('Lift block'));
        await tester.pumpAndSettle();
        // No helper holds this block: a disconnect lifts it, without the
        // repair that asks for administrator permission.
        expect(find.text('Repair'), findsNothing);
        expect(control.repairCalls, 0);
        expect(control.disconnectCalls, 1);
        expect(find.text(banner), findsNothing);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets('a failed Local proxy connection blocks nothing', (
      tester,
    ) async {
      await open(
        tester,
        const TunnelSettings(blockWithoutVPN: true),
        phase: 'failed',
      );
      expect(find.text('Traffic blocked until you reconnect'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });
  });

  group('kill switch safety on automatic refresh and ICMP ping', () {
    Future<({DesktopProxy proxy, _FakeOS os, List<String> methods, List<String?> events, CatalogMap Function() committed})>
    harness(
      TunnelSettings base, {
      bool failConnect = false,
      bool scheduleDue = false,
      List<CatalogMap> feed = const [],
      // What profileEndpoints names; read on each call.
      List<Object?> endpoints = const [],
    }) async {
      final p1 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final p2 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final socksPort = p1.port, httpPort = p2.port;
      await Future.wait([p1.close(), p2.close()]);
      final settings = base.copyWith(socksPort: socksPort, httpPort: httpPort, httpInboundEnabled: base.systemProxyEnabled);
      final temp = await Directory.systemTemp.createTemp('elarni-ks-');
      addTearDown(() => temp.delete(recursive: true));
      final now = DateTime.fromMillisecondsSinceEpoch(100000 * 1000);
      final cat = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, (_, _) => {}, clock: () => now)
        ..putSource({
          'id': 'source', 'name': 'Provider', 'url': 'https://provider.example/sub', 'format': 'source',
          'status': 'ready', 'lastSuccessfulFetch': 99000, 'refreshInterval': 14400, 'nextRefreshAt': scheduleDue ? 99999 : 113400,
          'nodes': [{'id': 'node-a', 'name': 'Node A', 'format': 'xrayProfile', 'configurationRevision': 'rev-a', 'config': {'outbounds': [{'protocol': 'vless', 'tag': 'a', 'settings': {'address': 'a.example', 'port': 443}}]}}],
        });
      cat.data..['selectedNodeId'] = 'node-a'..['settings'] = settings.toMap();
      var committed = copyCatalog(cat.data), revision = 1;
      final methods = <String>[], events = <String?>[], listeners = <ServerSocket>[];
      Future<void> closeListeners() async {
        await Future.wait([for (final s in listeners.toList()) s.close()]);
        listeners.clear();
      }
      addTearDown(closeListeners);
      final os = _FakeOS();
      final compiled = jsonEncode({
        'inbounds': [
          if (settings.xrayTunEnabled) {'tag': 'elarni-tun', 'protocol': 'tun', 'settings': {}},
          {'tag': 'socks-in', 'protocol': 'socks', 'listen': '127.0.0.1', 'port': socksPort},
          if (settings.httpInboundEnabled) {'tag': 'http-in', 'protocol': 'http', 'listen': '127.0.0.1', 'port': httpPort},
        ],
        'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}}],
      });
      final proxy = DesktopProxy(
        corePath: 'unused-core', domainPath: 'unused-domain', clock: () => now,
        refreshInterval: const Duration(milliseconds: 20), livenessTargets: const [],
        replyTimeout: const Duration(seconds: 2), helperExitGrace: const Duration(milliseconds: 100),
        systemProxy: SystemProxySession(os, File('${temp.path}/proxy.json')),
        catalogIO: (m, p) async => switch (m) {
          'loadCatalog' => {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}},
          'saveCatalog' => () {
            committed = copyCatalog(catalogMap(catalogMap(p['catalog'])['committed']));
            return {'revision': '${++revision}'};
          }(),
          'staleVPNGuard' => {'stale': false},
          _ => {'revision': '$revision'},
        },
        platformIO: (_, _) async => {},
        domainSync: (op, p) => subscriptionDomain(op, p) ?? {},
        domainIO: (op, p) async => subscriptionDomain(op, p) ?? switch (op) {
          'compileTunnel' || 'compileProfile' => {'configUtf8': compiled},
          'profileEndpoints' => {'endpoints': [...endpoints]},
          'digests' => {for (final id in (p['nodeIds'] as List).cast<String>()) id: '$id-d'},
          'prepareConfig' => {'config': p['config']},
          _ => {},
        },
        startProcess: (_) async => _FakeCore(
          (req) async {
            final m = req['method'] as String;
            if (const {'runVPN', 'stopVPN', 'runXrayFromJson', 'pingICMP', 'clearVPNGuard'}.contains(m)) methods.add(m);
            if (m == 'runVPN' || m == 'runXrayFromJson') {
              if (failConnect) return {'success': false, 'error': 'connection_failed'};
              await closeListeners();
              listeners.add(await ServerSocket.bind(InternetAddress.loopbackIPv4, socksPort));
              if (settings.httpInboundEnabled) listeners.add(await ServerSocket.bind(InternetAddress.loopbackIPv4, httpPort));
              return {'success': true, 'data': {}};
            }
            if (m == 'stopVPN') {
              await closeListeners();
              return {'success': true, 'data': {}};
            }
            if (m == 'fetchSubscription') return {'success': true, 'data': {'url': 'https://provider.example/sub', 'body': 'feed', 'approvedChain': <String>[]}};
            if (m == 'importClientProfiles') return {'success': true, 'data': {'profiles': feed, if (feed.isEmpty) 'notices': ['Expired']}};
            if (m == 'validateConfig') return {'success': true, 'data': {'valid': true}};
            if (m == 'pingICMP') return {'success': true, 'data': {'milliseconds': 12}};
            return {'success': true, 'data': {}};
          },
          keepOpen: (req) => const {'runVPN', 'stopVPN', 'runXrayFromJson'}.contains(req['method']),
          onReap: () async {
            methods.add('reap');
            await closeListeners();
          },
        ),
      );
      // dispose waits for the proxy's restore only as long as for a helper; the restore still reads its backup.
      addTearDown(proxy.releaseSystemProxy);
      addTearDown(proxy.dispose);
      proxy.control.setImportListener(events.add);
      await proxy.request('state');
      if (failConnect) {
        await expectLater(proxy.request('connect'), throwsA(isA<PlatformException>()));
      } else {
        expect((await proxy.request('connect'))['state'], 'connected');
      }
      return (proxy: proxy, os: os, methods: methods, events: events, committed: () => committed);
    }

    Future<void> waitUntil(bool Function() ready) async {
      for (var i = 0; i < 150 && !ready(); i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    }

    for (final (label, settings, failConnect) in const [
      ('TUN connected', TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: true), false),
      ('System proxy connected', TunnelSettings(systemProxyEnabled: true, blockWithoutVPN: true), false),
      ('TUN with _guardKept', TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: true), true),
      ('System proxy failed block', TunnelSettings(systemProxyEnabled: true, blockWithoutVPN: true), true),
    ]) {
      test('automatic refresh refuses teardown under Kill Switch ($label)', () async {
        final h = await harness(settings, failConnect: failConnect, scheduleDue: true);
        final beforeMethods = List<String>.from(h.methods);
        await waitUntil(() => h.events.contains('scheduled_refresh_failed'));
        expect(h.events, contains('scheduled_refresh_failed'));
        expect(h.methods, beforeMethods, reason: 'must not stop tunnel or lift kill switch');
        expect((await h.proxy.request('state'))['state'], failConnect ? 'failed' : 'connected');
        if (settings.systemProxy) expect(h.os.current, isNot(user));
        final saved = h.committed();
        expect(saved['selectedNodeId'], 'node-a');
        expect(saved['connectionIntent'], isTrue);
        final source = catalogList(saved['subscriptions']).single;
        expect(source['status'], 'failed');
        expect(source['refreshError'], 'protected_restart_forbidden');
        expect(source['failures'], 1);
        expect(source['nextRefreshAt'], greaterThan(100000));
      });
    }

    test('automatic refresh replacing selected server still works under Kill Switch', () async {
      final h = await harness(
        const TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: true),
        scheduleDue: true,
        feed: [{'name': 'Node B', 'format': 'xrayProfile', 'config': {'outbounds': [{'protocol': 'vless', 'tag': 'b', 'settings': {'address': 'b.example', 'port': 443}}]}}],
      );
      await waitUntil(() => h.events.contains('selected_server_replaced'));
      expect(catalogList(h.committed()['subscriptions']).single, containsPair('status', 'ready'));
      expect((await h.proxy.request('state'))['state'], 'connected');
      expect(h.committed()['selectedNodeId'], allOf(isNotNull, isNot('node-a')));
    });

    test('automatic refresh removes selected server when Kill Switch is off', () async {
      final h = await harness(const TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: false), scheduleDue: true);
      await waitUntil(() => h.committed()['selectedNodeId'] == null);
      expect((await h.proxy.request('state'))['state'], 'disconnected');
      expect(h.committed()['connectionIntent'], isFalse);
      expect(h.methods, contains('stopVPN'));
    });

    test('manual refresh still disconnects and lifts Kill Switch', () async {
      final h = await harness(const TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: true));
      await h.proxy.request('refreshSubscription', {'id': 'source'});
      expect((await h.proxy.request('state'))['state'], 'disconnected');
      expect(h.committed()['selectedNodeId'], isNull);
      expect(h.committed()['connectionIntent'], isFalse);
      expect(h.methods, contains('stopVPN'));
    });

    for (final (label, failConnect) in const [('connected TUN', false), ('failed TUN with _guardKept', true)]) {
      test('ICMP ping refuses with disconnect_to_test under Kill Switch ($label)', () async {
        final h = await harness(const TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: true), failConnect: failConnect);
        final beforeMethods = List<String>.from(h.methods);
        await expectLater(
          h.proxy.request('pingNode', {'nodeId': 'node-a', 'protocol': 'icmp', 'timeout': 5}),
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'disconnect_to_test')),
        );
        expect(h.methods, beforeMethods);
        expect((await h.proxy.request('state'))['state'], failConnect ? 'failed' : 'connected');
      });
    }

    test('ICMP ping while connected with Kill Switch off continues to work', () async {
      final endpoints = <Object?>[];
      // IPv6 loopback: the NAT behind Windows' own connection sharing can swallow pings to 127.0.0.1.
      final h = await harness(const TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: false, preferredIP: 'ipv6'), endpoints: endpoints);
      // A server with no physical endpoint has nothing to ping, so the tunnel is not stopped for it.
      final before = List<String>.from(h.methods);
      await expectLater(
        h.proxy.request('pingNode', {'nodeId': 'node-a', 'protocol': 'icmp', 'timeout': 5}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'ping_failed')),
      );
      expect(h.methods, before);
      endpoints.add({
        'host': '::1', 'port': 1080, 'physical': true, 'supportsTcpProbe': true, 'addresses': ['::1'],
        'addressPath': '/outbounds/0/settings/servers/0/address', 'domainStrategy': 'AsIs',
      });
      // Linux asks the helper, Windows pings; elsewhere ICMP is unsupported, and the tunnel is restored either way.
      final ping = h.proxy.request('pingNode', {'nodeId': 'node-a', 'protocol': 'icmp', 'timeout': 5});
      if (Platform.isWindows || Platform.isLinux) {
        expect(await ping, containsPair('status', 'success'));
      } else {
        await expectLater(ping, throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'icmp_failed_restored')));
      }
      expect(h.methods.where((m) => m == 'stopVPN'), hasLength(1));
      expect(h.methods.where((m) => m == 'runVPN'), hasLength(2));
      expect((await h.proxy.request('state'))['state'], 'connected');
    });
  });
}

class _FakeCore implements Process {
  _FakeCore(this._handle, {required this.keepOpen, this.onReap}) {
    final buf = StringBuffer();
    var chain = Future<void>.value();
    _in.stream.listen((chunk) {
      buf.write(utf8.decode(chunk));
      for (var t = buf.toString(), nl = t.indexOf('\n'); nl >= 0; t = buf.toString(), nl = t.indexOf('\n')) {
        final line = t.substring(0, nl).trim();
        buf..clear()..write(t.substring(nl + 1));
        if (line.isEmpty) continue;
        final req = jsonDecode(line) as Map<String, Object?>;
        chain = chain.then((_) async {
          final reply = await _handle(req);
          if (_out.isClosed) return;
          _out.add(utf8.encode('${jsonEncode(reply)}\n'));
          if (!keepOpen(req)) _close();
        });
      }
    }, onDone: () {
      if (!_exit.isCompleted) _reap();
    });
  }
  final Future<Map<String, Object?>> Function(Map<String, Object?>) _handle;
  final bool Function(Map<String, Object?>) keepOpen;
  // Closes the core's listeners. A real core's ports are free before its exit
  // shows; a port freed after it fails the next start's port check.
  final Future<void> Function()? onReap;
  Future<void>? _reaped;
  void _reap() => unawaited((_reaped ??= onReap?.call() ?? Future<void>.value()).then((_) => _close()));
  final _in = StreamController<List<int>>(), _out = StreamController<List<int>>(), _err = StreamController<List<int>>();
  final _exit = Completer<int>();
  late final IOSink _stdin = IOSink(_in.sink);
  void _close() {
    if (!_out.isClosed) _out.close();
    if (!_err.isClosed) _err.close();
    if (!_exit.isCompleted) _exit.complete(0);
  }
  @override IOSink get stdin => _stdin;
  @override Stream<List<int>> get stdout => _out.stream;
  @override Stream<List<int>> get stderr => _err.stream;
  @override Future<int> get exitCode => _exit.future;
  @override int get pid => 1;
  @override bool kill([ProcessSignal signal = ProcessSignal.sigterm]) { _reap(); return true; }
}
