import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/import_question.dart';
import 'package:elarni/system_proxy.dart';
import 'package:elarni/tunnel_channel.dart' show TunnelSettings;

import 'support/subscription_domain.dart';

import 'support/live_domain.dart';
import 'support/tun_guard_fixture.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // The fixtures select no node, so a Connect that gets past the controller's
  // busy gate stops at invalid_profile.
  final pastTheGate = throwsA(
    isA<PlatformException>().having((e) => e.code, 'code', 'invalid_profile'),
  );
  Future<Process> noCore(String _) =>
      Future.error(const ProcessException('unused-core', []));

  test(
    'connect in the window after stop reports disconnected follows the stop',
    () async {
      final saving = Completer<void>(), release = Completer<void>();
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        startProcess: noCore,
        catalogIO: (method, _) async {
          if (method == 'loadCatalog')
            return {
              'revision': '1',
              'catalog': {
                'version': 1,
                'committed': {
                  ...DesktopCatalog.empty(),
                  'connectionIntent': true,
                },
              },
            };
          if (method == 'saveCatalog' && !saving.isCompleted) {
            saving.complete();
            await release.future;
          }
          return {'revision': '2'};
        },
        platformIO: (_, _) async => {},
      );
      addTearDown(proxy.dispose);
      await proxy.request('state');
      final stop = proxy.request('disconnect');
      // Stop now saves the cleared intent after publishing its state.
      await saving.future;
      expect(await proxy.request('state'), {'state': 'disconnected'});
      final connect = proxy.request('connect');
      release.complete();
      expect(await stop, {'state': 'disconnected'});
      await expectLater(connect, pastTheGate);
    },
  );

  test(
    'stop during the connect intent save is not undone at restart',
    () async {
      final saving = Completer<void>(), release = Completer<void>();
      CatalogMap stored = {'version': 1, 'committed': DesktopCatalog.empty()};
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        startProcess: noCore,
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog')
            return {'revision': '1', 'catalog': copyCatalog(stored)};
          if (method != 'saveCatalog') return {};
          if (!saving.isCompleted) {
            saving.complete();
            await release.future;
          }
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': '2'};
        },
        platformIO: (_, _) async => {},
      );
      addTearDown(proxy.dispose);
      await proxy.request('state');
      final connect = proxy.request('connect');
      // Connect is saving its intent when Stop arrives.
      await saving.future;
      final stop = proxy.request('disconnect');
      release.complete();
      await expectLater(
        connect,
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'),
        ),
      );
      expect(await stop, {'state': 'disconnected'});
      // The next start reads this intent and would reconnect by itself.
      expect(catalogMap(stored['committed'])['connectionIntent'], isFalse);
    },
  );

  // A selected server whose core never starts; the stale-guard check opens
  // every connect on Windows and Linux, so it counts connect attempts.
  Future<({DesktopProxy proxy, List<double> connects, List<CatalogMap> saves})>
  withServer() async {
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
    catalog.data['connectionIntent'] = true;
    final clock = Stopwatch()..start(), connects = <double>[];
    final saves = <CatalogMap>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      startProcess: noCore,
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog')
          return {
            'revision': '1',
            'catalog': {'version': 1, 'committed': copyCatalog(catalog.data)},
          };
        if (method == 'saveCatalog')
          saves.add(catalogMap(catalogMap(payload['catalog'])['committed']));
        if (method == 'staleVPNGuard') {
          connects.add(clock.elapsedMilliseconds / 1000);
          return {'stale': false};
        }
        return {'revision': '2'};
      },
      platformIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);
    await proxy.request('state');
    return (proxy: proxy, connects: connects, saves: saves);
  }

  // Decision D1: the default settings (no failover, On Demand off) retry the
  // selected server while the user wants to be connected; Stop ends it.
  test(
    'a saved intent reconnects the selected server with backoff by default',
    () async {
      final (:proxy, :connects, :saves) = await withServer();
      expect(connects, hasLength(1), reason: 'the launch checks the guard');
      final before = saves.length;
      // The first retry waits a second after the 1 Hz tick sees the drop;
      // windows_automation_test checks the rest of the backoff.
      for (var i = 0; i < 500 && connects.length < 2; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(connects, hasLength(2));
      expect(connects[1] - connects[0], greaterThan(0.9));
      var status = await proxy.request('automationStatus');
      for (var i = 0; i < 100 && status['pendingRetry'] != true; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
        status = await proxy.request('automationStatus');
      }
      expect(status['attempts'], 1);
      expect(
        status['pendingRetry'],
        true,
        reason: 'the failed retry is again due',
      );
      // The episode's start is saved, not each attempt (a full catalog write).
      expect(saves.skip(before).map((saved) => saved['automationEpisode']), [
        {'attempts': 0, 'exhausted': false, 'interrupted': true},
      ]);
      await proxy.request('disconnect');
      expect((await proxy.request('automationStatus'))['pendingRetry'], false);
    },
    skip: !Platform.isWindows && !Platform.isLinux,
  );

  // A bulk test of failing servers reloaded the whole window once per server.
  test('a failed probe does not reload the window', () async {
    final (:proxy, connects: _, saves: _) = await withServer();
    await proxy.request('disconnect');
    var reloads = 0;
    proxy.control.setImportListener((_) => reloads++);
    await expectLater(
      proxy.request('pingNode', {
        'nodeId': 'node',
        'protocol': 'proxy',
        'timeout': 5,
        'url': 'https://example.test/check',
        'method': 'GET',
        'mode': 'default',
      }),
      throwsA(
        isA<PlatformException>().having((e) => e.code, 'code', 'ping_failed'),
      ),
    );
    expect(reloads, 0);
  });

  test('connect queues behind a refresh that holds the controller', () async {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, _) async => {},
      (_, _) => {},
    );
    final source = catalog.addSource('https://example.test/subscription');
    final fetching = Completer<void>(), fetch = Completer<Process>();
    var refreshing = false;
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      startProcess: (path) {
        if (!refreshing || fetching.isCompleted) return noCore(path);
        fetching.complete();
        return fetch.future;
      },
      catalogIO: (method, _) async => method == 'loadCatalog'
          ? {
              'revision': '1',
              'catalog': {'version': 1, 'committed': catalog.data},
            }
          : {'revision': '2'},
      platformIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);
    await proxy.request('state');
    refreshing = true;
    // A scheduled refresh does the same between the CLI's stop and connect.
    final refresh = proxy.request('refreshSubscription', {'id': source});
    await fetching.future;
    expect(await proxy.request('state'), {'state': 'disconnected'});
    // Two clients' Connects wake together; neither may lose the hand-off.
    final connects = [proxy.request('connect'), proxy.request('connect')];
    fetch.completeError(const ProcessException('unused-core', []));
    await expectLater(refresh, throwsA(anything));
    for (final connect in connects) await expectLater(connect, pastTheGate);
  });

  // Closing Details and starting a catalog mutation while subscriptionAccountInfo
  // is in flight must not drop a provider's hideURL restriction or format links.
  test(
    'subscriptionAccountInfo queues behind a busy catalog mutation and persists hideURL',
    () async {
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (_, _) async => {},
        (_, _) => {},
      );
      catalog.putSource({
        'id': 'source',
        'name': 'Provider',
        'url': 'https://provider.example/sub',
        'format': 'source',
        'status': 'ready',
        'nodes': const <Object?>[],
        'links': {'source': 'https://provider.example/sub'},
        'metadata': <String, Object?>{'hideURL': false},
      });
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(catalog.data)};
      final firstSaveEntered = Completer<void>();
      final releaseFirstSave = Completer<void>();
      var saveCount = 0;
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        startProcess: (_) async => _FakeCoreProcess((request) {
          if (request['method'] == 'subscriptionAccountInfo') {
            return {
              'success': true,
              'data': {
                'enabled': true,
                'online': true,
                'hideURL': true,
                'formatLinks': {'raw': 'https://provider.example/raw'},
              },
            };
          }
          return {'success': false, 'error': 'unsupported_operation'};
        }),
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '1', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            saveCount++;
            if (saveCount == 1 && !firstSaveEntered.isCompleted) {
              firstSaveEntered.complete();
              await releaseFirstSave.future;
            }
            stored = copyCatalog(catalogMap(payload['catalog']));
            return {'revision': '${saveCount + 1}'};
          }
          return {};
        },
        platformIO: (_, _) async => {},
        domainSync: liveDomain,
      );
      addTearDown(proxy.dispose);
      await proxy.request('state');

      // Hold _operation with a catalog edit paused inside saveCatalog.
      final edit = proxy.request('updateTunnelSettings', {
        ...catalog.settings.toMap(),
        'socksPort': 10809,
      });
      await firstSaveEntered.future;

      // Account info arrives while _operation is busy: must wait and persist.
      final accountInfo = proxy.request('subscriptionAccountInfo', {
        'id': 'source',
      });
      // Let subscriptionAccountInfo complete its fake native call and queue up.
      await Future<void>.delayed(const Duration(milliseconds: 20));
      releaseFirstSave.complete();

      await edit;
      final reply = await accountInfo;
      expect(catalogMap(reply['info'])['hideURL'], isTrue);
      final savedSource = catalogList(
        catalogMap(stored['committed'])['subscriptions'],
      ).single;
      expect(
        catalogMap(catalogMap(stored['committed'])['settings'])['socksPort'],
        10809,
      );
      expect(catalogMap(savedSource['metadata'])['hideURL'], isTrue);
      expect(
        catalogMap(savedSource['links'])['raw'],
        'https://provider.example/raw',
      );
    },
  );

  // Regression (4.9a): runVPN failing before installing a guard (vpn_guard_busy,
  // elevation_denied) must not send a spurious stopVPN {hold: true} or falsely
  // mark _guardKept/_guardHeld = true.
  for (final failureCode in ['vpn_guard_busy', 'elevation_denied']) {
    test(
      'failed runVPN with $failureCode does not falsely mark a guard kept or held',
      () async {
        var runFailed = false;
        final methods = <String>[];
        final proxy = TunGuardFixture(
          socksPort: await freeLoopbackPort(),
          helperExitGrace: const Duration(milliseconds: 100),
          blockWithoutVPN: true,
          // Stale=false during connect pre-check, true after failure, to prove
          // disconnect does not falsely try clearVPNGuard.
          stale: () => runFailed,
          startProcess: (_) async => _FakeSessionProcess(
            (request) async {
              final method = request['method'] as String;
              if (const {'runVPN', 'reloadVPN', 'stopVPN', 'clearVPNGuard'}
                  .contains(method)) {
                methods.add(method);
              }
              if (method == 'runVPN') {
                runFailed = true;
                return {'success': false, 'error': failureCode};
              }
              return {'success': true, 'data': {}};
            },
            // vpn_guard_busy keeps the elevated session alive; elevation_denied exits.
            keepOpen: (request) =>
                failureCode == 'vpn_guard_busy' &&
                const {'runVPN', 'stopVPN'}.contains(request['method']),
          ),
        ).proxy;
        addTearDown(proxy.dispose);

        await expectLater(
          proxy.request('connect'),
          throwsA(
            isA<PlatformException>().having((e) => e.code, 'code', failureCode),
          ),
        );
        expect(methods, ['runVPN']);

        // Because no guard was kept or held, Disconnect sends neither stopVPN nor clearVPNGuard.
        await proxy.request('disconnect');
        expect(methods, ['runVPN']);
      },
    );
  }

  // Regression (4.8): handleSleep(true) must serialize disconnectOnSleep through
  // _disconnecting and must not overwrite post-wake status back to 'sleeping'.
  // The Windows VPN worker says why System DNS cannot ask Windows on this
  // network; the window shows it only while that tunnel runs.
  test('the running tunnel\'s System DNS state is reported until it ends', () async {
    final socksPort = await freeLoopbackPort();
    ServerSocket? socksServer;
    _FakeSessionProcess? session;
    final proxy = TunGuardFixture(
      socksPort: socksPort,
      helperExitGrace: const Duration(milliseconds: 200),
      startProcess: (_) async {
        final process = _FakeSessionProcess(
          (request) async {
            final method = request['method'] as String;
            if (method == 'runVPN') {
              socksServer ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, socksPort);
              return {'success': true, 'data': {}};
            }
            if (method == 'stopVPN') {
              await socksServer?.close();
              socksServer = null;
            }
            return {'success': true, 'data': {}};
          },
          keepOpen: (request) => const {'runVPN', 'stopVPN'}.contains(request['method']),
        );
        session = process;
        return process;
      },
    ).proxy;
    addTearDown(() async {
      await proxy.dispose();
      await socksServer?.close();
    });
    Future<Object?> reported() async =>
        (await proxy.request('automationStatus'))['systemDnsUnavailable'];

    await proxy.request('connect');
    expect(await reported(), isNull);
    session!.emit({
      'event': 'systemDNS',
      'data': {'unavailable': 'encrypted_protected'},
    });
    await pumpEventQueue();
    expect(await reported(), 'encrypted_protected');
    // Available again: nothing to say.
    session!.emit({
      'event': 'systemDNS',
      'data': {'unavailable': ''},
    });
    await pumpEventQueue();
    expect(await reported(), isNull);
    session!.emit({
      'event': 'systemDNS',
      'data': {'unavailable': 'no_network'},
    });
    await pumpEventQueue();
    expect(await reported(), 'no_network');
    // The next tunnel starts without the last one's state.
    await proxy.request('disconnect');
    expect(await reported(), isNull);
    await proxy.request('connect');
    expect(await reported(), isNull);
  });

  test(
    'handleSleep(true) serializes through _disconnecting and preserves post-wake status',
    () async {
      final socksPort = await freeLoopbackPort();
      ServerSocket? socksServer;
      var stopEntered = Completer<void>();
      var releaseStop = Completer<void>();
      final fixture = TunGuardFixture(
        socksPort: socksPort,
        helperExitGrace: const Duration(milliseconds: 200),
        disconnectOnSleep: true,
        domainSync: liveDomain,
        startProcess: (_) async => _FakeSessionProcess(
          (request) async {
            final method = request['method'] as String;
            if (method == 'runVPN') {
              socksServer ??= await ServerSocket.bind(
                InternetAddress.loopbackIPv4,
                socksPort,
              );
              return {'success': true, 'data': {}};
            }
            if (method == 'stopVPN') {
              if (!stopEntered.isCompleted) stopEntered.complete();
              await releaseStop.future;
              await socksServer?.close();
              socksServer = null;
              return {'success': true, 'data': {}};
            }
            return {'success': true, 'data': {}};
          },
          keepOpen: (request) =>
              const {'runVPN', 'stopVPN'}.contains(request['method']),
        ),
      );
      final proxy = fixture.proxy;
      addTearDown(() async {
        if (!releaseStop.isCompleted) releaseStop.complete();
        await proxy.dispose();
        await socksServer?.close();
      });

      await proxy.request('connect');
      expect(fixture.committed['connectionIntent'], isTrue);

      // Start sleep disconnect, pause inside stopVPN.
      final sleeping = proxy.handleSleep(true);
      await stopEntered.future;

      // While sleep is disconnecting, concurrent mutations must see busy.
      await expectLater(
        proxy.request('updateTunnelSettings', {
          ...fixture.catalog.settings.toMap(),
          'socksPort': socksPort,
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'busy')),
      );

      // Fast wake arrives before sleep's disconnect finishes.
      await proxy.handleSleep(false);
      releaseStop.complete();
      await sleeping;

      final status = await proxy.request('automationStatus');
      expect(status['sleeping'], isFalse);
      expect(status['status'], isNot('sleeping'));
      // Sleep disconnect preserves connectionIntent so wake can reconnect.
      expect(fixture.committed['connectionIntent'], isTrue);

      // Now verify manual disconnect chaining behind an in-flight sleep disconnect
      // still clears connectionIntent.
      stopEntered = Completer<void>();
      releaseStop = Completer<void>();
      await proxy.request('connect');
      final sleepingAgain = proxy.handleSleep(true);
      await stopEntered.future;
      final manualStop = proxy.request('disconnect');
      releaseStop.complete();
      await sleepingAgain;
      expect(await manualStop, {'state': 'disconnected'});
      expect(fixture.committed['connectionIntent'], isFalse);
    },
  );

  Future<
    ({
      DesktopProxy proxy,
      CatalogMap Function() stored,
      _FakeSessionProcess? Function() runtime,
      String? Function() runningNode,
    })
  >
  connectedProxy({
    required Future<Map<String, Object?>> Function(Map<String, Object?>, _FakeSessionProcess) onCore,
    List<CatalogMap>? livenessTargets,
    Duration? livenessInterval,
    List<CatalogMap>? transferTargets,
    Duration? transferDelay,
    Duration? transferRecheck,
    int? automationProbeSeconds,
    int? automationRetrySeconds,
    SystemProxySession? systemProxy,
    Future<({Future<void> connected, void Function() cancel})> Function(InternetAddress, int)? tcpDial,
    List<Map<String, Object?>> endpoints = const [],
    List<Map<String, Object?>> Function(String? nodeId)? endpointsFor,
    bool xrayTunEnabled = false,
    Map<String, Object?>? dns,
    List<String> probeLanes = const [],
    Duration replyTimeout = const Duration(seconds: 2),
    TunnelSettings Function(TunnelSettings)? settings,
    DomainRequest? domainSync,
    // Replaces parts of the config a node compiles to.
    CatalogMap Function(String? nodeId)? compiled,
    // What prepareConfig answers; the config as it came by default.
    CatalogMap Function(CatalogMap payload)? prepare,
    String? sourceURL,
    Duration? refreshInterval,
    // The core is given backups behind node-a and moves among them by itself.
    void Function(String method)? onRuntimeCommand,
    bool coreFailover = false,
    List<String> nodes = const ['node-a', 'node-b'],
    // What the running core names itself; its probe scheduler then grants each
    // check outside it (reserveProbeStart, in [onCore]).
    String? session,
    // Runs before each save of the catalog, which fails when it does.
    Future<void> Function()? onSave,
    Future<bool> Function(ImportQuestion question)? confirmImport,
  }) async {
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final socksPort = probe.port;
    await probe.close();
    final httpProbe = systemProxy != null ? await ServerSocket.bind(InternetAddress.loopbackIPv4, 0) : null;
    final httpPort = httpProbe?.port;
    await httpProbe?.close();
    ServerSocket? socksServer, httpServer;
    _FakeSessionProcess? runtimeProcess;
    String? activeNode;
    final catalog = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, (_, _) => {});
    catalog.putSource({
      'id': 'source', 'name': 'Provider', 'format': 'source', 'status': 'ready', 'url': ?sourceURL,
      'nodes': [
        for (final id in nodes)
          // A user's edit replies with a snapshot, which shows each server's outbound.
          {'id': id, 'name': id, 'format': 'xrayProfile', 'configurationRevision': 'rev-$id', 'config': {'protocol': 'vless', 'id': id, 'outbounds': [{'protocol': 'vless'}]}},
      ],
    });
    catalog.data['selectedNodeId'] = 'node-a';
    catalog.data['settings'] = catalog.settings
        .copyWith(xrayTunEnabled: xrayTunEnabled, socksPort: socksPort, httpPort: httpPort ?? catalog.settings.httpPort, httpInboundEnabled: httpPort != null, systemProxyEnabled: httpPort != null)
        .toMap();
    if (settings != null) catalog.data['settings'] = settings(catalog.settings).toMap();
    var committed = copyCatalog(catalog.data), revision = 1;
    final proxy = DesktopProxy(
      corePath: 'unused-core', domainPath: 'unused-domain',
      replyTimeout: replyTimeout, helperExitGrace: const Duration(milliseconds: 100),
      coreFailover: coreFailover, livenessTargets: livenessTargets, livenessInterval: livenessInterval,
      transferTargets: transferTargets, transferDelay: transferDelay, transferRecheck: transferRecheck,
      automationProbeSeconds: automationProbeSeconds, automationRetrySeconds: automationRetrySeconds,
      systemProxy: systemProxy, tcpDial: tcpDial, confirmImport: confirmImport, domainSync: domainSync ?? (probeLanes.isEmpty ? liveDomain : (op, payload) => op == 'profileEndpoints' ? {'probeLanes': probeLanes} : liveDomain(op, payload)), refreshInterval: refreshInterval,
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') return {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}};
        if (method == 'saveCatalog') {
          await onSave?.call();
          committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed']));
          return {'revision': '${++revision}'};
        }
        return {'revision': '$revision'};
      },
      platformIO: (_, _) async => {},
      domainIO: (op, payload) async => switch (op) {
        'compileTunnel' when (payload['backups'] as List).isNotEmpty => {
          'configUtf8': jsonEncode({
            'elarniTestNode': payload['nodeId'],
            'inbounds': [{'tag': 'socks-in', 'protocol': 'socks', 'listen': '127.0.0.1', 'port': socksPort}],
            'outbounds': [
              {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}},
              for (final (i, _) in (payload['backups'] as List).indexed)
                {'tag': 'elarni-failover-$i', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1081 + i}]}},
            ],
            'routing': {'balancers': [{'tag': 'elarni-failover', 'selector': ['elarni-exact:proxy']}]},
          }),
          'failover': {
            'balancer': 'elarni-failover',
            'members': [
              {'tag': 'proxy'},
              for (final (i, _) in (payload['backups'] as List).indexed)
                {'tag': 'elarni-failover-$i', 'candidate': i},
            ],
          },
        },
        'compileTunnel' || 'compileProfile' => {
          'configUtf8': jsonEncode({
            'elarniTestNode': payload['nodeId'],
            if (dns != null) 'dns': dns,
            'inbounds': [{'tag': 'socks-in', 'protocol': 'socks', 'listen': '127.0.0.1', 'port': socksPort}],
            'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}}],
            ...?compiled?.call(payload['nodeId'] as String?),
          }),
        },
        'profileEndpoints' => {
          // As the domain engine does, each endpoint names the DNS it is found under.
          'endpoints': [
            for (final endpoint in endpointsFor != null
                ? endpointsFor((payload['config'] as Map?)?['elarniTestNode'] as String?)
                : endpoints)
              {if (dns != null) 'dnsSection': 0, ...endpoint},
          ],
          'dnsSections': [if (dns != null) jsonEncode({'dns': dns})],
        },
        'digests' => {for (final id in (payload['nodeIds'] as List).cast<String>()) id: '$id-off'},
        'prepareConfig' => prepare?.call(payload) ?? {'config': payload['config']},
        _ => {},
      },
      startProcess: (_) async {
        late final _FakeSessionProcess proc;
        return proc = _FakeSessionProcess((request) async {
          final method = request['method'] as String;
          if (method == 'runVPN' || method == 'stopVPN') onRuntimeCommand?.call(method);
          if (method == 'runXrayFromJson' || method == 'runVPN') {
            runtimeProcess = proc;
            activeNode = (jsonDecode(catalogMap(request['payload'])['configJSON']! as String) as Map)['elarniTestNode'] as String?;
            socksServer ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, socksPort);
            if (httpPort != null) httpServer ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, httpPort);
            proc.onExit = () async {
              if (runtimeProcess != proc) return;
              final (socks, http) = (socksServer, httpServer);
              socksServer = httpServer = null;
              await socks?.close();
              await http?.close();
            };
            return {'success': true, 'data': {'session': ?session}};
          }
          if (const {'stopVPN', 'staleVPNGuard', 'otherVPNNames', 'otherVPNs'}.contains(method)) {
            return {'success': true, 'data': {'stale': false, 'names': const [], 'vpns': const []}};
          }
          if (method == 'validateConfig') return {'success': true, 'data': {'valid': true}};
          return onCore(request, proc);
        }, keepOpen: (r) => const {'runXrayFromJson', 'runVPN', 'stopVPN', 'reserveProbeStart', 'releaseProbeStart'}.contains(r['method']));
      },
    );
    // dispose waits for the system proxy's restore only as long as for a helper; the restore still reads its backup.
    addTearDown(() async { await proxy.dispose(); await proxy.releaseSystemProxy(); await socksServer?.close(); await httpServer?.close(); });
    return (proxy: proxy, stored: () => committed, runtime: () => runtimeProcess, runningNode: () => activeNode);
  }

  // What profileEndpoints reports for an XDNS server (native/elarni-domain,
  // xdns_endpoints_tests.rs): one physical endpoint per resolver address of
  // its outbound at [outbound], never its logical server.
  List<Map<String, Object?>> xdnsResolvers(int outbound, List<String> hosts) => [
    for (final (index, host) in hosts.indexed)
      {
        'host': host, 'port': 53,
        'addressPath': '/outbounds/$outbound/streamSettings/finalmask/udp/0/settings/resolvers/0/addrs/$index',
        'streamPath': null, 'endpointString': true, 'physical': true, 'supportsTcpProbe': false,
        'addresses': [host], 'domainStrategy': 'AsIs', 'role': 'xdnsResolver',
      },
  ];
  const resolvers = ['192.0.2.53', '2001:db8::53'];
  Matcher failsWith(String code) => throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

  test('a direct probe never measures an XDNS server by its resolvers, and leaves the tunnel up', () async {
    for (final tun in [false, true]) {
      final native = <String>[];
      var dials = 0;
      final fixture = await connectedProxy(
        xrayTunEnabled: tun, livenessTargets: const [], transferTargets: const [],
        endpointsFor: (node) => node == 'node-b' ? xdnsResolvers(0, resolvers) : const [],
        tcpDial: (_, _) async { dials++; throw const SocketException('dialed'); },
        onCore: (request, _) async {
          native.add(request['method']! as String);
          return {'success': true, 'data': {'delay': 5, 'milliseconds': 5}};
        },
      );
      await fixture.proxy.request('connect');
      final runtime = fixture.runtime();
      native.clear();
      for (final protocol in ['tcp', 'icmp']) {
        await expectLater(
          fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': protocol, 'timeout': 5}),
          failsWith('unsupported_ping_method'), reason: '$protocol, tun $tun',
        );
      }
      // Nothing dialed or pinged a resolver, and the tunnel was not stopped for it.
      expect(dials, 0, reason: 'tun $tun');
      expect(native, isEmpty, reason: 'tun $tun');
      expect(fixture.runtime(), same(runtime), reason: 'tun $tun');
      expect((await fixture.proxy.request('state'))['state'], 'connected');
      await fixture.proxy.request('disconnect');
    }
  });

  test('an XDNS server keeps the resolvers its address family allows; only one left with none is unresolved', () async {
    // The selected server, and an XDNS server only a listed app is routed through.
    final ordinary = {'host': '127.0.0.1', 'port': 1080, 'physical': true, 'supportsTcpProbe': true, 'addresses': ['127.0.0.1'], 'addressPath': '/outbounds/0/settings/servers/0/address'};
    for (final tun in [false, true]) {
      for (final (hosts, unresolved) in [(resolvers, false), (['2001:db8::53', '2001:db8::54'], true)]) {
        final prepared = <CatalogMap>[], native = <String>[];
        final notices = <String?>[];
        final endpoints = [ordinary, for (final e in xdnsResolvers(1, hosts)) {...e, 'ownerKind': 'perApp', 'outboundTag': 'elarni-app-0'}];
        final fixture = await connectedProxy(
          xrayTunEnabled: tun, livenessTargets: const [], transferTargets: const [],
          settings: (s) => s.copyWith(preferredIP: 'ipv4'),
          // A host entry for a resolver's literal address changes nothing.
          dns: {'hosts': {'192.0.2.53': '192.0.2.99'}},
          endpointsFor: (_) => endpoints,
          compiled: (_) => {
            'outbounds': [
              {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}},
              {'tag': 'elarni-app-0', 'protocol': 'vless', 'streamSettings': {'network': 'kcp'}},
            ],
            'routing': {'rules': [
              {'ruleTag': 'elarni-per-app-listed-0', 'outboundTag': 'elarni-app-0'},
              {'outboundTag': 'proxy'},
            ]},
          },
          // As the domain prepares it: the resolvers are alternatives, so the
          // outbound is closed only when none is left.
          prepare: (payload) {
            prepared.add(payload);
            final config = catalogMap(payload['config']);
            final down = (payload['unavailable'] as List).toSet();
            if (endpoints.where((e) => e['role'] != null).every((e) => down.contains(e['addressPath'])))
              (config['outbounds'] as List)[1] = {'tag': 'elarni-app-0', 'protocol': 'blackhole', 'settings': {}};
            return {'config': config};
          },
          onCore: (request, _) async {
            native.add(request['method']! as String);
            return {'success': true, 'data': {'delay': 5}};
          },
        );
        fixture.proxy.control.setImportListener(notices.add);
        await fixture.proxy.request('connect');
        final reason = 'tun $tun, $hosts';
        expect(prepared.single['unavailable'], [
          for (final e in endpoints) if ((e['host']! as String).contains(':')) e['addressPath'],
        ], reason: reason);
        expect(prepared.single['pinHosts'], isEmpty, reason: reason);
        expect(native, isNot(anyOf(contains('lookupHost'), contains('profileHostMappings'))), reason: reason);
        expect(notices.contains('per_app_target_unresolved'), unresolved, reason: reason);
        await fixture.proxy.request('disconnect');
      }
    }
  });

  test('no check that names no outbound verifies an XDNS server, or one whose endpoints are unknown, in proxy and tunnel mode', () async {
    // What a lowest-latency round's probe measured: the selected node-a through the running tunnel, another in its own core.
    String? measured(CatalogMap payload) => payload['samples'] == null ? null
        : (jsonDecode(payload['configJSON'] as String? ?? '{}') as Map)['elarniTestNode'] as String? ?? 'node-a';
    for (final tun in [false, true]) {
      // An unknown or malformed server runs with resolvers the reply for its stored config did not name.
      for (final kind in ['ordinary', 'compiled', 'xdns', 'unknown', 'failedDiscovery', 'malformed']) {
        final checked = <CatalogMap>[];
        var connected = false;
        final reason = 'tun $tun, $kind';
        final verified = kind == 'ordinary', manualAllowed = kind == 'ordinary' || kind == 'compiled';
        bool special(Object? node) => kind != 'ordinary' && node == 'node-a';
        final fixture = await connectedProxy(
          xrayTunEnabled: tun, transferTargets: const [],
          livenessTargets: [{'id': 'l', 'url': 'https://live.test/', 'expectedStatus': 204, 'expectedBody': ''}],
          endpointsFor: (node) {
            if (!special(node) || kind == 'compiled') return const [];
            if (!connected) return xdnsResolvers(0, resolvers);
            if (kind == 'failedDiscovery') throw desktopError('native_unavailable');
            if (kind == 'malformed') return [<String, Object?>{}];
            return xdnsResolvers(0, resolvers);
          },
          // The catalog asks the domain of the stored config, which names its node.
          domainSync: (operation, payload) => operation != 'profileEndpoints' ? liveDomain(operation, payload) : switch (catalogMap(payload['config'])['id']) {
            final node when !({'compiled', 'unknown', 'failedDiscovery'}.contains(kind) && special(node)) => {
              'endpoints': !special(node) ? const <Object?>[] : kind == 'malformed' ? [<String, Object?>{}] : xdnsResolvers(0, resolvers),
              'probeLanes': const <Object?>[],
            },
            _ => throw desktopError('native_unavailable'),
          },
          onCore: (request, _) async {
            final payload = catalogMap(request['payload'] ?? {});
            if (payload['url'] case 'https://health.test/' || 'https://live.test/') checked.add(payload);
            return {'success': true, 'data': {'delay': 10}};
          },
        );
        await fixture.proxy.request('connect');
        connected = true;
        // Liveness checks once after Connect, before any health check.
        for (var i = 0; i < 150 && checked.isEmpty; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        await pumpEventQueue();
        expect((await fixture.proxy.request('state'))['liveness'], verified ? 'ok' : isNull, reason: '$reason, liveness');
        await fixture.proxy.request('configureAutomation', {
          'schemaVersion': 1, 'enabled': true, 'policy': 'lowestLatency',
          'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-b'],
          'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
        });
        // A lowest-latency round follows the health check: node-a first, then node-b.
        var status = <String, Object?>{};
        for (var i = 0; i < 150 && (status['status'] != 'healthy' || !checked.any((p) => measured(p) == 'node-b')); i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
          status = await fixture.proxy.request('automationStatus');
        }
        expect(status['status'], 'healthy', reason: reason);
        // The checks passed through the running tunnel: its packet path, or its listener.
        expect(checked.first['packetPath'] == true, tun, reason: reason);
        expect(checked.first['proxy'] is String, !tun, reason: reason);
        // They name no outbound, so Direct or another server could have answered them.
        expect(status['healthNodeID'], verified ? 'node-a' : isNull, reason: reason);
        expect((await fixture.proxy.request('state'))['liveness'], verified ? 'ok' : isNull, reason: reason);
        // Nor does the round score node-a by one.
        expect([...checked.map(measured).nonNulls], [if (verified) 'node-a', 'node-b'], reason: reason);
        // Nor is the latency of a manual one shown as an XDNS server's, or as one's the domain could not tell.
        for (final protocol in ['activeProxy', 'proxy']) {
          await expectLater(
            fixture.proxy.request('pingNode', {'nodeId': 'node-a', 'protocol': protocol, 'timeout': 5, 'url': 'https://health.test/', 'method': 'GET', 'mode': 'default'}),
            manualAllowed ? completion(containsPair('status', 'success')) : failsWith('unsupported_ping_method'), reason: '$reason, $protocol',
          );
        }
        await fixture.proxy.request('disconnect');
      }
    }
  });

  test('restoring a backup waits for a scheduled refresh', () async {
    var due = true;
    final fetching = Completer<void>(), fetched = Completer<void>();
    final fixture = await connectedProxy(
      livenessTargets: const [], livenessInterval: const Duration(hours: 1), transferTargets: const [],
      sourceURL: 'https://provider.test/sub', refreshInterval: const Duration(milliseconds: 20),
      domainSync: (operation, payload) => operation == 'subscriptionSchedule' && payload['op'] == 'due'
          ? {'due': due}
          : subscriptionDomain(operation, payload) ?? {},
      onCore: (request, _) async {
        if (request['method'] == 'fetchSubscription') {
          due = false;
          fetching.complete();
          await fetched.future;
          return {'success': false, 'error': 'fetch_failed'};
        }
        return {'success': false, 'error': 'invalid_backup'};
      },
    );
    final waits = <bool>[];
    fixture.proxy.control.setWaitingListener(waits.add);
    await fixture.proxy.request('state');
    await fetching.future;
    expect(waits, isEmpty);
    final restored = expectLater(
      fixture.proxy.request('restoreCatalogBackup', {'headless': true, 'content': 'backup', 'password': 'password'}),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_backup')),
    );
    await pumpEventQueue();
    expect(waits, [true]);
    fetched.complete();
    await restored;
    expect(waits, [true, false]);
  });

  // [scheduled]: the app began the download itself, so a confirmed link waits for it; else the user did, and nothing waits.
  for (final (name, scheduled, quits) in [
    ('a scheduled download makes a confirmed link wait', true, false),
    ('a quit ends the wait of a confirmed link', true, true),
    ('a download the user asked for is no wait', false, false),
  ])
    test(name, () async {
      var due = scheduled;
      final fetching = Completer<void>(), fetched = Completer<void>();
      final fixture = await connectedProxy(
        livenessTargets: const [], livenessInterval: const Duration(hours: 1), transferTargets: const [],
        sourceURL: 'https://provider.test/sub', refreshInterval: const Duration(milliseconds: 20),
        confirmImport: (_) async => true,
        domainSync: (operation, payload) => switch (operation) {
          'subscriptionSchedule' when payload['op'] == 'due' => {'due': due},
          'classifyLinkAction' => const {'schemaVersion': 1, 'kind': 'nonCommand', 'action': null},
          'importQuestion' => const {'kind': 'servers', 'count': 1, 'addresses': [{'text': '127.0.0.1'}], 'more': 0},
          _ => subscriptionDomain(operation, payload) ?? {},
        },
        onCore: (request, _) async {
          if (request['method'] == 'fetchSubscription') {
            due = false;
            fetching.complete();
            await fetched.future;
          }
          return {'success': false, 'error': 'fetch_failed'};
        },
      );
      final waits = <bool>[];
      fixture.proxy.control.setWaitingListener(waits.add);
      await fixture.proxy.request('state');
      final work = scheduled
          ? null
          : fixture.proxy.request('refreshSubscription', {'id': 'source'}).then((_) {}, onError: (Object _) {});
      await fetching.future;
      expect(waits, isEmpty);
      if (scheduled) {
        final link = fixture.proxy.handleLinks(['vless://127.0.0.1:443#Fixture']);
        await pumpEventQueue();
        expect(waits, [true]);
        // The download is held still when the window hears that the wait is over.
        final quit = quits ? fixture.proxy.dispose() : null;
        expect(waits, [true, if (quits) false]);
        fetched.complete();
        await link;
        await quit;
        expect(waits, [true, false]);
      } else {
        // Behind the user's own work a change is refused as before.
        await expectLater(fixture.proxy.request('renameNode', {'nodeId': 'node-a', 'name': 'New'}), failsWith('busy'));
        fetched.complete();
        await work;
        expect(waits, isEmpty);
      }
    });

  test('recovery settings refused after a refresh removed their server leave a health check due', () async {
    var due = false, checks = 0;
    final fetching = Completer<void>(), fetched = Completer<void>(), again = Completer<void>();
    final fixture = await connectedProxy(
      livenessTargets: const [], transferTargets: const [],
      sourceURL: 'https://provider.test/sub', refreshInterval: const Duration(milliseconds: 20),
      domainSync: (operation, payload) => switch (operation) {
        'profileEndpoints' => {'endpoints': const <Object?>[], 'probeLanes': const <Object?>[]},
        'subscriptionSchedule' when payload['op'] == 'due' => {'due': due},
        // The feed has node-a as it was, and node-b no more.
        'subscriptionMerge' => {
          'nodes': [{'position': 0, 'previousId': 'node-a', 'unchanged': true}],
          'selection': {'action': 'keep', 'candidates': const <Object?>[]}, 'skipped': {'count': 0, 'kinds': const <Object?>[]},
        },
        _ => subscriptionDomain(operation, payload) ?? {},
      },
      onCore: (request, _) async {
        // A latency sample is no health check.
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['url'] == 'https://health.test/' && payload['samples'] == null && ++checks == 2) again.complete();
        return switch (request['method']) {
          'fetchSubscription' => await () async {
            due = false;
            fetching.complete();
            await fetched.future;
            return {'success': true, 'data': {'url': 'https://provider.test/sub', 'body': 'feed', 'approvedChain': const <String>[]}};
          }(),
          'importClientProfiles' => {'success': true, 'data': {'profiles': [
            {'name': 'node-a', 'format': 'xrayProfile', 'config': {'id': 'node-a', 'outbounds': [{'protocol': 'vless'}]}},
          ]}},
          _ => {'success': true, 'data': {'delay': 10}},
        };
      },
    );
    final proxy = fixture.proxy;
    Future<CatalogMap> configure(List<String> servers) => proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': 'orderedFallback', 'subscriptionID': 'source', 'nodeIDs': servers,
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });
    await proxy.request('connect');
    await configure(['node-a']);
    while ((await proxy.request('automationStatus'))['status'] != 'healthy') {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(checks, 1);
    due = true;
    await fetching.future;
    final refused = expectLater(configure(['node-a', 'node-b']), failsWith('invalid_automation'));
    await pumpEventQueue();
    fetched.complete();
    await refused;
    expect(catalogList(catalogList(fixture.stored()['subscriptions']).single['nodes']).map((node) => node['id']), ['node-a']);
    expect(catalogMap(fixture.stored()['automation'])['nodeIDs'], ['node-a']);
    // The settings in force keep checking the connected server.
    await again.future.timeout(const Duration(seconds: 10), onTimeout: () => fail('no further health check'));
  });

  test('a scheduled refresh that gives the verified server another config leaves it unverified', () async {
    var due = false;
    final sampled = <String>[];
    final fixture = await connectedProxy(
      livenessTargets: [{'id': 'l', 'url': 'https://live.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      livenessInterval: const Duration(hours: 1), transferTargets: const [],
      sourceURL: 'https://provider.test/sub', refreshInterval: const Duration(milliseconds: 20),
      domainSync: (operation, payload) => switch (operation) {
        'profileEndpoints' => {'endpoints': const <Object?>[], 'probeLanes': const <Object?>[]},
        'subscriptionSchedule' when payload['op'] == 'due' => {'due': due},
        // The feed has node-a with another config, node-b as it was.
        'subscriptionMerge' => {
          'nodes': [for (final (index, id) in ['node-a', 'node-b'].indexed) {'position': index, 'previousId': id, 'unchanged': id == 'node-b'}],
          'selection': {'action': 'keep', 'candidates': const <Object?>[]}, 'skipped': {'count': 0, 'kinds': const <Object?>[]},
        },
        _ => subscriptionDomain(operation, payload) ?? {},
      },
      onCore: (request, _) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['samples'] != null) {
          sampled.add((jsonDecode(payload['configJSON'] as String? ?? '{}') as Map)['elarniTestNode'] as String? ?? 'node-a');
        }
        return switch (request['method']) {
          'fetchSubscription' => () {
            due = false;
            return {'success': true, 'data': {'url': 'https://provider.test/sub', 'body': 'feed', 'approvedChain': const <String>[]}};
          }(),
          'importClientProfiles' => {'success': true, 'data': {'profiles': [
            for (final id in ['node-a', 'node-b']) {'name': id, 'format': 'xrayProfile', 'config': {'id': id, 'outbounds': [{'protocol': 'vless'}]}},
          ]}},
          _ => {'success': true, 'data': {'delay': 10, if (payload['samples'] != null) 'delays': [10, 10, 10]}},
        };
      },
    );
    Object? revision() => catalogList(catalogList(fixture.stored()['subscriptions']).single['nodes']).first['configurationRevision'];
    await fixture.proxy.request('connect');
    await fixture.proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': 'fixed',
      'subscriptionID': 'source', 'nodeIDs': ['node-a'],
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });
    Future<CatalogMap> status() => fixture.proxy.request('automationStatus');
    for (var i = 0; i < 150 && (await status())['healthNodeID'] == null; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect((await status())['healthNodeID'], 'node-a');
    expect((await fixture.proxy.request('state'))['liveness'], 'ok');
    // The automatic refresh starts no new automation epoch; the check spoke for the old config.
    due = true;
    for (var i = 0; i < 150 && revision() == 'rev-node-a'; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    final after = await status();
    expect([revision(), after['status'], after['healthNodeID']], [isNot('rev-node-a'), 'healthy', isNull]);
    expect((await fixture.proxy.request('state'))['liveness'], isNull);
    for (final protocol in ['activeProxy', 'proxy']) {
      final manual = await fixture.proxy.request('pingNode', {
        'nodeId': 'node-a', 'protocol': protocol, 'timeout': 5, 'url': 'https://health.test/', 'method': 'GET', 'mode': 'default',
      });
      expect(manual['configurationRevision'], 'rev-node-a', reason: protocol);
    }
    // Optimization skips the retained running server whose catalog config changed, while measuring node-b.
    await fixture.proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': 'lowestLatency',
      'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-b'],
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });
    for (var i = 0; i < 150 && !sampled.contains('node-b'); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(sampled, ['node-b']);
    expect((await status())['healthNodeID'], isNull);
    expect((await fixture.proxy.request('state'))['liveness'], isNull);
    await fixture.proxy.request('disconnect');
  });

  test('failover to an XDNS server keeps it, unverified by the check that kept it', () async {
    for (final xdns in [false, true]) {
      late final ({DesktopProxy proxy, CatalogMap Function() stored, _FakeSessionProcess? Function() runtime, String? Function() runningNode}) fixture;
      fixture = await connectedProxy(
        livenessTargets: const [], transferTargets: const [],
        automationProbeSeconds: 1, automationRetrySeconds: 1,
        endpointsFor: (node) => xdns && node == 'node-b' ? xdnsResolvers(0, resolvers) : const [],
        domainSync: (operation, payload) => operation == 'profileEndpoints'
            ? {'endpoints': xdns && catalogMap(payload['config'])['id'] == 'node-b' ? xdnsResolvers(0, resolvers) : const <Object?>[], 'probeLanes': const <Object?>[]}
            : liveDomain(operation, payload),
        onCore: (request, _) async => catalogMap(request['payload'] ?? {})['url'] == 'https://health.test/' && fixture.runningNode() == 'node-a'
            ? {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'code': 'timeout'}}}
            : {'success': true, 'data': {'delay': 10}},
      );
      await fixture.proxy.request('connect');
      await fixture.proxy.request('configureAutomation', {
        'schemaVersion': 1, 'enabled': true, 'policy': 'orderedFallback',
        'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-b'],
        'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      });
      var status = <String, Object?>{};
      for (var i = 0; i < 300 && (fixture.stored()['selectedNodeId'] != 'node-b' || status['status'] != 'selected'); i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
        status = await fixture.proxy.request('automationStatus');
      }
      expect((fixture.stored()['selectedNodeId'], status['status']), ('node-b', 'selected'), reason: 'xdns $xdns');
      expect(status['healthNodeID'], xdns ? isNull : 'node-b', reason: 'xdns $xdns');
      await fixture.proxy.request('disconnect');
    }
  });

  test('a health check without a verdict is not repeated at every tick', () async {
    var checks = 0;
    final fixture = await connectedProxy(
      transferTargets: const [], livenessInterval: const Duration(seconds: 1),
      livenessTargets: [{'id': 'l', 'url': 'https://live.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      onCore: (request, _) async {
        if (catalogMap(request['payload'] ?? {})['url'] != 'https://health.test/') return {'success': true, 'data': {'delay': 10}};
        checks++;
        return {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'httpStatus': 500}}};
      },
    );
    await fixture.proxy.request('connect');
    await fixture.proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': 'fixed', 'subscriptionID': 'source', 'nodeIDs': ['node-a'],
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });
    while ((await fixture.proxy.request('automationStatus'))['status'] != 'invalidTarget') {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(checks, 1);
    // Liveness keeps the ticks coming each second. The next check is due in 30 s.
    for (final ticks = fixture.proxy.automationTicks; fixture.proxy.automationTicks < ticks + 2;) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await pumpEventQueue();
    expect(checks, 1);
    await fixture.proxy.request('disconnect');
  });

  test('a health check begun before a sleep does not postpone the one after it', () async {
    final releasing = Completer<void>(), release = Completer<void>(), again = Completer<void>();
    var checks = 0;
    final fixture = await connectedProxy(
      session: 'core-1', livenessTargets: const [], transferTargets: const [],
      onCore: (request, _) async {
        if (request['method'] == 'reserveProbeStart') return {'success': true, 'data': {'permitId': 'permit'}};
        if (request['method'] == 'releaseProbeStart' && !releasing.isCompleted) {
          releasing.complete();
          await release.future;
        }
        if (catalogMap(request['payload'] ?? {})['url'] != 'https://health.test/') return {'success': true, 'data': {}};
        if (++checks == 2) again.complete();
        return {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'httpStatus': 500}}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': 'fixed', 'subscriptionID': 'source', 'nodeIDs': ['node-a'],
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });
    // The first check has its answer and only gives its start back.
    await releasing.future;
    expect(checks, 1);
    await proxy.handleSleep(true);
    await proxy.handleSleep(false);
    release.complete();
    // The wake asked for a check at once, not in the 30 s after an unclear one.
    await again.future.timeout(const Duration(seconds: 10));
    await proxy.request('disconnect');
  });

  test('a core move to an XDNS, unknown or retained server leaves it unverified and unobserved, and discards checks begun before the move', () async {
    for (final kind in ['ordinary', 'xdns', 'unknown', 'retained', 'late failure']) {
      final release = Completer<void>();
      var holding = false, livenessForB = 0;
      final started = <String, Completer<void>>{'https://live.test/': Completer(), 'https://manual-a.test/': Completer(), 'https://manual-p.test/': Completer()};
      final fixture = await connectedProxy(
        coreFailover: true, nodes: const ['node-a', 'node-c', 'node-b'], sourceURL: 'https://provider.test/sub',
        transferTargets: const [], livenessInterval: const Duration(hours: 1),
        livenessTargets: [{'id': 'l', 'url': 'https://live.test/', 'expectedStatus': 204, 'expectedBody': ''}],
        endpointsFor: (node) => kind == 'xdns' && node == 'node-b' ? xdnsResolvers(0, resolvers) : const [],
        domainSync: (operation, payload) => switch (operation) {
          'profileEndpoints' => switch (catalogMap(payload['config'])['id']) {
            'node-c' => {'endpoints': [<String, Object?>{}], 'probeLanes': const <Object?>[]},
            'node-b' when kind == 'unknown' => throw desktopError('native_unavailable'),
            'node-b' when kind == 'xdns' => {'endpoints': xdnsResolvers(0, resolvers), 'probeLanes': const <Object?>[]},
            _ => {'endpoints': const <Object?>[], 'probeLanes': const <Object?>[]},
          },
          'subscriptionMerge' => {
            'nodes': [
              for (final (i, id) in ['node-a', 'node-c', 'node-b'].indexed)
                {'position': i, 'previousId': id, 'unchanged': id != 'node-b'},
            ],
            'selection': {'action': 'keep', 'candidates': const <Object?>[]}, 'skipped': {'count': 0, 'kinds': const <Object?>[]},
          },
          _ => subscriptionDomain(operation, payload) ?? liveDomain(operation, payload),
        },
        onCore: (request, _) async {
          if (request['method'] == 'fetchSubscription') {
            return {'success': true, 'data': {'url': 'https://provider.test/sub', 'body': 'feed', 'approvedChain': const <String>[]}};
          }
          if (request['method'] == 'importClientProfiles') {
            return {'success': true, 'data': {'profiles': [
              for (final id in ['node-a', 'node-c', 'node-b'])
                {'name': id, 'format': 'xrayProfile', 'config': {'id': id, 'outbounds': [{'protocol': 'vless', 'rev': id == 'node-b' ? 2 : 1}]}},
            ]}};
          }
          final url = catalogMap(request['payload'] ?? {})['url'];
          // The health page answers with an error, which neither verifies nor fails a server.
          if (url == 'https://health.test/') return {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'httpStatus': 500}}};
          if (holding) {
            if (started[url] case final first? when !first.isCompleted) {
              first.complete();
              await release.future;
              if (kind == 'late failure') {
                return {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'code': 'timeout'}}};
              }
            } else if (url == 'https://live.test/') {
              livenessForB++;
            }
          }
          return {'success': true, 'data': {'delay': 10}};
        },
      );
      final reason = kind, verified = kind == 'ordinary' || kind == 'late failure';
      await fixture.proxy.request('connect');
      final plain = fixture.runtime();
      holding = true;
      // The tunnel starts again with node-c and node-b behind node-a, and checks its traffic once more.
      await fixture.proxy.request('configureAutomation', {
        'schemaVersion': 1, 'enabled': true, 'policy': 'orderedFallback',
        'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-c', 'node-b'], 'russianEntryNodeIDs': ['node-b'],
        'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      });
      final failoverRuntime = fixture.runtime();
      expect(failoverRuntime, isNot(same(plain)), reason: reason);
      if (kind == 'retained') {
        await fixture.proxy.request('refreshSubscription', {'id': 'source'});
        expect(fixture.runtime(), same(failoverRuntime), reason: reason);
      }
      // The next health check, which would interrupt the manual ones below, then comes in 30 s.
      for (var i = 0; i < 150 && (await fixture.proxy.request('automationStatus'))['status'] != 'invalidTarget'; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect((await fixture.proxy.request('automationStatus'))['status'], 'invalidTarget', reason: reason);
      await started['https://live.test/']!.future;
      final manualActive = fixture.proxy.request('pingNode', {'nodeId': 'node-a', 'protocol': 'activeProxy', 'timeout': 5, 'url': 'https://manual-a.test/', 'method': 'GET', 'mode': 'default'});
      final manualProxy = fixture.proxy.request('pingNode', {'nodeId': 'node-a', 'protocol': 'proxy', 'timeout': 5, 'url': 'https://manual-p.test/', 'method': 'GET', 'mode': 'default'});
      await Future.wait([started['https://manual-a.test/']!.future, started['https://manual-p.test/']!.future]);
      // Move through node-c (unknown) so two foreign failures precede node-b without clearing them.
      failoverRuntime!.emit({'event': 'failover', 'data': {
        'seq': 1, 'active': 'elarni-failover-0', 'switches': 1, 'exhausted': false,
        'members': [{'tag': 'proxy', 'state': 'failed', 'reason': 'dial'}, {'tag': 'elarni-failover-0', 'state': 'active'}, {'tag': 'elarni-failover-1', 'state': 'standby'}],
      }});
      for (var i = 0; i < 150 && fixture.stored()['selectedNodeId'] != 'node-c'; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      // The core moves new connections to node-b, which its own check found working; the selection follows it.
      failoverRuntime.emit({'event': 'failover', 'data': {
        'seq': 2, 'active': 'elarni-failover-1', 'switches': 2, 'exhausted': false,
        'members': [{'tag': 'proxy', 'state': 'failed', 'reason': 'dial'}, {'tag': 'elarni-failover-0', 'state': 'failed', 'reason': 'dial'}, {'tag': 'elarni-failover-1', 'state': 'active'}],
      }});
      for (var i = 0; i < 150 && fixture.stored()['selectedNodeId'] != 'node-b'; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(fixture.stored()['selectedNodeId'], 'node-b', reason: reason);
      release.complete();
      // What the checks begun on node-a saw says nothing of node-b.
      await expectLater(manualActive, failsWith('stale_probe'), reason: '$reason, activeProxy');
      await expectLater(manualProxy, failsWith('stale_probe'), reason: '$reason, proxy');
      // Liveness checks node-b anew.
      for (var i = 0; i < 75 && livenessForB == 0; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      await pumpEventQueue();
      final nodeB = catalogList(catalogList(fixture.stored()['subscriptions']).single['nodes']).last;
      final status = await fixture.proxy.request('automationStatus');
      // The core's check expects no answer: it speaks only for a role-free server whose running revision matches.
      expect(status['status'], 'selected', reason: reason);
      expect(status['healthNodeID'], verified ? 'node-b' : isNull, reason: reason);
      expect(status['whitelistMode'], verified, reason: reason);
      expect(nodeB['lastSuccessRevision'], verified ? 'rev-node-b' : isNull, reason: reason);
      expect((await fixture.proxy.request('state'))['liveness'], verified ? 'ok' : isNull, reason: reason);
      if (kind == 'retained') {
        expect(nodeB['configurationRevision'], isNot('rev-node-b'));
        for (final protocol in ['activeProxy', 'proxy']) {
          final reply = await fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': protocol, 'timeout': 5, 'url': 'https://manual-a.test/', 'method': 'GET', 'mode': 'default'});
          expect(reply['configurationRevision'], 'rev-node-b', reason: '$reason, $protocol');
        }
      }
      await fixture.proxy.request('disconnect');
    }
  });

  test('a direct ICMP probe whose target cannot be read leaves the tunnel up', () async {
    for (final mode in ['compile', 'discovery', 'empty', 'blankHost', 'ipv6', 'blocked']) {
      var broken = false;
      final native = <String>[], commands = <String>[];
      final fixture = await connectedProxy(
        xrayTunEnabled: true, livenessTargets: const [], transferTargets: const [],
        onRuntimeCommand: commands.add,
        settings: (settings) => settings.copyWith(preferredIP: 'ipv4'),
        dns: mode == 'blocked' ? {'hosts': {'blocked.test': 'blocked'}} : null,
        // As after a refresh the running tunnel kept: an app's server is gone, so no server compiles.
        compiled: (_) => broken && mode == 'compile' ? throw desktopError('per_app_target_missing') : const <String, Object?>{},
        endpointsFor: (_) {
          if (!broken || mode == 'compile') return const [];
          if (mode == 'discovery') throw desktopError('native_unavailable');
          if (mode == 'empty') return [<String, Object?>{}];
          if (mode == 'ipv6') return [{'host': '::1', 'physical': true}];
          if (mode == 'blocked') return [{'host': 'blocked.test', 'physical': true}];
          return [{'host': '', 'physical': true}];
        },
        onCore: (request, _) async {
          native.add(request['method']! as String);
          if (request['method'] == 'profileHostMappings') {
            return {'success': true, 'data': {'blocked.test': {'blocked': true}}};
          }
          return {'success': true, 'data': {'milliseconds': 5}};
        },
      );
      await fixture.proxy.request('connect');
      final runtime = fixture.runtime();
      native.clear();
      broken = true;
      await expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'icmp', 'timeout': 5}), failsWith('ping_failed'), reason: mode);
      expect(commands, ['runVPN'], reason: mode);
      expect(fixture.runtime(), same(runtime), reason: mode);
      expect(native, mode == 'blocked' ? ['profileHostMappings'] : isEmpty, reason: mode);
      expect((await fixture.proxy.request('state'))['state'], 'connected', reason: mode);
      await fixture.proxy.request('disconnect');
    }
  });

  test('manual pingNode probes do not block liveness and are preempted by transfer and failover', () async {
    final manualEntered = [Completer<void>(), Completer<void>()];
    final transferSeen = Completer<void>(), failoverManual = Completer<void>();
    var manualCount = 0, livenessDuringManual = false, failHealthA = false;
    late final ({DesktopProxy proxy, CatalogMap Function() stored, _FakeSessionProcess? Function() runtime, String? Function() runningNode}) fixture;
    fixture = await connectedProxy(
      livenessTargets: [{'id': 'live', 'url': 'https://liveness.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      livenessInterval: const Duration(seconds: 5),
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(seconds: 60), transferRecheck: const Duration(seconds: 1),
      automationProbeSeconds: 1, automationRetrySeconds: 1,
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        final url = payload['url'] as String?;
        if (url == 'https://manual.test/') {
          final idx = manualCount++;
          if (idx < manualEntered.length) manualEntered[idx].complete();
          else if (!failoverManual.isCompleted) failoverManual.complete();
          await proc.exitCode;
          return {'success': false, 'error': 'cancelled'};
        }
        if (url == 'https://liveness.test/') {
          if (manualCount >= 2 && !transferSeen.isCompleted) livenessDuringManual = true;
          return {'success': false, 'error': 'ping_failed'};
        }
        if (payload['transfer'] == true) {
          if (!transferSeen.isCompleted) transferSeen.complete();
          return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
        }
        if (url == 'https://health.test/' && failHealthA && fixture.runningNode() == 'node-a') {
          return {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'code': 'timeout'}}};
        }
        return {'success': true, 'data': {'delay': 10}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    final cancelled = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'));
    Future<void> manualPing() => expectLater(
      proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 10, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'}),
      cancelled,
    );
    final p1 = manualPing(), p2 = manualPing();
    await Future.wait(manualEntered.map((c) => c.future));
    await transferSeen.future.timeout(const Duration(seconds: 6));
    expect(livenessDuringManual, isTrue);
    await Future.wait([p1, p2]);

    failHealthA = true;
    await proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': 'orderedFallback',
      'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-b'],
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });
    final p3 = manualPing();
    await failoverManual.future.timeout(const Duration(seconds: 3));
    for (var i = 0; i < 300 && fixture.stored()['selectedNodeId'] != 'node-b'; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(fixture.stored()['selectedNodeId'], 'node-b');
    await p3;
  });

  test('sleep cancels a manual probe queued behind the operation slot; one after wake runs', () async {
    final held = Completer<void>(), release = Completer<void>(), retried = Completer<void>();
    var transfers = 0, manualStarts = 0;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] == true) {
          // The first transfer check holds the operation slot until sleep.
          if (transfers++ == 0) {
            held.complete();
            await Future.any([release.future, proc.exitCode]);
            return {'success': false, 'error': 'cancelled'};
          }
          if (!retried.isCompleted) retried.complete();
          return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
        }
        if (payload['url'] == 'https://manual.test/') manualStarts++;
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await held.future.timeout(const Duration(seconds: 3));
    const args = {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 7, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'};
    final queued = expectLater(proxy.request('pingNode', args), throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled')));
    // The probe is now waiting for the transfer check's slot.
    await proxy.request('state');
    await proxy.handleSleep(true);
    release.complete();
    await queued;
    expect(manualStarts, 0);

    await proxy.handleSleep(false);
    // The check sleep cancelled runs again; once it has its slot, it cannot
    // preempt the fresh probe below.
    await retried.future.timeout(const Duration(seconds: 5));
    expect(await proxy.request('pingNode', args), containsPair('status', 'success'));
    expect(manualStarts, 1);
  });

  test('a sleep and wake while a manual probe waits for the catalog cancel it', () async {
    var manualStarts = 0;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: const [],
      onCore: (request, _) async {
        if (catalogMap(request['payload'] ?? {})['url'] == 'https://manual.test/') manualStarts++;
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    const args = {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 7, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'};
    // Sleep and wake arrive while the request awaits the loaded catalog.
    final asked = expectLater(proxy.request('pingNode', args), throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled')));
    await proxy.handleSleep(true);
    await proxy.handleSleep(false);
    await asked;
    expect(manualStarts, 0);
    expect(await proxy.request('pingNode', args), containsPair('status', 'success'));
    expect(manualStarts, 1);
  });

  test('adaptive automation timer sleeps up to 30 s when idle or calm connected and wakes on transitions', () async {
    final livenessDone = Completer<void>();
    final fixture = await connectedProxy(
      livenessTargets: [{'id': 'live', 'url': 'https://liveness.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      livenessInterval: const Duration(minutes: 1), transferTargets: const [],
      onCore: (request, _) async {
        if (catalogMap(request['payload'] ?? {})['url'] == 'https://liveness.test/' && !livenessDone.isCompleted) {
          livenessDone.complete();
        }
        return {'success': true, 'data': {'delay': 12}};
      },
    );
    final proxy = fixture.proxy;
    var statePushes = 0;
    proxy.control.setStateListener(() => statePushes++);

    expect(await proxy.request('state'), {'state': 'prepared'});
    expect(proxy.nextAutomationDelay, const Duration(seconds: 30));
    final idleTicks = proxy.automationTicks;
    await Future<void>.delayed(const Duration(milliseconds: 1200));
    expect(proxy.automationTicks, idleTicks);

    final pushesBeforeConnect = statePushes;
    await proxy.request('connect');
    expect(statePushes, greaterThan(pushesBeforeConnect));
    expect(proxy.nextAutomationDelay, const Duration(seconds: 1));

    await livenessDone.future.timeout(const Duration(seconds: 4));
    for (var i = 0; i < 50 && proxy.nextAutomationDelay != const Duration(seconds: 30); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(proxy.nextAutomationDelay, const Duration(seconds: 30));
    final calmTicks = proxy.automationTicks;
    await Future<void>.delayed(const Duration(milliseconds: 1200));
    expect(proxy.automationTicks, calmTicks);

    final pushesBeforeDrop = statePushes;
    fixture.runtime()!.kill();
    for (var i = 0; i < 50 && (await proxy.request('state'))['state'] != 'failed'; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(statePushes, greaterThan(pushesBeforeDrop));
    expect(proxy.nextAutomationDelay, const Duration(seconds: 1));

    await proxy.request('disconnect');
    expect(proxy.nextAutomationDelay, const Duration(seconds: 30));
  });

  test('adaptive timer honors system proxy 30 s readback and retry deadlines', () async {
    final temp = await Directory.systemTemp.createTemp('elarni-proxy-deadline-');
    addTearDown(() => temp.delete(recursive: true));
    final os = _FakeSystemProxy(), watch = Stopwatch()..start(), livenessDone = Completer<void>();
    var offset = Duration.zero;
    final fixture = await connectedProxy(
      systemProxy: SystemProxySession(os, File('${temp.path}/proxy.json'), clock: () => offset + watch.elapsed),
      livenessInterval: const Duration(minutes: 1), transferTargets: const [],
      livenessTargets: [{'id': 'live', 'url': 'https://liveness.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      onCore: (r, _) async { if (catalogMap(r['payload'] ?? {})['url'] == 'https://liveness.test/' && !livenessDone.isCompleted) livenessDone.complete(); return {'success': true, 'data': {'delay': 10}}; },
    );
    await fixture.proxy.request('connect');
    final port = os.current['port']! as int;
    Future<void> waitPort() async { for (var i = 0; i < 150 && os.current['port'] != port; i++) await Future<void>.delayed(const Duration(milliseconds: 25)); expect(os.current['port'], port); }
    offset = const Duration(milliseconds: 27500); os.current = {'other': true};
    await livenessDone.future.timeout(const Duration(seconds: 3));
    await waitPort();
    await fixture.proxy.request('disconnect');
    os.failPoint = true; await fixture.proxy.request('connect'); expect(os.current['port'], isNull);
    os.failPoint = false; offset += const Duration(milliseconds: 27500);
    await waitPort();
  });

  test('probe preemption cancels direct TCP dials without killing update downloads', () async {
    final tcpEntered = Completer<void>(), proxyEntered = Completer<void>(), downloadEntered = Completer<void>();
    final tcpBlocked = Completer<void>(), releaseDownload = Completer<void>(), transferSeen = Completer<void>();
    var tcpCancelled = false, downloadKilled = false;
    final fixture = await connectedProxy(
      livenessTargets: const [], transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}], transferDelay: const Duration(seconds: 1),
      endpoints: [{'physical': true, 'host': '127.0.0.1', 'port': 443, 'supportsTcpProbe': true, 'addressPath': '/outbounds/0/settings/servers/0/address'}],
      tcpDial: (_, _) async { tcpEntered.complete(); return (connected: tcpBlocked.future, cancel: () { tcpCancelled = true; if (!tcpBlocked.isCompleted) tcpBlocked.completeError(const SocketException('cancelled')); }); },
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (request['method'] == 'downloadUpdate') { downloadEntered.complete(); unawaited(proc.exitCode.then((_) { if (!releaseDownload.isCompleted) downloadKilled = true; })); await releaseDownload.future; return {'success': true, 'data': {'path': '/tmp/update'}}; }
        if (payload['url'] == 'https://manual.test/') { proxyEntered.complete(); await proc.exitCode; return {'success': false, 'error': 'cancelled'}; }
        if (payload['transfer'] == true && !transferSeen.isCompleted) transferSeen.complete();
        return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
      },
    );
    await fixture.proxy.request('connect');
    final cancelled = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'));
    final download = fixture.proxy.request('downloadUpdate', {'assets': [{'url': 'https://example.test/app.zip'}]});
    final tcpProbe = expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'tcp', 'timeout': 15}), cancelled);
    final proxyProbe = expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 15, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'}), cancelled);
    await Future.wait([downloadEntered.future, tcpEntered.future, proxyEntered.future]);
    await transferSeen.future.timeout(const Duration(seconds: 4));
    await Future.wait([tcpProbe, proxyProbe]);
    expect((tcpCancelled, downloadKilled), (true, false));
    releaseDownload.complete();
    expect(await download, {'path': '/tmp/update'});
    expect(downloadKilled, isFalse);
  });

  test('expired manual pingNode batch does not start after an exclusive operation releases', () async {
    final opHeld = Completer<void>(), releaseOp = Completer<void>();
    var manualStarted = 0;
    final fixture = await connectedProxy(
      livenessTargets: const [], transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}], transferDelay: const Duration(milliseconds: 50),
      onCore: (request, _) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] == true) { if (!opHeld.isCompleted) opHeld.complete(); await releaseOp.future; return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}}; }
        if (payload['url'] == 'https://manual.test/') manualStarted++;
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    await fixture.proxy.request('connect');
    await opHeld.future.timeout(const Duration(seconds: 3));
    final failed = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'ping_failed'));
    final batch = [for (var i = 0; i < 3; i++) expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 1, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'}), failed)];
    await Future<void>.delayed(const Duration(milliseconds: 1200));
    releaseOp.complete(); await Future.wait(batch); await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(manualStarted, 0);
  });

  // The launch ping probes every server; each core process it starts for the host mappings costs a launch.
  test('a direct probe asks the core for host mappings only when a dns.hosts rule can match its server', () async {
    for (final (rule, asks) in const [
      ('other.test', false), ('example.test', false), ('full:example.test', false), ('domain:other.test', false),
      ('*.other.test', false), ('*.probe.example.test', false), ('domain:ample.test', false),
      ('probe.example.test', true), ('full:Probe.Example.test.', true), ('domain:example.test', true),
      ('domain:probe.example.test', true), ('*.example.test', true), ('full:*.example.test', true),
      ('geosite:other', true), ('ext:other.dat:code', true), ('keyword:other', true), ('regexp:other', true),
      ('dotless:other', true), ('b\u00fccher.test', true),
    ]) {
      final methods = <String>[];
      final fixture = await connectedProxy(
        dns: {'hosts': {rule: '192.0.2.7'}},
        livenessTargets: const [], transferTargets: const [],
        tcpDial: (_, _) async => (connected: Future<void>.value(), cancel: () {}),
        endpoints: [{'physical': true, 'supportsTcpProbe': true, 'host': 'probe.example.test', 'port': 443, 'addressPath': '/outbounds/0/settings/servers/0/address', 'addresses': ['192.0.2.8']}],
        onCore: (request, _) async {
          methods.add(request['method'] as String);
          return {'success': true, 'data': <String, Object?>{}};
        },
      );
      await fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'tcp', 'timeout': 2});
      expect(methods.where((method) => method == 'profileHostMappings').length, asks ? 1 : 0, reason: rule);
      await fixture.proxy.dispose();
    }
  });

  test('transfer check preempts manual probe preparation DNS workers before lookup releases', () async {
    for (final stalledMethod in ['lookupHost', 'profileHostMappings']) {
      final workerEntered = Completer<void>(), releaseWorker = Completer<void>(), transferSeen = Completer<void>();
      var workerKilled = false;
      final fixture = await connectedProxy(
        xrayTunEnabled: true,
        replyTimeout: const Duration(seconds: 15),
        dns: stalledMethod == 'profileHostMappings' ? {'hosts': {'domain:example.test': '1.2.3.4'}} : null,
        livenessTargets: const [],
        transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
        transferDelay: const Duration(milliseconds: 300),
        endpointsFor: (nodeId) => nodeId == 'node-b'
            ? [{'physical': true, 'host': 'probe.example.test', 'port': 443, 'addressPath': '/outbounds/0/settings/servers/0/address', if (stalledMethod == 'profileHostMappings') 'dnsSection': 0}]
            : const [],
        onCore: (request, proc) async {
          final method = request['method'] as String;
          final payload = catalogMap(request['payload'] ?? {});
          if (method == stalledMethod) {
            if (!workerEntered.isCompleted) workerEntered.complete();
            unawaited(proc.exitCode.then((_) {
              if (!releaseWorker.isCompleted) workerKilled = true;
            }));
            await Future.any([releaseWorker.future, proc.exitCode]);
            return {'success': true, 'data': stalledMethod == 'lookupHost' ? {'addresses': ['203.0.113.10']} : {}};
          }
          if (payload['transfer'] == true && !transferSeen.isCompleted) transferSeen.complete();
          return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
        },
      );
      await fixture.proxy.request('connect');
      final cancelled = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'));
      final probe = expectLater(
        fixture.proxy.request('pingNode', {
          'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 15,
          'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default',
        }),
        cancelled,
      );
      await workerEntered.future.timeout(const Duration(seconds: 3));
      await transferSeen.future.timeout(const Duration(seconds: 3));
      expect(releaseWorker.isCompleted, isFalse);
      await probe;
      expect(workerKilled, isTrue);
      releaseWorker.complete();
      await fixture.proxy.dispose();
    }
  });

  // A page that hangs until its worker is killed, or for 2 s as a frozen
  // path does for 8 s. [killed] tells which.
  Future<Map<String, Object?>> hang(_FakeSessionProcess proc, [Completer<bool>? killed]) async {
    final ended = await Future.any([
      proc.exitCode.then((_) => true),
      Future<bool>.delayed(const Duration(seconds: 2), () => false),
    ]);
    if (killed?.isCompleted == false) killed!.complete(ended);
    return {'success': false, 'error': 'timeout'};
  }

  test('a server pick ends a hanging transfer check instead of waiting for it', () async {
    final hanging = Completer<void>(), killed = Completer<bool>(), pages = <Object?>[];
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}, {'id': 'ty', 'url': 'https://transfer2.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        pages.add(payload['url']);
        if (!hanging.isCompleted) hanging.complete();
        return hang(proc, killed);
      },
    );
    await fixture.proxy.request('connect');
    await hanging.future.timeout(const Duration(seconds: 5));
    await fixture.proxy.request('selectNode', {'id': 'node-b'});
    expect(await killed.future, isTrue);
    expect(fixture.runningNode(), 'node-b');
    // The ended check started no second page.
    expect(pages, ['https://transfer.test/']);
  });

  test('configureAutomation ends a hanging transfer check, which counts no stall and runs again', () async {
    final hanging = Completer<void>(), killed = Completer<bool>();
    var checks = 0;
    final fixture = await connectedProxy(
      // A pass speaks only for a server known to name no resolver.
      domainSync: (op, payload) => op == 'profileEndpoints' ? {'probeLanes': const <String>[], 'endpoints': const <Object>[]} : liveDomain(op, payload),
      livenessTargets: [{'id': 'live', 'url': 'https://liveness.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      transferRecheck: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        // The first check stalls, the second hangs, the third stalls again.
        if (++checks == 2) {
          hanging.complete();
          return hang(proc, killed);
        }
        return {'success': true, 'data': {'delay': 5, 'verdict': 'stalled'}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await hanging.future.timeout(const Duration(seconds: 10));
    await proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': false, 'policy': 'fixed', 'subscriptionID': '', 'nodeIDs': <String>[], 'targets': <Object>[],
    });
    expect(await killed.future, isTrue);
    // One stall: the ended check added none.
    expect(await proxy.request('state'), {'state': 'connected', 'liveness': 'ok'});
    // Nor did it end the run, or wait 15 min: the next check confirms the stall.
    for (var i = 0; i < 200 && (await proxy.request('state'))['liveness'] != 'stalled'; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    expect((checks, (await proxy.request('state'))['liveness']), (3, 'stalled'));
  });

  test('recovery settings that could not be saved leave a health check due', () async {
    for (final reason in ['storage_failed', 'busy']) {
      final again = Completer<void>(), saving = Completer<void>(), release = Completer<void>();
      var checks = 0;
      Future<void> Function()? onSave;
      final fixture = await connectedProxy(
        livenessTargets: const [], transferTargets: const [],
        onSave: () async => onSave?.call(),
        onCore: (request, _) async {
          if (catalogMap(request['payload'] ?? {})['url'] == 'https://health.test/' && ++checks == 2) again.complete();
          return {'success': true, 'data': {'delay': 10}};
        },
      );
      final proxy = fixture.proxy;
      Future<CatalogMap> configure(String policy) => proxy.request('configureAutomation', {
        'schemaVersion': 1, 'enabled': true, 'policy': policy, 'subscriptionID': 'source', 'nodeIDs': ['node-a'],
        'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      });
      await proxy.request('connect');
      await configure('fixed');
      while ((await proxy.request('automationStatus'))['status'] != 'healthy') {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(checks, 1, reason: reason);
      Future<CatalogMap>? other;
      if (reason == 'busy') {
        // Another edit is still being saved.
        onSave = () async { onSave = null; saving.complete(); await release.future; };
        other = proxy.request('setNodeFavorite', {'nodeId': 'node-b', 'favorite': true});
        await saving.future;
      } else {
        onSave = () async { onSave = null; throw PlatformException(code: reason); };
      }
      await expectLater(configure('orderedFallback'), failsWith(reason));
      release.complete();
      await other;
      expect(catalogMap(fixture.stored()['automation'])['policy'], 'fixed', reason: reason);
      // The old settings stay in force, and so do their health checks.
      await again.future.timeout(const Duration(seconds: 10), onTimeout: () => fail('no health check after $reason'));
      await proxy.request('disconnect');
    }
  });

  test('a Connect whose save fails leaves the app\'s own work as it was', () async {
    var full = true;
    final fixture = await connectedProxy(
      livenessTargets: const [], transferTargets: const [],
      onSave: () async {
        if (full) throw PlatformException(code: 'storage_unavailable');
      },
      onCore: (_, _) async => {'success': true, 'data': {}},
    );
    final proxy = fixture.proxy;
    const calm = Duration(seconds: 30);
    await proxy.request('state');
    await expectLater(proxy.request('connect'), failsWith('storage_unavailable'));
    full = false;
    // A wake looks for work that is due: a wanted connection would be.
    await proxy.handleSleep(false);
    expect(proxy.nextAutomationDelay, calm, reason: 'the app must not connect on its own after the refusal');
    expect(fixture.stored()['connectionIntent'], isNot(true));

    await proxy.request('connect');
    expect(fixture.stored()['connectionIntent'], isTrue);
    // The user still wants the connection whose recovery they try to hasten.
    fixture.runtime()!.kill();
    for (var i = 0; i < 300 && catalogMap(fixture.stored()['automationEpisode'] ?? {})['interrupted'] != true; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    full = true;
    await expectLater(proxy.request('connect'), failsWith('storage_unavailable'));
    await proxy.handleSleep(false);
    expect(proxy.nextAutomationDelay, lessThan(calm), reason: 'the recovery goes on');
  });

  test('Connect after the tunnel stopped ends a hanging transfer check', () async {
    final hanging = Completer<void>(), killed = Completer<bool>();
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        if (!hanging.isCompleted) hanging.complete();
        return hang(proc, killed);
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await hanging.future.timeout(const Duration(seconds: 5));
    // Behind a kill switch, a page through the stopped tunnel hangs.
    fixture.runtime()!.kill();
    for (var i = 0; i < 100 && (await proxy.request('state'))['state'] != 'failed'; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(await proxy.request('connect'), {'state': 'connected'});
    expect(await killed.future, isTrue);
  });

  test('a transfer check ends with the tunnel it checks', () async {
    final asked = Completer<void>(), stopped = Completer<void>(), pages = <Object?>[];
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}, {'id': 'ty', 'url': 'https://transfer2.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        pages.add(payload['url']);
        if (pages.length > 1) return hang(proc);
        asked.complete();
        await stopped.future;
        return {'success': false, 'error': 'ping_failed'};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await asked.future.timeout(const Duration(seconds: 5));
    fixture.runtime()!.kill();
    for (var i = 0; i < 100 && (await proxy.request('state'))['state'] != 'failed'; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    stopped.complete();
    // A second page would go out through a core of its own, 50 ms after the first.
    await Future<void>.delayed(const Duration(milliseconds: 300));
    expect(pages, ['https://transfer.test/']);
    expect(await proxy.request('connect'), {'state': 'connected'});
  });

  test('a server pick ends a transfer check that waits between its pages', () async {
    final answered = Completer<void>(), moving = Completer<void>();
    var picked = false;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}, {'id': 'ty', 'url': 'https://transfer2.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      domainSync: (operation, payload) {
        if (picked && !moving.isCompleted) moving.complete();
        return operation == 'profileEndpoints' ? {'probeLanes': ['server.test']} : liveDomain(operation, payload);
      },
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        if (!answered.isCompleted) answered.complete();
        return {'success': false, 'error': 'ping_failed'};
      },
    );
    await fixture.proxy.request('connect');
    await answered.future.timeout(const Duration(seconds: 5));
    // The answer reaches the check, which then waits to ask the second page.
    await Future<void>.delayed(const Duration(milliseconds: 50));
    picked = true;
    final pick = fixture.proxy.request('selectNode', {'id': 'node-b'});
    // The second page, to the same server, waits until 500 ms after the first. The pick's work begins before that.
    expect(await Future.any([moving.future.then((_) => true), Future<bool>.delayed(const Duration(milliseconds: 350), () => false)]), isTrue);
    await pick;
    expect(fixture.runningNode(), 'node-b');
  });

  test('a server pick ends a transfer check that waits for its start', () async {
    // The running core's scheduler is full, or grants the start after the pick.
    for (final late in [false, true]) {
      final asked = Completer<void>(), released = <Object?>[], asks = <_FakeSessionProcess>[];
      var pages = 0, waited = Duration.zero;
      // Notes the longest wait that ran out, the check's own waits too, as it starts from a timer of this zone.
      final waits = ZoneSpecification(createTimer: (_, parent, zone, wait, done) => parent.createTimer(zone, wait, () {
        if (wait > waited) waited = wait;
        done();
      }));
      final fixture = await connectedProxy(
        session: 'core-1',
        livenessTargets: const [],
        transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
        transferDelay: const Duration(milliseconds: 50),
        onCore: (request, proc) async {
          final payload = catalogMap(request['payload'] ?? {});
          switch (request['method']) {
            case 'reserveProbeStart':
              asks.add(proc);
              if (!asked.isCompleted) asked.complete();
              if (!late) return {'success': false, 'error': 'probe_queue_timeout'};
              await Future<void>.delayed(const Duration(milliseconds: 200));
              return {'success': true, 'data': {'permitId': 'late'}};
            case 'releaseProbeStart':
              released.add(payload['permitId']);
          }
          if (payload['transfer'] == true) pages++;
          return {'success': true, 'data': {'delay': 5}};
        },
      );
      await runZoned(() => fixture.proxy.request('connect'), zoneSpecification: waits);
      await asked.future.timeout(const Duration(seconds: 5));
      final core = fixture.runtime();
      int asksOfCore() => asks.where((proc) => proc == core).length;
      final before = asksOfCore();
      waited = Duration.zero;
      await runZoned(() => fixture.proxy.request('selectNode', {'id': 'node-b'}), zoneSpecification: waits);
      // The check asks a full scheduler again every 50 ms for up to 16 s. One question can cross the pick.
      expect(asksOfCore() - before, lessThanOrEqualTo(1), reason: 'late: $late');
      expect(waited, lessThan(const Duration(seconds: 2)), reason: 'late: $late');
      expect(fixture.runningNode(), 'node-b');
      expect(pages, 0, reason: 'late: $late');
      expect(released, [if (late) 'late'], reason: 'late: $late');
    }
  });

  test('a server pick still waits for a recovery health check', () async {
    final hanging = Completer<void>(), release = Completer<void>();
    var killed = false;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: const [],
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['url'] == 'https://health.test/' && !hanging.isCompleted) {
          hanging.complete();
          unawaited(proc.exitCode.then((_) => killed = !release.isCompleted));
          await Future.any([proc.exitCode, release.future]);
        }
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': 'fixed', 'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-b'],
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });
    await hanging.future.timeout(const Duration(seconds: 10));
    var picked = false;
    final pick = proxy.request('selectNode', {'id': 'node-b'}).then((_) => picked = true);
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect((picked, killed), (false, false));
    release.complete();
    await pick;
    expect(fixture.runningNode(), 'node-b');
  });
}

final class _FakeSystemProxy implements SystemProxy {
  ProxySettings current = {'user': 'pac'};
  bool failPoint = false;
  @override Future<ProxySettings> read() async => {...current};
  @override Future<void> point(int port, List<String> direct) async { if (failPoint) throw StateError('fail'); current = {'port': port}; }
  @override Future<void> write(ProxySettings settings) async => current = {...settings};
  @override bool pointsAt(ProxySettings settings, int port) => settings['port'] == port;
  @override bool matchesPoint(ProxySettings settings, int port, List<String> direct) => settings['port'] == port;
}

class _FakeSessionProcess implements Process {
  _FakeSessionProcess(this._handle, {required this.keepOpen}) {
    final buffer = StringBuffer();
    _stdinController.stream.listen(
      (chunk) {
        buffer.write(utf8.decode(chunk));
        while (true) {
          final text = buffer.toString();
          final newline = text.indexOf('\n');
          if (newline < 0) break;
          final line = text.substring(0, newline).trim();
          buffer
            ..clear()
            ..write(text.substring(newline + 1));
          if (line.isEmpty) continue;
          final request = jsonDecode(line) as Map<String, Object?>;
          unawaited(_dispatch(request));
        }
      },
      onDone: () => _afterListenersClosed(() {
        if (!_stdoutController.isClosed) _stdoutController.close();
        if (!_stderrController.isClosed) _stderrController.close();
        if (!_exit.isCompleted) _exit.complete(0);
      }),
    );
  }

  // Closes the core's listeners. A real core's ports are free before its exit
  // shows; a port freed after it fails the next start's port check.
  Future<void> Function()? onExit;
  Future<void>? _listenersClosed;

  void _afterListenersClosed(void Function() exit) {
    final close = onExit;
    if (close == null) return exit();
    unawaited((_listenersClosed ??= close()).then((_) => exit()));
  }

  Future<void> _dispatch(Map<String, Object?> request) async {
    final reply = await _handle(request);
    if (_stdoutController.isClosed) return;
    _stdoutController.add(utf8.encode('${jsonEncode(reply)}\n'));
    if (!keepOpen(request)) {
      if (onExit case final close?) await (_listenersClosed ??= close());
      await _stdoutController.close();
      await _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    }
  }

  // A line the core writes by itself, such as an event.
  void emit(Map<String, Object?> event) {
    if (!_stdoutController.isClosed)
      _stdoutController.add(utf8.encode('${jsonEncode(event)}\n'));
  }

  final Future<Map<String, Object?>> Function(Map<String, Object?>) _handle;
  final bool Function(Map<String, Object?>) keepOpen;
  final _stdinController = StreamController<List<int>>();
  final _stdoutController = StreamController<List<int>>();
  final _stderrController = StreamController<List<int>>();
  final _exit = Completer<int>();
  late final IOSink _stdin = IOSink(_stdinController.sink);

  @override
  IOSink get stdin => _stdin;

  @override
  Stream<List<int>> get stdout => _stdoutController.stream;

  @override
  Stream<List<int>> get stderr => _stderrController.stream;

  @override
  Future<int> get exitCode => _exit.future;

  @override
  int get pid => 1;

  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    _afterListenersClosed(() {
      if (!_stdoutController.isClosed) _stdoutController.close();
      if (!_stderrController.isClosed) _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    });
    return true;
  }
}

class _FakeCoreProcess implements Process {
  _FakeCoreProcess(this._handle) {
    final buffer = StringBuffer();
    var answered = false;
    _stdinController.stream.listen((chunk) {
      if (answered) return;
      buffer.write(utf8.decode(chunk));
      final text = buffer.toString();
      final newline = text.indexOf('\n');
      if (newline < 0) return;
      answered = true;
      final line = text.substring(0, newline).trim();
      final request = line.isEmpty
          ? <String, Object?>{}
          : jsonDecode(line) as Map<String, Object?>;
      final response = _handle(request);
      _stdoutController.add(utf8.encode('${jsonEncode(response)}\n'));
      _stdoutController.close();
      _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    });
  }

  final Map<String, Object?> Function(Map<String, Object?>) _handle;
  final _stdinController = StreamController<List<int>>();
  final _stdoutController = StreamController<List<int>>();
  final _stderrController = StreamController<List<int>>();
  final _exit = Completer<int>();
  late final IOSink _stdin = IOSink(_stdinController.sink);

  @override
  IOSink get stdin => _stdin;

  @override
  Stream<List<int>> get stdout => _stdoutController.stream;

  @override
  Stream<List<int>> get stderr => _stderrController.stream;

  @override
  Future<int> get exitCode => _exit.future;

  @override
  int get pid => 1;

  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_stdoutController.isClosed) _stdoutController.close();
    if (!_stderrController.isClosed) _stderrController.close();
    if (!_exit.isCompleted) _exit.complete(0);
    return true;
  }
}
