import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';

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
        final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final socksPort = probe.port;
        await probe.close();

        final catalog = DesktopCatalog(
          DesktopCatalog.empty(),
          (_, _) async => {},
          (_, _) => {},
        );
        catalog.putSource({
          'id': 'source',
          'name': 'Provider',
          'format': 'source',
          'status': 'ready',
          'nodes': [
            {
              'id': 'node-a',
              'name': 'Node A',
              'format': 'xrayProfile',
              'configurationRevision': 'rev-a',
              'config': {'protocol': 'vless'},
            },
          ],
        });
        catalog.data['selectedNodeId'] = 'node-a';
        catalog.data['settings'] = catalog.settings
            .copyWith(
              xrayTunEnabled: true,
              blockWithoutVPN: true,
              socksPort: socksPort,
              httpInboundEnabled: false,
            )
            .toMap();
        var committed = copyCatalog(catalog.data);
        var revision = 1;
        var runFailed = false;
        final methods = <String>[];

        final compiledConfig = {
          'inbounds': [
            {'tag': 'elarni-tun', 'protocol': 'tun', 'settings': {}},
            {
              'tag': 'socks-in',
              'protocol': 'socks',
              'listen': '127.0.0.1',
              'port': socksPort,
            },
          ],
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'socks',
              'settings': {
                'servers': [
                  {'address': '127.0.0.1', 'port': 1080},
                ],
              },
            },
          ],
        };

        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          replyTimeout: const Duration(seconds: 2),
          helperExitGrace: const Duration(milliseconds: 100),
          catalogIO: (method, payload) async {
            if (method == 'loadCatalog') {
              return {
                'revision': '$revision',
                'catalog': {'version': 1, 'committed': copyCatalog(committed)},
              };
            }
            if (method == 'saveCatalog') {
              committed = copyCatalog(
                catalogMap(catalogMap(payload['catalog'])['committed']),
              );
              revision++;
              return {'revision': '$revision'};
            }
            if (method == 'staleVPNGuard') {
              // Report stale=false during connect pre-check, true after failure
              // to prove disconnect does not falsely try clearVPNGuard.
              return {'stale': runFailed};
            }
            return {'revision': '$revision'};
          },
          platformIO: (_, _) async => {},
          domainIO: (operation, payload) async {
            if (operation == 'compileTunnel' || operation == 'compileProfile') {
              return {'configUtf8': jsonEncode(compiledConfig)};
            }
            if (operation == 'profileEndpoints') {
              return {'endpoints': <Object?>[]};
            }
            if (operation == 'digests') {
              final ids = (payload['nodeIds'] as List).cast<String>();
              return {for (final id in ids) id: '$id-off'};
            }
            if (operation == 'prepareConfig') {
              return {'config': payload['config']};
            }
            return {};
          },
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
        );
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
  test(
    'handleSleep(true) serializes through _disconnecting and preserves post-wake status',
    () async {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final socksPort = probe.port;
      await probe.close();
      ServerSocket? socksServer;

      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (_, _) async => {},
        (_, _) => {},
      );
      catalog.putSource({
        'id': 'source',
        'name': 'Provider',
        'format': 'source',
        'status': 'ready',
        'nodes': [
          {
            'id': 'node-a',
            'name': 'Node A',
            'format': 'xrayProfile',
            'configurationRevision': 'rev-a',
            'config': {'protocol': 'vless'},
          },
        ],
      });
      catalog.data['selectedNodeId'] = 'node-a';
      catalog.data['settings'] = catalog.settings
          .copyWith(
            xrayTunEnabled: true,
            disconnectOnSleep: true,
            socksPort: socksPort,
            httpInboundEnabled: false,
          )
          .toMap();
      var committed = copyCatalog(catalog.data);
      var revision = 1;

      final compiledConfig = {
        'inbounds': [
          {'tag': 'elarni-tun', 'protocol': 'tun', 'settings': {}},
          {
            'tag': 'socks-in',
            'protocol': 'socks',
            'listen': '127.0.0.1',
            'port': socksPort,
          },
        ],
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'socks',
            'settings': {
              'servers': [
                {'address': '127.0.0.1', 'port': 1080},
              ],
            },
          },
        ],
      };

      var stopEntered = Completer<void>();
      var releaseStop = Completer<void>();

      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        replyTimeout: const Duration(seconds: 2),
        helperExitGrace: const Duration(milliseconds: 200),
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {
              'revision': '$revision',
              'catalog': {'version': 1, 'committed': copyCatalog(committed)},
            };
          }
          if (method == 'saveCatalog') {
            committed = copyCatalog(
              catalogMap(catalogMap(payload['catalog'])['committed']),
            );
            revision++;
            return {'revision': '$revision'};
          }
          if (method == 'staleVPNGuard') return {'stale': false};
          return {'revision': '$revision'};
        },
        platformIO: (_, _) async => {},
        domainIO: (operation, payload) async {
          if (operation == 'compileTunnel' || operation == 'compileProfile') {
            return {'configUtf8': jsonEncode(compiledConfig)};
          }
          if (operation == 'profileEndpoints') {
            return {'endpoints': <Object?>[]};
          }
          if (operation == 'digests') {
            final ids = (payload['nodeIds'] as List).cast<String>();
            return {for (final id in ids) id: '$id-off'};
          }
          if (operation == 'prepareConfig') {
            return {'config': payload['config']};
          }
          return {};
        },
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
      addTearDown(() async {
        if (!releaseStop.isCompleted) releaseStop.complete();
        await proxy.dispose();
        await socksServer?.close();
      });

      await proxy.request('connect');
      expect(committed['connectionIntent'], isTrue);

      // Start sleep disconnect, pause inside stopVPN.
      final sleeping = proxy.handleSleep(true);
      await stopEntered.future;

      // While sleep is disconnecting, concurrent mutations must see busy.
      await expectLater(
        proxy.request('updateTunnelSettings', {
          ...catalog.settings.toMap(),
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
      expect(committed['connectionIntent'], isTrue);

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
      expect(committed['connectionIntent'], isFalse);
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
  }) async {
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final socksPort = probe.port;
    await probe.close();
    ServerSocket? socksServer;
    _FakeSessionProcess? runtimeProcess;
    String? activeNode;
    final catalog = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, (_, _) => {});
    catalog.putSource({
      'id': 'source', 'name': 'Provider', 'format': 'source', 'status': 'ready',
      'nodes': [
        for (final id in ['node-a', 'node-b'])
          {'id': id, 'name': id, 'format': 'xrayProfile', 'configurationRevision': 'rev-$id', 'config': {'protocol': 'vless', 'id': id}},
      ],
    });
    catalog.data['selectedNodeId'] = 'node-a';
    catalog.data['settings'] = catalog.settings
        .copyWith(xrayTunEnabled: false, socksPort: socksPort, httpInboundEnabled: false)
        .toMap();
    var committed = copyCatalog(catalog.data), revision = 1;
    final proxy = DesktopProxy(
      corePath: 'unused-core', domainPath: 'unused-domain',
      replyTimeout: const Duration(seconds: 2), helperExitGrace: const Duration(milliseconds: 100),
      coreFailover: false, livenessTargets: livenessTargets, livenessInterval: livenessInterval,
      transferTargets: transferTargets, transferDelay: transferDelay, transferRecheck: transferRecheck,
      automationProbeSeconds: automationProbeSeconds, automationRetrySeconds: automationRetrySeconds,
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') return {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}};
        if (method == 'saveCatalog') {
          committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed']));
          return {'revision': '${++revision}'};
        }
        return {'revision': '$revision'};
      },
      platformIO: (_, _) async => {},
      domainIO: (op, payload) async => switch (op) {
        'compileTunnel' || 'compileProfile' => {
          'configUtf8': jsonEncode({
            'elarniTestNode': payload['nodeId'],
            'inbounds': [{'tag': 'socks-in', 'protocol': 'socks', 'listen': '127.0.0.1', 'port': socksPort}],
            'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}}],
          }),
        },
        'profileEndpoints' => {'endpoints': <Object?>[]},
        'digests' => {for (final id in (payload['nodeIds'] as List).cast<String>()) id: '$id-off'},
        'prepareConfig' => {'config': payload['config']},
        _ => {},
      },
      startProcess: (_) async {
        late final _FakeSessionProcess proc;
        return proc = _FakeSessionProcess((request) async {
          final method = request['method'] as String;
          if (method == 'runXrayFromJson') {
            runtimeProcess = proc;
            activeNode = (jsonDecode(catalogMap(request['payload'])['configJSON']! as String) as Map)['elarniTestNode'] as String?;
            socksServer ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, socksPort);
            unawaited(proc.exitCode.then((_) async {
              if (runtimeProcess == proc) { await socksServer?.close(); socksServer = null; }
            }));
            return {'success': true, 'data': {}};
          }
          if (method == 'validateConfig') return {'success': true, 'data': {'valid': true}};
          return onCore(request, proc);
        }, keepOpen: (r) => r['method'] == 'runXrayFromJson');
      },
    );
    addTearDown(() async { await proxy.dispose(); await socksServer?.close(); });
    return (proxy: proxy, stored: () => committed, runtime: () => runtimeProcess, runningNode: () => activeNode);
  }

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
      onDone: () {
        if (!_stdoutController.isClosed) _stdoutController.close();
        if (!_stderrController.isClosed) _stderrController.close();
        if (!_exit.isCompleted) _exit.complete(0);
      },
    );
  }

  Future<void> _dispatch(Map<String, Object?> request) async {
    final reply = await _handle(request);
    if (_stdoutController.isClosed) return;
    _stdoutController.add(utf8.encode('${jsonEncode(reply)}\n'));
    if (!keepOpen(request)) {
      await _stdoutController.close();
      await _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    }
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
    if (!_stdoutController.isClosed) _stdoutController.close();
    if (!_stderrController.isClosed) _stderrController.close();
    if (!_exit.isCompleted) _exit.complete(0);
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
