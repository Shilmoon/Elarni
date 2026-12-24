import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/system_proxy.dart';

import 'support/connected_proxy.dart';
import 'support/live_domain.dart';
import 'support/subscription_domain.dart';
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
          startProcess: (_) async => FakeSessionProcess(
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
    FakeSessionProcess? session;
    final proxy = TunGuardFixture(
      socksPort: socksPort,
      helperExitGrace: const Duration(milliseconds: 200),
      startProcess: (_) async {
        final process = FakeSessionProcess(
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
        startProcess: (_) async => FakeSessionProcess(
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
