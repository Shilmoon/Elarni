import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart' show QuitGate;
import 'package:elarni/main.dart'
    show
        askBeforeQuit,
        defaultBeforeQuitTimeout,
        defaultQuitDesktopTimeout,
        quitDesktop,
        showWindowForQuit;
import 'package:elarni/system_proxy.dart';

import 'support/recovery_domain.dart';
import 'support/routing_explain_fixture.dart';
import 'support/subscription_domain.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const window = DesktopIntegration.channel;

  test(
    'a quit gives the proxy back, then waits for the disconnect before it exits',
    () async {
      final calls = <String>[];
      final released = Completer<void>(), closed = Completer<void>();
      var answered = false;
      final response =
          quitDesktop(
            () {
              calls.add('release');
              return released.future;
            },
            () {
              calls.add('close');
              return closed.future;
            },
          ).then((value) {
            answered = true;
            return value;
          });
      await pumpEventQueue();
      expect(calls, ['release']);
      released.complete();
      await pumpEventQueue();
      expect(calls, ['release', 'close']);
      expect(answered, isFalse);
      closed.complete();
      expect(await response, AppExitResponse.exit);
    },
  );

  test(
    'a disconnect that hangs past the timeout still lets the app exit',
    () async {
      final calls = <String>[];
      final response = await quitDesktop(() async => calls.add('release'), () {
        calls.add('close');
        return Completer<void>().future;
      }, timeout: const Duration(milliseconds: 20));
      expect(calls, ['release', 'close']);
      expect(response, AppExitResponse.exit);
    },
  );

  test('a disconnect that fails still lets the app exit', () async {
    final calls = <String>[];
    final response = await quitDesktop(
      () async => calls.add('release'),
      () async {
        calls.add('close');
        throw StateError('core gone');
      },
    );
    expect(calls, ['release', 'close']);
    expect(response, AppExitResponse.exit);
  });

  test(
    'a proxy release that hangs or throws still runs close and lets the app exit',
    () async {
      final hungCalls = <String>[];
      final hungResponse = await quitDesktop(
        () {
          hungCalls.add('release');
          return Completer<void>().future;
        },
        () async => hungCalls.add('close'),
        timeout: const Duration(milliseconds: 20),
      );
      expect(hungCalls, ['release', 'close']);
      expect(hungResponse, AppExitResponse.exit);

      final failCalls = <String>[];
      final failResponse = await quitDesktop(
        () async {
          failCalls.add('release');
          throw StateError('gsettings hung');
        },
        () async => failCalls.add('close'),
      );
      expect(failCalls, ['release', 'close']);
      expect(failResponse, AppExitResponse.exit);
    },
  );

  test(
    'a quit asks the window first, and only then gives the proxy back',
    () async {
      final calls = <String>[];
      final asked = Completer<bool>();
      final response = quitDesktop(
        () async => calls.add('release'),
        () async => calls.add('close'),
        beforeQuit: () {
          calls.add('ask');
          return asked.future;
        },
      );
      await pumpEventQueue();
      expect(calls, ['ask']);
      asked.complete(true);
      expect(await response, AppExitResponse.exit);
      expect(calls, ['ask', 'release', 'close']);
    },
  );

  test(
    'a window that keeps unsaved edits cancels the quit before anything is released',
    () async {
      final calls = <String>[];
      final response = await quitDesktop(
        () async => calls.add('release'),
        () async => calls.add('close'),
        beforeQuit: () async {
          calls.add('ask');
          return false;
        },
      );
      expect(response, AppExitResponse.cancel);
      expect(calls, ['ask']);
    },
  );

  test(
    'a first step that fails still gives the proxy back and lets the app exit',
    () async {
      final calls = <String>[];
      final response = await quitDesktop(
        () async => calls.add('release'),
        () async => calls.add('close'),
        beforeQuit: () async {
          calls.add('ask');
          throw StateError('window gone');
        },
      );
      expect(response, AppExitResponse.exit);
      expect(calls, ['ask', 'release', 'close']);
    },
  );

  test(
    'a first step that hangs past the timeout still gives the proxy back and lets the app exit',
    () async {
      final calls = <String>[];
      final response = await quitDesktop(
        () async => calls.add('release'),
        () async => calls.add('close'),
        beforeQuit: () {
          calls.add('ask');
          // A save to a core that does not answer.
          return Completer<bool>().future;
        },
        timeout: const Duration(milliseconds: 20),
      );
      expect(response, AppExitResponse.exit);
      expect(calls, ['ask', 'release', 'close']);
    },
  );

  test(
    'a discard confirmation dialog is never treated as permission to quit on timeout',
    () async {
      for (final allow in [false, true]) {
        final calls = <String>[];
        final asked = Completer<bool>();
        var confirming = true;
        var finished = false;
        final response =
            quitDesktop(
              () async => calls.add('release'),
              () async => calls.add('close'),
              beforeQuit: () {
                calls.add('ask');
                return asked.future;
              },
              isConfirming: () => confirming,
              timeout: const Duration(milliseconds: 20),
            ).then((value) {
              finished = true;
              return value;
            });
        await Future<void>.delayed(const Duration(milliseconds: 60));
        expect(finished, isFalse);
        expect(calls, ['ask']);
        confirming = false;
        asked.complete(allow);
        expect(
          await response,
          allow ? AppExitResponse.exit : AppExitResponse.cancel,
        );
        expect(calls, allow ? ['ask', 'release', 'close'] : ['ask']);
      }
    },
  );

  group('a quit the window cancels', () {
    late List<String> shown;
    setUp(() {
      shown = [];
      messenger.setMockMethodCallHandler(window, (call) async {
        shown.add(call.method);
        return null;
      });
    });
    tearDown(() => messenger.setMockMethodCallHandler(window, null));

    test('shows the window once; a quit that goes on does not', () async {
      final calls = <String>[];
      Future<AppExitResponse> quit(Future<bool> Function() step) => quitDesktop(
        () async => calls.add('release'),
        () async => calls.add('close'),
        beforeQuit: () => askBeforeQuit(step),
      );
      expect(await quit(() async => false), AppExitResponse.cancel);
      expect(shown, ['quitCancelled']);
      expect(calls, isEmpty);
      expect(await quit(() async => true), AppExitResponse.exit);
      expect(calls, ['release', 'close']);
      // A step that fails lets the quit go on, with nothing to show.
      expect(
        await quit(() async => throw StateError('window gone')),
        AppExitResponse.exit,
      );
      expect(shown, ['quitCancelled']);
      // macOS asks the same step and releases nothing.
      expect(await askBeforeQuit(() async => false), isFalse);
      expect(await askBeforeQuit(() async => true), isTrue);
      expect(shown, ['quitCancelled', 'quitCancelled']);
    });

    test('stays cancelled when the window cannot be shown', () async {
      messenger.setMockMethodCallHandler(window, (call) async {
        shown.add(call.method);
        throw PlatformException(code: 'desktop_failed');
      });
      final calls = <String>[];
      expect(
        await quitDesktop(
          () async => calls.add('release'),
          () async => calls.add('close'),
          beforeQuit: () => askBeforeQuit(() async => false),
        ),
        AppExitResponse.cancel,
      );
      expect(calls, isEmpty);
      // A runner without the method at all.
      messenger.setMockMethodCallHandler(window, null);
      expect(await askBeforeQuit(() async => false), isFalse);
      expect(shown, ['quitCancelled']);
    });

    test(
      'a hidden tray window is shown before waiting on a discard confirmation dialog',
      () async {
        for (final discard in [false, true]) {
          shown.clear();
          final calls = <String>[];
          final dialog = Completer<bool>();
          final quitGate = QuitGate(onConfirming: showWindowForQuit);
          final response = quitDesktop(
            () async => calls.add('release'),
            () async => calls.add('close'),
            beforeQuit: () => askBeforeQuit(() async {
              await quitGate.beginConfirming();
              try {
                return await dialog.future;
              } finally {
                quitGate.confirming = false;
              }
            }),
            isConfirming: () => quitGate.confirming,
            timeout: const Duration(milliseconds: 20),
          );
          await Future<void>.delayed(const Duration(milliseconds: 60));
          // Window was presented BEFORE the user answered and BEFORE timeout.
          expect(shown, ['showWindow']);
          expect(calls, isEmpty);
          dialog.complete(discard);
          expect(
            await response,
            discard ? AppExitResponse.exit : AppExitResponse.cancel,
          );
          expect(
            shown,
            discard ? ['showWindow'] : ['showWindow', 'quitCancelled'],
          );
          expect(calls, discard ? ['release', 'close'] : isEmpty);
        }
      },
    );

    test(
      'a slow save before confirmation keeps deciding true so quitDesktop waits instead of exiting',
      () async {
        final calls = <String>[];
        final save = Completer<void>();
        final dialog = Completer<bool>();
        final quitGate = QuitGate(onConfirming: showWindowForQuit);
        var finished = false;
        final response =
            quitDesktop(
              () async => calls.add('release'),
              () async => calls.add('close'),
              beforeQuit: () => askBeforeQuit(() async {
                quitGate.deciding = true;
                try {
                  await save.future;
                  await quitGate.beginConfirming();
                  try {
                    return await dialog.future;
                  } finally {
                    quitGate.confirming = false;
                  }
                } finally {
                  quitGate.deciding = false;
                }
              }),
              isConfirming: () => quitGate.confirming || quitGate.deciding,
              timeout: const Duration(milliseconds: 20),
            ).then((value) {
              finished = true;
              return value;
            });
        await Future<void>.delayed(const Duration(milliseconds: 60));
        expect(finished, isFalse);
        expect(quitGate.deciding, isTrue);
        expect(calls, isEmpty);
        save.complete();
        await Future<void>.delayed(const Duration(milliseconds: 30));
        expect(finished, isFalse);
        expect(shown, ['showWindow']);
        dialog.complete(false);
        expect(await response, AppExitResponse.cancel);
        expect(quitGate.deciding, isFalse);
        expect(quitGate.confirming, isFalse);
        expect(calls, isEmpty);
      },
    );
  });

  group('kill-switch release during in-flight VPN commands (4.5)', () {
    test('defaultQuitDesktopTimeout exceeds defaultHelperExitGrace', () {
      expect(
        defaultQuitDesktopTimeout,
        greaterThan(DesktopProxy.defaultHelperExitGrace),
      );
      expect(defaultBeforeQuitTimeout, const Duration(seconds: 8));
      expect(defaultBeforeQuitTimeout, lessThan(defaultQuitDesktopTimeout));
    });

    test(
      'quitDesktop bounds beforeQuit independently of the close timeout',
      () async {
        final calls = <String>[];
        final stopwatch = Stopwatch()..start();
        final response = await quitDesktop(
          () async => calls.add('release'),
          () async {
            calls.add('close');
            await Future<void>.delayed(const Duration(milliseconds: 60));
          },
          beforeQuit: () {
            calls.add('ask');
            return Completer<bool>().future;
          },
          beforeQuitTimeout: const Duration(milliseconds: 25),
          timeout: const Duration(milliseconds: 300),
        );
        stopwatch.stop();
        expect(response, AppExitResponse.exit);
        expect(calls, ['ask', 'release', 'close']);
        expect(stopwatch.elapsed, lessThan(const Duration(milliseconds: 250)));
      },
    );

    Future<({DesktopProxy proxy, int socksPort, void Function() cleanup})>
    makeBlockingVPNProxy({
      required Future<Map<String, Object?>> Function(
        String method,
        Map<String, Object?> payload,
      )
      onRequest,
      bool Function()? staleGuard,
      bool blockWithoutVPN = true,
      Duration helperExitGrace = const Duration(milliseconds: 120),
    }) async {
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
      final settings = catalog.settings.copyWith(
        xrayTunEnabled: true,
        blockWithoutVPN: blockWithoutVPN,
        socksPort: socksPort,
        httpInboundEnabled: false,
      );
      catalog.data['settings'] = settings.toMap();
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

      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        replyTimeout: const Duration(seconds: 2),
        helperExitGrace: helperExitGrace,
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
            return {'stale': staleGuard?.call() ?? false};
          }
          return {'revision': '$revision'};
        },
        platformIO: (_, _) async => {},
        domainSync: (operation, payload) {
          if (operation == 'routePlan') {
            return RoutePlanFixture.shared.domain(operation, payload);
          }
          if (operation == 'perAppRouting') {
            return {
              'schemaVersion': 1,
              'ok': true,
              'ownPortRules': const <String>[],
              'cleanedMode': payload['mode'],
              'cleanedProcesses': payload['processes'],
              'cleanedTargets': payload['targets'],
            };
          }
          return settingsPlanDomain(operation, payload);
        },
        domainIO: (operation, payload) async {
          if (operation == 'compileTunnel' || operation == 'compileProfile') {
            return {'configUtf8': jsonEncode(compiledConfig)};
          }
          if (operation == 'profileEndpoints') {
            return {'endpoints': <Object?>[]};
          }
          if (operation == 'digests') {
            final ids = (payload['nodeIds'] as List).cast<String>();
            final perApp =
                ((payload['catalog'] as Map)['settings'] as Map)['perAppMode'];
            return {for (final id in ids) id: '$id-$perApp'};
          }
          if (operation == 'prepareConfig') {
            return {'config': payload['config']};
          }
          return {};
        },
        startProcess: (_) async => _FakeQuitSessionProcess(
          (request) async {
            final method = request['method'] as String;
            final payload = catalogMap(request['payload']);
            final reply = await onRequest(method, payload);
            if (method == 'runVPN' && reply['success'] == true) {
              socksServer ??= await ServerSocket.bind(
                InternetAddress.loopbackIPv4,
                socksPort,
              );
            } else if (method == 'stopVPN') {
              await socksServer?.close();
              socksServer = null;
            }
            return reply;
          },
          keepOpen: (request) => const {
            'runVPN',
            'reloadVPN',
            'stopVPN',
          }.contains(request['method']),
        ),
      );
      return (
        proxy: proxy,
        socksPort: socksPort,
        cleanup: () {
          unawaited(socksServer?.close());
          socksServer = null;
        },
      );
    }

    test(
      'dispose(keepBlock: false) during in-flight runVPN awaits reply and sends stopVPN release',
      () async {
        final events = <String>[];
        final runEntered = Completer<void>();
        final releaseRun = Completer<void>();
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          helperExitGrace: const Duration(milliseconds: 600),
          onRequest: (method, payload) async {
            if (method == 'runVPN') {
              events.add('runVPN');
              runEntered.complete();
              await releaseRun.future;
              return {'success': true, 'data': {}};
            }
            if (method == 'stopVPN') {
              events.add(
                payload['release'] == true
                    ? 'stopVPN release'
                    : payload['hold'] == true
                    ? 'stopVPN hold'
                    : 'stopVPN',
              );
              return {'success': true, 'data': {}};
            }
            if (const {'runVPN', 'reloadVPN', 'stopVPN', 'clearVPNGuard'}
                .contains(method)) {
              events.add(method);
            }
            return {'success': true, 'data': {}};
          },
        );
        addTearDown(cleanup);

        final connect = expectLater(
          proxy.request('connect'),
          throwsA(isA<PlatformException>()),
        );
        await runEntered.future;

        final disposing = proxy.dispose(keepBlock: false);
        await Future<void>.delayed(const Duration(milliseconds: 20));
        releaseRun.complete();

        await disposing;
        await connect;
        expect(events, ['runVPN', 'stopVPN release']);
      },
    );

    test(
      'dispose(keepBlock: false) during in-flight reloadVPN awaits reply and sends stopVPN release',
      () async {
        final events = <String>[];
        final reloadEntered = Completer<void>();
        final releaseReload = Completer<void>();
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          helperExitGrace: const Duration(milliseconds: 600),
          onRequest: (method, payload) async {
            if (method == 'reloadVPN') {
              events.add('reloadVPN');
              reloadEntered.complete();
              await releaseReload.future;
              return {'success': true, 'data': {}};
            }
            if (method == 'stopVPN') {
              events.add(
                payload['release'] == true
                    ? 'stopVPN release'
                    : payload['hold'] == true
                    ? 'stopVPN hold'
                    : 'stopVPN',
              );
              return {'success': true, 'data': {}};
            }
            if (const {'runVPN', 'reloadVPN', 'stopVPN', 'clearVPNGuard'}
                .contains(method)) {
              events.add(method);
            }
            return {'success': true, 'data': {}};
          },
        );
        addTearDown(cleanup);

        await proxy.request('connect');
        final current = await proxy.control.tunnelSettings();
        final reload = expectLater(
          proxy.control.updateTunnelSettings(
            current.copyWith(perAppMode: 'bypass', perAppProcesses: ['app.exe']),
          ),
          throwsA(isA<PlatformException>()),
        );
        await reloadEntered.future;

        final disposing = proxy.dispose(keepBlock: false);
        await Future<void>.delayed(const Duration(milliseconds: 20));
        releaseReload.complete();

        await disposing;
        await reload;
        expect(events, ['runVPN', 'reloadVPN', 'stopVPN release']);
      },
    );

    test(
      'dispose(keepBlock: false) runs fallback clearVPNGuard when in-flight runVPN hangs',
      () async {
        final events = <String>[];
        final runEntered = Completer<void>();
        var stale = false;
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          helperExitGrace: const Duration(milliseconds: 90),
          staleGuard: () => stale,
          onRequest: (method, payload) async {
            if (const {'runVPN', 'reloadVPN', 'stopVPN', 'clearVPNGuard'}
                .contains(method)) {
              events.add(method);
            }
            if (method == 'runVPN') {
              stale = true;
              runEntered.complete();
              // Never answers: forces timeout, reap, and fallback clearVPNGuard.
              return Completer<Map<String, Object?>>().future;
            }
            if (method == 'clearVPNGuard') {
              expect(payload['nonInteractive'], isTrue);
              stale = false;
              return {'success': true, 'data': {}};
            }
            return {'success': true, 'data': {}};
          },
        );
        addTearDown(cleanup);

        final connect = expectLater(
          proxy.request('connect'),
          throwsA(isA<PlatformException>()),
        );
        await runEntered.future;

        await proxy.dispose(keepBlock: false);
        await connect;
        expect(events, ['runVPN', 'clearVPNGuard']);
        expect(stale, isFalse);
      },
    );

    test(
      'dispose(keepBlock: true) during in-flight runVPN preserves kill switch without release or clear',
      () async {
        final events = <String>[];
        final runEntered = Completer<void>();
        var stale = false;
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          helperExitGrace: const Duration(milliseconds: 90),
          staleGuard: () => stale,
          onRequest: (method, payload) async {
            if (const {'runVPN', 'reloadVPN', 'stopVPN', 'clearVPNGuard'}
                .contains(method)) {
              events.add(method);
            }
            if (method == 'runVPN') {
              stale = true;
              runEntered.complete();
              return Completer<Map<String, Object?>>().future;
            }
            return {'success': true, 'data': {}};
          },
        );
        addTearDown(cleanup);

        final connect = expectLater(
          proxy.request('connect'),
          throwsA(isA<PlatformException>()),
        );
        await runEntered.future;

        await proxy.dispose(keepBlock: true);
        await connect;
        expect(events, ['runVPN']);
        expect(stale, isTrue);
      },
    );

    test(
      'non-kill-switch disconnect during hung runVPN reaps immediately without waiting for helperExitGrace',
      () async {
        final runEntered = Completer<void>();
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          blockWithoutVPN: false,
          helperExitGrace: const Duration(seconds: 5),
          onRequest: (method, payload) async {
            if (method == 'runVPN') {
              runEntered.complete();
              return Completer<Map<String, Object?>>().future;
            }
            return {'success': true, 'data': {}};
          },
        );
        addTearDown(() async {
          await proxy.dispose();
          cleanup();
        });

        final connect = expectLater(
          proxy.request('connect'),
          throwsA(isA<PlatformException>()),
        );
        await runEntered.future;

        final stopwatch = Stopwatch()..start();
        await proxy.request('disconnect');
        stopwatch.stop();
        await connect;
        expect(stopwatch.elapsed, lessThan(const Duration(seconds: 1)));
      },
    );

    test(
      'dispose(keepBlock: false) after helper crash does not run elevated clearVPNGuard',
      () async {
        final events = <String>[];
        var stale = false;
        _FakeQuitSessionProcess? sessionProcess;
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
              blockWithoutVPN: true,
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
        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          replyTimeout: const Duration(seconds: 2),
          helperExitGrace: const Duration(milliseconds: 120),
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
            if (method == 'staleVPNGuard') return {'stale': stale};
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
          startProcess: (_) async {
            late _FakeQuitSessionProcess proc;
            proc = _FakeQuitSessionProcess((request) async {
              final method = request['method'] as String;
              if (const {
                'runVPN',
                'stopVPN',
                'clearVPNGuard',
              }.contains(method)) {
                events.add(method);
              }
              if (method == 'runVPN') {
                sessionProcess = proc;
                socksServer ??= await ServerSocket.bind(
                  InternetAddress.loopbackIPv4,
                  socksPort,
                );
                stale = true;
              }
              return {'success': true, 'data': {}};
            }, keepOpen: (req) => req['method'] == 'runVPN');
            return proc;
          },
        );
        addTearDown(() => socksServer?.close());

        await proxy.request('connect');
        // Simulate unexpected helper crash while connected with kill switch on.
        sessionProcess!.kill();
        await Future<void>.delayed(const Duration(milliseconds: 30));

        await proxy.dispose(keepBlock: false);
        expect(events, ['runVPN']);
        expect(stale, isTrue);
      },
    );

    test(
      'dispose(keepBlock: false) shares one deadline across in-flight settle, reap, and fallback clear',
      () async {
        final runEntered = Completer<void>();
        final clearEntered = Completer<void>();
        var stale = false;
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          helperExitGrace: const Duration(milliseconds: 240),
          staleGuard: () => stale,
          onRequest: (method, payload) async {
            if (method == 'runVPN') {
              stale = true;
              runEntered.complete();
              return Completer<Map<String, Object?>>().future;
            }
            if (method == 'clearVPNGuard') {
              if (!clearEntered.isCompleted) clearEntered.complete();
              // Never answers: must be cut off by the shared dispose deadline.
              return Completer<Map<String, Object?>>().future;
            }
            return {'success': true, 'data': {}};
          },
        );
        addTearDown(cleanup);

        final connect = expectLater(
          proxy.request('connect'),
          throwsA(isA<PlatformException>()),
        );
        await runEntered.future;

        final stopwatch = Stopwatch()..start();
        await proxy.dispose(keepBlock: false);
        stopwatch.stop();
        await connect;
        expect(clearEntered.isCompleted, isTrue);
        expect(stopwatch.elapsed, lessThan(const Duration(milliseconds: 700)));
      },
    );

    test(
      'blocking disconnect during hung runVPN does not wait a double helperExitGrace',
      () async {
        final runEntered = Completer<void>();
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          blockWithoutVPN: true,
          helperExitGrace: const Duration(milliseconds: 320),
          onRequest: (method, payload) async {
            if (method == 'runVPN') {
              runEntered.complete();
              return Completer<Map<String, Object?>>().future;
            }
            return {'success': true, 'data': {}};
          },
        );
        addTearDown(() async {
          await proxy.dispose();
          cleanup();
        });

        final connect = expectLater(
          proxy.request('connect'),
          throwsA(isA<PlatformException>()),
        );
        await runEntered.future;

        final stopwatch = Stopwatch()..start();
        await proxy.request('disconnect');
        stopwatch.stop();
        await connect;
        // Settle wait is grace/4 (~80ms) and reap uses only remaining grace (~240ms).
        expect(stopwatch.elapsed, lessThan(const Duration(milliseconds: 500)));
      },
    );
  });

  test(
    'real quitDesktop + DesktopProxy.dispose stops the running core even when SystemProxySession hangs on releaseSystemProxy',
    () async {
      final temp = await Directory.systemTemp.createTemp('elarni-quit-order-');
      addTearDown(() => temp.delete(recursive: true));
      final socksProbe = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final socksPort = socksProbe.port;
      await socksProbe.close();
      final httpProbe = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final httpPort = httpProbe.port;
      await httpProbe.close();

      ServerSocket? socksServer;
      ServerSocket? httpServer;
      addTearDown(() async {
        await socksServer?.close();
        await httpServer?.close();
      });

      final os = _HangingSystemProxy();
      final session = SystemProxySession(
        os,
        File('${temp.path}/system-proxy.json'),
      );

      var committed = <String, Object?>{
        ...DesktopCatalog.empty(),
        'selectedNodeId': 'node-a',
        'settings': {
          ...DesktopCatalog.empty()['settings']! as Map<String, Object?>,
          'xrayTunEnabled': false,
          'systemProxyEnabled': true,
          'httpInboundEnabled': true,
          'socksPort': socksPort,
          'httpPort': httpPort,
          'logLevel': 'none',
        },
        'subscriptions': [
          {
            'id': 'local',
            'name': 'Local',
            'status': 'ready',
            'format': 'source',
            'nodes': [
              {
                'id': 'node-a',
                'name': 'Node A',
                'protocol': 'SOCKS',
                'transport': 'tcp',
                'security': 'none',
                'format': 'xrayProfile',
                'configurationRevision': 'cfg-a',
                'config': {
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
                },
              },
            ],
          },
        ],
      };
      var revision = 1;
      var coreKilled = false;
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        systemProxy: session,
        coreFailover: false,
        replyTimeout: const Duration(seconds: 2),
        helperExitGrace: const Duration(milliseconds: 50),
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {
              'revision': '$revision',
              'catalog': {'version': 1, 'committed': committed},
            };
          }
          if (method == 'saveCatalog') {
            committed = Map<String, Object?>.from(
              (payload['catalog'] as Map)['committed'] as Map,
            );
            revision++;
            return {'revision': '$revision'};
          }
          return {'revision': '$revision'};
        },
        platformIO: (_, _) async => {},
        domainSync: (operation, payload) {
          if (operation == 'settingsPlan') {
            return settingsPlanDomain(operation, payload);
          }
          if (operation == 'routePlan') {
            return routePlanTestDomain(payload);
          }
          if (operation == 'recoveryLifecycle' ||
              operation == 'recoveryDecision') {
            return recoveryTestDomain(operation, payload);
          }
          if (operation == 'perAppRouting') {
            return {
              'schemaVersion': 1,
              'ok': true,
              'ownPortRules': const <String>[],
              'cleanedMode': payload['mode'],
              'cleanedProcesses': payload['processes'],
              'cleanedTargets': payload['targets'],
            };
          }
          throw StateError('unexpected sync domain op: $operation');
        },
        domainIO: (operation, payload) async {
          if (operation == 'compileTunnel' || operation == 'compileProfile') {
            return {
              'configUtf8': jsonEncode({
                'inbounds': <Object?>[],
                'outbounds': [
                  {'tag': 'proxy', 'protocol': 'freedom'},
                ],
              }),
            };
          }
          if (operation == 'profileEndpoints') {
            return {'endpoints': <Object?>[]};
          }
          if (operation == 'prepareConfig') {
            return {'config': payload['config']};
          }
          return {};
        },
        startProcess: (_) async => _QuitFakeCore(
          onRun: () async {
            socksServer ??= await ServerSocket.bind(
              InternetAddress.loopbackIPv4,
              socksPort,
            );
            httpServer ??= await ServerSocket.bind(
              InternetAddress.loopbackIPv4,
              httpPort,
            );
          },
          onKill: () => coreKilled = true,
        ),
      );

      expect(await proxy.control.connect(), 'connected');
      expect(os.pointedPort, httpPort);

      // Hang the OS proxy restore queue forever on quit.
      os.hangNextRead = true;
      var disposeCompleted = false;
      final started = DateTime.now();
      final response = await quitDesktop(
        proxy.releaseSystemProxy,
        () async {
          await proxy.dispose();
          disposeCompleted = true;
        },
        timeout: const Duration(milliseconds: 200),
      );
      expect(response, AppExitResponse.exit);
      expect(
        coreKilled,
        isTrue,
        reason:
            'DesktopProxy.dispose must tear down the core even when releaseSystemProxy hung',
      );
      expect(
        disposeCompleted,
        isTrue,
        reason:
            'DesktopProxy.dispose must finish reaping instead of blocking on _syncSystemProxy behind a hung proxy queue',
      );
      expect(
        DateTime.now().difference(started),
        lessThan(const Duration(seconds: 2)),
      );
    },
  );
}

class _FakeQuitSessionProcess implements Process {
  _FakeQuitSessionProcess(this._handle, {required this.keepOpen}) {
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

final class _HangingSystemProxy implements SystemProxy {
  int? pointedPort;
  bool hangNextRead = false;

  @override
  Future<ProxySettings> read() {
    if (hangNextRead) return Completer<ProxySettings>().future;
    return Future.value({'port': pointedPort});
  }

  @override
  Future<void> point(int port, List<String> direct) async {
    pointedPort = port;
  }

  @override
  Future<void> write(ProxySettings settings) async {
    pointedPort = settings['port'] as int?;
  }

  @override
  bool pointsAt(ProxySettings settings, int port) => settings['port'] == port;

  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) =>
      settings['port'] == port;
}

final class _QuitFakeCore implements Process {
  _QuitFakeCore({required this.onRun, required this.onKill});
  final Future<void> Function() onRun;
  final void Function() onKill;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();

  @override
  late final IOSink stdin = _QuitSink((line) async {
    final request = jsonDecode(line) as Map;
    if (request['method'] == 'runXrayFromJson') {
      await onRun();
      _output.add(utf8.encode('${jsonEncode({'success': true, 'data': {}})}\n'));
      return;
    }
    _output.add(utf8.encode('${jsonEncode({'success': true, 'data': {}})}\n'));
    kill();
  });
  @override
  Stream<List<int>> get stdout => _output.stream;
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  Future<int> get exitCode => _exit.future;
  @override
  int get pid => 1;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    onKill();
    if (!_exit.isCompleted) {
      _exit.complete(0);
      unawaited(_output.close());
    }
    return true;
  }
}

final class _QuitSink implements IOSink {
  _QuitSink(this._onLine);
  final Future<void> Function(String) _onLine;
  @override
  void writeln([Object? object = '']) {
    unawaited(_onLine('$object'));
  }

  @override
  Future<void> flush() async {}
  @override
  Future<void> close() async {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
