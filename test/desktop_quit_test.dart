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
        quitOnSignal,
        runnerEnd,
        showWindowForQuit;
import 'package:elarni/system_proxy.dart';

import 'support/live_domain.dart';
import 'support/tun_guard_fixture.dart';

/// Adds up the limits that ran out in [during]: how long it waits for what does
/// not answer, whatever time the machine takes for the rest.
final class _WaitedOut {
  Duration total = Duration.zero;

  /// A clock that only those limits move.
  DateTime now() => DateTime.utc(2026).add(total);

  Future<void> during(Future<void> Function() body) => runZoned(
    body,
    zoneSpecification: ZoneSpecification(
      createTimer: (_, parent, zone, duration, callback) =>
          parent.createTimer(zone, duration, () {
            total += duration;
            callback();
          }),
    ),
  );
}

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

  test(
    'a signal quits once: the later ones do not cut the disconnect short',
    () async {
      final ctrlC = StreamController<int>(), hangup = StreamController<int>();
      final closed = Completer<void>();
      final calls = <String>[];
      quitOnSignal([ctrlC.stream, hangup.stream], () async {
        await quitDesktop(() async => calls.add('release'), () {
          calls.add('close');
          return closed.future;
        });
        calls.add('exit');
      });
      await pumpEventQueue();
      expect(calls, isEmpty);
      hangup.add(1);
      await pumpEventQueue();
      expect(calls, ['release', 'close']);
      hangup.add(1);
      ctrlC.add(2);
      await pumpEventQueue();
      expect(calls, ['release', 'close']);
      expect(hangup.hasListener && ctrlC.hasListener, isTrue);
      closed.complete();
      await pumpEventQueue();
      expect(calls, ['release', 'close', 'exit']);
    },
  );

  test('the Windows runner ends the app without a question', () async {
    var quits = 0;
    quitOnSignal([runnerEnd()], () async => quits++);
    Future<void> end() => messenger.handlePlatformMessage(
      'com.elarni/session',
      const StandardMethodCodec().encodeMethodCall(const MethodCall('end')),
      (_) {},
    );
    // A logoff can follow the closed console.
    await end();
    await end();
    await pumpEventQueue();
    expect(quits, 1);
  });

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

    for (final limit in [null, const Duration(milliseconds: 25)])
    testWidgets(
      'quitDesktop bounds beforeQuit independently of the close timeout, its limit ${limit ?? 'left out'}',
      (tester) async {
        final calls = <String>[];
        AppExitResponse? response;
        unawaited(
          quitDesktop(
            () async => calls.add('release'),
            () async {
              calls.add('close');
              await Future<void>.delayed(const Duration(milliseconds: 60));
            },
            beforeQuit: () {
              calls.add('ask');
              return Completer<bool>().future;
            },
            beforeQuitTimeout: limit,
          ).then((value) => response = value),
        );
        const last = Duration(milliseconds: 1);
        await tester.pump((limit ?? defaultBeforeQuitTimeout) - last);
        expect(calls, ['ask']);
        await tester.pump(last);
        expect(calls, ['ask', 'release', 'close']);
        expect(response, isNull);
        await tester.pump(const Duration(milliseconds: 60));
        expect(response, AppExitResponse.exit);
      },
    );

    Future<({DesktopProxy proxy, int socksPort, void Function() cleanup})>
    makeBlockingVPNProxy({
      required Future<Map<String, Object?>> Function(
        String method,
        Map<String, Object?> payload,
      )
      onRequest,
      void Function(Map<String, Object?> request)? onQueuedAtClose,
      FutureOr<bool> Function()? staleGuard,
      bool ownerEnds = false,
      bool blockWithoutVPN = true,
      bool? disconnectOnSleep,
      Duration helperExitGrace = const Duration(milliseconds: 120),
      DateTime Function()? clock,
    }) async {
      final socksPort = await freeLoopbackPort();
      ServerSocket? socksServer;
      final proxy = TunGuardFixture(
        socksPort: socksPort,
        helperExitGrace: helperExitGrace,
        blockWithoutVPN: blockWithoutVPN,
        disconnectOnSleep: disconnectOnSleep,
        stale: staleGuard,
        ownerEnds: ownerEnds,
        domainSync: liveDomain,
        clock: clock,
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
          onQueuedAtClose: onQueuedAtClose,
        ),
      ).proxy;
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
          helperExitGrace: DesktopProxy.defaultHelperExitGrace,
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
        await pumpEventQueue();
        expect(events, ['runVPN'], reason: 'The helper takes one command');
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
          helperExitGrace: DesktopProxy.defaultHelperExitGrace,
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
        await pumpEventQueue();
        expect(events, ['runVPN', 'reloadVPN'], reason: 'The helper takes one command');
        releaseReload.complete();

        await disposing;
        await reload;
        expect(events, ['runVPN', 'reloadVPN', 'stopVPN release']);
      },
    );

    // The check of the local ports is the last wait before the helper, which
    // asks for consent and sets the kill switch.
    for (final quit in [false, true])
      test(
        '${quit ? 'a quit' : 'a Disconnect'} while a connect checks its ports starts no tunnel',
        () async {
          final events = <String>[];
          final checking = Completer<void>(), checked = Completer<void>();
          final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
            onRequest: (method, payload) async {
              events.add(method);
              return {'success': true, 'data': {}};
            },
          );
          addTearDown(cleanup);
          if (!quit) addTearDown(proxy.dispose);
          await proxy.request('state');

          final connect = expectLater(
            IOOverrides.runZoned(
              () => proxy.request('connect'),
              serverSocketBind:
                  (address, port, {backlog = 0, v6Only = false, shared = false}) async {
                    if (!checking.isCompleted) checking.complete();
                    await checked.future;
                    return Zone.root.run(() => ServerSocket.bind(address, port));
                  },
            ),
            throwsA(
              isA<PlatformException>().having(
                (error) => error.code,
                'code',
                'cancelled',
              ),
            ),
          );
          await checking.future;
          final ended = quit
              ? proxy.dispose(keepBlock: false)
              : proxy.request('disconnect');
          await pumpEventQueue();
          checked.complete();
          await ended;
          await connect;
          expect(events, isNot(contains('runVPN')));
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

    // The core reads the stop once its input ends, and lifts the kill switch
    // without an answer. No clear, which could ask for approval, is left to do.
    for (final quit in [true, false])
      test(
        '${quit ? 'a quit' : 'a Disconnect'} during a long start asks its helper to lift the kill switch',
        () async {
          final events = <String>[];
          final runEntered = Completer<void>();
          var stale = false;
          final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
            helperExitGrace: const Duration(milliseconds: 90),
            staleGuard: () => stale,
            onRequest: (method, payload) async {
              if (const {'runVPN', 'clearVPNGuard'}.contains(method))
                events.add(method);
              if (method != 'runVPN') return {'success': true, 'data': {}};
              stale = true;
              runEntered.complete();
              return Completer<Map<String, Object?>>().future;
            },
            onQueuedAtClose: (request) {
              events.add('${request['method']} ${request['payload']}');
              stale = false;
            },
          );
          addTearDown(cleanup);
          addTearDown(proxy.dispose);

          final connect = expectLater(
            proxy.request('connect'),
            throwsA(isA<PlatformException>()),
          );
          await runEntered.future;

          await (quit
              ? proxy.dispose(keepBlock: false)
              : proxy.request('disconnect'));
          await connect;
          expect(events, ['runVPN', 'stopVPN {release: true}']);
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

    // A restart keeps the kill switch between its two tunnels. A Disconnect or
    // a quit that joins it lifts that one, also when the helper hangs.
    for (final quit in [false, true])
      test(
        '${quit ? 'a quit' : 'a Disconnect'} during a restart of a hung helper lifts the kill switch',
        () async {
          final events = <String>[];
          final asked = Completer<void>();
          var stale = false;
          final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
            helperExitGrace: const Duration(milliseconds: 800),
            staleGuard: () => stale,
            onRequest: (method, payload) async {
              if (const {'runVPN', 'reloadVPN', 'stopVPN', 'clearVPNGuard'}
                  .contains(method)) {
                events.add(method);
              }
              if (method == 'runVPN') {
                return {
                  'success': true,
                  'data': {'session': 'core-1'},
                };
              }
              if (method == 'reserveProbeStart') {
                if (!asked.isCompleted) asked.complete();
                return Completer<Map<String, Object?>>().future;
              }
              if (method == 'clearVPNGuard') stale = false;
              return {'success': true, 'data': {}};
            },
          );
          addTearDown(cleanup);
          if (!quit) addTearDown(proxy.dispose);

          await proxy.request('connect');
          await asked.future;
          final current = await proxy.control.tunnelSettings();
          final restart = expectLater(
            proxy.control.updateTunnelSettings(
              current.copyWith(resolveServer: !current.resolveServer),
            ),
            throwsA(isA<PlatformException>()),
          );
          await Future<void>.delayed(const Duration(milliseconds: 50));
          // The helper goes with the kill switch in place.
          stale = true;
          if (quit) {
            await proxy.dispose(keepBlock: false);
          } else {
            await proxy.request('disconnect');
          }
          await restart;
          expect(events, ['runVPN', 'clearVPNGuard']);
          expect(stale, isFalse);
        },
      );

    // The settings a restart applies are saved only once its tunnel is up. The
    // kill switch that tunnel sets, or the one held until it is up, is lifted.
    for (final (quit, on) in [
      (false, false),
      (false, true),
      (true, false),
      (true, true),
    ])
      test(
        '${quit ? 'a quit' : 'a Disconnect'} while a restart turns the kill switch ${on ? 'on' : 'off'} lifts it',
        () async {
          final events = <String>[];
          final entered = Completer<void>(), release = Completer<void>();
          final starts = <Object?>[];
          final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
            blockWithoutVPN: !on,
            helperExitGrace: const Duration(seconds: 8),
            onRequest: (method, payload) async {
              if (method == 'validateConfig')
                return {
                  'success': true,
                  'data': {'valid': true},
                };
              if (method == 'runVPN') {
                starts.add(catalogMap(payload['routePolicy'])['blockWithoutVPN']);
                if (starts.length == 2) {
                  entered.complete();
                  await release.future;
                }
              }
              if (method == 'stopVPN')
                events.add(
                  payload['release'] == true
                      ? 'stopVPN release'
                      : 'stopVPN hold ${payload['hold']}',
                );
              if (method == 'clearVPNGuard') events.add(method);
              return {'success': true, 'data': {}};
            },
          );
          addTearDown(cleanup);
          if (!quit) addTearDown(proxy.dispose);

          await proxy.request('connect');
          final current = await proxy.control.tunnelSettings();
          final change = expectLater(
            proxy.control.updateTunnelSettings(
              current.copyWith(blockWithoutVPN: on),
            ),
            throwsA(isA<PlatformException>()),
          );
          await entered.future;
          final ended = quit
              ? proxy.dispose(keepBlock: false)
              : proxy.request('disconnect');
          await pumpEventQueue();
          release.complete();
          await ended;
          await change;
          expect(starts, [!on, on]);
          expect(events, ['stopVPN hold true', 'stopVPN release']);
        },
      );

    // A helper that refuses its stop, or never answers it, ends with the kill
    // switch in place, which the Disconnect or the quit after a sleep, or the
    // quit itself, then clears.
    for (final (stop, end, refused) in [
      ('a sleep', 'a Disconnect', true),
      ('a sleep', 'a quit', true),
      ('a sleep during a restart', 'a Disconnect', true),
      ('a sleep during a restart', 'a quit', true),
      ('a quit', 'the quit', true),
      ('a quit', 'the quit', false),
    ])
      test(
        'the kill switch a helper kept when it ${refused ? 'refused' : 'did not answer'} the stop of $stop is lifted by $end',
        () async {
          final events = <String>[];
          final restarting = Completer<void>();
          var stale = false;
          final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
            helperExitGrace: const Duration(seconds: 2),
            disconnectOnSleep: true,
            staleGuard: () => stale,
            onRequest: (method, payload) async {
              if (method == 'validateConfig') {
                restarting.complete();
                return Completer<Map<String, Object?>>().future;
              }
              if (method == 'stopVPN') {
                events.add('stopVPN');
                if (payload['hold'] != true) {
                  stale = true;
                  if (!refused)
                    return Completer<Map<String, Object?>>().future;
                  return {'success': false, 'error': 'vpn_failed'};
                }
              }
              if (method == 'clearVPNGuard') {
                events.add(method);
                stale = false;
              }
              return {'success': true, 'data': {}};
            },
          );
          addTearDown(cleanup);

          await proxy.request('connect');
          if (stop == 'a quit') {
            await proxy.dispose(keepBlock: false);
          } else {
            addTearDown(proxy.dispose);
            Future<void>? restart;
            if (stop != 'a sleep') {
              final current = await proxy.control.tunnelSettings();
              restart = expectLater(
                proxy.control.updateTunnelSettings(
                  current.copyWith(resolveServer: !current.resolveServer),
                ),
                throwsA(isA<PlatformException>()),
              );
              await restarting.future;
            }
            await proxy.handleSleep(true);
            await restart;
            await (end == 'a quit'
                ? proxy.dispose(keepBlock: false)
                : proxy.request('disconnect'));
          }
          expect(events.last, 'clearVPNGuard');
          expect(stale, isFalse);
        },
      );

    // The elevated part of an ended helper owns the kill switch until its core
    // has stopped: until then the check says that nobody left it. A quit that
    // could not lift it then, or finds no owner, does not wait for it.
    for (final (looksAgain, ends, outcome) in [
      (true, true, 'and lifts it'),
      (true, false, 'only until its limit'),
      (false, false, 'only once when that cannot help'),
    ])
      test(
        'a quit looks again for the kill switch of an ended helper $outcome',
        () async {
          final events = <String>[];
          var stopped = false, looks = 0;
          final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
            helperExitGrace: const Duration(seconds: 2),
            staleGuard: () => stopped && ++looks > 2 && ends,
            ownerEnds: looksAgain,
            onRequest: (method, payload) async {
              if (method == 'stopVPN') {
                stopped = true;
                return {'success': false, 'error': 'vpn_failed'};
              }
              if (method == 'clearVPNGuard') events.add(method);
              return {'success': true, 'data': {}};
            },
          );
          addTearDown(cleanup);

          await proxy.request('connect');
          await proxy.dispose(keepBlock: false);
          expect(events, [if (ends) 'clearVPNGuard']);
          // At once, then every 250 ms of the two seconds.
          expect(looks, switch ((looksAgain, ends)) {
            (true, true) => 3,
            (true, false) => inInclusiveRange(2, 9),
            _ => 1,
          });
        },
      );

    // Nothing else ends a look here, so without its own limit the quit hangs.
    for (final answered in [0, 1])
      test(
        'a quit ends within its limit when look ${answered + 1} for a kill switch gets no answer',
        () async {
          const limit = Duration(seconds: 2);
          final silent = Completer<bool>(), waits = <Duration>[];
          var stopped = false, looks = 0;
          final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
            helperExitGrace: limit,
            staleGuard: () =>
                stopped && ++looks > answered ? silent.future : false,
            ownerEnds: true,
            onRequest: (method, payload) async {
              if (method != 'stopVPN') return {'success': true, 'data': {}};
              stopped = true;
              return {'success': false, 'error': 'vpn_failed'};
            },
          );
          addTearDown(cleanup);

          await proxy.request('connect');
          await runZoned(
            () => proxy.dispose(keepBlock: false),
            zoneSpecification: ZoneSpecification(
              createTimer: (_, parent, zone, wait, done) {
                if (looks > answered) waits.add(wait);
                return parent.createTimer(zone, wait, done);
              },
            ),
          );
          // What is left of the limit, less the 250 ms before a second look.
          expect(waits, isNotEmpty);
          expect(
            waits,
            everyElement(
              lessThanOrEqualTo(
                limit - const Duration(milliseconds: 200) * answered,
              ),
            ),
          );
          // An answer after the quit reaches nobody.
          silent.completeError(StateError('late'));
          await pumpEventQueue();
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

        final waited = _WaitedOut();
        await waited.during(() => proxy.request('disconnect'));
        await connect;
        expect(waited.total, Duration.zero);
      },
    );

    test(
      'dispose(keepBlock: false) after helper crash does not run elevated clearVPNGuard',
      () async {
        final events = <String>[];
        var stale = false;
        _FakeQuitSessionProcess? sessionProcess;
        final socksPort = await freeLoopbackPort();
        ServerSocket? socksServer;
        final proxy = TunGuardFixture(
          socksPort: socksPort,
          helperExitGrace: const Duration(milliseconds: 120),
          blockWithoutVPN: true,
          stale: () => stale,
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
        ).proxy;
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
        final waited = _WaitedOut();
        var stale = false;
        final (:proxy, socksPort: _, :cleanup) = await makeBlockingVPNProxy(
          helperExitGrace: const Duration(milliseconds: 240),
          clock: waited.now,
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

        await waited.during(() => proxy.dispose(keepBlock: false));
        await connect;
        expect(clearEntered.isCompleted, isTrue);
        // The wait for the start takes 60 ms and leaves the clear 180 ms; a
        // limit of its own would make it 300 ms.
        expect(waited.total, lessThan(const Duration(milliseconds: 270)));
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

        final waited = _WaitedOut();
        await waited.during(() => proxy.request('disconnect'));
        await connect;
        // Settle wait is grace/4 (~80ms) and reap uses only remaining grace (~240ms).
        expect(waited.total, lessThanOrEqualTo(const Duration(milliseconds: 320)));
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
        domainSync: liveDomain,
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
  _FakeQuitSessionProcess(
    this._handle, {
    required this.keepOpen,
    this.onQueuedAtClose,
  }) {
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
          // Like the core: the next command waits for the one before it.
          _queued = request;
          _busy = _busy.then((_) {
            if (_queued == request) _queued = null;
            return _dispatch(request);
          });
        }
      },
      onDone: () {
        if (_queued case final request?) onQueuedAtClose?.call(request);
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
  final void Function(Map<String, Object?> request)? onQueuedAtClose;
  Future<void> _busy = Future.value();
  Map<String, Object?>? _queued;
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
