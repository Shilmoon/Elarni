import 'dart:async';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart' show QuitGate;
import 'package:elarni/main.dart' show askBeforeQuit, quitDesktop, showWindowForQuit;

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
}
