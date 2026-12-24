import 'dart:async';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'elarni_app.dart';
import 'elarni_widgets.dart' show ElarniDangerButton;
import 'desktop_integration.dart' show DesktopIntegration;
import 'desktop_proxy.dart';
import 'desktop_camera.dart';
import 'headless.dart';
import 'import_question_dialog.dart';
import 'system_proxy.dart';
import 'strings.dart';
import 'tunnel_channel.dart' show NativeTunnelControl;

Future<void> main(List<String> arguments) async {
  WidgetsFlutterBinding.ensureInitialized();
  final headless = Platform.environment['ELARNI_HEADLESS'] == '1';
  if (!headless)
    SystemChrome.setApplicationSwitcherDescription(
      const ApplicationSwitcherDescription(label: 'Elarni'),
    );
  final navigator = GlobalKey<NavigatorState>();
  final camera = DesktopCamera(navigator, linux: Platform.isLinux);
  // The daemon has no desktop session whose proxy it could set.
  final systemProxy = headless
      ? null
      : SystemProxySession.forPlatform(Platform.environment);
  final desktop = Platform.isWindows || Platform.isLinux
      ? DesktopProxy(
          unattended: headless,
          systemProxy: systemProxy,
          cameraScan: camera.scan,
          cancelCamera: camera.cancel,
          confirmLink: headless
              ? null
              : (prompt) => _confirmLink(navigator, prompt),
          confirmImport: headless
              ? null
              : (question) =>
                    _askUser(navigator, (_) => ImportQuestionDialog(question)),
          transferTargets: DesktopProxy.defaultTransferTargets,
          corePath: File(Platform.resolvedExecutable).parent.uri
              .resolve(Platform.isLinux ? 'elarni-core' : 'elarni-core.exe')
              .toFilePath(),
          domainPath: File(Platform.resolvedExecutable).parent.uri
              .resolve(
                Platform.isLinux
                    ? 'lib/libelarni_domain.so'
                    : 'elarni_domain.dll',
              )
              .toFilePath(),
        )
      : null;
  systemProxy?.direct = desktop?.otherVPNNames;
  final done = Completer<void>();
  // Binding runs a Windows ACL check that can take seconds; the GUI starts first.
  // Future.sync also routes a missing HOME or LOCALAPPDATA to the handler below.
  final control =
      Future.sync(
        () => HeadlessServer.bind(
          headlessSocketPath,
          HeadlessControl(
            desktop != null
                ? desktop.request
                : (method, args) async =>
                      await const MethodChannel(
                        'com.elarni/tunnel',
                      ).invokeMapMethod<String, Object?>(method, args) ??
                      {},
            unattended: headless && desktop != null,
          ).request,
          onShutdown: headless
              ? () {
                  if (!done.isCompleted) done.complete();
                }
              : null,
        ),
      ).then<HeadlessServer?>(
        (server) => server,
        onError: (Object _) {
          // A control endpoint failure must not prevent ordinary GUI startup.
          stderr.writeln('Elarni local control unavailable.');
          return null;
        },
      );
  // How the daemon and the window end. Once: a quit, of the window or for an
  // update, closes first, then the window's dispose follows.
  Future<void>? closing;
  Future<void> close({bool keepBlock = false}) => closing ??= () async {
    try {
      await (await control)?.close();
    } finally {
      await desktop?.dispose(keepBlock: keepBlock);
    }
  }();
  if (headless) {
    final server = await control;
    try {
      if (server == null) throw StateError('control_unavailable');
      if (desktop != null) {
        // No window shows the notices; the daemon's output gets them.
        await attachHeadlessDaemonNotices(
          desktop.control,
          desktop.request,
          stderr.writeln,
        );
      } else {
        await attachHeadlessDaemonNotices(
          NativeTunnelControl(),
          (method, args) async =>
              await const MethodChannel(
                'com.elarni/tunnel',
              ).invokeMapMethod<String, Object?>(method, args) ??
              {},
          stderr.writeln,
        );
      }
    } on Object {
      if (server != null) stderr.writeln('Elarni local control unavailable.');
      try {
        await close();
      } finally {
        exit(1);
      }
    }
    quitOnSignal(endSignals(), () async {
      if (!done.isCompleted) done.complete();
    });
    stderr.writeln('Elarni headless control ready.');
    await done.future;
    try {
      await close();
    } on Object {
      // A leftover endpoint file must not keep the daemon running.
      exitCode = 1;
    }
    if (desktop == null) {
      try {
        await const MethodChannel(
          'com.elarni/tunnel',
        ).invokeMethod<void>('disconnect');
      } catch (_) {
        stderr.writeln('Elarni disconnect failed.');
        exitCode = 1;
      }
    }
    exit(exitCode);
  }
  final quitGate = QuitGate(
    onConfirming: showWindowForQuit,
    onAsking: desktop?.quitAsks,
  );
  if (desktop != null) {
    AppLifecycleListener(
      onExitRequested: () => quitDesktop(
        desktop.releaseSystemProxy,
        close,
        beforeQuit: () => askBeforeQuit(quitGate.allows),
        isConfirming: () => quitGate.confirming || quitGate.deciding,
      ),
    );
    quitOnSignal(endSignals(), () async {
      await quitDesktop(desktop.releaseSystemProxy, close);
      exit(0);
    });
  } else {
    // macOS releases nothing here; the window still saves its edits first.
    AppLifecycleListener(
      onExitRequested: () async => await askBeforeQuit(quitGate.allows)
          ? AppExitResponse.exit
          : AppExitResponse.cancel,
    );
  }
  runApp(
    ElarniApp(
      tunnelControl: desktop?.control,
      navigatorKey: navigator,
      windows: Platform.isWindows,
      linux: Platform.isLinux,
      onDispose: close,
      quitGate: quitGate,
      onQuit: desktop == null
          ? null
          : ({required bool restart}) async {
              try {
                // The kill switch covers the gap until the new
                // build connects.
                await close(keepBlock: true);
              } on Object {
                // The update needs this process gone, closed cleanly or not.
              }
              // Windows' installer starts the new build itself.
              if (restart && Platform.isLinux)
                try {
                  await Process.start('/bin/sh', [
                    '-c',
                    r'while kill -0 "$1" 2>/dev/null; do sleep 0.2; done; exec "$2"',
                    'sh',
                    '$pid',
                    relaunchTarget(
                      Platform.environment,
                      Platform.resolvedExecutable,
                    ),
                  ], mode: ProcessStartMode.detached);
                } on Object {
                  stderr.writeln('Elarni could not start again.');
                }
              exit(0);
            },
    ),
  );
  if (desktop != null) unawaited(desktop.handleLinks(arguments));
}

/// Default timeout for [beforeQuit] checks (such as saving pending edits) so a
/// hung save does not delay starting disconnect.
const defaultBeforeQuitTimeout = Duration(seconds: 8);

/// Default quit deadline for `close()` on Windows and Linux. Strictly exceeds
/// [DesktopProxy.defaultHelperExitGrace] so an in-flight VPN command can
/// settle and send `stopVPN {release: true}` before the app exits.
const defaultQuitDesktopTimeout = Duration(seconds: 15);

/// Answers a quit of the window on Windows and Linux: asks [beforeQuit] first,
/// whose false cancels the quit with nothing released, then puts the user's
/// proxy setting back, then disconnects, which stops the VPN helper normally and
/// lifts the kill switch. A first step that fails or takes longer than
/// [beforeQuitTimeout] (defaulting to [defaultBeforeQuitTimeout], capped by
/// [timeout]) or a disconnect that fails or takes longer than [timeout] does
/// not keep the app from quitting.
Future<AppExitResponse> quitDesktop(
  Future<void> Function() releaseSystemProxy,
  Future<void> Function() close, {
  Future<bool> Function()? beforeQuit,
  bool Function()? isConfirming,
  Duration timeout = defaultQuitDesktopTimeout,
  Duration? beforeQuitTimeout,
}) async {
  final preQuitLimit =
      beforeQuitTimeout ??
      (timeout < defaultBeforeQuitTimeout ? timeout : defaultBeforeQuitTimeout);
  try {
    if (beforeQuit != null) {
      final ask = beforeQuit();
      final allowed = await Future.any<bool?>([
        ask,
        Future<bool?>.delayed(preQuitLimit, () => null),
      ]);
      // An unanswered user confirmation dialog (e.g. Discard routing changes)
      // must never time out into quitting and dropping the draft; a hung
      // backend save still times out so the app can exit.
      final result =
          allowed ?? (isConfirming?.call() == true ? await ask : true);
      if (!result) return AppExitResponse.cancel;
    }
  } on Object {
    // A first step that breaks or hangs, such as a save to a core that does
    // not answer, must not keep the proxy set or the app running.
  }
  try {
    await releaseSystemProxy().timeout(timeout);
  } on Object {
    // A hung or failing proxy restore must not prevent close() from releasing the VPN.
  }
  try {
    await close().timeout(timeout);
  } on Object {
    // A core that does not answer must not keep the app from quitting.
  }
  return AppExitResponse.exit;
}

/// How the system ends the app from outside, but for the signals it was started
/// to ignore, as with `nohup`. Windows' runner sends what Dart cannot watch: a
/// logoff or a shutdown, and for the daemon a closed console or Ctrl+Break.
List<Stream<Object>> endSignals() => [
  for (final signal in daemonSignals())
    if (Platform.isWindows || !ignoresSignal(signal)) signal.watch(),
  if (Platform.isWindows) runnerEnd(),
];

/// The Windows runner's word to end the app.
Stream<Object> runnerEnd() {
  final ends = StreamController<Object>();
  const MethodChannel(
    'com.elarni/session',
  ).setMethodCallHandler((call) async => ends.add(call.method));
  return ends.stream;
}

/// Calls [quit] at the first of [signals]. It must ask nothing, as nobody may be
/// left to answer. The later ones are taken, too, until the exit: a terminal
/// sends its signal more than once, and none may cut the disconnect short.
void quitOnSignal(
  Iterable<Stream<Object>> signals,
  Future<void> Function() quit,
) {
  var quitting = false;
  for (final signal in signals)
    signal.listen((_) {
      if (quitting) return;
      quitting = true;
      unawaited(quit());
    });
}

/// Presents the desktop window over [channel] before awaiting a quit-time
/// confirmation dialog so a hidden tray window does not block Quit unseen.
Future<void> showWindowForQuit({
  MethodChannel channel = DesktopIntegration.channel,
}) async {
  try {
    await channel.invokeMethod<void>('showWindow');
  } on Object {
    // A runner without the method still keeps confirmation free of timeout.
  }
}

/// Asks [step] whether a quit of the window may go on. A quit it refuses
/// shows the window over [channel], since it may be hidden in the tray or
/// closed on macOS, so the reason the page gives is in view; a window that
/// cannot be shown keeps the quit cancelled. A step that fails lets it go on.
Future<bool> askBeforeQuit(
  Future<bool> Function() step, {
  MethodChannel channel = DesktopIntegration.channel,
}) async {
  try {
    if (await step()) return true;
  } on Object {
    return true;
  }
  try {
    await channel.invokeMethod<void>('quitCancelled');
  } on Object {
    // The tray or the Dock still brings the window back.
  }
  return false;
}

/// What starts this build again after an update: the AppImage it runs from,
/// which the update replaced, or else its own executable. The AppImage runtime
/// sets APPIMAGE to the image and APPDIR to its mount, which holds [executable].
String relaunchTarget(
  Map<String, String> environment,
  String executable, {
  bool Function(String path) isFile = FileSystemEntity.isFileSync,
}) {
  final image = environment['APPIMAGE'] ?? '';
  final mount = (environment['APPDIR'] ?? '').replaceFirst(RegExp(r'/+$'), '');
  return image.startsWith('/') &&
          mount.startsWith('/') &&
          executable.startsWith('$mount/') &&
          isFile(image)
      ? image
      : executable;
}

Future<bool> _confirmLink(GlobalKey<NavigatorState> navigator, String prompt) {
  final stop = prompt == 'disconnect';
  final action = Text(stop ? l10n.disconnect : l10n.connect);
  return _askUser(
    navigator,
    (context) => AlertDialog(
      title: Text(l10n.openElarniLink),
      content: Text(stop ? l10n.linkAsksDisconnect : l10n.linkAsksConnect),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.pop(context, false),
          child: Text(l10n.cancel),
        ),
        if (stop)
          ElarniDangerButton(
            onPressed: () => Navigator.pop(context, true),
            child: action,
          )
        else
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: action,
          ),
      ],
    ),
  );
}

Future<bool> _askUser(
  GlobalKey<NavigatorState> navigator,
  WidgetBuilder dialog,
) async {
  // Links passed at launch arrive before the first frame builds the navigator.
  while (navigator.currentContext == null) {
    await WidgetsBinding.instance.endOfFrame;
  }
  return await showDialog<bool>(
        context: navigator.currentContext!,
        builder: dialog,
      ) ==
      true;
}
