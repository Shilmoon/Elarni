import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/headless.dart';

/// The Linux daemon as a program of its own, without a core: it serves the control socket named by its first argument
/// with the elarni-domain library named by the second, logs a notice for each line on its input, and says on its output
/// when it has cleaned up. Then it logs its third argument, if there is one. With HOLD_CLEANUP set, it says when its
/// cleanup begins, which then takes until the next line on its input.
Future<void> main(List<String> arguments) async {
  final [socketPath, domainPath, ...last] = arguments;
  final proxy = DesktopProxy(
    corePath: 'unused-core',
    domainPath: domainPath,
    unattended: true,
    startProcess: (_) =>
        Future.error(const ProcessException('unused-core', [])),
    catalogIO: (method, _) async => method == 'loadCatalog'
        ? {
            'revision': '1',
            'catalog': {'version': 1, 'committed': DesktopCatalog.empty()},
          }
        : {'revision': '2'},
    platformIO: (_, _) async => {},
    confirmImport: (_) async => true,
  );
  Completer<void>? held;
  final input = stdin
      .transform(utf8.decoder)
      .transform(const LineSplitter())
      .listen((_) async {
        if (held case final held?) return held.complete();
        await proxy.handleLinks([
          'vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443#Fixture',
        ]);
        stdout.writeln('noticed');
      });
  try {
    await serveHeadless(
      socketPath,
      proxy,
      cleanUp: () async {
        if (Platform.environment.containsKey('HOLD_CLEANUP')) {
          held = Completer();
          stdout.writeln('cleaning up');
          await held!.future;
        }
        await proxy.dispose();
      },
    );
  } finally {
    await input.cancel();
    stdout.writeln('cleaned up');
    await stdout.flush();
    // What an interrupted request leaves.
    Timer(const Duration(hours: 1), () {});
    last.forEach(stderr.writeln);
    await exitHeadless(0);
  }
}
