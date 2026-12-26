import 'dart:async';
import 'dart:io';

import '../../lib/headless.dart';
import '../../lib/platform_services.dart';

// Runs the production headless transport & control allowlist under App Sandbox,
// without a VPN controller.
Future<void> main(List<String> args) async {
  final done = Completer<void>();
  final control = HeadlessControl((_, _) async => throw PlatformException(code: 'unsupported_method'));
  final server = await HeadlessServer.bind(
    args.single,
    (input) async => input['command'] == 'status'
        ? {'fixture': true}
        : await control.request(input),
    onShutdown: done.complete,
  );
  stdout.writeln('READY');
  await done.future;
  await server.close();
}
