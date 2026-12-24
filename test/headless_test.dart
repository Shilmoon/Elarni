import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/headless.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/tunnel_channel.dart'
    show
        LivePolicyGroupsSnapshot,
        NativeTunnelControl,
        RecentConnection,
        recordingBuild;
import 'package:elarni/windows_private_directory.dart';
import 'support/live_domain.dart';

String dartExecutable() {
  final packageFile = File('.dart_tool/package_config.json').absolute;
  final packages =
      jsonDecode(packageFile.readAsStringSync())['packages'] as List;
  final flutter = packages.singleWhere((p) => p['name'] == 'flutter');
  return Directory.fromUri(
        packageFile.uri.resolve(flutter['rootUri'] as String),
      ).parent.parent.uri
      .resolve(
        'bin/cache/dart-sdk/bin/dart${Platform.isWindows ? '.exe' : ''}',
      )
      .toFilePath();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  String dartExecutable() {
    final packageFile = File('.dart_tool/package_config.json').absolute;
    final packages =
        jsonDecode(packageFile.readAsStringSync())['packages'] as List;
    final flutter = packages.singleWhere((p) => p['name'] == 'flutter');
    return Directory.fromUri(
          packageFile.uri.resolve(flutter['rootUri'] as String),
        ).parent.parent.uri
        .resolve(
          'bin/cache/dart-sdk/bin/dart${Platform.isWindows ? '.exe' : ''}',
        )
        .toFilePath();
  }

  // The command line client, compiled once: from source, each call compiles it
  // again, which on a busy machine takes longer than a test may.
  Directory? cliDirectory;
  late final compiledCLI = () async {
    final directory = cliDirectory = await Directory.systemTemp.createTemp(
      'elarni-cli-',
    );
    final path = '${directory.path}/elarni.dill';
    final compiled = await Process.run(dartExecutable(), [
      'compile',
      'kernel',
      'bin/elarni.dart',
      '-o',
      path,
    ]);
    expect(compiled.exitCode, 0, reason: '${compiled.stderr}');
    return path;
  }();
  tearDownAll(() async => cliDirectory?.delete(recursive: true));

  // A daemon whose catalog or keyring was damaged printed only
  // operation_failed, and a socket it could not bind read as "no daemon".
  test('a failed command or daemon start prints its own code', () {
    String code(Object error, {bool daemon = true}) =>
        headlessFailureCode(error, daemon: daemon);
    expect(
      code(const FormatException('unknown_command'), daemon: false),
      'unknown_command',
    );
    expect(code(desktopError('storage_corrupt')), 'storage_corrupt');
    expect(code(StateError('keyring_unavailable')), 'keyring_unavailable');
    expect(code(StateError('socket_path_occupied')), 'socket_path_occupied');
    expect(
      code(ArgumentError('keyring_password_requires_linux')),
      'keyring_password_requires_linux',
    );
    const refused = SocketException('Connection refused');
    expect(code(refused, daemon: false), 'daemon_unavailable');
    expect(code(refused), 'socket_unavailable');
    // Text that is no code (a path, a system message) is never printed.
    expect(
      code(const FormatException('Unexpected character (at character 3)')),
      'operation_failed',
    );
    expect(code(StateError('No element')), 'operation_failed');
    expect(code(PlatformException(code: '/home/user/x')), 'operation_failed');
    expect(code(Exception('x'), daemon: false), 'operation_failed');
  });

  test(
    'all catalog controls use the existing controller without dialogs',
    () async {
      final calls = <({String method, CatalogMap args})>[];
      final control = HeadlessControl((method, args) async {
        calls.add((method: method, args: args));
        return switch (method) {
          'policyGroups' => {
            'revision': 1,
            'groups': [
              {'id': 'g1', 'name': 'Office'},
            ],
          },
          'routingProfiles' => {
            'profiles': [
              {'id': 'p1', 'name': 'Default'},
            ],
          },
          _ => {'method': method},
        };
      });
      CatalogMap validArgs(String method) => switch (method) {
        'exportRecording' => {
          'destination': '${Directory.systemTemp.path}/recording.zip',
        },
        'importClientProfiles' => {'content': 'synthetic', 'source': 'camera'},
        'restoreCatalogBackup' => {
          'content': 'synthetic',
          'password': 'synthetic',
        },
        'policyGroups' => const {},
        'createPolicyGroup' => {
          'name': 'Office',
          'strategy': 'select',
          'members': const <Object?>[],
          'expectedRevision': 1,
        },
        'updatePolicyGroup' => {
          'id': 'g1',
          'name': 'Office 2',
          'expectedRevision': 1,
        },
        'deletePolicyGroup' => {'id': 'g1', 'expectedRevision': 1},
        'selectPolicyMember' => {
          'id': 'g1',
          'memberId': 'm1',
          'expectedRevision': 1,
        },
        'checkPolicyGroup' => {'id': 'g1'},
        'routingPolicy' => {'id': 'p1'},
        'updateRoutingPolicy' => {
          'id': 'p1',
          'policy': {'version': 1, 'rules': const <Object?>[]},
          'expectedRevision': 1,
        },
        'validateRoutingPolicy' => {'id': 'p1'},
        'routingPolicyImpact' => {'id': 'p1'},
        'confirmRoutingTarget' => {
          'locator': {'kind': 'groupMember', 'groupId': 'g1', 'memberId': 'm1'},
          'candidateServer': {'subscriptionId': 's1', 'nodeId': 'n1'},
          'candidateIdentityDigest': 'a' * 64,
          'expectedRevision': 1,
          'decision': {'kind': 'acceptCandidate'},
        },
        'routingOverview' => {'id': 'p1'},
        'routingCheck' => {'id': 'p1', 'target': 'example.com'},
        'exportRoutingProfile' => {'id': 'p1'},
        _ => {'content': 'synthetic', 'source': 'camera'},
      };
      for (final method in headlessMethods) {
        await control.request({
          'command': 'call',
          'method': method,
          'arguments': validArgs(method),
        });
      }
      expect(calls.map((c) => c.method).toSet(), headlessMethods);
      expect(
        calls
            .singleWhere((c) => c.method == 'importClientProfiles')
            .args['source'],
        'text',
      );
      for (final method in [
        'exportCatalogBackup',
        'restoreCatalogBackup',
        'exportEvidence',
        'routingOverview',
        'routingCheck',
        if (recordingBuild) 'exportRecording',
      ]) {
        expect(
          calls.singleWhere((c) => c.method == method).args['headless'],
          true,
        );
      }
      final count = calls.length;
      for (final method in [
        'debugFault',
        'saveLogs',
        'openProviderLink',
        'unknown',
      ]) {
        await expectLater(
          control.call(method),
          throwsA(isA<PlatformException>()),
        );
      }
      await expectLater(
        control.call('restoreCatalogBackup', {'password': 'synthetic'}),
        throwsA(isA<PlatformException>()),
      );
      await expectLater(
        control.request({
          'command': 'call',
          'method': 'connect',
          'arguments': [],
        }),
        throwsFormatException,
      );
      // Arbitrary local paths, non-recording destinations, caller probe URLs,
      // invalid export flags, and revisionless confirmations are rejected
      // before invoking the controller.
      for (final rejected in <({String method, CatalogMap args, String code})>[
        (
          method: 'routingOverview',
          args: {'id': 'p1', 'files': {'sites': '/etc/passwd'}},
          code: 'policy_invalid',
        ),
        (
          method: 'routingCheck',
          args: {'id': 'p1', 'target': 'example.com', 'geoipPath': '/tmp/x'},
          code: 'policy_invalid',
        ),
        (
          method: 'policyGroups',
          args: {'path': '/etc/passwd'},
          code: 'policy_invalid',
        ),
        (
          method: 'state',
          args: {'destination': '/tmp/escape.zip'},
          code: 'invalid_request',
        ),
        (
          method: 'routingProfiles',
          args: {'files': {'sites': '/etc/passwd'}},
          code: 'invalid_request',
        ),
        (
          method: 'routingPolicy',
          args: {'id': 'p1', 'options': {'destination': '/tmp/escape.zip'}},
          code: 'policy_invalid',
        ),
        (
          method: 'subscriptions',
          args: {'nested': {'files': {'sites': '/etc/passwd'}}},
          code: 'invalid_request',
        ),
        (
          method: 'refreshRoutingGeofiles',
          args: {'file': '/etc/passwd'},
          code: 'invalid_request',
        ),
        (
          method: 'refreshRoutingGeofiles',
          args: {'nested': {'file': 'geosite'}},
          code: 'invalid_request',
        ),
        (
          method: 'checkPolicyGroup',
          args: {'id': 'g1', 'url': 'https://evil.example/'},
          code: 'policy_invalid',
        ),
        (
          method: 'checkPolicyGroup',
          args: {'id': 'g1', 'target': '127.0.0.1'},
          code: 'policy_invalid',
        ),
        (
          method: 'exportRoutingProfile',
          args: {'id': 'p1', 'acceptLoss': 'yes'},
          code: 'policy_invalid',
        ),
        (
          method: 'createPolicyGroup',
          args: {'name': 'NoRev', 'strategy': 'select', 'members': const <Object?>[]},
          code: 'policy_revision_conflict',
        ),
        (
          method: 'updatePolicyGroup',
          args: {'id': 'g1', 'name': 'NoRev'},
          code: 'policy_revision_conflict',
        ),
        (
          method: 'deletePolicyGroup',
          args: {'id': 'g1'},
          code: 'policy_revision_conflict',
        ),
        (
          method: 'selectPolicyMember',
          args: {'id': 'g1', 'memberId': 'm1'},
          code: 'policy_revision_conflict',
        ),
        (
          method: 'updateRoutingPolicy',
          args: {
            'id': 'p1',
            'policy': {'version': 1, 'rules': const <Object?>[]},
          },
          code: 'policy_revision_conflict',
        ),
        (
          method: 'confirmRoutingTarget',
          args: {
            'locator': {'kind': 'groupMember', 'groupId': 'g1', 'memberId': 'm1'},
            'candidateServer': {'subscriptionId': 's1', 'nodeId': 'n1'},
            'candidateIdentityDigest': 'a' * 64,
            'decision': {'kind': 'acceptCandidate'},
          },
          code: 'policy_revision_conflict',
        ),
      ]) {
        await expectLater(
          control.call(rejected.method, rejected.args),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              rejected.code,
            ),
          ),
          reason: '${rejected.method} with ${rejected.args}',
        );
      }
      expect(calls.length, count);
    },
  );

  test(
    'the saved listener login can be read, as the documentation says',
    () async {
      final control = HeadlessControl(
        (method, args) async => method == 'inboundCredentials'
            ? {'username': 'user', 'password': 'synthetic'}
            : throw StateError(method),
      );
      expect(await control.call('inboundCredentials'), {
        'username': 'user',
        'password': 'synthetic',
      });
      expect(
        (await control.request({'command': 'commands'}))['methods'],
        contains('inboundCredentials'),
      );
    },
  );

  // A server install had no way to read the log the window shows.
  test('the log can be read over the control socket', () async {
    final temporary = await Directory.systemTemp.createTemp('rv-logs-');
    addTearDown(() => temporary.delete(recursive: true));
    final path = '${temporary.path}/private/control';
    final calls = <({String method, CatalogMap args})>[];
    final server = await HeadlessServer.bind(
      path,
      // As the Linux daemon serves its controller.
      HeadlessControl(
        (method, args) async {
          calls.add((method: method, args: args));
          return {
            'level': 'warning',
            'entries': [
              {'seq': 2, 'time': 1, 'level': 'warning', 'text': 'fixture'},
            ],
            'last': 2,
          };
        },
        unattended: true,
        desktopIntegration: false,
      ).request,
    );
    addTearDown(server.close);
    final reply = await headlessClient(path, {
      'command': 'call',
      'method': 'readLogs',
      'arguments': {'after': 1},
    });
    expect(reply['success'], true, reason: '$reply');
    expect(reply['data'], {
      'level': 'warning',
      'entries': [
        {'seq': 2, 'time': 1, 'level': 'warning', 'text': 'fixture'},
      ],
      'last': 2,
    });
    expect(calls.single.method, 'readLogs');
    expect(calls.single.args, {'after': 1});
    expect(
      (await headlessClient(path, {'command': 'commands'}))['data'],
      containsPair('methods', contains('readLogs')),
    );
  });

  test('connection recording is headless only in recording builds', () async {
    var calls = 0;
    final control = HeadlessControl((method, args) async {
      calls++;
      return {};
    });
    if (!recordingBuild) {
      for (final method in ['markRecording', 'exportRecording']) {
        expect(headlessMethods, isNot(contains(method)));
        await expectLater(
          control.call(method, {
            'destination': '${Directory.systemTemp.path}/recording.zip',
          }),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'unsupported_method',
            ),
          ),
        );
      }
      expect(calls, 0);
      return;
    }
    expect(headlessMethods, containsAll(['markRecording', 'exportRecording']));
    // A relative path would land wherever the controller happens to run.
    // The sandboxed macOS app ignores the path and returns its own.
    for (final destination in [
      if (!Platform.isMacOS) ...[null, 'recording.zip'],
    ]) {
      await expectLater(
        control.call('exportRecording', {'destination': destination}),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'recording_destination_required',
          ),
        ),
      );
    }
    expect(calls, 0);
  });

  test('the Linux daemon follows logind sleep and wake', () async {
    final directory = await Directory.systemTemp.createTemp('elarni-sleep-');
    addTearDown(() => directory.delete(recursive: true));
    final gdbus = File('${directory.path}/gdbus');
    // Lines as gdbus monitor prints them, around an unrelated signal.
    await gdbus.writeAsString('''#!/bin/sh
echo "Monitoring signals on object /org/freedesktop/login1 owned by org.freedesktop.login1"
echo "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (true,)"
echo "/org/freedesktop/login1: org.freedesktop.login1.Manager.SessionNew ('3', objectpath '/org/freedesktop/login1/session/_33')"
echo "/org/freedesktop/login1: org.freedesktop.login1.Manager.PrepareForSleep (false,)"
''');
    await Process.run('chmod', ['700', gdbus.path]);
    final changes = <bool>[];
    final monitor = await watchLinuxSleep(changes.add, gdbus: gdbus.path);
    expect(await monitor!.exitCode, 0);
    // The exit can arrive before the last stdout lines reach the listener.
    for (var i = 0; changes.length < 2 && i < 250; i++)
      await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(changes, [true, false]);
    expect(
      await watchLinuxSleep((_) {}, gdbus: '${directory.path}/missing'),
      isNull,
    );
  }, skip: Platform.isWindows);

  // The daemon had no window to show these, and wrote nothing about them.
  test('notices and the state they leave go to the service log', () async {
    void Function(String?)? listener;
    final control = NativeTunnelControl(
      importListener: (value) => listener = value,
    );
    var state = 'connected';
    final lines = <String>[];
    logHeadlessNotices(
      control,
      (method, _) async =>
          method == 'state' ? {'state': state} : throw StateError(method),
      lines.add,
      state: 'connected',
    );
    // A catalog change that leaves the connection as it was says nothing.
    listener!(null);
    await Future<void>.delayed(Duration.zero);
    expect(lines, isEmpty);
    state = 'failed';
    listener!('connection_stopped_repair');
    await Future<void>.delayed(Duration.zero);
    state = 'connected';
    listener!(null);
    await Future<void>.delayed(Duration.zero);
    expect(lines, [
      'notice: connection_stopped_repair',
      'state: failed',
      'state: connected',
    ]);
  });

  group('the daemon', () {
    late Directory temporary;
    late String path;
    late DesktopProxy proxy;
    final lines = <String>[];
    late Completer<void> ready;
    void log(String line) {
      lines.add(line);
      if (line == 'Elarni headless control ready.' && !ready.isCompleted)
        ready.complete();
    }

    setUp(() async {
      temporary = await Directory.systemTemp.createTemp('rv-daemon-');
      path = '${temporary.path}/private/control';
      lines.clear();
      ready = Completer<void>();
      proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        domainSync: (operation, payload) {
          if (operation == 'classifyLinkAction') {
            return {'schemaVersion': 1, 'kind': 'nonCommand', 'action': null};
          }
          if (operation == 'settingsPlan') {
            return liveDomain(operation, payload);
          }
          throw UnsupportedError('Unexpected domain operation: $operation');
        },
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
        // Accepted, so the link's import runs and fails without a core.
        confirmImport: (_) async => true,
      );
    });
    tearDown(() async {
      await proxy.dispose();
      await temporary.delete(recursive: true);
    });

    // Under systemd the daemon's end decides whether it is started again: a
    // requested shutdown must end it cleanly, which the CLI exits 0 for.
    test(
      'a shutdown request ends it normally, after its notices and logs',
      () async {
        final serving = serveHeadless(path, proxy, log: log);
        await Future.any([ready.future, serving]);
        await proxy.handleLinks([
          'vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443#Fixture',
        ]);
        expect(lines, contains('notice: links_failed'));
        final logs = await headlessClient(path, {
          'command': 'call',
          'method': 'readLogs',
          'arguments': {'after': 0},
        });
        expect(logs['success'], true, reason: '$logs');
        expect(catalogMap(logs['data']), {
          'level': isA<String>(),
          'entries': isEmpty,
          'last': 0,
        });
        expect((await headlessClient(path, {'command': 'shutdown'}))['data'], {
          'stopping': true,
        });
        await serving;
        expect(
          await FileSystemEntity.type(path),
          FileSystemEntityType.notFound,
        );
      },
    );

    // The keyring helper exiting ends the daemon with its code, which the CLI
    // exits 1 for, so systemd starts it again.
    test('a failure ends it with that failure', () async {
      final exited = Completer<Object>();
      final serving = serveHeadless(
        path,
        proxy,
        log: log,
        failure: exited.future,
      );
      await Future.any([ready.future, serving]);
      exited.complete(StateError('keyring_exited'));
      await expectLater(
        serving,
        throwsA(
          isA<StateError>().having(
            (e) => headlessFailureCode(e, daemon: true),
            'code',
            'keyring_exited',
          ),
        ),
      );
      expect(await FileSystemEntity.type(path), FileSystemEntityType.notFound);
    });
  });

  // The Linux daemon is a program of its own: a failed write of its log ended it before it cleaned up.
  for (final (name, last) in [
    ('', <String>[]),
    // Its first write without a reader is the one its exit flushes.
    (', also when its last line is the first to fail', ['ended']),
  ]) test(
    'a daemon whose log has no reader still ends with its cleanup$name',
    () async {
      final temporary = await Directory.systemTemp.createTemp('rv-daemon-');
      addTearDown(() => temporary.delete(recursive: true));
      final path = '${temporary.path}/private/control';
      final process = await Process.start(dartExecutable(), [
        'test/support/headless_daemon.dart',
        path,
        liveDomainPath,
        ...last,
      ]);
      addTearDown(() => process.kill(ProcessSignal.sigkill));
      final output = StreamIterator(
        process.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      );
      // The first line only, then this end of the log is closed.
      expect(
        await process.stderr
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first,
        'Elarni headless control ready.',
      );
      if (last.isEmpty) {
        process.stdin.writeln();
        expect(await output.moveNext(), isTrue);
        expect(output.current, 'noticed');
      }
      expect((await headlessClient(path, {'command': 'shutdown'}))['data'], {
        'stopping': true,
      });
      expect(await output.moveNext(), isTrue);
      expect(output.current, 'cleaned up');
      expect(await process.exitCode, 0);
    },
    // The app is the daemon there.
    skip: Platform.isWindows,
  );

  // The end of a terminal or an SSH session signals more than once, and a user may press Ctrl+C again.
  for (final (name, ignored) in [
    ('the end of its terminal ends a daemon with its whole cleanup', false),
    ('a daemon started with nohup outlives its terminal', true),
  ]) test(name, () async {
    final temporary = await Directory.systemTemp.createTemp('rv-daemon-');
    addTearDown(() => temporary.delete(recursive: true));
    final path = '${temporary.path}/private/control';
    final process = await Process.start(
      // A shell cannot take back a hang-up that this test's own runner ignores.
      'python3',
      [
        '-c',
        'import os, signal, sys\n'
            'signal.signal(signal.SIGHUP, getattr(signal, sys.argv[1]))\n'
            'os.execv(sys.argv[2], sys.argv[2:])',
        ignored ? 'SIG_IGN' : 'SIG_DFL',
        dartExecutable(),
        'test/support/headless_daemon.dart',
        path,
        liveDomainPath,
      ],
      environment: {if (!ignored) 'HOLD_CLEANUP': ''},
    );
    addTearDown(() => process.kill(ProcessSignal.sigkill));
    final output = StreamIterator(
      process.stdout.transform(utf8.decoder).transform(const LineSplitter()),
    );
    Future<void> said(String line) async {
      expect(await output.moveNext(), isTrue, reason: line);
      expect(output.current, line);
    }

    expect(
      await process.stderr
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first,
      'Elarni headless control ready.',
    );
    process.kill(ProcessSignal.sighup);
    if (ignored) {
      process.stdin.writeln();
      await said('noticed');
      await headlessClient(path, {'command': 'shutdown'});
    } else {
      await said('cleaning up');
      process.kill(ProcessSignal.sighup);
      process.kill(ProcessSignal.sigint);
      process.stdin.writeln();
    }
    await said('cleaned up');
    expect(await process.exitCode, 0);
  }, skip: Platform.isWindows);

  test(
    'the Linux endpoint needs no HOME for root or a runtime directory',
    () {
      String path(Map<String, String> env, {bool root = false}) =>
          headlessSocketPathFor(env, linuxRoot: root);
      // A system unit without User= has no HOME; the boot service listens here.
      expect(path({}, root: true), '/run/elarni/control.sock');
      expect(
        path({'XDG_RUNTIME_DIR': '/run/user/1000'}),
        '/run/user/1000/elarni/control.sock',
      );
      expect(
        path({'HOME': '/home/u', 'XDG_RUNTIME_DIR': '/run/user/1000'}),
        '/run/user/1000/elarni/control.sock',
      );
      expect(
        path({'HOME': '/home/u'}),
        '/home/u/.local/state/Elarni/control/control.sock',
      );
      expect(
        path({'ELARNI_CONTROL_SOCKET': '/x/control.sock'}, root: true),
        '/x/control.sock',
      );
      expect(
        () => path({}),
        throwsA(
          isA<StateError>().having(
            (e) => e.message,
            'message',
            'home_unavailable',
          ),
        ),
      );
    },
    skip: !Platform.isLinux,
  );

  test('profiles redact secrets and retain source approvals', () async {
    final control = HeadlessControl(
      (method, args) async => switch (method) {
        'subscriptions' => {
          'selectedNodeId': 'one',
          'subscriptions': [
            {
              'id': 'source',
              'name': 'Fixture',
              'status': 'needsApproval',
              'url': 'secret-url',
              'nodes': [
                {
                  'id': 'one',
                  'name': 'Same',
                  'config': {'password': 'secret'},
                },
                {'id': 'two', 'name': 'Same'},
              ],
            },
          ],
        },
        'refreshSubscription' => {
          'warning': {
            'subscriptionId': 'source',
            'challenge': 'approval-token',
            'riskCodes': ['loopback_target'],
            'destinations': ['http://127.0.0.1:8080'],
            'url': 'secret-url',
          },
        },
        _ => {},
      },
    );
    final profiles = await control.profiles();
    expect(jsonEncode(profiles), isNot(contains('secret')));
    expect(
      catalogList(profiles['subscriptions']).single['status'],
      'approval_required',
    );
    expect((await control.node('one')).id, 'one');
    await expectLater(
      control.node('Same'),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'ambiguous_profile',
        ),
      ),
    );
    final refresh = await control.request({
      'command': 'refresh',
      'id': 'source',
    });
    expect(refresh['challenge'], 'approval-token');
    expect(refresh['destinations'], ['http://127.0.0.1:8080']);
    expect(jsonEncode(refresh), isNot(contains('secret')));
  });

  test('probe shorthand uses the native proxy protocol contract', () async {
    final calls = <CatalogMap>[];
    final control = HeadlessControl((method, args) async {
      if (method == 'subscriptions') {
        return {
          'subscriptions': [
            {
              'id': 'source',
              'nodes': [
                {'id': 'one', 'name': 'Fixture'},
              ],
            },
          ],
        };
      }
      calls.add({'method': method, 'arguments': args});
      return {'status': 'success'};
    });
    expect(
      await control.request({
        'command': 'probe',
        'node': 'Fixture',
        'url': 'https://example.com/check',
      }),
      {'status': 'success'},
    );
    expect(calls.single, {
      'method': 'pingNode',
      'arguments': {
        'nodeId': 'one',
        'protocol': 'proxy',
        'method': 'GET',
        'mode': 'default',
        'timeout': 10,
        'url': 'https://example.com/check',
        'expectedStatus': 204,
        'expectedBody': '',
      },
    });
  });

  test('status reports the selection without listing the servers', () async {
    final control = HeadlessControl(
      (method, args) async => switch (method) {
        // Anything that walked the list would fail on this one.
        'subscriptions' => {'selectedNodeId': 'one', 'subscriptions': 'unread'},
        'state' => {'state': 'connected', 'liveness': 'alive'},
        'automationStatus' => {'status': 'idle'},
        'runtimeMetrics' => {'uplink': 1},
        _ => throw StateError(method),
      },
    );
    expect(await control.request({'command': 'status'}), {
      'state': 'connected',
      'liveness': 'alive',
      'selectedNodeId': 'one',
      'automation': {'status': 'idle'},
      'runtime': {'uplink': 1},
    });
  });

  // The controller puts them over the settings of the moment it saves them.
  test('partial settings go to the controller as they are', () async {
    final calls = <CatalogMap>[];
    final control = HeadlessControl((method, args) async {
      calls.add({'method': method, ...args});
      return {};
    });
    await control.request({
      'command': 'settings',
      'settings': {'httpPort': 8081},
    });
    expect(calls, [
      {'method': 'updateTunnelSettings', 'httpPort': 8081},
    ]);
  });

  test(
    'interactive failover never selects a node before validating configuration',
    () async {
      final calls = <String>[];
      final control = HeadlessControl((method, args) async {
        calls.add(method);
        return {
          'selectedNodeId': 'backup',
          'subscriptions': [
            {
              'id': 'source',
              'nodes': [
                {'id': 'primary', 'name': 'Primary'},
                {'id': 'backup', 'name': 'Backup'},
              ],
            },
          ],
        };
      });
      await expectLater(
        control.request({
          'command': 'failover',
          'primary': 'primary',
          'fallback': 'backup',
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'select_primary_first',
          ),
        ),
      );
      expect(calls.toSet(), {'subscriptions'});
    },
  );

  for (final tcp in [true, if (!Platform.isWindows) false]) {
    group(tcp ? 'authenticated loopback' : 'private Unix socket', () {
      late Directory temporary;
      late String path;
      late final String cli;
      HeadlessServer? server;
      setUpAll(() async => cli = await compiledCLI);
      setUp(() async {
        temporary = await Directory.systemTemp.createTemp('rv-control-');
        path = '${temporary.path}/private/control';
      });
      tearDown(() async {
        await server?.close();
        server = null;
        await temporary.delete(recursive: true);
      });

      test('an interrupted first run leaves a repairable directory', () async {
        // Created but never made private: it still inherits the temp ACL.
        await Directory('${temporary.path}/private').create();
        server = await HeadlessServer.bind(path, (_) async => {}, tcp: tcp);
        expect(
          (await headlessClient(path, {'command': 'status'}))['success'],
          true,
        );
      });

      test(
        'round trip, duplicate owner, shutdown and endpoint cleanup',
        () async {
          final done = Completer<void>();
          server = await HeadlessServer.bind(
            path,
            (input) async => input,
            tcp: tcp,
            onShutdown: () => done.complete(),
          );
          final reply = await headlessClient(path, {'command': 'status'});
          expect(reply['success'], true);
          expect(reply['data'], {'command': 'status'});
          expect(
            (await headlessClient(path, {
              'command': 'shutdown',
              'ownerPid': -1,
            }))['error'],
            'different_daemon_owner',
          );
          expect(done.isCompleted, false);
          await expectLater(
            HeadlessServer.bind(path, (_) async => {}, tcp: tcp),
            throwsStateError,
          );
          expect(
            (await headlessClient(path, {'command': 'status'}))['success'],
            true,
          );
          expect(
            (await headlessClient(path, {'command': 'shutdown'}))['success'],
            true,
          );
          await done.future;
          await server!.close();
          expect(
            await FileSystemEntity.type(path),
            FileSystemEntityType.notFound,
          );
          server = await HeadlessServer.bind(path, (_) async => {}, tcp: tcp);
          expect(
            (await headlessClient(path, {'command': 'shutdown'}))['error'],
            'shutdown_requires_daemon',
          );
        },
      );

      test(
        'disconnect can cancel a pending connect without an IPC queue',
        () async {
          final started = Completer<void>(), cancelled = Completer<void>();
          server = await HeadlessServer.bind(path, (input) async {
            if (input['command'] == 'connect') {
              started.complete();
              await cancelled.future;
            } else if (input['command'] == 'disconnect') {
              cancelled.complete();
            }
            return {'state': 'disconnected'};
          }, tcp: tcp);
          final connect = headlessClient(path, {'command': 'connect'});
          await started.future;
          expect(
            (await headlessClient(path, {'command': 'disconnect'}))['success'],
            true,
          );
          expect((await connect)['success'], true);
        },
      );

      test(
        'CLI reads JSON stdin and returns stable success and error codes',
        () async {
          server = await HeadlessServer.bind(path, (input) async {
            if (input['method'] == 'connect')
              throw PlatformException(code: 'busy', message: 'secret');
            return input;
          }, tcp: tcp);
          final dart = dartExecutable();
          final process = await Process.start(dart, [
            cli,
            '--socket',
            path,
            'call',
            'setNodeFavorite',
            '-',
          ]);
          final output = process.stdout.transform(utf8.decoder).join();
          final errors = process.stderr.transform(utf8.decoder).join();
          process.stdin.write('{"nodeId":"fixture","favorite":true}');
          await process.stdin.close();
          expect(await process.exitCode, 0, reason: await errors);
          expect(catalogMap(jsonDecode(await output)['data'])['arguments'], {
            'nodeId': 'fixture',
            'favorite': true,
          });
          final failure = await Process.run(dart, [
            cli,
            '--socket',
            path,
            'call',
            'connect',
          ]);
          expect(failure.exitCode, 1);
          expect(jsonDecode(failure.stdout as String), {
            'success': false,
            'error': 'busy',
          });
        },
      );
    });
  }

  test(
    'unauthenticated, malformed and oversized TCP requests cannot reach the controller',
    () async {
      final temporary = await Directory.systemTemp.createTemp('rv-auth-');
      final path = '${temporary.path}/private/control';
      var invoked = false;
      final server = await HeadlessServer.bind(path, (_) async {
        invoked = true;
        return {};
      }, tcp: true);
      try {
        final endpoint = headlessObject(
          jsonDecode(await File(path).readAsString()),
        );
        Future<CatalogMap> send(String value) async {
          final socket = await Socket.connect(
            InternetAddress.loopbackIPv4,
            endpoint['port']! as int,
          );
          try {
            socket.write(value);
            await socket.flush();
            return headlessObject(
              jsonDecode(await readHeadlessMessage(socket)),
            );
          } finally {
            socket.destroy();
          }
        }

        final token = endpoint['token']! as String;
        expect(
          (await send('{"command":"connect"}\n'))['error'],
          'unauthorized',
        );
        // The old in-body token no longer authenticates.
        expect(
          (await send(
            '${jsonEncode({'command': 'connect', 'authorization': token})}\n',
          ))['error'],
          'unauthorized',
        );
        // A peer without the token cannot make the server buffer a body.
        expect((await send('x' * 200))['error'], 'message_too_large');
        expect((await send('$token\n[]\n'))['error'], 'expected_json_object');
        expect((await send('$token\n{broken}\n'))['success'], false);
        expect(invoked, false);
        await expectLater(
          headlessClient(path, {'content': 'x' * headlessMessageLimit}),
          throwsFormatException,
        );
        await expectLater(
          readHeadlessMessage(
            Stream.value(List.filled(headlessMessageLimit + 1, 120)),
          ),
          throwsFormatException,
        );
        await expectLater(
          readHeadlessMessage(Stream.value(utf8.encode('{}'))),
          throwsFormatException,
        );
        expect(
          await readHeadlessMessage(
            Stream.fromIterable([
              [123],
              [125, 10],
            ]),
          ),
          '{}',
        );
      } finally {
        await server.close();
        await temporary.delete(recursive: true);
      }
    },
  );

  test(
    'a crashed owner\'s endpoint never receives the token',
    () async {
      final temporary = await Directory.systemTemp.createTemp('rv-path-');
      // Another local user can bind the port a crashed owner left behind.
      final impostor = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final received = <int>[];
      impostor.listen((socket) => socket.listen(received.addAll));
      try {
        final path = '${temporary.path}/private/control';
        final initial = await HeadlessServer.bind(
          path,
          (input) async => input,
          tcp: true,
        );
        await initial.close();
        await File(path).writeAsString(
          jsonEncode({
            'elarniControl': 1,
            'port': impostor.port,
            'token': 'a' * 64,
          }),
        );
        await expectLater(
          headlessClient(path, {'command': 'status'}),
          throwsA(isA<SocketException>()),
        );
        await Future<void>.delayed(const Duration(milliseconds: 200));
        expect(received, isEmpty);
      } finally {
        await impostor.close();
        await temporary.delete(recursive: true);
      }
    },
    // Only Windows publishes a TCP endpoint; its file locks are per handle.
    skip: !Platform.isWindows,
  );

  test(
    "a client checking a dead owner does not fail the next owner's start",
    () async {
      final temporary = await Directory.systemTemp.createTemp('rv-path-');
      try {
        final path = '${temporary.path}/private/control';
        final initial = await HeadlessServer.bind(
          path,
          (input) async => input,
          tcp: true,
        );
        await initial.close();
        // A client probing the stale endpoint holds the lock for a moment.
        final probe = await File('$path.lock').open(mode: FileMode.append);
        await probe.lock(FileLock.exclusive);
        final release = Future<void>.delayed(
          const Duration(milliseconds: 200),
          probe.close,
        );
        try {
          final server = await HeadlessServer.bind(
            path,
            (input) async => input,
            tcp: true,
          );
          await server.close();
        } finally {
          await release;
        }
      } finally {
        await temporary.delete(recursive: true);
      }
    },
    skip: !Platform.isWindows,
  );

  test(
    'a half-written endpoint does not lock out a new control server',
    () async {
      final temporary = await Directory.systemTemp.createTemp('rv-path-');
      try {
        final path = '${temporary.path}/private/control';
        final initial = await HeadlessServer.bind(
          path,
          (input) async => input,
          tcp: true,
        );
        await initial.close();
        // An owner killed while writing leaves a truncated endpoint behind.
        await File(path).writeAsString('{"elarniControl":1,"po');
        await expectLater(
          headlessClient(path, {'command': 'status'}),
          throwsA(
            isA<FormatException>().having(
              (error) => error.message,
              'message',
              'invalid_endpoint',
            ),
          ),
        );
        final server = await HeadlessServer.bind(
          path,
          (input) async => input,
          tcp: true,
        );
        try {
          expect(
            (await headlessClient(path, {'command': 'status'}))['success'],
            true,
          );
        } finally {
          await server.close();
        }
      } finally {
        await temporary.delete(recursive: true);
      }
    },
  );

  test('occupied files and public control directories are preserved', () async {
    final temporary = await Directory.systemTemp.createTemp('rv-path-');
    try {
      final private = Directory('${temporary.path}/private');
      final path = '${private.path}/control';
      final initial = await HeadlessServer.bind(
        path,
        (_) async => {},
        tcp: true,
      );
      await initial.close();
      await File(path).writeAsString('{"unrelated":"preserve"}');
      await expectLater(
        HeadlessServer.bind(path, (_) async => {}, tcp: true),
        throwsStateError,
      );
      expect(await File(path).readAsString(), '{"unrelated":"preserve"}');
      if (!Platform.isWindows) {
        await Process.run('chmod', ['755', private.path]);
        await expectLater(
          HeadlessServer.bind(path, (_) async => {}, tcp: true),
          throwsStateError,
        );
        expect(await File(path).readAsString(), '{"unrelated":"preserve"}');
      } else {
        final expose = await Process.run(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            r'''
$ErrorActionPreference = 'Stop'
$path = $env:ELARNI_TEST_DIRECTORY
$acl = [IO.Directory]::GetAccessControl($path)
$everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$rule = [System.Security.AccessControl.FileSystemAccessRule]::new($everyone, 'Read', 'Allow')
$acl.AddAccessRule($rule)
[IO.Directory]::SetAccessControl($path, $acl)
''',
          ],
          environment: {'ELARNI_TEST_DIRECTORY': private.path},
        );
        expect(expose.exitCode, 0, reason: expose.stderr.toString());
        final publicPath = '${private.path}/public-control';
        await expectLater(
          HeadlessServer.bind(publicPath, (_) async => {}, tcp: true),
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'privacy error',
              'socket_directory_must_be_private',
            ),
          ),
        );
        expect(await File(publicPath).exists(), false);
        expect(await File(path).readAsString(), '{"unrelated":"preserve"}');
      }
    } finally {
      await temporary.delete(recursive: true);
    }
  });

  test(
    'the in-process Windows check accepts only a private control directory',
    () async {
      final temporary = await Directory.systemTemp.createTemp('rv-acl-');
      try {
        final private = '${temporary.path}/private';
        await (await HeadlessServer.bind(
          '$private/control',
          (_) async => {},
          tcp: true,
        )).close();
        expect(windowsPrivateDirectory(private), isTrue);
        // The temporary parent inherits access for administrators and SYSTEM.
        expect(windowsPrivateDirectory(temporary.path), isFalse);
        expect(windowsPrivateDirectory('${temporary.path}/missing'), isFalse);
        await File('$private/file').writeAsString('');
        expect(windowsPrivateDirectory('$private/file'), isFalse);
      } finally {
        await temporary.delete(recursive: true);
      }
    },
    skip: !Platform.isWindows,
  );

  // Another user who can write the directory could point a client at their port.
  for (final change in [
    'everyone',
    if (Platform.isWindows) 'inherited',
    if (Platform.isWindows) 'reparse',
  ]) {
    test(
      'a client refuses a control directory that is not private ($change)',
      () async {
        final temporary = await Directory.systemTemp.createTemp('rv-client-');
        final private = Directory('${temporary.path}/private');
        final path = '${private.path}/control';
        final server = await HeadlessServer.bind(
          path,
          (_) async => {},
          tcp: true,
        );
        var client = path;
        try {
          if (!Platform.isWindows) {
            await Process.run('chmod', ['755', private.path]);
          } else if (change == 'reparse') {
            // The client must not follow a junction to the real directory.
            final junction = await Link(
              '${temporary.path}/junction',
            ).create(private.path);
            client = '${junction.path}/control';
          } else {
            final expose = await Process.run(
              'powershell.exe',
              [
                '-NoProfile',
                '-NonInteractive',
                '-Command',
                r'''
$ErrorActionPreference = 'Stop'
$path = $env:ELARNI_TEST_DIRECTORY
$acl = [IO.Directory]::GetAccessControl($path)
if ($env:ELARNI_TEST_CHANGE -eq 'inherited') {
  $acl.SetAccessRuleProtection($false, $true)
} else {
  $everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
  $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($everyone, 'Read', 'Allow'))
}
[IO.Directory]::SetAccessControl($path, $acl)
''',
              ],
              environment: {
                'ELARNI_TEST_DIRECTORY': private.path,
                'ELARNI_TEST_CHANGE': change,
              },
            );
            expect(expose.exitCode, 0, reason: expose.stderr.toString());
          }
          await expectLater(
            headlessClient(client, {'command': 'status'}),
            throwsA(
              isA<StateError>().having(
                (e) => e.message,
                'privacy error',
                'socket_directory_must_be_private',
              ),
            ),
          );
        } finally {
          await server.close();
          await temporary.delete(recursive: true);
        }
      },
    );
  }

  test('readLinuxRouteTable tolerates IPv6 failure when IPv4 succeeds', () async {
    final table = await readLinuxRouteTable(
      run: (executable, args) async {
        if (args.first == '-4') {
          return ProcessResult(0, 0, 'default via 192.0.2.1 dev eth0\n', '');
        }
        return ProcessResult(0, 1, '', 'RTNETLINK answers: Operation not supported');
      },
    );
    expect(table, contains('default via 192.0.2.1 dev eth0'));

    await expectLater(
      readLinuxRouteTable(
        run: (_, _) async => ProcessResult(0, 1, '', 'ip failed'),
      ),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'diagnostics_failed',
        ),
      ),
    );
  });

  test(
    'watchLinuxSleep tolerates malformed UTF-8 output without crashing',
    () async {
      final events = <bool>[];
      final done = Completer<void>();
      final script = await Directory.systemTemp.createTemp('elarni-sleep-');
      addTearDown(() => script.delete(recursive: true));
      final fake = File('${script.path}/fake-gdbus');
      await fake.writeAsString(
        '#!/bin/sh\n'
        'printf "\\377\\376bad\\n"\n'
        'printf "signal org.freedesktop.login1.Manager.PrepareForSleep (true,)\\n"\n'
        'printf "signal org.freedesktop.login1.Manager.PrepareForSleep (false,)\\n"\n',
      );
      await Process.run('chmod', ['+x', fake.path]);
      final process = await watchLinuxSleep((sleeping) {
        events.add(sleeping);
        if (events.length == 2 && !done.isCompleted) done.complete();
      }, gdbus: fake.path);
      expect(process, isNotNull);
      await process!.exitCode;
      await done.future.timeout(const Duration(seconds: 5));
      expect(events, [true, false]);
    },
    skip: Platform.isWindows,
  );

  group('PR 35E headless policy routing parity', () {
    test(
      'logHeadlessNotices reports startup and edge transitions for diverged snapshots and pending repairs',
      () async {
        void Function(String?)? listener;
        final control = NativeTunnelControl(
          importListener: (value) => listener = value,
        );
        var stateReply = <String, Object?>{
          'state': 'connected',
          'usingPreviousConfig': false,
          'policyRepairCount': 0,
        };
        final lines = <String>[];
        logHeadlessNotices(
          control,
          (method, _) async =>
              method == 'state' ? stateReply : throw StateError(method),
          lines.add,
          state: 'connected',
          diverged: true,
          pendingRepairs: 2,
        );
        expect(lines, [
          'notice: using_previous_config',
          'notice: policy_repair_pending',
        ]);
        lines.clear();

        // Transition back to clean, then diverge and gain a repair.
        listener!(null);
        await Future<void>.delayed(Duration.zero);
        expect(lines, isEmpty);

        stateReply = {
          'state': 'connected',
          'usingPreviousConfig': true,
          'runningSnapshotDiverged': true,
          'policyRepairCount': 1,
        };
        listener!('policy_identity_changed');
        await Future<void>.delayed(Duration.zero);
        expect(lines, [
          'notice: policy_identity_changed',
          'notice: using_previous_config',
          'notice: policy_repair_pending',
        ]);
      },
    );

    test(
      'live group shortcuts forward concurrency guards, reject bad targets, decode stale/macOS snapshots, and surface connections',
      () async {
        final calls = <({String method, CatalogMap args})>[];
        CatalogMap liveStatus = {
          'active': true,
          'session': 'sess-9',
          'revision': 12,
          'policySequence': 2,
          'stale': true,
          'usingPreviousConfig': true,
          'runningSnapshotDiverged': true,
          'groups': [
            {
              'slot': 0,
              'groupId': 'g-auto',
              'strategy': 'fallback',
              'generation': 4,
              'state': 'ready',
              'active': 0,
              'activeMemberId': 'm1',
              'members': [
                {'slot': 0, 'memberId': 'm1', 'state': 'active'},
                {'slot': 1, 'memberId': 'm2', 'state': 'available'},
              ],
            },
            {
              'slot': 1,
              'groupId': 'g-manual',
              'strategy': 'select',
              'generation': 7,
              'state': 'ready',
              'active': 0,
              'activeMemberId': 'm1',
              'members': [
                {'slot': 0, 'memberId': 'm1', 'state': 'active'},
                {'slot': 1, 'memberId': 'm2', 'state': 'available'},
              ],
            },
          ],
        };
        final control = HeadlessControl((method, args) async {
          calls.add((method: method, args: args));
          return switch (method) {
            'policyGroups' => {
              'revision': 5,
              'groups': [
                {'id': 'g-auto', 'name': 'Auto', 'strategy': 'fallback'},
                {'id': 'g-manual', 'name': 'Manual', 'strategy': 'select'},
              ],
            },
            'policyGroupStatus' => liveStatus,
            'selectPolicyMember' => {'group': {'id': args['id'], 'selectedMemberId': args['memberId']}, 'revision': 6},
            'checkPolicyGroup' => {'checked': true, 'groupId': args['id']},
            'readConnections' => {
              'epoch': 3,
              'connections': [
                {
                  'id': 1,
                  'host': 'office.example.invalid',
                  'policyRevision': 12,
                  'policyGroupLabel': 'Auto',
                  'policyMemberLabel': 'Server A',
                  'policyRuleLabel': 'Office',
                },
              ],
            },
            _ => {'ok': true},
          };
        });

        // The live status keeps its stale flag.
        final status = await control.request({
          'command': 'groups',
          'action': 'status',
        });
        expect(status['stale'], true);
        expect(status['usingPreviousConfig'], true);
        final decoded = LivePolicyGroupsSnapshot.decode(status);
        expect(decoded.isUnknown, false);
        expect(decoded.isStale, true);
        expect(decoded.groupById('g-auto')?.members.first.id, 'm1');

        // groups select resolves fresh catalog revision + live session/revision/generation/requestId.
        await control.request({
          'command': 'groups',
          'action': 'select',
          'id': 'g-manual',
          'memberId': 'm2',
        });
        final selectCall = calls.last;
        expect(selectCall.method, 'selectPolicyMember');
        expect(selectCall.args['id'], 'g-manual');
        expect(selectCall.args['memberId'], 'm2');
        expect(selectCall.args['expectedRevision'], 5);
        expect(selectCall.args['expectedLiveRevision'], 12);
        expect(selectCall.args['session'], 'sess-9');
        expect(selectCall.args['expectedGroupGeneration'], 7);
        expect(selectCall.args['requestId'], isA<String>());

        // groups check forwards session/revision/generation and never carries url/target.
        await control.request({
          'command': 'groups',
          'action': 'check',
          'id': 'g-auto',
        });
        final checkCall = calls.last;
        expect(checkCall.method, 'checkPolicyGroup');
        expect(checkCall.args, {
          'id': 'g-auto',
          'session': 'sess-9',
          'expectedRevision': 12,
          'expectedGroupGeneration': 4,
        });
        expect(checkCall.args.containsKey('url'), false);
        expect(checkCall.args.containsKey('target'), false);

        // groups check rejects manual select groups and rejects extra url/target keys.
        await expectLater(
          control.request({
            'command': 'groups',
            'action': 'check',
            'id': 'g-manual',
          }),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'policy_strategy_unsupported',
            ),
          ),
        );
        await expectLater(
          control.request({
            'command': 'groups',
            'action': 'check',
            'id': 'g-auto',
            'url': 'https://evil.example/',
          }),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              'policy_invalid',
            ),
          ),
        );

        // Nothing is checked on a status that cannot be read.
        liveStatus = {'active': true, 'session': 123, 'groups': 'bad'};
        await expectLater(
          control.request({
            'command': 'groups',
            'action': 'check',
            'id': 'g-auto',
          }),
          throwsA(
            isA<PlatformException>().having(
              (e) => e.code,
              'code',
              isNotEmpty,
            ),
          ),
        );

        // connections returns dispatch-time policy labels and RecentConnection decodes
        // both canonical policyGroupLabel and macOS policyGroupName consistently.
        final connections = await control.request({
          'command': 'connections',
          'arguments': {'after': 0},
        });
        expect(
          catalogList(connections['connections']).single['policyGroupLabel'],
          'Auto',
        );
        expect(
          catalogList(connections['connections']).single['policyRevision'],
          12,
        );
        final fromCanonical = RecentConnection.fromMap({
          'key': 1,
          'seq': 1,
          'time': 1000,
          'host': 'office.example.invalid',
          'target': 'proxy',
          'policyRevision': 12,
          'policyGroupLabel': 'Auto',
          'policyMemberLabel': 'Server A',
        });
        final fromMacAlias = RecentConnection.fromMap({
          'key': 2,
          'seq': 2,
          'time': 1000,
          'host': 'office.example.invalid',
          'target': 'proxy',
          'policyRevision': 12,
          'policyGroupName': 'Auto',
          'policyMemberLabel': 'Server A',
        });
        expect(fromCanonical?.policyGroupLabel, 'Auto');
        expect(fromMacAlias?.policyGroupLabel, 'Auto');
        expect(fromCanonical?.policyMemberLabel, 'Server A');
      },
    );

    test(
      'attachHeadlessDaemonNotices emits startup and transition repair notices across Linux, Windows, and macOS daemon paths',
      () async {
        // 1. Windows/Desktop path (DesktopProxy-style control + request).
        void Function(String?)? desktopListener;
        var desktopState = <String, Object?>{
          'state': 'connected',
          'usingPreviousConfig': true,
          'runningSnapshotDiverged': true,
          'policyRepairCount': 1,
        };
        final desktopLines = <String>[];
        final desktopControl = NativeTunnelControl(
          importListener: (listener) => desktopListener = listener,
        );
        await attachHeadlessDaemonNotices(
          desktopControl,
          (method, _) async =>
              method == 'state' ? desktopState : throw StateError(method),
          desktopLines.add,
        );
        expect(desktopLines, [
          'notice: using_previous_config',
          'notice: policy_repair_pending',
        ]);
        desktopState = {
          'state': 'connected',
          'usingPreviousConfig': true,
          'policyRepairCount': 2,
        };
        desktopListener!('policy_identity_changed');
        await Future<void>.delayed(Duration.zero);
        expect(desktopLines, [
          'notice: using_previous_config',
          'notice: policy_repair_pending',
          'notice: policy_identity_changed',
          'notice: policy_repair_pending',
        ]);

        // 2. macOS path (MethodChannel('com.elarni/tunnel') via NativeTunnelControl).
        const channel = MethodChannel('com.elarni/tunnel');
        var macState = <String, Object?>{
          'state': 'connected',
          'usingPreviousConfig': true,
          'runningSnapshotDiverged': true,
          'policyRepairCount': 1,
        };
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'state') return macState;
          return <String, Object?>{};
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        final macLines = <String>[];
        final macControl = NativeTunnelControl();
        await attachHeadlessDaemonNotices(
          macControl,
          (method, args) async =>
              await channel.invokeMapMethod<String, Object?>(method, args) ??
              const {},
          macLines.add,
        );
        expect(macLines, [
          'notice: using_previous_config',
          'notice: policy_repair_pending',
        ]);
        macState = {
          'state': 'failed',
          'usingPreviousConfig': true,
          'policyRepairCount': 2,
        };
        await messenger.handlePlatformMessage(
          channel.name,
          const StandardMethodCodec().encodeMethodCall(
            const MethodCall('subscriptionsChanged', {
              'error': 'policy_identity_changed',
            }),
          ),
          (_) {},
        );
        await Future<void>.delayed(Duration.zero);
        expect(macLines, [
          'notice: using_previous_config',
          'notice: policy_repair_pending',
          'notice: policy_identity_changed',
          'state: failed',
          'notice: policy_repair_pending',
        ]);
      },
    );

    group(
      'end-to-end DesktopProxy + Rust FFI + CLI shortcuts, conflicts, repairs, and safe export',
      () {
        CatalogMap vlessNode(
          String id,
          String name, {
          required String host,
        }) => {
          'id': id,
          'name': name,
          'format': 'xrayProfile',
          'protocol': 'VLESS',
          'transport': 'tcp',
          'security': 'tls',
          'config': {
            'outbounds': [
              {
                'tag': 'proxy',
                'protocol': 'vless',
                'settings': {
                  'vnext': [
                    {
                      'address': host,
                      'port': 443,
                      'users': [
                        {'id': '11111111-1111-4111-8111-111111111111'},
                      ],
                    },
                  ],
                },
              },
            ],
          },
        };

        CatalogMap decodedRouteModel(CatalogMap profile) => catalogMap(
          catalogMap(
            liveDomain('decodeRouting', {'content': jsonEncode(profile)})['import'],
          )['routeModel'],
        );

        CatalogMap baseCatalog() {
          final officeProfile = <String, Object?>{
            'Name': 'Office Routing',
            'GlobalProxy': 'true',
            'RouteOrder': 'block-proxy-direct',
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
          };
          final unrepProfile = <String, Object?>{
            'Name': 'Unrepresentable Order',
            'GlobalProxy': 'true',
            'RouteOrder': 'block-proxy-direct',
            'BlockSites': ['override.example.invalid'],
            'DirectSites': ['after-block.example.invalid'],
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
          };
          final missingListProfile = <String, Object?>{
            'Name': 'Missing Managed List',
            'GlobalProxy': 'true',
            'RouteOrder': 'block-proxy-direct',
            'ManagedSources': [
              {
                'id': 'm1',
                'url': 'https://lists.example/corp.txt',
                'destination': 'block',
                'matchMode': 'subdomains',
              },
            ],
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
          };
          return {
            'version': 2,
            'revision': 2,
            'installationID': 'b' * 64,
            'selectedNodeId': 'n1',
            'settings': const <String, Object?>{},
            'sessionLimitsMigrated': true,
            'subscriptions': [
              {
                'id': 's1',
                'name': 'Local',
                'isLocal': true,
                'nodes': [
                  vlessNode('n1', 'Primary', host: '198.51.100.10'),
                  vlessNode('nA', 'Server A', host: '198.51.100.11'),
                  vlessNode('nB', 'Server B', host: '198.51.100.12'),
                ],
              },
              {
                'id': 's2',
                'name': 'Remote',
                'isLocal': false,
                'url': 'https://provider.example/sub2',
                'nodes': [
                  vlessNode('n2', 'Remote 2', host: '198.51.100.20'),
                  vlessNode('n3', 'Remote 3', host: '198.51.100.21'),
                ],
              },
            ],
            'profiles': [
              {
                'id': 'r1',
                'name': 'Office Routing',
                'source': 'custom',
                'edited': false,
                'enabled': true,
                'profile': officeProfile,
                'routeModel': decodedRouteModel(officeProfile),
              },
              {
                'id': 'r-unrep',
                'name': 'Unrepresentable Order',
                'source': 'custom',
                'edited': false,
                'enabled': true,
                'profile': unrepProfile,
                'routeModel': decodedRouteModel(unrepProfile),
                'policy': {
                  'version': 1,
                  'rules': [
                    {
                      'kind': 'custom',
                      'id': 'r-first-direct',
                      'domains': ['domain:override.example.invalid'],
                      'ips': const <String>[],
                      'target': {'kind': 'direct'},
                    },
                    {'kind': 'builtin', 'action': 'block'},
                    {'kind': 'builtin', 'action': 'proxy'},
                    {'kind': 'builtin', 'action': 'direct'},
                  ],
                },
              },
              {
                'id': 'r-missing-list',
                'name': 'Missing Managed List',
                'source': 'custom',
                'edited': false,
                'enabled': true,
                'profile': missingListProfile,
                'routeModel': decodedRouteModel(missingListProfile),
                'policy': {
                  'version': 1,
                  'rules': [
                    {'kind': 'builtin', 'action': 'block'},
                    {
                      'kind': 'managed',
                      'sourceId': 'm1',
                      'target': {
                        'kind': 'server',
                        'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
                      },
                    },
                    {'kind': 'builtin', 'action': 'proxy'},
                    {'kind': 'builtin', 'action': 'direct'},
                  ],
                },
              },
            ],
            'assignments': {'s1': 'r1'},
          };
        }

        DesktopProxy buildProxy(
          CatalogMap initialCatalog, {
          bool unattended = true,
          bool? policyGroupsEnabled,
          List<String>? coreMethods,
          void Function(CatalogMap)? onSaveCatalog,
        }) {
          CatalogMap stored = {'version': 1, 'committed': initialCatalog};
          return DesktopProxy(
            corePath: 'unused-core',
            domainPath: liveDomainPath,
            unattended: unattended,
            policyGroupsEnabled: policyGroupsEnabled,
            catalogIO: (method, payload) async {
              if (method == 'loadCatalog') {
                return {'catalog': stored, 'revision': 'rev-1'};
              }
              if (method == 'saveCatalog') {
                stored = catalogMap(payload['catalog']);
                onSaveCatalog?.call(copyCatalog(stored));
                return {'revision': 'rev-2'};
              }
              return const {};
            },
            platformIO: (_, _) async => const {},
            domainSync: liveDomain,
            startProcess: (_) async {
              if (coreMethods == null) {
                throw const ProcessException('unused-core', []);
              }
              return _HeadlessFakeCore((method, _) async {
                coreMethods.add(method);
                return switch (method) {
                  'retireRoutingAssets' => const {'retired': <Object?>[]},
                  _ => const {'online': true, 'path': 'stub'},
                };
              });
            },
          );
        }

        late final String cli;
        setUpAll(() async => cli = await compiledCLI);

        Future<({int code, CatalogMap body})> runCli(
          String dart,
          String socketPath,
          List<String> args, {
          String? stdinJson,
        }) async {
          final process = await Process.start(dart, [
            cli,
            '--socket',
            socketPath,
            ...args,
          ]);
          final out = process.stdout.transform(utf8.decoder).join();
          final err = process.stderr.transform(utf8.decoder).join();
          if (stdinJson != null) {
            process.stdin.write(stdinJson);
          }
          await process.stdin.close();
          final code = await process.exitCode;
          final stdoutText = await out;
          final stderrText = await err;
          expect(
            stdoutText.trim(),
            isNotEmpty,
            reason: 'CLI $args stderr: $stderrText',
          );
          return (code: code, body: headlessObject(jsonDecode(stdoutText)));
        }

        test(
          'CLI exercises groups/routing CRUD, GUI race conflict, in-use impact, path rejection, safe export, and unrepresentable refusal',
          timeout: const Timeout(Duration(minutes: 2)),
          () async {
            final temp = await Directory.systemTemp.createTemp('rv-pr35e-e2e-');
            addTearDown(() => temp.delete(recursive: true));
            final socketPath = '${temp.path}/private/control';
            final proxy = buildProxy(
              baseCatalog(),
              unattended: false,
              policyGroupsEnabled: true,
            );
            addTearDown(proxy.dispose);
            final server = await HeadlessServer.bind(
              socketPath,
              HeadlessControl(proxy.request).request,
            );
            addTearDown(server.close);
            final dart = dartExecutable();

            // 1. groups list -> create -> show -> GUI concurrent edit race -> stale update fails -> fresh update succeeds.
            final list0 = await runCli(dart, socketPath, ['groups', 'list']);
            expect(list0.code, 0);
            final rev0 = catalogMap(list0.body['data'])['revision']! as int;

            final created = await runCli(
              dart,
              socketPath,
              ['groups', 'create', '-'],
              stdinJson: jsonEncode({
                'name': 'Office',
                'strategy': 'select',
                'expectedRevision': rev0,
                'members': [
                  {'id': 'mA', 'server': {'subscriptionId': 's1', 'nodeId': 'nA'}},
                  {'id': 'mB', 'server': {'subscriptionId': 's1', 'nodeId': 'nB'}},
                ],
              }),
            );
            expect(created.code, 0, reason: '${created.body}');
            final groupId =
                catalogMap(catalogMap(created.body['data'])['group'])['id']!
                    as String;
            final revAfterCreate =
                catalogMap(created.body['data'])['revision']! as int;

            final shown = await runCli(dart, socketPath, [
              'groups',
              'show',
              groupId,
            ]);
            expect(shown.code, 0);
            expect(
              catalogMap(catalogMap(shown.body['data'])['group'])['name'],
              'Office',
            );

            // Simulate concurrent GUI edit bumping catalog revision behind the CLI's back.
            await proxy.request('updatePolicyGroup', {
              'id': groupId,
              'name': 'GUI Renamed',
              'expectedRevision': revAfterCreate,
            });
            // Direct `call updatePolicyGroup` without expectedRevision MUST fail closed
            // and never overwrite the concurrent GUI edit.
            final missingRevCall = await runCli(
              dart,
              socketPath,
              ['call', 'updatePolicyGroup', '-'],
              stdinJson: jsonEncode({
                'id': groupId,
                'name': 'CLI Omitted Rev Overwrite',
              }),
            );
            expect(missingRevCall.code, 1);
            expect(missingRevCall.body, {
              'success': false,
              'error': 'policy_revision_conflict',
            });
            final stillGuiName = await runCli(dart, socketPath, [
              'groups',
              'show',
              groupId,
            ]);
            expect(
              catalogMap(catalogMap(stillGuiName.body['data'])['group'])['name'],
              'GUI Renamed',
            );

            final raced = await runCli(
              dart,
              socketPath,
              ['groups', 'update', groupId, '-'],
              stdinJson: jsonEncode({
                'name': 'CLI Stale Edit',
                'expectedRevision': revAfterCreate,
              }),
            );
            expect(raced.code, 1);
            expect(raced.body, {
              'success': false,
              'error': 'policy_revision_conflict',
            });

            final updated = await runCli(
              dart,
              socketPath,
              ['groups', 'update', groupId, '-'],
              stdinJson: jsonEncode({'name': 'Office HQ'}),
            );
            expect(updated.code, 0, reason: '${updated.body}');
            expect(
              catalogMap(catalogMap(updated.body['data'])['group'])['name'],
              'Office HQ',
            );

            // Offline groups select + groups status.
            final selected = await runCli(dart, socketPath, [
              'groups',
              'select',
              groupId,
              'mB',
            ]);
            expect(selected.code, 0, reason: '${selected.body}');
            expect(
              catalogMap(
                catalogMap(selected.body['data'])['group'],
              )['selectedMemberId'],
              'mB',
            );
            final grpStatus = await runCli(dart, socketPath, [
              'groups',
              'status',
            ]);
            expect(grpStatus.code, 0);
            expect(catalogMap(grpStatus.body['data'])['active'], false);

            // 2. routing policy + update-policy (with stale conflict) + show + validate + check + impact.
            final pol0 = await runCli(dart, socketPath, [
              'routing',
              'policy',
              'r1',
            ]);
            expect(pol0.code, 0);
            final polRev = catalogMap(pol0.body['data'])['revision']! as int;
            final policyDoc = {
              'version': 1,
              'rules': [
                {'kind': 'builtin', 'action': 'block'},
                {
                  'kind': 'custom',
                  'id': 'r-office',
                  'domains': ['domain:office.example.invalid'],
                  'ips': const <String>[],
                  'target': {'kind': 'group', 'groupId': groupId},
                },
                {'kind': 'builtin', 'action': 'proxy'},
                {'kind': 'builtin', 'action': 'direct'},
              ],
            };
            final polSaved = await runCli(
              dart,
              socketPath,
              ['routing', 'update-policy', 'r1', '-'],
              stdinJson: jsonEncode({
                'expectedRevision': polRev,
                'policy': policyDoc,
              }),
            );
            expect(polSaved.code, 0, reason: '${polSaved.body}');

            final polStale = await runCli(
              dart,
              socketPath,
              ['routing', 'update-policy', 'r1', '-'],
              stdinJson: jsonEncode({
                'expectedRevision': polRev,
                'policy': policyDoc,
              }),
            );
            expect(polStale.code, 1);
            expect(polStale.body['error'], 'policy_revision_conflict');

            final shownRoute = await runCli(dart, socketPath, [
              'routing',
              'show',
              'r1',
            ]);
            expect(shownRoute.code, 0, reason: '${shownRoute.body}');
            expect(catalogMap(shownRoute.body['data'])['policyVersion'], 1);

            final validated = await runCli(dart, socketPath, [
              'routing',
              'validate',
              'r1',
            ]);
            expect(validated.code, 0, reason: '${validated.body}');
            expect(catalogMap(validated.body['data'])['valid'], true);

            final checked = await runCli(dart, socketPath, [
              'routing',
              'check',
              'r1',
              'office.example.invalid',
            ]);
            expect(checked.code, 0, reason: '${checked.body}');
            expect(
              catalogMap(catalogMap(checked.body['data'])['hit'])['ruleId'],
              'r-office',
            );

            // Arbitrary local paths rejected over CLI RPC (both policy and non-policy methods).
            final badPath = await runCli(
              dart,
              socketPath,
              ['call', 'routingCheck', '-'],
              stdinJson: jsonEncode({
                'id': 'r1',
                'target': 'office.example.invalid',
                'files': {'sites': '/etc/passwd'},
              }),
            );
            expect(badPath.code, 1);
            expect(badPath.body['error'], 'policy_invalid');

            final badProfilesPath = await runCli(
              dart,
              socketPath,
              ['call', 'routingProfiles', '-'],
              stdinJson: jsonEncode({'files': {'sites': '/etc/passwd'}}),
            );
            expect(badProfilesPath.code, 1);
            expect(badProfilesPath.body['error'], 'invalid_request');

            final badNestedDest = await runCli(
              dart,
              socketPath,
              ['call', 'routingPolicy', '-'],
              stdinJson: jsonEncode({
                'id': 'r1',
                'options': {'destination': '/tmp/escape.zip'},
              }),
            );
            expect(badNestedDest.code, 1);
            expect(badNestedDest.body['error'], 'policy_invalid');

            // Profile impact and mutation impact via stdin.
            final profImpact = await runCli(dart, socketPath, [
              'routing',
              'impact',
              'r1',
            ]);
            expect(profImpact.code, 0);
            expect(
              catalogMap(profImpact.body['data'])['referencedGroups'],
              contains(groupId),
            );
            final mutImpact = await runCli(
              dart,
              socketPath,
              ['routing', 'impact', '-'],
              stdinJson: jsonEncode({
                'kind': 'deleteGroup',
                'groupId': groupId,
              }),
            );
            expect(mutImpact.code, 0);
            expect(catalogMap(mutImpact.body['data'])['hasImpact'], true);

            // 3. In-use groups delete returns dependency preview in error envelope (exit 1).
            final inUseDel = await runCli(dart, socketPath, [
              'groups',
              'delete',
              groupId,
            ]);
            expect(inUseDel.code, 1);
            expect(inUseDel.body['success'], false);
            expect(inUseDel.body['error'], 'policy_group_in_use');
            expect(catalogMap(inUseDel.body['impact'])['hasImpact'], true);

            // 4. Safe portable export vs private policy separation.
            final privatePol = await runCli(dart, socketPath, [
              'routing',
              'policy',
              'r1',
            ]);
            expect(privatePol.code, 0);
            expect(jsonEncode(privatePol.body['data']), contains(groupId));

            final lossyPreview = await runCli(dart, socketPath, [
              'routing',
              'export',
              'r1',
            ]);
            expect(lossyPreview.code, 0, reason: '${lossyPreview.body}');
            final previewData = catalogMap(lossyPreview.body['data']);
            expect(previewData['status'], 'consentRequired');
            expect(previewData['exported'], isNull);

            final lossAccepted = await runCli(
              dart,
              socketPath,
              ['call', 'exportRoutingProfile', '-'],
              stdinJson: jsonEncode({'id': 'r1', 'acceptLoss': true}),
            );
            expect(lossAccepted.code, 0, reason: '${lossAccepted.body}');
            final acceptedData = catalogMap(lossAccepted.body['data']);
            expect(acceptedData['status'], 'exported');
            expect(jsonEncode(acceptedData['exported']), isNot(contains(groupId)));

            final unrep = await runCli(
              dart,
              socketPath,
              ['call', 'exportRoutingProfile', '-'],
              stdinJson: jsonEncode({'id': 'r-unrep', 'acceptLoss': true}),
            );
            expect(unrep.code, 1);
            expect(unrep.body['error'], 'routing_export_not_representable');

            // 5. Removing rule reference lets groups delete succeed (exit 0).
            final cleared = await runCli(
              dart,
              socketPath,
              ['routing', 'update-policy', 'r1', '-'],
              stdinJson: jsonEncode({
                'version': 1,
                'rules': [
                  {'kind': 'builtin', 'action': 'block'},
                  {'kind': 'builtin', 'action': 'proxy'},
                  {'kind': 'builtin', 'action': 'direct'},
                ],
              }),
            );
            expect(cleared.code, 0);
            final deleted = await runCli(dart, socketPath, [
              'groups',
              'delete',
              groupId,
            ]);
            expect(deleted.code, 0, reason: '${deleted.body}');
          },
        );

        test(
          'CLI repairs a reused target ID with revision-bound confirmation, emits daemon repair notices, and blocks unattended startup on missing assets',
          timeout: const Timeout(Duration(minutes: 2)),
          () async {
            // Prepare a real reconciled catalog where s2/n2 kept its ID but changed endpoint host.
            final prep = DesktopCatalog(
              baseCatalog(),
              (_, _) async => {},
              liveDomain,
              releaseCheckpoint: PolicyReleaseCheckpoint.groups,
            );
            prep.updateRoutingPolicy('r1', {
              'version': 1,
              'rules': [
                {'kind': 'builtin', 'action': 'block'},
                {
                  'kind': 'custom',
                  'id': 'c-reused',
                  'domains': ['domain:reused.example.invalid'],
                  'ips': const <String>[],
                  'target': {
                    'kind': 'server',
                    'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
                  },
                },
                {'kind': 'builtin', 'action': 'proxy'},
                {'kind': 'builtin', 'action': 'direct'},
              ],
            });
            prep.applyFeed('s2', {
              'format': 'source',
              'feed': {
                'url': 'https://provider.example/sub2',
                'approvedChain': const <String>[],
              },
              'imported': {
                'profiles': [
                  vlessNode('x1', 'Remote 2', host: '203.0.113.99'),
                  vlessNode('x2', 'Remote 3', host: '198.51.100.21'),
                ],
                'provider': {'hideURL': false},
              },
            });
            expect(prep.policyRepairSummary()['pendingConfirmations'], 1);

            final temp = await Directory.systemTemp.createTemp('rv-pr35e-rep-');
            addTearDown(() => temp.delete(recursive: true));
            final socketPath = '${temp.path}/private/control';
            final proxy = buildProxy(
              copyCatalog(prep.data),
              unattended: true,
            );
            addTearDown(proxy.dispose);
            final daemonLines = <String>[];
            final ready = Completer<void>();
            final serving = serveHeadless(
              socketPath,
              proxy,
              log: (line) {
                daemonLines.add(line);
                if (line == 'Elarni headless control ready.' &&
                    !ready.isCompleted) {
                  ready.complete();
                }
              },
            );
            await Future.any([ready.future, serving]);
            addTearDown(() async {
              try {
                await headlessClient(socketPath, {'command': 'shutdown'});
              } catch (_) {}
              await serving;
            });

            // Daemon startup logged pending policy repair notice.
            expect(daemonLines, contains('notice: policy_repair_pending'));
            final dart = dartExecutable();

            final st = await runCli(dart, socketPath, ['status']);
            expect(st.code, 0);
            expect(
              catalogMap(st.body['data'])['policyRepairCount'],
              greaterThanOrEqualTo(1),
            );

            final repair = await runCli(dart, socketPath, [
              'call',
              'policyRepairState',
            ]);
            expect(repair.code, 0);
            final repairData = catalogMap(repair.body['data']);
            expect(repairData['hasRepairs'], true);
            expect(repairData['pendingConfirmations'], 1);
            final pending = catalogList(repairData['pending']).single;
            final pendingDetails = catalogMap(pending['pending']);
            final currentRev =
                catalogMap((await runCli(dart, socketPath, ['groups', 'list'])).body['data'])['revision']!
                    as int;

            // Stale confirmation (wrong expectedRevision) fails closed with exit 1.
            final staleConfirm = await runCli(
              dart,
              socketPath,
              ['routing', 'confirm-target', '-'],
              stdinJson: jsonEncode({
                'locator': pending['locator'],
                'candidateServer': pendingDetails['candidateServer'],
                'candidateIdentityDigest':
                    pendingDetails['candidateIdentityDigest'],
                'expectedRevision': currentRev - 1,
                'decision': {'kind': 'acceptCandidate'},
              }),
            );
            expect(staleConfirm.code, 1);
            expect(staleConfirm.body['error'], 'policy_revision_conflict');

            // Fresh revision-bound confirmation repairs the reused ID cleanly.
            final freshConfirm = await runCli(
              dart,
              socketPath,
              ['routing', 'confirm-target', '-'],
              stdinJson: jsonEncode({
                'locator': pending['locator'],
                'candidateServer': pendingDetails['candidateServer'],
                'candidateIdentityDigest':
                    pendingDetails['candidateIdentityDigest'],
                'expectedRevision': currentRev,
                'decision': {'kind': 'acceptCandidate'},
              }),
            );
            expect(freshConfirm.code, 0, reason: '${freshConfirm.body}');

            final repairAfter = await runCli(dart, socketPath, [
              'call',
              'policyRepairState',
            ]);
            expect(repairAfter.code, 0);
            expect(catalogMap(repairAfter.body['data'])['hasRepairs'], false);
            final repairedPolicy = await runCli(dart, socketPath, [
              'routing',
              'policy',
              'r1',
            ]);
            final repairedRule = catalogList(
              catalogMap(catalogMap(repairedPolicy.body['data'])['policy'])['rules'],
            ).firstWhere((r) => r['id'] == 'c-reused');
            expect(repairedRule['target'], {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
            });

            // Blocked unattended startup: a daemon starting with saved connectionIntent
            // and a profile whose managed list asset is missing fails closed BEFORE
            // starting the core process.
            final blockedCatalog = copyCatalog(baseCatalog());
            blockedCatalog['connectionIntent'] = true;
            blockedCatalog['assignments'] = {'s1': 'r-missing-list'};
            final blockedSocket = '${temp.path}/private/blocked-control';
            final blockedCoreMethods = <String>[];
            final blockedProxy = buildProxy(
              blockedCatalog,
              unattended: true,
              coreMethods: blockedCoreMethods,
            );
            addTearDown(blockedProxy.dispose);
            final blockedReady = Completer<void>();
            final blockedServing = serveHeadless(
              blockedSocket,
              blockedProxy,
              log: (line) {
                if (line == 'Elarni headless control ready.' &&
                    !blockedReady.isCompleted) {
                  blockedReady.complete();
                }
              },
            );
            await Future.any([blockedReady.future, blockedServing]);
            addTearDown(() async {
              try {
                await headlessClient(blockedSocket, {'command': 'shutdown'});
              } catch (_) {}
              await blockedServing;
            });
            final blocked = await runCli(dart, blockedSocket, ['connect']);
            expect(blocked.code, 1);
            expect(blocked.body['error'], 'policy_assets_missing');
            expect(blockedCoreMethods, isNot(contains('runXrayFromJson')));
            expect(blockedCoreMethods, isNot(contains('runVPN')));
            final blockedStatus = await runCli(dart, blockedSocket, ['status']);
            expect(blockedStatus.code, 0);
            expect(
              catalogMap(blockedStatus.body['data'])['state'],
              isNot('connected'),
            );
          },
        );

        test(
          'release-gated default unattended DesktopProxy rejects groups create and leaves v1 catalog untouched',
          timeout: const Timeout(Duration(minutes: 2)),
          () async {
            final v1Catalog = <String, Object?>{
              'version': 1,
              'installationID': 'c' * 64,
              'selectedNodeId': 'n1',
              'settings': const <String, Object?>{},
              'sessionLimitsMigrated': true,
              'subscriptions': [
                {
                  'id': 's1',
                  'name': 'Local',
                  'isLocal': true,
                  'nodes': [
                    vlessNode('n1', 'Primary', host: '198.51.100.10'),
                    vlessNode('nA', 'Server A', host: '198.51.100.11'),
                  ],
                },
              ],
              'profiles': const <Object?>[],
              'assignments': const <String, Object?>{},
            };
            final saved = <CatalogMap>[];
            final temp = await Directory.systemTemp.createTemp('rv-pr35e-gate-');
            addTearDown(() => temp.delete(recursive: true));
            final socketPath = '${temp.path}/private/control';
            // Default policyGroupsEnabled (omitted -> hostPolicyGroupsReleaseEnabled == false).
            final proxy = buildProxy(
              copyCatalog(v1Catalog),
              unattended: true,
              onSaveCatalog: saved.add,
            );
            addTearDown(proxy.dispose);
            final server = await HeadlessServer.bind(
              socketPath,
              HeadlessControl(proxy.request, unattended: true).request,
            );
            addTearDown(server.close);
            final dart = dartExecutable();

            final denied = await runCli(
              dart,
              socketPath,
              ['groups', 'create', '-'],
              stdinJson: jsonEncode({
                'name': 'Blocked By Release Gate',
                'strategy': 'select',
                'members': [
                  {'id': 'mA', 'server': {'subscriptionId': 's1', 'nodeId': 'nA'}},
                ],
              }),
            );
            expect(denied.code, 1);
            expect(denied.body, {
              'success': false,
              'error': 'policy_runtime_unsupported',
            });
            // v1 catalog MUST remain completely untouched and never lazily migrated to v2.
            expect(saved, isEmpty);
            final listed = await runCli(dart, socketPath, ['groups', 'list']);
            expect(listed.code, 0);
            expect(catalogMap(listed.body['data'])['groups'], isEmpty);

            // R2 #1: Default release-disabled proxy MUST also reject selectPolicyMember on an
            // existing v2 catalog group with zero writes and unchanged selection/revision.
            final prepV2 = DesktopCatalog(
              copyCatalog(baseCatalog()),
              (_, _) async => {},
              liveDomain,
              releaseCheckpoint: PolicyReleaseCheckpoint.groups,
            );
            final createdGroup = prepV2.createPolicyGroup(
              name: 'Preexisting Group',
              strategy: 'select',
              members: [
                {'id': 'mA', 'server': {'subscriptionId': 's1', 'nodeId': 'nA'}},
                {'id': 'mB', 'server': {'subscriptionId': 's1', 'nodeId': 'nB'}},
              ],
              selectedMemberId: 'mA',
            );
            final preGroupId = createdGroup['id']! as String;
            final preRev = prepV2.revision;
            final savedV2 = <CatalogMap>[];
            final v2Socket = '${temp.path}/private/c2';
            final disabledV2Proxy = buildProxy(
              copyCatalog(prepV2.data),
              unattended: true,
              onSaveCatalog: savedV2.add,
            );
            addTearDown(disabledV2Proxy.dispose);
            final v2Server = await HeadlessServer.bind(
              v2Socket,
              HeadlessControl(disabledV2Proxy.request, unattended: true).request,
            );
            addTearDown(v2Server.close);

            final deniedSelect = await runCli(
              dart,
              v2Socket,
              ['call', 'selectPolicyMember', '-'],
              stdinJson: jsonEncode({
                'id': preGroupId,
                'memberId': 'mB',
                'expectedRevision': preRev,
              }),
            );
            expect(deniedSelect.code, 1);
            expect(deniedSelect.body, {
              'success': false,
              'error': 'policy_runtime_unsupported',
            });
            expect(savedV2, isEmpty);
            final checkGroup = await runCli(dart, v2Socket, ['groups', 'show', preGroupId]);
            expect(checkGroup.code, 0);
            expect(catalogMap(checkGroup.body['data'])['revision'], preRev);
            expect(
              catalogMap(catalogMap(checkGroup.body['data'])['group'])['selectedMemberId'],
              'mA',
            );

            // R2 #2: Even with policyGroupsEnabled: true, structured `call selectPolicyMember`
            // must NOT accept `revision` as a substitute for omitted or null `expectedRevision`.
            final enabledSocket = '${temp.path}/private/c3';
            final enabledV2Proxy = buildProxy(
              copyCatalog(prepV2.data),
              unattended: true,
              policyGroupsEnabled: true,
            );
            addTearDown(enabledV2Proxy.dispose);
            final enabledServer = await HeadlessServer.bind(
              enabledSocket,
              HeadlessControl(enabledV2Proxy.request, unattended: true).request,
            );
            addTearDown(enabledServer.close);

            for (final badPayload in [
              {'id': preGroupId, 'memberId': 'mB', 'revision': preRev},
              {
                'id': preGroupId,
                'memberId': 'mB',
                'expectedRevision': null,
                'revision': preRev,
              },
            ]) {
              final rejected = await runCli(
                dart,
                enabledSocket,
                ['call', 'selectPolicyMember', '-'],
                stdinJson: jsonEncode(badPayload),
              );
              expect(rejected.code, 1);
              expect(rejected.body['error'], 'policy_revision_conflict');
            }
            // Mismatched `revision` alias alongside valid `expectedRevision` fails with policy_invalid.
            final mismatchedAlias = await runCli(
              dart,
              enabledSocket,
              ['call', 'selectPolicyMember', '-'],
              stdinJson: jsonEncode({
                'id': preGroupId,
                'memberId': 'mB',
                'expectedRevision': preRev,
                'revision': preRev + 1,
              }),
            );
            expect(mismatchedAlias.code, 1);
            expect(mismatchedAlias.body['error'], 'policy_invalid');
            final afterRejected = await runCli(dart, enabledSocket, ['groups', 'show', preGroupId]);
            expect(afterRejected.code, 0);
            expect(catalogMap(afterRejected.body['data'])['revision'], preRev);
            expect(
              catalogMap(catalogMap(afterRejected.body['data'])['group'])['selectedMemberId'],
              'mA',
            );
          },
        );

        test(
          'headless daemon notices suppress localized UI prose and react to both import and state transitions',
          () async {
            void Function(String?)? importListener;
            void Function()? stateListener;
            var currentState = <String, Object?>{
              'state': 'connected',
              'usingPreviousConfig': false,
              'runningSnapshotDiverged': false,
              'policyRepairCount': 0,
            };
            final control = NativeTunnelControl(
              invoke: (method, _) async => currentState,
              importListener: (listener) => importListener = listener,
              stateListener: (listener) => stateListener = listener,
            );
            final lines = <String>[];
            await attachHeadlessDaemonNotices(
              control,
              (method, args) async => currentState,
              lines.add,
            );
            expect(lines, isEmpty);

            // Localized macOS notification text containing server/subscription names must NEVER be printed,
            // while the underlying repair transition still emits stable daemon notice codes.
            currentState = {
              'state': 'connected',
              'usingPreviousConfig': true,
              'runningSnapshotDiverged': true,
              'policyRepairCount': 1,
            };
            importListener?.call(
              'SecretExitA is gone from PrivateSub. Connected to SecretExitB.',
            );
            await Future<void>.delayed(const Duration(milliseconds: 20));
            expect(
              lines,
              [
                'notice: using_previous_config',
                'notice: policy_repair_pending',
              ],
            );
            expect(
              lines.join('\n'),
              isNot(anyOf(contains('SecretExitA'), contains('PrivateSub'), contains('SecretExitB'))),
            );

            // A stateChanged notification without an import callback also detects new repairs & state changes.
            currentState = {
              'state': 'disconnected',
              'usingPreviousConfig': true,
              'runningSnapshotDiverged': true,
              'policyRepairCount': 2,
            };
            stateListener?.call();
            await Future<void>.delayed(const Duration(milliseconds: 20));
            expect(
              lines.skip(2).toList(),
              [
                'state: disconnected',
                'notice: policy_repair_pending',
              ],
            );

            // Stable snake_case codes pass through cleanly, identifier-shaped server/subscription
            // names are suppressed, and payload-bearing notices keep only their stable code prefix.
            lines.clear();
            importListener?.call(
              [
                'SecretExitA',
                'PrivateSub',
                'other_vpn_blocked:FixtureVPN',
                'other_vpn_full_tunnel:OtherClient',
                'per_app_target_chained_kept:["FixtureApp"]',
                'per_app_target_chained:["SecretApp"]',
                'system_proxy_not_set:10891',
                'per_app_target_unresolved',
              ].join('\n'),
            );
            await Future<void>.delayed(const Duration(milliseconds: 20));
            expect(lines, [
              'notice: other_vpn_blocked',
              'notice: other_vpn_full_tunnel',
              'notice: per_app_target_chained_kept',
              'notice: per_app_target_chained',
              'notice: system_proxy_not_set',
              'notice: per_app_target_unresolved',
            ]);
            expect(
              lines.join('\n'),
              isNot(
                anyOf(
                  contains('SecretExitA'),
                  contains('PrivateSub'),
                  contains('FixtureVPN'),
                  contains('OtherClient'),
                  contains('FixtureApp'),
                  contains('SecretApp'),
                  contains('10891'),
                ),
              ),
            );
          },
        );
      },
    );
  });
}

final class _HeadlessFakeCore implements Process {
  _HeadlessFakeCore(this._handler);
  final Future<CatalogMap> Function(String method, CatalogMap payload) _handler;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();

  @override
  late final IOSink stdin = _HeadlessFakeSink((line) async {
    final req = catalogMap(jsonDecode(line));
    final res = await _handler(
      req['method']! as String,
      catalogMap(req['payload'] ?? const {}),
    );
    _output.add(utf8.encode('${jsonEncode({'success': true, 'data': res})}\n'));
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
    if (!_output.isClosed) unawaited(_output.close());
    if (!_exit.isCompleted) _exit.complete(0);
    return true;
  }
}

final class _HeadlessFakeSink implements IOSink {
  _HeadlessFakeSink(this._onLine);
  final Future<void> Function(String line) _onLine;
  final _buffer = StringBuffer();
  @override
  Encoding encoding = utf8;
  @override
  void write(Object? object) {
    _buffer.write(object);
    final text = _buffer.toString();
    final idx = text.indexOf('\n');
    if (idx >= 0) {
      final line = text.substring(0, idx);
      _buffer
        ..clear()
        ..write(text.substring(idx + 1));
      unawaited(_onLine(line));
    }
  }

  @override
  void writeln([Object? object = '']) => write('$object\n');
  @override
  void add(List<int> data) => write(utf8.decode(data));
  @override
  void addError(Object error, [StackTrace? stackTrace]) {}
  @override
  Future<void> addStream(Stream<List<int>> stream) async {}
  @override
  Future<void> close() async {}
  @override
  Future<void> get done async {}
  @override
  Future<void> flush() async {}
  @override
  void writeAll(Iterable<Object?> objects, [String separator = '']) =>
      write(objects.join(separator));
  @override
  void writeCharCode(int charCode) => write(String.fromCharCode(charCode));
}
