import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/headless.dart';
import 'package:elarni/tunnel_channel.dart'
    show NativeTunnelControl, recordingBuild;
import 'package:elarni/windows_private_directory.dart';
import 'support/subscription_domain.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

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
        return {'method': method};
      });
      for (final method in headlessMethods) {
        await control.request({
          'command': 'call',
          'method': method,
          'arguments': {
            'content': 'synthetic',
            'source': 'camera',
            'destination': '${Directory.systemTemp.path}/recording.zip',
          },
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
            return settingsPlanDomain(operation, payload);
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
        confirmLink: (_) async => true,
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

  test('partial settings preserve the controller contract', () async {
    final calls = <CatalogMap>[];
    final control = HeadlessControl((method, args) async {
      calls.add({'method': method, ...args});
      return method == 'tunnelSettings'
          ? {'socksPort': 1080, 'httpPort': 8080}
          : {};
    });
    await control.request({
      'command': 'settings',
      'settings': {'httpPort': 8081},
    });
    expect(calls.last, {
      'method': 'updateTunnelSettings',
      'socksPort': 1080,
      'httpPort': 8081,
    });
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
      HeadlessServer? server;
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
          final packageFile = File('.dart_tool/package_config.json').absolute;
          final packages =
              jsonDecode(await packageFile.readAsString())['packages'] as List;
          final flutter = packages.singleWhere((p) => p['name'] == 'flutter');
          final dart =
              Directory.fromUri(
                    packageFile.uri.resolve(flutter['rootUri'] as String),
                  ).parent.parent.uri
                  .resolve(
                    'bin/cache/dart-sdk/bin/dart${Platform.isWindows ? '.exe' : ''}',
                  )
                  .toFilePath();
          final process = await Process.start(dart, [
            'bin/elarni.dart',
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
            'bin/elarni.dart',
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
}
