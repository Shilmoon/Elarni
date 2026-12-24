import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/bounded_process.dart';
import 'package:elarni/connection_diagnostics.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/diagnostics_allowlists.g.dart';
import 'package:elarni/system_proxy.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('connectionDiagnostics allowlists and redaction', () {
    test('strips unknown/sensitive keys, non-finite numbers, and wrong-typed values', () {
      const secret = 'https://secret.example/token?p=1';
      final report = connectionDiagnostics(
        platform: 'linux',
        state: 'connected',
        provider: {
          'endpoint': secret, 'password': secret, 'token': secret, 'url': secret, 'server': secret,
          'generation': 4, 'uptimeSeconds': double.nan, 'uplinkBytes': double.infinity,
          'downlinkBytes': double.negativeInfinity, 'txBytes': true, 'rxBytes': '999',
          'tcpConnections': 11, 'udpConnections': 2, 'memoryBytes': 4096,
          'metricsAvailable': true, 'resourceRecoveryRequired': 1,
          'bridgeLost': true, // Apple-only extension: excluded on desktop.
          'counters': {
            'uplinkBytes': 100, 'downlinkBytes': double.nan, 'packetsIn': double.infinity,
            'packetsOut': -double.infinity, 'activeTcpSessions': true, 'activeUdpSessions': '3',
            'heapAllocBytes': 2048, 'memoryLimitBytes': 65536,
            'droppedTcpSessions': 5, // Apple-only counter: excluded on desktop.
            'endpoint': secret,
          },
        },
        automation: {
          'enabled': true, 'policy': 'orderedFallback', 'pendingRetry': false, 'exhausted': true,
          'pathAvailable': true, 'attempts': double.nan, 'status': 'waitingForPath',
          'password': secret, 'targets': [secret],
        },
      );
      expect(jsonEncode(report), isNot(contains(secret)));
      expect(report['schemaVersion'], DiagnosticsAllowlists.schemaVersion);
      expect(report['platform'], 'linux');
      expect(report['state'], 'connected');
      expect(report['endpoint'], '[REDACTED]');
      expect(report['provider'], {
        'generation': 4, 'tcpConnections': 11, 'udpConnections': 2,
        'memoryBytes': 4096, 'metricsAvailable': true,
        'counters': {'uplinkBytes': 100, 'heapAllocBytes': 2048, 'memoryLimitBytes': 65536},
      });
      final recovery = report['recovery']! as Map<String, Object?>;
      expect(recovery['policy'], 'orderedFallback');
      expect(recovery['lastResult'], 'waitingForPath');
      expect(recovery.containsKey('attempts'), isFalse);
    });

    test('bounds recentIssues to 8 and preserves supported desktop and wintun codes', () {
      final report = connectionDiagnostics(
        platform: 'windows',
        state: 'failed',
        provider: const {},
        automation: const {'attempts': 3, 'policy': 'lowestLatency'},
        issueCodes: const [
          'permission_denied', 'vpn_wintun_failed_126', 'unknown_custom_error', 'busy',
          'storage_unavailable', 'vpn_firewall_unavailable', 'vpn_guard_busy',
          'per_app_proxy_own_port', 'assets_missing', 'missing_geodata',
        ],
      );
      expect(report['recentIssues'], [
        'permission_denied', 'vpn_wintun_failed_126', 'operation_failed', 'busy',
        'storage_unavailable', 'vpn_firewall_unavailable', 'vpn_guard_busy',
        'per_app_proxy_own_port',
      ]);
      expect((report['recentIssues']! as List).length, DiagnosticsAllowlists.maxRecentIssues);
      expect((report['recovery']! as Map)['attempts'], 3);

      for (final code in supportIssueCodes) {
        final single = connectionDiagnostics(
          platform: 'linux', state: 'disconnected', provider: const {},
          automation: const {}, issueCodes: [code],
        );
        expect(single['recentIssues'], [code], reason: code);
      }
      for (final state in supportStates) {
        final single = connectionDiagnostics(
          platform: 'macos', state: state, provider: const {}, automation: const {},
        );
        expect(single['state'], state, reason: state);
      }
      for (final status in DiagnosticsAllowlists.commonRecoveryStatuses) {
        final single = connectionDiagnostics(
          platform: 'linux', state: 'connected', provider: const {},
          automation: {'status': status},
        );
        expect((single['recovery']! as Map)['lastResult'], status);
      }
    });
  });

  group('unified Linux route table reader', () {
    test('GUI mode requires both families, enforces 512 KiB cap, and returns timestamp', () async {
      final fixedTime = DateTime.fromMillisecondsSinceEpoch(1700000123456);
      final ok = await readLinuxRouteTableSnapshot(
        clock: () => fixedTime,
        run: (_, args) async => ProcessResult(
          0, 0, args.first == '-4' ? 'default via 192.0.2.1 dev eth0\n' : 'default via fe80::1 dev eth0\n', '',
        ),
      );
      expect(ok['table'], 'default via 192.0.2.1 dev eth0\ndefault via fe80::1 dev eth0\n');
      expect(ok['timestamp'], closeTo(1700000123.456, 1e-6));

      final diagnosticsFailed = throwsA(
        isA<PlatformException>().having((e) => e.code, 'code', 'diagnostics_failed'),
      );
      await expectLater(
        readLinuxRouteTableSnapshot(
          run: (_, args) async => args.first == '-4'
              ? ProcessResult(0, 0, 'default via 192.0.2.1\n', '')
              : ProcessResult(0, 1, '', 'ipv6 disabled'),
        ),
        diagnosticsFailed,
      );

      final half = 'a' * (linuxRouteTableMaxBytes ~/ 2);
      final atLimit = await readLinuxRouteTableSnapshot(
        run: (_, _) async => ProcessResult(0, 0, half, ''),
      );
      expect((atLimit['table']! as String).length, linuxRouteTableMaxBytes);
      await expectLater(
        readLinuxRouteTableSnapshot(
          run: (_, args) async => ProcessResult(0, 0, args.first == '-4' ? half : '${half}x', ''),
        ),
        diagnosticsFailed,
      );
    });

    test('DesktopProxy routes Linux GUI routeTable via Dart and respects platformIO', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      const linuxChannel = MethodChannel('com.elarni/linux');
      final channelCalls = <String>[];
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(linuxChannel, (call) async {
            channelCalls.add(call.method);
            return call.method == 'takeLinks' ? {'links': const <String>[]} : <String, Object?>{};
          });
      addTearDown(
        () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(linuxChannel, null),
      );

      Future<Map<String, Object?>> fakeCatalog(String method, Map<String, Object?> _) async =>
          method == 'loadCatalog' ? {'revision': '', 'catalog': null} : {'revision': 'r1'};
      final fixedTime = DateTime.fromMillisecondsSinceEpoch(1700000500000);
      final guiProxy = DesktopProxy(
        corePath: '/nonexistent/elarni-core', domainPath: '/nonexistent/libelarni_domain.so',
        linux: true, clock: () => fixedTime, catalogIO: fakeCatalog,
        runRouteCommand: (_, args) async =>
            ProcessResult(0, 0, args.first == '-4' ? 'v4-route\n' : 'v6-route\n', ''),
      );
      addTearDown(guiProxy.dispose);
      expect(await guiProxy.request('routeTable'), {'table': 'v4-route\nv6-route\n', 'timestamp': 1700000500.0});
      expect(channelCalls, isNot(contains('routeTable')));

      final injectedProxy = DesktopProxy(
        corePath: '/nonexistent/elarni-core', domainPath: '/nonexistent/libelarni_domain.so',
        linux: true, catalogIO: fakeCatalog,
        platformIO: (method, _) async => method == 'routeTable' ? {'table': 'injected-table'} : {},
      );
      addTearDown(injectedProxy.dispose);
      expect(await injectedProxy.request('routeTable'), {'table': 'injected-table'});
    });

    test('daemon mode tolerates single-family failure and fails when both fail', () async {
      final v6Only = await readLinuxRouteTable(
        run: (_, args) async => args.first == '-6'
            ? ProcessResult(0, 0, 'fe80::/64 dev eth0\n', '')
            : ProcessResult(0, 1, '', 'ipv4 failed'),
      );
      expect(v6Only, 'fe80::/64 dev eth0\n');
      final v4WhenV6ThrowsPlatformException = await readLinuxRouteTable(
        run: (_, args) async => args.first == '-4'
            ? ProcessResult(0, 0, 'default via 192.0.2.1 dev eth0\n', '')
            : throw PlatformException(code: 'ipv6_unavailable'),
      );
      expect(v4WhenV6ThrowsPlatformException, 'default via 192.0.2.1 dev eth0\n');
      await expectLater(
        readLinuxRouteTable(run: (_, _) async => ProcessResult(0, 2, '', 'failed')),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'diagnostics_failed')),
      );
    });

    test('resolveLinuxIpBinary skips non-executable files and picks executable fallback', () async {
      final temp = await Directory.systemTemp.createTemp('elarni-ip-resolve-');
      addTearDown(() => temp.delete(recursive: true));
      final nonExec = File('${temp.path}/non-exec-ip')..writeAsStringSync('#!/bin/sh\n');
      final execFile = File('${temp.path}/exec-ip')..writeAsStringSync('#!/bin/sh\n');
      await Process.run('chmod', ['0644', nonExec.path]);
      await Process.run('chmod', ['0755', execFile.path]);
      expect(resolveLinuxIpBinary(candidates: [nonExec.path, execFile.path]), execFile.path);
    }, skip: Platform.isWindows);
  });

  group('bounded process cleanup and system_proxy parity', () {
    test('kills timed-out and oversized subprocesses with SIGKILL', () async {
      final temp = await Directory.systemTemp.createTemp('elarni-bounded-');
      addTearDown(() => temp.delete(recursive: true));
      final pidFile = File('${temp.path}/child.pid');

      // The limit runs out only once the child has written its pid: a busy machine may need longer to start it.
      const limit = Duration(milliseconds: 150);
      final written = () async {
        while (!pidFile.existsSync() || !pidFile.readAsStringSync().endsWith('\n')) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
      }();
      await runZoned(
        () => expectLater(
          runBoundedProcess('/bin/sh', ['-c', 'echo \$\$ > "\$1"; exec sleep 30', '--', pidFile.path],
              timeout: limit),
          throwsA(isA<TimeoutException>()),
        ),
        zoneSpecification: ZoneSpecification(
          createTimer: (self, parent, zone, duration, callback) => parent.createTimer(
            zone, duration, duration == limit ? () => unawaited(written.then((_) => callback())) : callback,
          ),
        ),
      );
      final childPid = int.parse((await pidFile.readAsString()).trim());
      var alive = true;
      for (var i = 0; i < 40 && alive; i++) {
        if ((await Process.run('kill', ['-0', '$childPid'])).exitCode != 0) alive = false;
        if (alive) await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      expect(alive, isFalse, reason: 'timed-out child $childPid survived');

      await expectLater(
        runBoundedProcess('/bin/sh', ['-c', 'head -c 4096 /dev/zero | tr "\\0" "x"'],
            timeout: const Duration(seconds: 5), maxStdoutBytes: 128),
        throwsA(isA<ProcessOutputLimitException>()),
      );
    }, skip: Platform.isWindows);

    test('LinuxSystemProxy keeps strict UTF-8 decoding and OSError timeout mapping', () async {
      await expectLater(
        runBoundedProcess('/bin/sh', ['-c', 'printf "\\377\\376bad"'], stdoutEncoding: utf8),
        throwsA(isA<FormatException>()),
      );
      final permissive = await runBoundedProcess(
        '/bin/sh', ['-c', 'printf "\\377\\376ok"'], stdoutEncoding: const Utf8Codec(allowMalformed: true),
      );
      expect(permissive.stdout, contains('ok'));

      final proxy = LinuxSystemProxy(
        const {}, run: (_, _) => Completer<ProcessResult>().future,
        timeout: const Duration(milliseconds: 50),
      );
      await expectLater(
        proxy.read(),
        throwsA(isA<OSError>().having((e) => e.message, 'message', contains('timed out'))),
      );
    }, skip: Platform.isWindows);
  });
}
