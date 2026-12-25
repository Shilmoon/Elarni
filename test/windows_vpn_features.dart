// Explicit real-Windows acceptance; run elevated with synthetic routes only.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/tunnel_channel.dart';
import 'windows_proxy_integration.dart' as fixture;

void main() {
  test(
    'per-app TUN routing, repair and the VPN service preserve TCP UDP IPv4 IPv6 behavior',
    () async {
      final (:environment, :target) = await _prepare();
      final udp = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      udp.listen((event) {
        if (event == RawSocketEvent.read) {
          final packet = udp.receive();
          if (packet != null)
            udp.send(packet.data, packet.address, packet.port);
        }
      });
      addTearDown(udp.close);
      final upstreamPort = await fixture.freePort();
      // A SOCKS5 proxy on this machine for a per-app proxy target.
      final localProxyPort = await fixture.freePort();
      await _startCore(environment, {
        // localhost resolves to ::1 first.
        'inbounds': [
          _vlessInbound('127.0.0.1', upstreamPort),
          _vlessInbound('::1', upstreamPort),
          {
            'listen': '127.0.0.1',
            'port': localProxyPort,
            'protocol': 'socks',
            'settings': {'udp': true},
          },
        ],
        'outbounds': [
          _redirect(target.port, tag: 'tcp'),
          _redirect(udp.port, tag: 'udp'),
        ],
        'routing': {
          'rules': [
            {'type': 'field', 'network': 'udp', 'outboundTag': 'udp'},
          ],
        },
      });
      final (:backend, :children) = _startBackend(environment);
      var settings = (await backend.control.tunnelSettings()).copyWith(
        socksPort: await fixture.freePort(),
        includedRoutes: ['198.18.77.2/32', '2001:db8:77::2/128'],
      );
      await backend.control.updateTunnelSettings(settings);
      final imported = await backend.control.importClientProfiles(
        content:
            'vless://${fixture.userID}@127.0.0.1:$upstreamPort?encryption=none&security=none&type=tcp#PerAppFixture',
      );
      final id = imported.snapshot.subscriptions.single.nodes.single.id;
      await backend.control.selectNode(id);

      Future<void> traffic(bool expected) async {
        for (final host in ['198.18.77.2', '2001:db8:77::2']) {
          final client = HttpClient()
            ..connectionTimeout = const Duration(seconds: 2)
            ..findProxy = (_) => 'DIRECT';
          var received = false;
          try {
            final request = await client.getUrl(
              Uri(
                scheme: 'http',
                host: host,
                port: target.port,
                path: '/fixture',
              ),
            );
            final response = await request.close().timeout(
              const Duration(seconds: 2),
            );
            received =
                response.statusCode == 200 &&
                await response.transform(utf8.decoder).join() == fixture.body;
          } on SocketException {
          } on HttpException {
          } on TimeoutException {
          } finally {
            client.close(force: true);
          }
          expect(
            received,
            expected,
            reason:
                'TCP $host ${settings.perAppMode} ${settings.perAppProcesses} ${settings.perAppTargets}',
          );
          final address = InternetAddress(host);
          final socket = await RawDatagramSocket.bind(
            address.type == InternetAddressType.IPv6
                ? InternetAddress.anyIPv6
                : InternetAddress.anyIPv4,
            0,
          );
          final reply = Completer<List<int>>();
          final listener = socket.listen(
            (event) {
              if (event == RawSocketEvent.read) {
                final packet = socket.receive();
                if (packet != null && !reply.isCompleted)
                  reply.complete(packet.data);
              }
            },
            onError: (Object _) {
              if (!reply.isCompleted) reply.complete([]);
            },
          );
          try {
            final bytes = utf8.encode(fixture.body);
            socket.send(bytes, address, udp.port);
            expect(
              await reply.future.timeout(
                const Duration(seconds: 2),
                onTimeout: () => [],
              ),
              expected ? bytes : isEmpty,
              reason:
                  'UDP $host ${settings.perAppMode} ${settings.perAppProcesses} ${settings.perAppTargets}',
            );
          } finally {
            socket.close();
            await listener.cancel();
          }
        }
      }

      expect(await backend.control.connect(), 'connected');
      final owner = await _tunnelBroker(children);
      var ownerExited = false;
      unawaited(owner.exitCode.then((_) => ownerExited = true));
      await traffic(true);
      // The elevated helper runs this core; its lines reach the app through the pipe, redacted.
      var logs = await backend.control.readLogs();
      for (var attempt = 0; attempt < 50; attempt++) {
        if ((logs['entries']! as List).any(
          (line) => '${(line as Map)['text']}'.endsWith(' started'),
        )) {
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 100));
        logs = await backend.control.readLogs();
      }
      expect([
        for (final line in logs['entries']! as List) (line as Map)['text'],
      ], contains(endsWith(' started')));
      expect(jsonEncode(logs), isNot(contains(fixture.userID)));
      // The VPN blocks DNS outside the tunnel, where latency tests of other
      // servers run, so their hostnames must not be resolved there.
      final hostname = await backend.control.importClientProfiles(
        content:
            'vless://${fixture.userID}@localhost:$upstreamPort?encryption=none&security=none&type=tcp#HostnameFixture',
      );
      printOnFailure('Reached: hostname server latency test');
      // Local imports share one source, so it also holds the first fixture.
      final other = hostname.snapshot.subscriptions.last.nodes
          .singleWhere((node) => node.name == 'HostnameFixture')
          .id;
      final latency = await backend.control.pingNode(
        other,
        protocol: 'proxy',
        method: 'GET',
        mode: 'default',
        timeout: 5,
        url: 'http://198.18.77.2:${target.port}/fixture',
        expectedStatus: 200,
        expectedBody: fixture.body,
      );
      expect(latency.status, 'success');
      final executable = Platform.resolvedExecutable;
      for (final testCase in [
        ('proxyOnly', executable, true),
        ('proxyOnly', executable.toUpperCase(), true),
        ('proxyOnly', '${File(executable).parent.path.toUpperCase()}/', true),
        ('proxyOnly', 'elarni-unmatched-fixture.exe', false),
        ('bypass', executable.split(Platform.pathSeparator).last, false),
        (
          'bypass',
          executable.split(Platform.pathSeparator).last.toUpperCase(),
          false,
        ),
        ('bypass', 'elarni-unmatched-fixture.exe', true),
      ]) {
        settings = settings.copyWith(
          perAppMode: testCase.$1,
          perAppProcesses: [testCase.$2],
        );
        await backend.control.updateTunnelSettings(settings);
        await traffic(testCase.$3);
        if (testCase.$1 == 'proxyOnly') {
          // Failover health must test the proxy even when Elarni is unlisted.
          printOnFailure('Reached: Only-listed health check ${testCase.$2}');
          final health = await backend.control.pingNode(
            id,
            protocol: 'activeProxy',
            method: 'GET',
            mode: 'default',
            timeout: 5,
            url: 'http://198.18.77.2:${target.port}/fixture',
            expectedStatus: 200,
            expectedBody: fixture.body,
          );
          expect(health.status, 'success', reason: 'health ${testCase.$2}');
        }
      }
      // A listed app's own target overrides its mode: another server, a local
      // proxy and Follow routing reach the targets; Direct and Block do not.
      for (final testCase in [
        ('proxyOnly', 'direct', false),
        ('proxyOnly', 'block', false),
        ('bypass', 'routing', true),
        ('bypass', 'node:$other', true),
        ('bypass', 'proxy:socks5://127.0.0.1:$localProxyPort', true),
      ]) {
        settings = settings.copyWith(
          perAppMode: testCase.$1,
          perAppProcesses: [executable],
          perAppTargets: {executable: testCase.$2},
        );
        await backend.control.updateTunnelSettings(settings);
        await traffic(testCase.$3);
      }
      settings = settings.copyWith(
        perAppMode: 'bypass',
        perAppProcesses: ['elarni-unmatched-fixture.exe'],
        perAppTargets: const {},
      );
      await backend.control.updateTunnelSettings(settings);
      expect(ownerExited, isFalse);
      await backend.control.repairTunnel();
      expect(await backend.control.state(), 'disconnected');
      expect(await owner.exitCode.timeout(const Duration(seconds: 10)), 0);
      expect((await backend.control.subscriptions()).selectedNodeId, id);
      expect(await backend.control.connect(), 'connected');
      expect((await _tunnelBroker(children)).pid, isNot(owner.pid));
      await traffic(true);
      // Through the VPN service the helper runs as SYSTEM in session 0, with no
      // prompt, and still names its adapter after this session.
      final account =
          '${(await Process.run('whoami', ['/user', '/fo', 'csv', '/nh'])).stdout}'
              .trim()
              .split(',')
              .last
              .replaceAll('"', '');
      Future<int> vpnService(String change) async => (await Process.run(_core, [
        '--vpn-service',
        change,
        account,
      ])).exitCode;
      addTearDown(() => vpnService('remove'));
      Future<String> powershell(String command) async =>
          '${(await Process.run('powershell', ['-NoProfile', '-NonInteractive', '-Command', command])).stdout}'
              .trim();
      await backend.control.repairTunnel();
      expect(await vpnService('add'), 0);
      expect((await backend.control.systemInfo())['vpnService'], isTrue);
      expect(await backend.control.connect(), 'connected');
      var helpers = <Object?>[];
      for (var attempt = 0; attempt < 50; attempt++) {
        // The previous broker's helper exits once it sees that broker gone.
        helpers =
            jsonDecode(
                  await powershell(
                    // The SID, not the account name, which Windows localizes.
                    r"ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'elarni-core.exe' -and $_.CommandLine -like '*--vpn-child*' } | ForEach-Object { [pscustomobject]@{ session = $_.SessionId; owner = (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid } })",
                  ),
                )
                as List;
        if (helpers.length == 1) break;
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect(helpers, [
        {'session': 0, 'owner': 'S-1-5-18'},
      ]);
      final session = await powershell('(Get-Process -Id $pid).SessionId');
      expect(
        await powershell("(Get-NetAdapter -Name 'elarni-tun-$session').Status"),
        'Up',
      );
      await traffic(true);
      final replacement = await _tunnelBroker(children);
      await backend.dispose();
      expect(
        await replacement.exitCode.timeout(const Duration(seconds: 10)),
        0,
      );
      // Turning it off for the last allowed account deletes the service.
      expect(await vpnService('remove'), 0);
      expect(
        (await Process.run('sc.exe', ['query', 'ElarniVPN'])).exitCode,
        1060,
      );
    },
    timeout: const Timeout(Duration(seconds: 300)),
  );

  // The core of the tunnel's elevated owner changes servers by itself: the
  // tunnel, its adapter and the process that owns them stay through the death
  // of the server in use, and the selection follows the core.
  test(
    'the tunnel moves to the backup server without starting again',
    () async {
      final (:environment, :target) = await _prepare();
      final first = await _fixtureServer(environment, target.port),
          second = await _fixtureServer(environment, target.port);
      final page = 'http://198.18.77.2:${target.port}/fixture';
      // The app's own check of the running server asks the fixture too: no
      // public page answers through these servers.
      final (:backend, :children) = _startBackend(
        environment,
        livenessTargets: [
          {
            'id': 'fixture',
            'url': page,
            'expectedStatus': 200,
            'expectedBody': fixture.body,
          },
        ],
      );
      await backend.control.updateTunnelSettings(
        (await backend.control.tunnelSettings()).copyWith(
          socksPort: await fixture.freePort(),
          includedRoutes: ['198.18.77.2/32'],
        ),
      );
      String link(int port, String name) =>
          'vless://${fixture.userID}@127.0.0.1:$port?encryption=none&security=none&type=tcp#$name';
      final imported = await backend.control.importClientProfiles(
        content: [
          link(first.port, 'Primary'),
          link(second.port, 'Backup'),
        ].join('\n'),
      );
      final group = imported.snapshot.subscriptions.single;
      String id(String name) =>
          group.nodes.singleWhere((node) => node.name == name).id;
      await backend.control.selectNode(id('Primary'));
      await backend.control.configureAutomation(
        AutomationConfiguration(
          enabled: true,
          policy: AutomationSelectionPolicy.orderedFallback,
          subscriptionId: group.id,
          nodeIds: [id('Primary'), id('Backup')],
          targets: [
            AutomationTarget(
              id: 'fixture',
              url: page,
              expectedStatus: 200,
              expectedBody: fixture.body,
            ),
          ],
        ),
      );
      await _expectMove(
        backend,
        children,
        first.process,
        primary: id('Primary'),
        backup: id('Backup'),
        page: page,
      );
    },
    timeout: const Timeout(Duration(seconds: 180)),
  );

  // The same, to a backup under another routing profile: the core holds it
  // with the rules its own tunnel would have and changes them with the server.
  // Each profile blocks the address the other one sends through its server,
  // and the two servers have one name, which each one's own DNS section pins
  // to its own address.
  test(
    'the tunnel moves to a backup under another routing profile, with its rules',
    () async {
      final (:environment, :target) = await _prepare();
      // The backup answers at its own address only: under the first server's
      // pin nothing would answer for it.
      final first = await _fixtureServer(environment, target.port),
          second = await _fixtureServer(
            environment,
            target.port,
            listen: '127.0.0.2',
          );
      // Both profiles send the first page through their server, which is the
      // one the checks ask; each blocks one of the other two.
      String page(int host) => 'http://198.18.77.$host:${target.port}/fixture';
      final check = {
        'id': 'fixture',
        'url': page(2),
        'expectedStatus': 200,
        'expectedBody': fixture.body,
      };
      final (:backend, :children) = _startBackend(
        environment,
        livenessTargets: [check],
      );
      await backend.control.updateTunnelSettings(
        (await backend.control.tunnelSettings()).copyWith(
          socksPort: await fixture.freePort(),
          includedRoutes: [
            for (final host in [2, 3, 4]) '198.18.77.$host/32',
          ],
        ),
      );
      String server(String name, int port, String address) => jsonEncode({
        'remarks': name,
        'dns': {
          'hosts': {'node.backup.test': address},
        },
        'outbounds': [
          fixture.vlessOutbound('node.backup.test', port, tag: 'proxy'),
        ],
      });
      final feed = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => feed.close(force: true));
      feed.listen((request) async {
        request.response.write(server('Backup', second.port, '127.0.0.2'));
        await request.response.close();
      });
      final local = (await backend.control.importClientProfiles(
        content: server('Primary', first.port, '127.0.0.1'),
      )).snapshot.subscriptions.single;
      final added = await backend.control.addSubscription(
        'http://127.0.0.1:${feed.port}/feed',
      );
      final provider = added.snapshot.subscriptions
          .singleWhere((source) => source.id != local.id)
          .id;
      final primary = local.nodes.single.id;
      final backup =
          (await backend.control.refreshSubscription(
                provider,
                challenge: added.warning!.challenge,
              )).snapshot.subscriptions
              .singleWhere((source) => source.id == provider)
              .nodes
              .single
              .id;
      Future<String> route(String name, int blocked) async =>
          (await backend.control.importRouting(
            jsonEncode({
              'Name': name,
              'RemoteDNSType': 'DoU',
              'RemoteDNSIP': '1.1.1.1',
              'DomesticDNSType': 'DoU',
              'DomesticDNSIP': '8.8.8.8',
              'BlockIp': ['198.18.77.$blocked/32'],
            }),
          )).profiles.singleWhere((profile) => profile.name == name).id;
      await backend.control.assignRoutingProfile(
        local.id,
        await route('Primary route', 4),
      );
      await backend.control.assignRoutingProfile(
        provider,
        await route('Backup route', 3),
      );
      await backend.control.selectNode(primary);
      await backend.control.configureAutomation(
        AutomationConfiguration(
          enabled: true,
          policy: AutomationSelectionPolicy.orderedFallback,
          subscriptionId: local.id,
          nodeIds: [primary, backup],
          targets: [
            AutomationTarget(
              id: 'fixture',
              url: page(2),
              expectedStatus: 200,
              expectedBody: fixture.body,
            ),
          ],
        ),
      );
      await _expectMove(
        backend,
        children,
        first.process,
        primary: primary,
        backup: backup,
        page: page(2),
        beforeEnd: () async {
          // The tunnel runs under the first server's profile.
          expect(await _reaches(page(3)), isTrue);
          expect(await _reaches(page(4)), isFalse);
        },
        // A connection the first profile sends through its server tells the
        // core; the page that profile blocks answers once the backup's is the
        // one in use.
        movedOn: () async {
          await _reaches(page(3));
          return _reaches(page(4));
        },
        afterMove: () async {
          // And blocks what the profile of the server it left sent through.
          expect(await _reaches(page(3)), isFalse);
        },
      );
    },
    timeout: const Timeout(Duration(seconds: 180)),
  );
}

final _bundle = '${Directory.current.path}/build/windows/x64/runner/Release';
final _core = '$_bundle/elarni-core.exe';

// What each test starts with: the environment that keeps its cores off the
// user's cache, and the page they lead to.
Future<({Map<String, String> environment, HttpServer target})>
_prepare() async {
  expect(Platform.isWindows, isTrue);
  await fixture.guardUserAssets();
  final cache = await Directory.systemTemp.createTemp('elarni-vpn-cache-');
  addTearDown(() => cache.delete(recursive: true));
  final target = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  target.listen((request) async {
    request.response.write(fixture.body);
    await request.response.close();
  });
  addTearDown(() => target.close(force: true));
  // The fake catalog names no routing assets, so the core retires all it finds.
  return (environment: {'LOCALAPPDATA': cache.path}, target: target);
}

// The app's backend over a catalog in memory, and the processes it starts.
({DesktopProxy backend, List<Process> children}) _startBackend(
  Map<String, String> environment, {
  List<CatalogMap>? livenessTargets,
}) {
  CatalogMap? document;
  var revision = 0;
  final children = <Process>[];
  final backend = DesktopProxy(
    corePath: _core,
    domainPath: '$_bundle/elarni_domain.dll',
    platformIO: (_, _) async => {},
    catalogIO: (method, args) async {
      if (method == 'staleVPNGuard') return {'stale': false};
      if (method == 'loadCatalog')
        return {'revision': '$revision', 'catalog': document};
      expect(args['revision'], '$revision');
      document = copyCatalog(catalogMap(args['catalog']));
      return {'revision': '${++revision}'};
    },
    startProcess: (path) async {
      final process = await Process.start(path, [], environment: environment);
      children.add(process);
      return process;
    },
    livenessTargets: livenessTargets,
  );
  addTearDown(backend.dispose);
  return (backend: backend, children: children);
}

// A core that runs [config] until the test ends.
Future<Process> _startCore(
  Map<String, String> environment,
  CatalogMap config,
) async {
  final process = await Process.start(_core, [], environment: environment);
  unawaited(process.stderr.drain<void>());
  addTearDown(() async {
    await process.stdin.close();
    await process.exitCode.timeout(const Duration(seconds: 10));
  });
  // A broadcast copy keeps reading: the core streams log events after its
  // reply and exits when it cannot write them.
  final ready = process.stdout
      .transform(utf8.decoder)
      .transform(const LineSplitter())
      .asBroadcastStream()
      .first;
  process.stdin.writeln(
    jsonEncode({
      'apiVersion': 1,
      'method': 'runXrayFromJson',
      'payload': {
        'configJSON': jsonEncode({
          'log': {'loglevel': 'none'},
          ...config,
        }),
      },
    }),
  );
  await process.stdin.flush();
  expect(
    jsonDecode(await ready.timeout(const Duration(seconds: 10)))['success'],
    isTrue,
  );
  return process;
}

CatalogMap _vlessInbound(String listen, int port) => {
  'listen': listen,
  'port': port,
  'protocol': 'vless',
  'settings': {
    'clients': [
      {'id': fixture.userID},
    ],
    'decryption': 'none',
  },
};

// An outbound that leads each connection to the local [port].
CatalogMap _redirect(int port, {String? tag}) => {
  if (tag != null) 'tag': tag,
  'protocol': 'freedom',
  'settings': {
    'redirect': '127.0.0.1:$port',
    'finalRules': [
      {
        'action': 'allow',
        'ip': ['127.0.0.1/32'],
      },
    ],
  },
};

// A VLESS server on this machine that hands each connection to the page at
// [target]; it ends with the test.
Future<({Process process, int port})> _fixtureServer(
  Map<String, String> environment,
  int target, {
  String listen = '127.0.0.1',
}) async {
  final port = await fixture.freePort();
  final process = await _startCore(environment, {
    'inbounds': [_vlessInbound(listen, port)],
    'outbounds': [_redirect(target)],
  });
  return (process: process, port: port);
}

// Connects through [first], the server [primary], ends it and expects the
// tunnel on [backup] without another start. Every server leads to [page];
// [movedOn] tells whether the backup is in use, if that page alone does not.
Future<void> _expectMove(
  DesktopProxy backend,
  List<Process> children,
  Process first, {
  required String primary,
  required String backup,
  required String page,
  Future<void> Function()? beforeEnd,
  Future<bool> Function()? movedOn,
  Future<void> Function()? afterMove,
}) async {
  Future<CatalogMap?> coreStatus() async {
    final status = (await backend.control.automationStatus())['core'];
    return status == null ? null : catalogMap(status);
  }

  expect(await backend.control.connect(), 'connected');
  final helper = await _tunnelBroker(children);
  var helperExited = false;
  unawaited(helper.exitCode.then((_) => helperExited = true));
  expect(await _reaches(page), isTrue);
  final since = (await backend.control.runtimeMetrics())['connectedSince'];
  expect(since, isNotNull);
  // The owner reports the server its core uses a moment after the start.
  for (var i = 0; i < 100 && await coreStatus() == null; i++) {
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  expect(await coreStatus(), {
    'activeNodeID': primary,
    'switches': 0,
    'exhausted': false,
    'members': [
      {'nodeID': primary, 'state': 'active'},
      {'nodeID': backup, 'state': 'standby'},
    ],
  }, reason: 'the core does not hold the backup');
  await beforeEnd?.call();
  final owner = await _tunnelOwners(helper.pid);
  expect(int.tryParse(owner), isNotNull, reason: 'tunnel owners: $owner');
  printOnFailure('Reached: the server in use ends');
  await first.stdin.close();
  await first.exitCode.timeout(const Duration(seconds: 10));
  // The connections that cannot open are what tells the core.
  var moved = false;
  for (var i = 0; i < 120 && !moved; i++) {
    moved = await (movedOn?.call() ?? _reaches(page));
    if (!moved) await Future<void>.delayed(const Duration(milliseconds: 250));
  }
  expect(moved, isTrue, reason: 'status ${await coreStatus()}');
  for (
    var i = 0;
    i < 300 && (await backend.control.subscriptions()).selectedNodeId != backup;
    i++
  ) {
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  expect((await backend.control.subscriptions()).selectedNodeId, backup);
  final metrics = await backend.control.runtimeMetrics();
  expect(metrics['state'], 'connected');
  expect(metrics['connectedSince'], since);
  expect(helperExited, isFalse);
  expect(
    await _tunnelOwners(helper.pid),
    owner,
    reason: 'the tunnel was started again',
  );
  final status = (await coreStatus())!;
  expect(status['activeNodeID'], backup);
  expect(status['switches'], 1);
  expect(status['exhausted'], false);
  expect(
    [
      for (final member in catalogList(status['members']))
        catalogMap(member)['state'],
    ],
    ['failed', 'active'],
  );
  await afterMove?.call();
  expect(await _reaches(page), isTrue);
  await backend.dispose();
  expect(await helper.exitCode.timeout(const Duration(seconds: 10)), 0);
}

// Whether a new connection of an app reaches [page] through the tunnel now.
Future<bool> _reaches(String page) async {
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 2)
    ..findProxy = (_) => 'DIRECT';
  try {
    final request = await client.getUrl(Uri.parse(page));
    final response = await request.close().timeout(const Duration(seconds: 2));
    return response.statusCode == 200 &&
        await response.transform(utf8.decoder).join() == fixture.body;
  } on SocketException {
    return false;
  } on HttpException {
    return false;
  } on TimeoutException {
    return false;
  } finally {
    client.close(force: true);
  }
}

// The process that holds the tunnel, of all the app [started]. The last one may be a check of the
// connection, which the app starts beside the tunnel and kills when it quits.
Future<Process> _tunnelBroker(List<Process> started) async {
  // A copy: the app may start another check meanwhile.
  for (final process in started.reversed.toList()) {
    if ((await _tunnelOwners(process.pid)).isNotEmpty) return process;
  }
  throw StateError('No process the app started holds a tunnel');
}

// The elevated owners of the tunnels that broker started: its PID ends their
// command line. Another Elarni on the test host keeps an owner of its own.
Future<String> _tunnelOwners(int broker) async =>
    '${(await Process.run('powershell', ['-NoProfile', '-NonInteractive', '-Command', "@(Get-CimInstance Win32_Process | Where-Object { \$_.Name -eq 'elarni-core.exe' -and \$_.CommandLine -like '*--vpn-child *' -and \$_.CommandLine.TrimEnd().EndsWith(' $broker') } | ForEach-Object ProcessId) -join ','"])).stdout}'
        .trim();
