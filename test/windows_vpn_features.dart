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
      expect(Platform.isWindows, isTrue);
      final bundle =
          '${Directory.current.path}/build/windows/x64/runner/Release';
      final core = '$bundle/elarni-core.exe';
      await fixture.guardUserAssets();
      final cache = await Directory.systemTemp.createTemp('elarni-vpn-cache-');
      addTearDown(() => cache.delete(recursive: true));
      // The fake catalog names no routing assets, so the core retires all it finds.
      final environment = {'LOCALAPPDATA': cache.path};
      final target = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      target.listen((request) async {
        request.response.write(fixture.body);
        await request.response.close();
      });
      addTearDown(() => target.close(force: true));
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
      final upstream = await Process.start(core, [], environment: environment);
      unawaited(upstream.stderr.drain<void>());
      addTearDown(() async {
        await upstream.stdin.close();
        await upstream.exitCode.timeout(const Duration(seconds: 10));
      });
      // A broadcast copy keeps reading: the core streams log events after its
      // reply and exits when it cannot write them.
      final ready = upstream.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .asBroadcastStream()
          .first;
      Map<String, Object?> inbound(String listen) => {
        'listen': listen,
        'port': upstreamPort,
        'protocol': 'vless',
        'settings': {
          'clients': [
            {'id': fixture.userID},
          ],
          'decryption': 'none',
        },
      };
      Map<String, Object?> outbound(String tag, int port) => {
        'tag': tag,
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
      upstream.stdin.writeln(
        jsonEncode({
          'apiVersion': 1,
          'method': 'runXrayFromJson',
          'payload': {
            'configJSON': jsonEncode({
              'log': {'loglevel': 'none'},
              // localhost resolves to ::1 first.
              'inbounds': [
                inbound('127.0.0.1'),
                inbound('::1'),
                {
                  'listen': '127.0.0.1',
                  'port': localProxyPort,
                  'protocol': 'socks',
                  'settings': {'udp': true},
                },
              ],
              'outbounds': [
                outbound('tcp', target.port),
                outbound('udp', udp.port),
              ],
              'routing': {
                'rules': [
                  {'type': 'field', 'network': 'udp', 'outboundTag': 'udp'},
                ],
              },
            }),
          },
        }),
      );
      await upstream.stdin.flush();
      expect(
        jsonDecode(await ready.timeout(const Duration(seconds: 10)))['success'],
        isTrue,
      );
      CatalogMap? document;
      var revision = 0;
      final children = <Process>[];
      final backend = DesktopProxy(
        corePath: core,
        domainPath: '$bundle/elarni_domain.dll',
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
          final process = await Process.start(
            path,
            [],
            environment: environment,
          );
          children.add(process);
          return process;
        },
      );
      addTearDown(backend.dispose);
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
      Future<int> vpnService(String change) async => (await Process.run(core, [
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
      expect(Platform.isWindows, isTrue);
      final bundle =
          '${Directory.current.path}/build/windows/x64/runner/Release';
      final core = '$bundle/elarni-core.exe';
      await fixture.guardUserAssets();
      final cache = await Directory.systemTemp.createTemp('elarni-vpn-cache-');
      addTearDown(() => cache.delete(recursive: true));
      final environment = {'LOCALAPPDATA': cache.path};
      final target = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      target.listen((request) async {
        request.response.write(fixture.body);
        await request.response.close();
      });
      addTearDown(() => target.close(force: true));
      final first = await _fixtureServer(core, environment, target.port),
          second = await _fixtureServer(core, environment, target.port);
      final page = 'http://198.18.77.2:${target.port}/fixture';
      CatalogMap? document;
      var revision = 0;
      final children = <Process>[];
      final backend = DesktopProxy(
        corePath: core,
        domainPath: '$bundle/elarni_domain.dll',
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
          final process = await Process.start(
            path,
            [],
            environment: environment,
          );
          children.add(process);
          return process;
        },
        // The app's own check of the running server asks the fixture too: no
        // public page answers through these servers.
        livenessTargets: [
          {
            'id': 'fixture',
            'url': page,
            'expectedStatus': 200,
            'expectedBody': fixture.body,
          },
        ],
      );
      addTearDown(backend.dispose);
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
        'activeNodeID': id('Primary'),
        'switches': 0,
        'exhausted': false,
        'members': [
          {'nodeID': id('Primary'), 'state': 'active'},
          {'nodeID': id('Backup'), 'state': 'standby'},
        ],
      });
      final owner = await _tunnelOwners(helper.pid);
      expect(int.tryParse(owner), isNotNull, reason: 'tunnel owners: $owner');
      printOnFailure('Reached: the server in use ends');
      await first.process.stdin.close();
      await first.process.exitCode.timeout(const Duration(seconds: 10));
      // The connections that cannot open are what tells the core.
      var moved = false;
      for (var i = 0; i < 120 && !moved; i++) {
        moved = await _reaches(page);
        if (!moved)
          await Future<void>.delayed(const Duration(milliseconds: 250));
      }
      expect(moved, isTrue, reason: 'status ${await coreStatus()}');
      for (
        var i = 0;
        i < 300 &&
            (await backend.control.subscriptions()).selectedNodeId !=
                id('Backup');
        i++
      ) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      expect(
        (await backend.control.subscriptions()).selectedNodeId,
        id('Backup'),
      );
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
      expect(status['activeNodeID'], id('Backup'));
      expect(status['switches'], 1);
      expect(status['exhausted'], false);
      expect(
        [
          for (final member in catalogList(status['members']))
            catalogMap(member)['state'],
        ],
        ['failed', 'active'],
      );
      expect(await _reaches(page), isTrue);
      await backend.dispose();
      expect(await helper.exitCode.timeout(const Duration(seconds: 10)), 0);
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
      expect(Platform.isWindows, isTrue);
      final bundle =
          '${Directory.current.path}/build/windows/x64/runner/Release';
      final core = '$bundle/elarni-core.exe';
      await fixture.guardUserAssets();
      final cache = await Directory.systemTemp.createTemp('elarni-vpn-cache-');
      addTearDown(() => cache.delete(recursive: true));
      final environment = {'LOCALAPPDATA': cache.path};
      final target = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      target.listen((request) async {
        request.response.write(fixture.body);
        await request.response.close();
      });
      addTearDown(() => target.close(force: true));
      // The backup answers at its own address only: under the first server's
      // pin nothing would answer for it.
      final first = await _fixtureServer(core, environment, target.port),
          second = await _fixtureServer(
            core,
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
      CatalogMap? document;
      var revision = 0;
      final children = <Process>[];
      final backend = DesktopProxy(
        corePath: core,
        domainPath: '$bundle/elarni_domain.dll',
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
          final process = await Process.start(
            path,
            [],
            environment: environment,
          );
          children.add(process);
          return process;
        },
        livenessTargets: [check],
      );
      addTearDown(backend.dispose);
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
      Future<CatalogMap?> coreStatus() async {
        final status = (await backend.control.automationStatus())['core'];
        return status == null ? null : catalogMap(status);
      }

      expect(await backend.control.connect(), 'connected');
      final helper = await _tunnelBroker(children);
      var helperExited = false;
      unawaited(helper.exitCode.then((_) => helperExited = true));
      expect(await _reaches(page(2)), isTrue);
      final since = (await backend.control.runtimeMetrics())['connectedSince'];
      expect(since, isNotNull);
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
      }, reason: 'the core holds no backup under other rules');
      // The tunnel runs under the first server's profile.
      expect(await _reaches(page(3)), isTrue);
      expect(await _reaches(page(4)), isFalse);
      final owner = await _tunnelOwners(helper.pid);
      expect(int.tryParse(owner), isNotNull, reason: 'tunnel owners: $owner');
      printOnFailure('Reached: the server in use ends');
      await first.process.stdin.close();
      await first.process.exitCode.timeout(const Duration(seconds: 10));
      // A connection the first profile sends through its server tells the
      // core; the page that profile blocks answers once the backup's is the
      // one in use.
      var moved = false;
      for (var i = 0; i < 120 && !moved; i++) {
        await _reaches(page(3));
        moved = await _reaches(page(4));
        if (!moved)
          await Future<void>.delayed(const Duration(milliseconds: 250));
      }
      expect(moved, isTrue, reason: 'status ${await coreStatus()}');
      for (
        var i = 0;
        i < 300 &&
            (await backend.control.subscriptions()).selectedNodeId != backup;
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
      // And blocks what the profile of the server it left sent through.
      expect(await _reaches(page(3)), isFalse);
      expect(await _reaches(page(2)), isTrue);
      await backend.dispose();
      expect(await helper.exitCode.timeout(const Duration(seconds: 10)), 0);
    },
    timeout: const Timeout(Duration(seconds: 180)),
  );
}

// A VLESS server on this machine that hands each connection to the page at
// [target]; it ends with the test.
Future<({Process process, int port})> _fixtureServer(
  String core,
  Map<String, String> environment,
  int target, {
  String listen = '127.0.0.1',
}) async {
  final port = await fixture.freePort();
  final process = await Process.start(core, [], environment: environment);
  unawaited(process.stderr.drain<void>());
  addTearDown(() async {
    await process.stdin.close();
    await process.exitCode.timeout(const Duration(seconds: 10));
  });
  // A broadcast copy keeps reading, as for the first test's server.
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
          'inbounds': [
            {
              'listen': listen,
              'port': port,
              'protocol': 'vless',
              'settings': {
                'clients': [
                  {'id': fixture.userID},
                ],
                'decryption': 'none',
              },
            },
          ],
          'outbounds': [
            {
              'protocol': 'freedom',
              'settings': {
                'redirect': '127.0.0.1:$target',
                'finalRules': [
                  {
                    'action': 'allow',
                    'ip': ['127.0.0.1/32'],
                  },
                ],
              },
            },
          ],
        }),
      },
    }),
  );
  await process.stdin.flush();
  expect(
    jsonDecode(await ready.timeout(const Duration(seconds: 10)))['success'],
    isTrue,
  );
  return (process: process, port: port);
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

// The elevated processes that run a tunnel's core, by their IDs.
// The elevated owners of the tunnels that broker started: its PID ends their
// command line. Another Elarni on the test host keeps an owner of its own.
Future<String> _tunnelOwners(int broker) async =>
    '${(await Process.run('powershell', ['-NoProfile', '-NonInteractive', '-Command', "@(Get-CimInstance Win32_Process | Where-Object { \$_.Name -eq 'elarni-core.exe' -and \$_.CommandLine -like '*--vpn-child *' -and \$_.CommandLine.TrimEnd().EndsWith(' $broker') } | ForEach-Object ProcessId) -join ','"])).stdout}'
        .trim();
