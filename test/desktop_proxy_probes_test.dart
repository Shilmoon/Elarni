import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/routing_policy.dart';

import 'support/connected_proxy.dart';
import 'support/fake_core.dart';
import 'support/live_domain.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('a direct ICMP probe whose target cannot be read leaves the tunnel up', () async {
    for (final mode in ['compile', 'discovery', 'empty', 'blankHost', 'ipv6', 'blocked']) {
      var broken = false;
      final native = <String>[], commands = <String>[];
      final fixture = await connectedProxy(
        xrayTunEnabled: true, livenessTargets: const [], transferTargets: const [],
        onRuntimeCommand: commands.add,
        settings: (settings) => settings.copyWith(preferredIP: 'ipv4'),
        dns: mode == 'blocked' ? {'hosts': {'blocked.test': 'blocked'}} : null,
        // As after a refresh the running tunnel kept: an app's server is gone, so no server compiles.
        compiled: (_) => broken && mode == 'compile' ? throw desktopError('per_app_target_missing') : const <String, Object?>{},
        endpointsFor: (_) {
          if (!broken || mode == 'compile') return const [];
          if (mode == 'discovery') throw desktopError('native_unavailable');
          if (mode == 'empty') return [<String, Object?>{}];
          if (mode == 'ipv6') return [{'host': '::1', 'physical': true}];
          if (mode == 'blocked') return [{'host': 'blocked.test', 'physical': true}];
          return [{'host': '', 'physical': true}];
        },
        onCore: (request, _) async {
          native.add(request['method']! as String);
          if (request['method'] == 'profileHostMappings') {
            return {'success': true, 'data': {'blocked.test': {'blocked': true}}};
          }
          return {'success': true, 'data': {'milliseconds': 5}};
        },
      );
      await fixture.proxy.request('connect');
      final runtime = fixture.runtime();
      native.clear();
      broken = true;
      await expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'icmp', 'timeout': 5}), failsWith('ping_failed'), reason: mode);
      expect(commands, ['runVPN'], reason: mode);
      expect(fixture.runtime(), same(runtime), reason: mode);
      expect(native, mode == 'blocked' ? ['profileHostMappings'] : isEmpty, reason: mode);
      expect((await fixture.proxy.request('state'))['state'], 'connected', reason: mode);
      await fixture.proxy.request('disconnect');
    }
  });

  test('manual pingNode probes do not block liveness and are preempted by transfer and failover', () async {
    final manualEntered = [Completer<void>(), Completer<void>()];
    final transferSeen = Completer<void>(), failoverManual = Completer<void>();
    var manualCount = 0, livenessDuringManual = false, failHealthA = false;
    late final ({DesktopProxy proxy, CatalogMap Function() stored, FakeSessionProcess? Function() runtime, String? Function() runningNode}) fixture;
    fixture = await connectedProxy(
      livenessTargets: [{'id': 'live', 'url': 'https://liveness.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      livenessInterval: const Duration(seconds: 5),
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(seconds: 60), transferRecheck: const Duration(seconds: 1),
      automationProbeSeconds: 1, automationRetrySeconds: 1,
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        final url = payload['url'] as String?;
        if (url == 'https://manual.test/') {
          final idx = manualCount++;
          if (idx < manualEntered.length) manualEntered[idx].complete();
          else if (!failoverManual.isCompleted) failoverManual.complete();
          await proc.exitCode;
          return {'success': false, 'error': 'cancelled'};
        }
        if (url == 'https://liveness.test/') {
          if (manualCount >= 2 && !transferSeen.isCompleted) livenessDuringManual = true;
          return {'success': false, 'error': 'ping_failed'};
        }
        if (payload['transfer'] == true) {
          if (!transferSeen.isCompleted) transferSeen.complete();
          return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
        }
        if (url == 'https://health.test/' && failHealthA && fixture.runningNode() == 'node-a') {
          return {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'code': 'timeout'}}};
        }
        return {'success': true, 'data': {'delay': 10}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    final cancelled = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'));
    Future<void> manualPing() => expectLater(
      proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 10, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'}),
      cancelled,
    );
    final p1 = manualPing(), p2 = manualPing();
    await Future.wait(manualEntered.map((c) => c.future));
    await transferSeen.future.timeout(const Duration(seconds: 6));
    expect(livenessDuringManual, isTrue);
    await Future.wait([p1, p2]);

    failHealthA = true;
    await configureHealthCheck(proxy, 'orderedFallback', ['node-a', 'node-b']);
    final p3 = manualPing();
    await failoverManual.future.timeout(const Duration(seconds: 3));
    await waitUntil(() => fixture.stored()['selectedNodeId'] == 'node-b', tries: 750);
    expect(fixture.stored()['selectedNodeId'], 'node-b');
    await p3;
  });

  test('sleep cancels a manual probe queued behind the operation slot; one after wake runs', () async {
    final held = Completer<void>(), release = Completer<void>(), retried = Completer<void>();
    var transfers = 0, manualStarts = 0;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] == true) {
          // The first transfer check holds the operation slot until sleep.
          if (transfers++ == 0) {
            held.complete();
            await Future.any([release.future, proc.exitCode]);
            return {'success': false, 'error': 'cancelled'};
          }
          if (!retried.isCompleted) retried.complete();
          return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
        }
        if (payload['url'] == 'https://manual.test/') manualStarts++;
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await held.future.timeout(const Duration(seconds: 3));
    const args = {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 7, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'};
    final queued = expectLater(proxy.request('pingNode', args), throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled')));
    // The probe is now waiting for the transfer check's slot.
    await proxy.request('state');
    await proxy.handleSleep(true);
    release.complete();
    await queued;
    expect(manualStarts, 0);

    await proxy.handleSleep(false);
    // The check sleep cancelled runs again; once it has its slot, it cannot
    // preempt the fresh probe below.
    await retried.future.timeout(const Duration(seconds: 5));
    expect(await proxy.request('pingNode', args), containsPair('status', 'success'));
    expect(manualStarts, 1);
  });

  test('a sleep and wake while a manual probe waits for the catalog cancel it', () async {
    var manualStarts = 0;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: const [],
      onCore: (request, _) async {
        if (catalogMap(request['payload'] ?? {})['url'] == 'https://manual.test/') manualStarts++;
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    const args = {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 7, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'};
    // Sleep and wake arrive while the request awaits the loaded catalog.
    final asked = expectLater(proxy.request('pingNode', args), throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled')));
    await proxy.handleSleep(true);
    await proxy.handleSleep(false);
    await asked;
    expect(manualStarts, 0);
    expect(await proxy.request('pingNode', args), containsPair('status', 'success'));
    expect(manualStarts, 1);
  });

  test('probe preemption cancels direct TCP dials without killing update downloads', () async {
    final tcpEntered = Completer<void>(), proxyEntered = Completer<void>(), downloadEntered = Completer<void>();
    final tcpBlocked = Completer<void>(), releaseDownload = Completer<void>(), transferSeen = Completer<void>();
    var tcpCancelled = false, downloadKilled = false;
    final fixture = await connectedProxy(
      livenessTargets: const [], transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}], transferDelay: const Duration(seconds: 1),
      endpoints: [{'physical': true, 'host': '127.0.0.1', 'port': 443, 'supportsTcpProbe': true, 'addressPath': '/outbounds/0/settings/servers/0/address'}],
      tcpDial: (_, _) async { tcpEntered.complete(); return (connected: tcpBlocked.future, cancel: () { tcpCancelled = true; if (!tcpBlocked.isCompleted) tcpBlocked.completeError(const SocketException('cancelled')); }); },
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (request['method'] == 'downloadUpdate') { downloadEntered.complete(); unawaited(proc.exitCode.then((_) { if (!releaseDownload.isCompleted) downloadKilled = true; })); await releaseDownload.future; return {'success': true, 'data': {'path': '/tmp/update'}}; }
        if (payload['url'] == 'https://manual.test/') { proxyEntered.complete(); await proc.exitCode; return {'success': false, 'error': 'cancelled'}; }
        if (payload['transfer'] == true && !transferSeen.isCompleted) transferSeen.complete();
        return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
      },
    );
    await fixture.proxy.request('connect');
    final cancelled = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'));
    final download = fixture.proxy.request('downloadUpdate', {'assets': [{'url': 'https://example.test/app.zip'}]});
    final tcpProbe = expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'tcp', 'timeout': 15}), cancelled);
    final proxyProbe = expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 15, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'}), cancelled);
    await Future.wait([downloadEntered.future, tcpEntered.future, proxyEntered.future]);
    await transferSeen.future.timeout(const Duration(seconds: 4));
    await Future.wait([tcpProbe, proxyProbe]);
    expect((tcpCancelled, downloadKilled), (true, false));
    releaseDownload.complete();
    expect(await download, {'path': '/tmp/update'});
    expect(downloadKilled, isFalse);
  });

  test('expired manual pingNode batch does not start after an exclusive operation releases', () async {
    final opHeld = Completer<void>(), releaseOp = Completer<void>();
    var manualStarted = 0;
    final fixture = await connectedProxy(
      livenessTargets: const [], transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}], transferDelay: const Duration(milliseconds: 50),
      onCore: (request, _) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] == true) { if (!opHeld.isCompleted) opHeld.complete(); await releaseOp.future; return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}}; }
        if (payload['url'] == 'https://manual.test/') manualStarted++;
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    await fixture.proxy.request('connect');
    await opHeld.future.timeout(const Duration(seconds: 3));
    final failed = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'ping_failed'));
    final batch = [for (var i = 0; i < 3; i++) expectLater(fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 1, 'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default'}), failed)];
    await Future<void>.delayed(const Duration(milliseconds: 1200));
    releaseOp.complete(); await Future.wait(batch); await Future<void>.delayed(const Duration(milliseconds: 100));
    expect(manualStarted, 0);
  });

  // The launch ping probes every server; each core process it starts for the host mappings costs a launch.
  test('a direct probe asks the core for host mappings only when a dns.hosts rule can match its server', () async {
    for (final (rule, asks) in const [
      ('other.test', false), ('example.test', false), ('full:example.test', false), ('domain:other.test', false),
      ('*.other.test', false), ('*.probe.example.test', false), ('domain:ample.test', false),
      ('probe.example.test', true), ('full:Probe.Example.test.', true), ('domain:example.test', true),
      ('domain:probe.example.test', true), ('*.example.test', true), ('full:*.example.test', true),
      ('geosite:other', true), ('ext:other.dat:code', true), ('keyword:other', true), ('regexp:other', true),
      ('dotless:other', true), ('b\u00fccher.test', true),
    ]) {
      final methods = <String>[];
      final fixture = await connectedProxy(
        dns: {'hosts': {rule: '192.0.2.7'}},
        livenessTargets: const [], transferTargets: const [],
        tcpDial: (_, _) async => (connected: Future<void>.value(), cancel: () {}),
        endpoints: [{'physical': true, 'supportsTcpProbe': true, 'host': 'probe.example.test', 'port': 443, 'addressPath': '/outbounds/0/settings/servers/0/address', 'addresses': ['192.0.2.8']}],
        onCore: (request, _) async {
          methods.add(request['method'] as String);
          return {'success': true, 'data': <String, Object?>{}};
        },
      );
      await fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'tcp', 'timeout': 2});
      expect(methods.where((method) => method == 'profileHostMappings').length, asks ? 1 : 0, reason: rule);
      await fixture.proxy.dispose();
    }
  });

  // Each test of a large catalog sent all of it to a new isolate.
  test('a direct probe compiles its server alone, with the servers its apps are sent through', () async {
    final sent = <Object?, Set<Object?>>{};
    final fixture = await connectedProxy(
      nodes: [for (var i = 0; i < 9; i++) 'node-$i', 'node-a', 'node-b'],
      livenessTargets: const [], transferTargets: const [],
      xrayTunEnabled: true,
      settings: (settings) => settings.copyWith(perAppMode: 'bypass', perAppProcesses: ['/opt/one'], perAppTargets: {'/opt/one': 'node:node-7'}),
      tcpDial: (_, _) async => (connected: Future<void>.value(), cancel: () {}),
      endpoints: [{'physical': true, 'supportsTcpProbe': true, 'host': '192.0.2.8', 'port': 443}],
      onCompile: (payload) => sent[payload['nodeId']] = {
        for (final source in catalogList(catalogMap(payload['catalog'])['subscriptions']))
          for (final node in catalogList(source['nodes'])) node['id'],
      },
      onCore: (request, _) async => {'success': true, 'data': <String, Object?>{}},
    );
    await fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': 'tcp', 'timeout': 2});
    expect(sent, {'node-b': {'node-b', 'node-7'}});
  });

  test('a direct probe through the real library dials the first hop of what its server compiles to', () async {
    CatalogMap server(String id, List<CatalogMap> outbounds) => {'id': id, 'name': id, 'format': 'xrayProfile', 'configurationRevision': 'rev-$id', 'config': {'outbounds': outbounds}};
    CatalogMap vless(String tag, String address, int port, {String? through}) => {
      'tag': tag, 'protocol': 'vless',
      'settings': {'vnext': [{'address': address, 'port': port, 'users': [{'id': '11111111-1111-4111-8111-111111111111', 'encryption': 'none'}]}]},
      'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {'serverName': 'sni.example.test'}, if (through != null) 'sockopt': {'dialerProxy': through}},
    };
    final catalog = DesktopCatalog(
      {
        ...DesktopCatalog.empty(), 'version': 2, 'revision': 1, 'policyBindings': <Object?>[], 'selectedNodeId': 'plain',
        'subscriptions': [
          {'id': 'a', 'name': 'A', 'url': 'https://provider.test/a', 'format': 'source', 'status': 'ready', 'hiddenNodes': <Object?>[], 'nodes': [
            server('plain', [vless('proxy', '192.0.2.1', 1081)]),
            server('chained', [vless('proxy', '192.0.2.2', 1082, through: 'entry'), vless('entry', '192.0.2.3', 1083)]),
            server('named', [vless('proxy', 'named.example.test', 1084)]),
          ]},
          {'id': 'b', 'name': 'B', 'format': 'source', 'status': 'ready', 'hiddenNodes': <Object?>[], 'nodes': [
            server('member', [vless('proxy', '192.0.2.5', 1085)]), server('app', [vless('proxy', '192.0.2.6', 1086)]),
          ]},
        ],
        'policyGroups': [{'id': 'g', 'name': 'G', 'strategy': 'select', 'selectedMemberId': 'm', 'members': [{'id': 'm', 'server': {'subscriptionId': 'b', 'nodeId': 'member'}}]}],
      },
      (_, _) async => {}, liveDomain, releaseCheckpoint: PolicyReleaseCheckpoint.groups,
    );
    // The library takes only a path of the platform the proxy runs for.
    final program = Platform.isLinux ? '/opt/one' : r'C:\Apps\one.exe';
    catalog.data['settings'] = catalog.settings.copyWith(xrayTunEnabled: true, perAppMode: 'bypass', perAppProcesses: [program], perAppTargets: {program: 'node:app'}).toMap();
    final route = catalog.importRouting(jsonEncode({
      'Name': 'Work', 'GlobalProxy': 'true', 'RemoteDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1', 'DomesticDNSType': 'DoU', 'DomesticDNSIP': '8.8.8.8',
      'DnsHosts': {'named.example.test': '192.0.2.4'},
    }), policy: {
      'version': 1,
      'rules': [
        {'kind': 'custom', 'id': 'r', 'domains': ['domain:corp.example'], 'target': {'kind': 'group', 'groupId': 'g'}},
        {'kind': 'builtin', 'action': 'block'}, {'kind': 'builtin', 'action': 'direct'}, {'kind': 'builtin', 'action': 'proxy'},
      ],
    });
    // One subscription has the route, the other none.
    catalog.data['assignments'] = {'a': route};
    var committed = copyCatalog(catalog.data), revision = 1, named = '192.0.2.4';
    final dialed = <String>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core', domainPath: liveDomainPath, domainSync: liveDomain, releaseCheckpoint: PolicyReleaseCheckpoint.groups, livenessTargets: const [],
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') return {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}};
        if (method == 'saveCatalog') committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed']));
        return {'revision': '${++revision}'};
      },
      platformIO: (_, _) async => {},
      tcpDial: (address, port) async { dialed.add('${address.address}:$port'); return (connected: Future<void>.value(), cancel: () {}); },
      startProcess: (_) async => FakeSessionProcess((request) async => {
        'success': true,
        'data': switch (request['method']) {
          'policyCapabilities' => {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0},
          'profileHostMappings' => {'named.example.test': {'addresses': [named]}},
          'importClientProfiles' => {'profiles': [server('edited', [vless('proxy', '192.0.2.7', 1087)])]},
          _ => <String, Object?>{},
        },
      }),
    );
    addTearDown(proxy.dispose);
    Future<void> test(String id) => proxy.request('pingNode', {'nodeId': id, 'protocol': 'tcp', 'timeout': 5});
    for (final id in ['plain', 'chained', 'named', 'member', 'app']) {
      await test(id);
    }
    expect(dialed, ['192.0.2.1:1081', '192.0.2.3:1083', '192.0.2.4:1084', '192.0.2.5:1085', '192.0.2.6:1086']);
    // An edited server is compiled again.
    await proxy.request('updateNodeConfig', {'nodeId': 'member', 'content': 'edited'});
    dialed.clear();
    await test('member');
    expect(dialed, ['192.0.2.7:1087']);
    // So is one that was hidden while its route's DNS changed.
    await test('named');
    await proxy.request('deleteNode', {'nodeId': 'named'});
    await proxy.request('updateRoutingProfile', {
      'id': route, 'policy': catalog.route(route!)['policy'],
      'content': jsonEncode({'Name': 'Work', 'GlobalProxy': 'true', 'DnsHosts': {'named.example.test': '192.0.2.9'}}),
    });
    named = '192.0.2.9';
    await proxy.request('showNode', {'nodeId': 'named'});
    dialed.clear();
    await test('named');
    expect(dialed, ['192.0.2.9:1084']);
  });

  test('a proxy test goes to its server past every rule of its route', () async {
    CatalogMap server(String id, {List<Object?> rules = const []}) => {
      'id': id, 'name': id, 'format': 'xrayProfile', 'configurationRevision': 'rev-$id',
      'config': {
        'outbounds': [
          {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '192.0.2.1', 'port': 1080}]}},
          {'tag': 'direct', 'protocol': 'freedom'},
        ],
        if (rules.isNotEmpty) 'routing': {'rules': rules},
      },
    };
    final catalog = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, liveDomain);
    catalog.putSource({
      'id': 'a', 'name': 'A', 'format': 'source', 'status': 'ready',
      'nodes': [
        server('listed'),
        server('own', rules: [{'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'direct'}]),
      ],
    });
    // Unlisted traffic goes direct, and so does the address of the test page.
    catalog.data['assignments'] = {
      'a': catalog.importRouting(jsonEncode({'Name': 'Work', 'GlobalProxy': 'false', 'DirectIp': ['198.51.100.0/24']})),
    };
    var committed = copyCatalog(catalog.data), revision = 1;
    final configs = <CatalogMap>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core', domainPath: liveDomainPath, domainSync: liveDomain, livenessTargets: const [],
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') return {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}};
        if (method == 'saveCatalog') committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed']));
        return {'revision': '${++revision}'};
      },
      platformIO: (_, _) async => {},
      startProcess: (_) async => FakeSessionProcess((request) async {
        if (request['method'] == 'ping') {
          configs.add(catalogMap(jsonDecode(catalogMap(request['payload'])['configJSON']! as String)));
          return {'success': true, 'data': {'delay': 5}};
        }
        return {'success': true, 'data': <String, Object?>{}};
      }),
    );
    addTearDown(proxy.dispose);
    for (final id in ['listed', 'own']) {
      await proxy.request('pingNode', {'nodeId': id, 'protocol': 'proxy', 'method': 'GET', 'mode': 'default', 'timeout': 5, 'url': 'http://198.51.100.1/'});
    }
    expect(configs, hasLength(2));
    for (final config in configs) {
      // The tunnel's own addresses stay blocked ahead of it.
      final rule = catalogList(catalogMap(config['routing'])['rules']).firstWhere((rule) => rule['outboundTag'] != 'elarni-block');
      expect(rule, {'type': 'field', 'network': 'tcp,udp', 'inboundTag': ['elarni-socks'], 'outboundTag': 'proxy'});
    }
  });

  // Above 2,048 servers the remembered ones were all dropped, over and over.
  test('testing every server again compiles only those that changed', () async {
    final nodes = ['node-a', for (var i = 0; i < 2100; i++) 'node-$i'];
    final compiled = <Object?>[];
    final fixture = await connectedProxy(
      nodes: nodes, sourceURL: 'https://provider.test/feed',
      livenessTargets: const [], transferTargets: const [],
      tcpDial: (_, _) async => (connected: Future<void>.value(), cancel: () {}),
      endpoints: [{'physical': true, 'supportsTcpProbe': true, 'host': '192.0.2.8', 'port': 443}],
      onCompile: (payload) => compiled.add(payload['nodeId']),
      onCore: (request, _) async => {'success': true, 'data': <String, Object?>{}},
    );
    Future<void> test(Iterable<String> ids) async {
      compiled.clear();
      for (final id in ids) {
        await fixture.proxy.request('pingNode', {'nodeId': id, 'protocol': 'tcp', 'timeout': 2});
      }
    }

    await test(nodes);
    expect(compiled, nodes);
    await test(nodes);
    expect(compiled, isEmpty);
    // A server that left the catalog is forgotten: back in it, it compiles again.
    await fixture.proxy.request('deleteNode', {'nodeId': 'node-5'});
    await test(nodes.where((id) => id != 'node-5'));
    expect(compiled, isEmpty);
    await fixture.proxy.request('showNode', {'nodeId': 'node-5'});
    await fixture.proxy.request('renameNode', {'nodeId': 'node-6', 'name': 'Renamed'});
    await test(nodes);
    expect(compiled, ['node-5']);
  });

  test('transfer check preempts manual probe preparation DNS workers before lookup releases', () async {
    for (final stalledMethod in ['lookupHost', 'profileHostMappings']) {
      final workerEntered = Completer<void>(), releaseWorker = Completer<void>(), transferSeen = Completer<void>();
      var workerKilled = false;
      final fixture = await connectedProxy(
        xrayTunEnabled: true,
        replyTimeout: const Duration(seconds: 15),
        dns: stalledMethod == 'profileHostMappings' ? {'hosts': {'domain:example.test': '1.2.3.4'}} : null,
        livenessTargets: const [],
        transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
        transferDelay: const Duration(milliseconds: 300),
        endpointsFor: (nodeId) => nodeId == 'node-b'
            ? [{'physical': true, 'host': 'probe.example.test', 'port': 443, 'addressPath': '/outbounds/0/settings/servers/0/address', if (stalledMethod == 'profileHostMappings') 'dnsSection': 0}]
            : const [],
        onCore: (request, proc) async {
          final method = request['method'] as String;
          final payload = catalogMap(request['payload'] ?? {});
          if (method == stalledMethod) {
            if (!workerEntered.isCompleted) workerEntered.complete();
            unawaited(proc.exitCode.then((_) {
              if (!releaseWorker.isCompleted) workerKilled = true;
            }));
            await Future.any([releaseWorker.future, proc.exitCode]);
            return {'success': true, 'data': stalledMethod == 'lookupHost' ? {'addresses': ['203.0.113.10']} : {}};
          }
          if (payload['transfer'] == true && !transferSeen.isCompleted) transferSeen.complete();
          return {'success': true, 'data': {'delay': 5, 'verdict': 'ok'}};
        },
      );
      await fixture.proxy.request('connect');
      final cancelled = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled'));
      final probe = expectLater(
        fixture.proxy.request('pingNode', {
          'nodeId': 'node-b', 'protocol': 'proxy', 'timeout': 15,
          'url': 'https://manual.test/', 'method': 'GET', 'mode': 'default',
        }),
        cancelled,
      );
      await workerEntered.future.timeout(const Duration(seconds: 3));
      await transferSeen.future.timeout(const Duration(seconds: 3));
      expect(releaseWorker.isCompleted, isFalse);
      await probe;
      expect(workerKilled, isTrue);
      releaseWorker.complete();
      await fixture.proxy.dispose();
    }
  });

  // A page that hangs until its worker is killed, or for 2 s as a frozen
  // path does for 8 s. [killed] tells which.
  Future<Map<String, Object?>> hang(FakeSessionProcess proc, [Completer<bool>? killed]) async {
    final ended = await Future.any([
      proc.exitCode.then((_) => true),
      Future<bool>.delayed(const Duration(seconds: 2), () => false),
    ]);
    if (killed?.isCompleted == false) killed!.complete(ended);
    return {'success': false, 'error': 'timeout'};
  }

  test('a server pick ends a hanging transfer check instead of waiting for it', () async {
    final hanging = Completer<void>(), killed = Completer<bool>(), pages = <Object?>[];
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}, {'id': 'ty', 'url': 'https://transfer2.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        pages.add(payload['url']);
        if (!hanging.isCompleted) hanging.complete();
        return hang(proc, killed);
      },
    );
    await fixture.proxy.request('connect');
    await hanging.future.timeout(const Duration(seconds: 5));
    await fixture.proxy.request('selectNode', {'id': 'node-b'});
    expect(await killed.future, isTrue);
    expect(fixture.runningNode(), 'node-b');
    // The ended check started no second page.
    expect(pages, ['https://transfer.test/']);
  });

  test('configureAutomation ends a hanging transfer check, which counts no stall and runs again', () async {
    final hanging = Completer<void>(), killed = Completer<bool>();
    var checks = 0;
    final fixture = await connectedProxy(
      // A pass speaks only for a server known to name no resolver.
      domainSync: (op, payload) => op == 'profileEndpoints' ? {'probeLanes': const <String>[], 'endpoints': const <Object>[]} : liveDomain(op, payload),
      livenessTargets: [{'id': 'live', 'url': 'https://liveness.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      transferRecheck: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        // The first check stalls, the second hangs, the third stalls again.
        if (++checks == 2) {
          hanging.complete();
          return hang(proc, killed);
        }
        return {'success': true, 'data': {'delay': 5, 'verdict': 'stalled'}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await hanging.future.timeout(const Duration(seconds: 10));
    await proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': false, 'policy': 'fixed', 'subscriptionID': '', 'nodeIDs': <String>[], 'targets': <Object>[],
    });
    expect(await killed.future, isTrue);
    // One stall: the ended check added none.
    expect(await proxy.request('state'), {'state': 'connected', 'liveness': 'ok'});
    // Nor did it end the run, or wait 15 min: the next check confirms the stall.
    await waitUntil(() async => (await proxy.request('state'))['liveness'] == 'stalled', tries: 250);
    expect((checks, (await proxy.request('state'))['liveness']), (3, 'stalled'));
  });

  test('recovery settings that could not be saved leave a health check due', () async {
    for (final reason in ['storage_failed', 'busy']) {
      final again = Completer<void>(), saving = Completer<void>(), release = Completer<void>();
      var checks = 0;
      Future<void> Function()? onSave;
      final fixture = await connectedProxy(
        livenessTargets: const [], transferTargets: const [],
        onSave: () async => onSave?.call(),
        onCore: (request, _) async {
          if (catalogMap(request['payload'] ?? {})['url'] == 'https://health.test/' && ++checks == 2) again.complete();
          return {'success': true, 'data': {'delay': 10}};
        },
      );
      final proxy = fixture.proxy;
      await proxy.request('connect');
      await configureHealthCheck(proxy, 'fixed', ['node-a']);
      await waitUntil(() async => (await proxy.request('automationStatus'))['status'] == 'healthy', tries: 1500);
      expect(checks, 1, reason: reason);
      Future<CatalogMap>? other;
      if (reason == 'busy') {
        // Another edit is still being saved.
        onSave = () async { onSave = null; saving.complete(); await release.future; };
        other = proxy.request('setNodeFavorite', {'nodeId': 'node-b', 'favorite': true});
        await saving.future;
      } else {
        onSave = () async { onSave = null; throw PlatformException(code: reason); };
      }
      await expectLater(configureHealthCheck(proxy, 'orderedFallback', ['node-a']), failsWith(reason));
      release.complete();
      await other;
      expect(catalogMap(fixture.stored()['automation'])['policy'], 'fixed', reason: reason);
      // The old settings stay in force, and so do their health checks.
      await again.future.timeout(const Duration(seconds: 10), onTimeout: () => fail('no health check after $reason'));
      await proxy.request('disconnect');
    }
  });

  test('a Connect whose save fails leaves the app\'s own work as it was', () async {
    var full = true;
    final fixture = await connectedProxy(
      livenessTargets: const [], transferTargets: const [],
      onSave: () async {
        if (full) throw PlatformException(code: 'storage_unavailable');
      },
      onCore: (_, _) async => {'success': true, 'data': {}},
    );
    final proxy = fixture.proxy;
    const calm = Duration(seconds: 30);
    await proxy.request('state');
    await expectLater(proxy.request('connect'), failsWith('storage_unavailable'));
    full = false;
    // A wake looks for work that is due: a wanted connection would be.
    await proxy.handleSleep(false);
    expect(proxy.nextAutomationDelay, calm, reason: 'the app must not connect on its own after the refusal');
    expect(fixture.stored()['connectionIntent'], isNot(true));

    await proxy.request('connect');
    expect(fixture.stored()['connectionIntent'], isTrue);
    // The user still wants the connection whose recovery they try to hasten.
    fixture.runtime()!.kill();
    await waitUntil(() => catalogMap(fixture.stored()['automationEpisode'] ?? {})['interrupted'] == true, tries: 300);
    full = true;
    await expectLater(proxy.request('connect'), failsWith('storage_unavailable'));
    await proxy.handleSleep(false);
    expect(proxy.nextAutomationDelay, lessThan(calm), reason: 'the recovery goes on');
  });

  test('Connect after the tunnel stopped ends a hanging transfer check', () async {
    final hanging = Completer<void>(), killed = Completer<bool>();
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        if (!hanging.isCompleted) hanging.complete();
        return hang(proc, killed);
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await hanging.future.timeout(const Duration(seconds: 5));
    // Behind a kill switch, a page through the stopped tunnel hangs.
    fixture.runtime()!.kill();
    await waitUntil(() async => (await proxy.request('state'))['state'] == 'failed', tries: 50);
    expect(await proxy.request('connect'), {'state': 'connected'});
    expect(await killed.future, isTrue);
  });

  test('a transfer check ends with the tunnel it checks', () async {
    final asked = Completer<void>(), stopped = Completer<void>(), pages = <Object?>[];
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}, {'id': 'ty', 'url': 'https://transfer2.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      onCore: (request, proc) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (payload['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        pages.add(payload['url']);
        if (pages.length > 1) return hang(proc);
        asked.complete();
        await stopped.future;
        return {'success': false, 'error': 'ping_failed'};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await asked.future.timeout(const Duration(seconds: 5));
    fixture.runtime()!.kill();
    await waitUntil(() async => (await proxy.request('state'))['state'] == 'failed', tries: 50);
    stopped.complete();
    // A second page would go out through a core of its own, 50 ms after the first.
    await Future<void>.delayed(const Duration(milliseconds: 300));
    expect(pages, ['https://transfer.test/']);
    expect(await proxy.request('connect'), {'state': 'connected'});
  });

  test('a server pick ends a transfer check that waits between its pages', () async {
    final answered = Completer<void>(), moving = Completer<void>();
    var picked = false;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}, {'id': 'ty', 'url': 'https://transfer2.test/'}],
      transferDelay: const Duration(milliseconds: 50),
      domainSync: (operation, payload) {
        if (picked && !moving.isCompleted) moving.complete();
        return operation == 'profileEndpoints' ? {'probeLanes': ['server.test']} : liveDomain(operation, payload);
      },
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['transfer'] != true) return {'success': true, 'data': {'delay': 5}};
        if (!answered.isCompleted) answered.complete();
        return {'success': false, 'error': 'ping_failed'};
      },
    );
    await fixture.proxy.request('connect');
    await answered.future.timeout(const Duration(seconds: 5));
    // The answer reaches the check, which then waits to ask the second page.
    await Future<void>.delayed(const Duration(milliseconds: 50));
    picked = true;
    final pick = fixture.proxy.request('selectNode', {'id': 'node-b'});
    // The second page, to the same server, waits until 500 ms after the first. The pick's work begins before that.
    expect(await Future.any([moving.future.then((_) => true), Future<bool>.delayed(const Duration(milliseconds: 350), () => false)]), isTrue);
    await pick;
    expect(fixture.runningNode(), 'node-b');
  });

  test('a server pick ends a transfer check that waits for its start', () async {
    // The running core's scheduler is full, or grants the start after the pick.
    for (final late in [false, true]) {
      final asked = Completer<void>(), released = <Object?>[], asks = <FakeSessionProcess>[];
      var pages = 0, waited = Duration.zero;
      // Notes the longest wait that ran out, the check's own waits too, as it starts from a timer of this zone.
      final waits = ZoneSpecification(createTimer: (_, parent, zone, wait, done) => parent.createTimer(zone, wait, () {
        if (wait > waited) waited = wait;
        done();
      }));
      final fixture = await connectedProxy(
        session: 'core-1',
        livenessTargets: const [],
        transferTargets: [{'id': 'tx', 'url': 'https://transfer.test/'}],
        transferDelay: const Duration(milliseconds: 50),
        onCore: (request, proc) async {
          final payload = catalogMap(request['payload'] ?? {});
          switch (request['method']) {
            case 'reserveProbeStart':
              asks.add(proc);
              if (!asked.isCompleted) asked.complete();
              if (!late) return {'success': false, 'error': 'probe_queue_timeout'};
              await Future<void>.delayed(const Duration(milliseconds: 200));
              return {'success': true, 'data': {'permitId': 'late'}};
            case 'releaseProbeStart':
              released.add(payload['permitId']);
          }
          if (payload['transfer'] == true) pages++;
          return {'success': true, 'data': {'delay': 5}};
        },
      );
      await runZoned(() => fixture.proxy.request('connect'), zoneSpecification: waits);
      await asked.future.timeout(const Duration(seconds: 5));
      final core = fixture.runtime();
      int asksOfCore() => asks.where((proc) => proc == core).length;
      final before = asksOfCore();
      waited = Duration.zero;
      await runZoned(() => fixture.proxy.request('selectNode', {'id': 'node-b'}), zoneSpecification: waits);
      // The check asks a full scheduler again every 50 ms for up to 16 s. One question can cross the pick.
      expect(asksOfCore() - before, lessThanOrEqualTo(1), reason: 'late: $late');
      expect(waited, lessThan(const Duration(seconds: 2)), reason: 'late: $late');
      expect(fixture.runningNode(), 'node-b');
      expect(pages, 0, reason: 'late: $late');
      expect(released, [if (late) 'late'], reason: 'late: $late');
    }
  });

  // A provider's own outbounds come before the app's, and a freedom one with a
  // redirect has an address, which every test reserved on it would share.
  for (final (outbounds, neutral) in [
    ([{'tag': 'direct', 'protocol': 'freedom'}, {'tag': 'other', 'protocol': 'freedom'}], 'direct'),
    ([
      {'tag': 'own', 'protocol': 'freedom', 'settings': {'redirect': '192.0.2.99:443'}},
      {'tag': 'direct', 'protocol': 'freedom'},
      {'tag': 'block', 'protocol': 'blackhole'},
    ], 'block'),
  ])
  test('a TCP test beside the running core reserves its addresses on $neutral, a proxy test its name too', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    final reserved = <Object?>[];
    final fixture = await connectedProxy(
      session: 'core-1',
      livenessTargets: const [],
      compiled: (_) => {
        'outbounds': [
          {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}},
          ...outbounds,
        ],
      },
      endpointsFor: (node) => [
        if (node == 'node-b')
          {'host': '127.0.0.1', 'port': server.port, 'addressPath': '/outbounds/0/settings/servers/0/address', 'physical': true, 'supportsTcpProbe': true},
      ],
      domainSync: (operation, payload) => operation == 'profileEndpoints'
          ? {'endpoints': const [], 'probeLanes': ['127.0.0.1', 'one.example'], 'probeAddressLanes': ['127.0.0.1']}
          : liveDomain(operation, payload),
      onCore: (request, _) async {
        final payload = catalogMap(request['payload'] ?? {});
        if (request['method'] == 'reserveProbeStart') {
          reserved.add([catalogMap(payload['target'])['outboundTag'], payload['keys']]);
          return {'success': true, 'data': {'permitId': 'permit-${reserved.length}'}};
        }
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    await fixture.proxy.request('connect');
    for (final type in ['tcp', 'proxy']) {
      final result = await fixture.proxy.request('pingNode', {
        'nodeId': 'node-b', 'protocol': type, 'timeout': 5, 'method': 'GET', 'mode': 'default',
        'url': 'https://check.test/', 'expectedStatus': 204, 'expectedBody': '',
      });
      expect(result['status'], 'success', reason: type);
    }
    expect(reserved, [
      [neutral, ['127.0.0.1']],
      [neutral, ['127.0.0.1', 'one.example']],
    ]);
  });

  test('a server pick still waits for a recovery health check', () async {
    final hanging = Completer<void>(), release = Completer<void>();
    var killed = false;
    final fixture = await connectedProxy(
      livenessTargets: const [],
      transferTargets: const [],
      onCore: (request, proc) async {
        if (catalogMap(request['payload'] ?? {})['url'] == 'https://health.test/' && !hanging.isCompleted) {
          hanging.complete();
          unawaited(proc.exitCode.then((_) => killed = !release.isCompleted));
          await Future.any([proc.exitCode, release.future]);
        }
        return {'success': true, 'data': {'delay': 5}};
      },
    );
    final proxy = fixture.proxy;
    await proxy.request('connect');
    await configureHealthCheck(proxy, 'fixed', ['node-a', 'node-b']);
    await hanging.future.timeout(const Duration(seconds: 10));
    var picked = false;
    final pick = proxy.request('selectNode', {'id': 'node-b'}).then((_) => picked = true);
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect((picked, killed), (false, false));
    release.complete();
    await pick;
    expect(fixture.runningNode(), 'node-b');
  });
}
