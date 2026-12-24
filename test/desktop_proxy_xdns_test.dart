import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';

import 'support/connected_proxy.dart';
import 'support/live_domain.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('a direct probe never measures an XDNS server by its resolvers, and leaves the tunnel up', () async {
    for (final tun in [false, true]) {
      final native = <String>[];
      var dials = 0;
      final fixture = await connectedProxy(
        xrayTunEnabled: tun, livenessTargets: const [], transferTargets: const [],
        endpointsFor: (node) => node == 'node-b' ? xdnsResolvers(0, resolvers) : const [],
        tcpDial: (_, _) async { dials++; throw const SocketException('dialed'); },
        onCore: (request, _) async {
          native.add(request['method']! as String);
          return {'success': true, 'data': {'delay': 5, 'milliseconds': 5}};
        },
      );
      await fixture.proxy.request('connect');
      final runtime = fixture.runtime();
      native.clear();
      for (final protocol in ['tcp', 'icmp']) {
        await expectLater(
          fixture.proxy.request('pingNode', {'nodeId': 'node-b', 'protocol': protocol, 'timeout': 5}),
          failsWith('unsupported_ping_method'), reason: '$protocol, tun $tun',
        );
      }
      // Nothing dialed or pinged a resolver, and the tunnel was not stopped for it.
      expect(dials, 0, reason: 'tun $tun');
      expect(native, isEmpty, reason: 'tun $tun');
      expect(fixture.runtime(), same(runtime), reason: 'tun $tun');
      expect((await fixture.proxy.request('state'))['state'], 'connected');
      await fixture.proxy.request('disconnect');
    }
  });

  test('an XDNS server keeps the resolvers its address family allows; only one left with none is unresolved', () async {
    // The selected server, and an XDNS server only a listed app is routed through.
    final ordinary = {'host': '127.0.0.1', 'port': 1080, 'physical': true, 'supportsTcpProbe': true, 'addresses': ['127.0.0.1'], 'addressPath': '/outbounds/0/settings/servers/0/address'};
    for (final tun in [false, true]) {
      for (final (hosts, unresolved) in [(resolvers, false), (['2001:db8::53', '2001:db8::54'], true)]) {
        final prepared = <CatalogMap>[], native = <String>[];
        final notices = <String?>[];
        final endpoints = [ordinary, for (final e in xdnsResolvers(1, hosts)) {...e, 'ownerKind': 'perApp', 'outboundTag': 'elarni-app-0'}];
        final fixture = await connectedProxy(
          xrayTunEnabled: tun, livenessTargets: const [], transferTargets: const [],
          settings: (s) => s.copyWith(preferredIP: 'ipv4'),
          // A host entry for a resolver's literal address changes nothing.
          dns: {'hosts': {'192.0.2.53': '192.0.2.99'}},
          endpointsFor: (_) => endpoints,
          compiled: (_) => {
            'outbounds': [
              {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}},
              {'tag': 'elarni-app-0', 'protocol': 'vless', 'streamSettings': {'network': 'kcp'}},
            ],
            'routing': {'rules': [
              {'ruleTag': 'elarni-per-app-listed-0', 'outboundTag': 'elarni-app-0'},
              {'outboundTag': 'proxy'},
            ]},
          },
          // As the domain prepares it: the resolvers are alternatives, so the
          // outbound is closed only when none is left.
          prepare: (payload) {
            prepared.add(payload);
            final config = catalogMap(payload['config']);
            final down = (payload['unavailable'] as List).toSet();
            if (endpoints.where((e) => e['role'] != null).every((e) => down.contains(e['addressPath'])))
              (config['outbounds'] as List)[1] = {'tag': 'elarni-app-0', 'protocol': 'blackhole', 'settings': {}};
            return {'config': config};
          },
          onCore: (request, _) async {
            native.add(request['method']! as String);
            return {'success': true, 'data': {'delay': 5}};
          },
        );
        fixture.proxy.control.setImportListener(notices.add);
        await fixture.proxy.request('connect');
        final reason = 'tun $tun, $hosts';
        expect(prepared.single['unavailable'], [
          for (final e in endpoints) if ((e['host']! as String).contains(':')) e['addressPath'],
        ], reason: reason);
        expect(prepared.single['pinHosts'], isEmpty, reason: reason);
        expect(native, isNot(anyOf(contains('lookupHost'), contains('profileHostMappings'))), reason: reason);
        expect(notices.contains('per_app_target_unresolved'), unresolved, reason: reason);
        await fixture.proxy.request('disconnect');
      }
    }
  });

  test('no check that names no outbound verifies an XDNS server, or one whose endpoints are unknown, in proxy and tunnel mode', () async {
    // What a lowest-latency round's probe measured: the selected node-a through the running tunnel, another in its own core.
    String? measured(CatalogMap payload) => payload['samples'] == null ? null
        : (jsonDecode(payload['configJSON'] as String? ?? '{}') as Map)['elarniTestNode'] as String? ?? 'node-a';
    for (final tun in [false, true]) {
      // An unknown or malformed server runs with resolvers the reply for its stored config did not name.
      for (final kind in ['ordinary', 'compiled', 'xdns', 'unknown', 'failedDiscovery', 'malformed']) {
        final checked = <CatalogMap>[];
        var connected = false;
        final reason = 'tun $tun, $kind';
        final verified = kind == 'ordinary', manualAllowed = kind == 'ordinary' || kind == 'compiled';
        bool special(Object? node) => kind != 'ordinary' && node == 'node-a';
        final fixture = await connectedProxy(
          xrayTunEnabled: tun, transferTargets: const [],
          livenessTargets: [{'id': 'l', 'url': 'https://live.test/', 'expectedStatus': 204, 'expectedBody': ''}],
          endpointsFor: (node) {
            if (!special(node) || kind == 'compiled') return const [];
            if (!connected) return xdnsResolvers(0, resolvers);
            if (kind == 'failedDiscovery') throw desktopError('native_unavailable');
            if (kind == 'malformed') return [<String, Object?>{}];
            return xdnsResolvers(0, resolvers);
          },
          // The catalog asks the domain of the stored config, which names its node.
          domainSync: (operation, payload) => operation != 'profileEndpoints' ? liveDomain(operation, payload) : switch (catalogMap(payload['config'])['id']) {
            final node when !({'compiled', 'unknown', 'failedDiscovery'}.contains(kind) && special(node)) => {
              'endpoints': !special(node) ? const <Object?>[] : kind == 'malformed' ? [<String, Object?>{}] : xdnsResolvers(0, resolvers),
              'probeLanes': const <Object?>[],
            },
            _ => throw desktopError('native_unavailable'),
          },
          onCore: (request, _) async {
            final payload = catalogMap(request['payload'] ?? {});
            if (payload['url'] case 'https://health.test/' || 'https://live.test/') checked.add(payload);
            return {'success': true, 'data': {'delay': 10}};
          },
        );
        await fixture.proxy.request('connect');
        connected = true;
        // Liveness checks once after Connect, before any health check.
        for (var i = 0; i < 150 && checked.isEmpty; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        await pumpEventQueue();
        expect((await fixture.proxy.request('state'))['liveness'], verified ? 'ok' : isNull, reason: '$reason, liveness');
        await fixture.proxy.request('configureAutomation', {
          'schemaVersion': 1, 'enabled': true, 'policy': 'lowestLatency',
          'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-b'],
          'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
        });
        // A lowest-latency round follows the health check: node-a first, then node-b.
        var status = <String, Object?>{};
        for (var i = 0; i < 150 && (status['status'] != 'healthy' || !checked.any((p) => measured(p) == 'node-b')); i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
          status = await fixture.proxy.request('automationStatus');
        }
        expect(status['status'], 'healthy', reason: reason);
        // The checks passed through the running tunnel: its packet path, or its listener.
        expect(checked.first['packetPath'] == true, tun, reason: reason);
        expect(checked.first['proxy'] is String, !tun, reason: reason);
        // They name no outbound, so Direct or another server could have answered them.
        expect(status['healthNodeID'], verified ? 'node-a' : isNull, reason: reason);
        expect((await fixture.proxy.request('state'))['liveness'], verified ? 'ok' : isNull, reason: reason);
        // Nor does the round score node-a by one.
        expect([...checked.map(measured).nonNulls], [if (verified) 'node-a', 'node-b'], reason: reason);
        // Nor is the latency of a manual one shown as an XDNS server's, or as one's the domain could not tell.
        for (final protocol in ['activeProxy', 'proxy']) {
          await expectLater(
            fixture.proxy.request('pingNode', {'nodeId': 'node-a', 'protocol': protocol, 'timeout': 5, 'url': 'https://health.test/', 'method': 'GET', 'mode': 'default'}),
            manualAllowed ? completion(containsPair('status', 'success')) : failsWith('unsupported_ping_method'), reason: '$reason, $protocol',
          );
        }
        await fixture.proxy.request('disconnect');
      }
    }
  });

  test('failover to an XDNS server keeps it, unverified by the check that kept it', () async {
    for (final xdns in [false, true]) {
      late final ({DesktopProxy proxy, CatalogMap Function() stored, FakeSessionProcess? Function() runtime, String? Function() runningNode}) fixture;
      fixture = await connectedProxy(
        livenessTargets: const [], transferTargets: const [],
        automationProbeSeconds: 1, automationRetrySeconds: 1,
        endpointsFor: (node) => xdns && node == 'node-b' ? xdnsResolvers(0, resolvers) : const [],
        domainSync: (operation, payload) => operation == 'profileEndpoints'
            ? {'endpoints': xdns && catalogMap(payload['config'])['id'] == 'node-b' ? xdnsResolvers(0, resolvers) : const <Object?>[], 'probeLanes': const <Object?>[]}
            : liveDomain(operation, payload),
        onCore: (request, _) async => catalogMap(request['payload'] ?? {})['url'] == 'https://health.test/' && fixture.runningNode() == 'node-a'
            ? {'success': false, 'error': 'ping_failed', 'data': {'diagnostics': {'code': 'timeout'}}}
            : {'success': true, 'data': {'delay': 10}},
      );
      await fixture.proxy.request('connect');
      await fixture.proxy.request('configureAutomation', {
        'schemaVersion': 1, 'enabled': true, 'policy': 'orderedFallback',
        'subscriptionID': 'source', 'nodeIDs': ['node-a', 'node-b'],
        'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
      });
      var status = <String, Object?>{};
      for (var i = 0; i < 300 && (fixture.stored()['selectedNodeId'] != 'node-b' || status['status'] != 'selected'); i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
        status = await fixture.proxy.request('automationStatus');
      }
      expect((fixture.stored()['selectedNodeId'], status['status']), ('node-b', 'selected'), reason: 'xdns $xdns');
      expect(status['healthNodeID'], xdns ? isNull : 'node-b', reason: 'xdns $xdns');
      await fixture.proxy.request('disconnect');
    }
  });
}
