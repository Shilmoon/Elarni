import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/import_question.dart';
import 'package:elarni/system_proxy.dart';
import 'package:elarni/tunnel_channel.dart' show TunnelSettings;

import 'fake_core.dart';
import 'live_domain.dart';

// A controller on a fake core, connected through it, for the desktop_proxy_*_test.dart files.
Future<
  ({
    DesktopProxy proxy,
    CatalogMap Function() stored,
    FakeSessionProcess? Function() runtime,
    String? Function() runningNode,
  })
>
connectedProxy({
  required Future<Map<String, Object?>> Function(Map<String, Object?>, FakeSessionProcess) onCore,
  List<CatalogMap>? livenessTargets,
  Duration? livenessInterval,
  List<CatalogMap>? transferTargets,
  Duration? transferDelay,
  Duration? transferRecheck,
  int? automationProbeSeconds,
  int? automationRetrySeconds,
  SystemProxySession? systemProxy,
  Future<({Future<void> connected, void Function() cancel})> Function(InternetAddress, int)? tcpDial,
  List<Map<String, Object?>> endpoints = const [],
  List<Map<String, Object?>> Function(String? nodeId)? endpointsFor,
  bool xrayTunEnabled = false,
  Map<String, Object?>? dns,
  Duration replyTimeout = const Duration(seconds: 2),
  // Changes the stored catalog before the controller loads it.
  void Function(DesktopCatalog catalog)? stored,
  TunnelSettings Function(TunnelSettings)? settings,
  DomainRequest? domainSync,
  // Replaces parts of the config a node compiles to.
  CatalogMap Function(String? nodeId)? compiled,
  // Sees each request to compile a server.
  void Function(CatalogMap payload)? onCompile,
  // What prepareConfig answers; the config as it came by default.
  CatalogMap Function(CatalogMap payload)? prepare,
  String? sourceURL,
  Duration? refreshInterval,
  DateTime Function()? clock,
  // The core is given backups behind node-a and moves among them by itself.
  void Function(String method)? onRuntimeCommand,
  bool coreFailover = false,
  // Keeps a core running for the first connect, as on Windows.
  bool spareCore = false,
  // Sees each core as it starts.
  void Function(FakeSessionProcess core)? onStart,
  List<String> nodes = const ['node-a', 'node-b'],
  // What the running core names itself; its probe scheduler then grants each
  // check outside it (reserveProbeStart, in [onCore]).
  String? session,
  // Runs before each save of the catalog, which fails when it does.
  Future<void> Function()? onSave,
  // Sees each document that is saved, the journal of a change too.
  void Function(CatalogMap document)? onDocument,
  Future<bool> Function(ImportQuestion question)? confirmImport,
}) async {
  final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final socksPort = probe.port;
  await probe.close();
  final httpProbe = systemProxy != null ? await ServerSocket.bind(InternetAddress.loopbackIPv4, 0) : null;
  final httpPort = httpProbe?.port;
  await httpProbe?.close();
  ServerSocket? socksServer, httpServer;
  FakeSessionProcess? runtimeProcess;
  String? activeNode;
  final catalog = DesktopCatalog(DesktopCatalog.empty(), (_, _) async => {}, (_, _) => {});
  catalog.putSource({
    'id': 'source', 'name': 'Provider', 'format': 'source', 'status': 'ready', 'url': ?sourceURL,
    'nodes': [
      for (final id in nodes)
        // A user's edit replies with a snapshot, which shows each server's outbound.
        {'id': id, 'name': id, 'format': 'xrayProfile', 'configurationRevision': 'rev-$id', 'config': {'protocol': 'vless', 'id': id, 'outbounds': [{'protocol': 'vless'}]}},
    ],
  });
  catalog.data['selectedNodeId'] = 'node-a';
  catalog.data['settings'] = catalog.settings
      .copyWith(xrayTunEnabled: xrayTunEnabled, socksPort: socksPort, httpPort: httpPort ?? catalog.settings.httpPort, httpInboundEnabled: httpPort != null, systemProxyEnabled: httpPort != null)
      .toMap();
  if (settings != null) catalog.data['settings'] = settings(catalog.settings).toMap();
  stored?.call(catalog);
  var committed = copyCatalog(catalog.data), revision = 1;
  final proxy = DesktopProxy(
    corePath: 'unused-core', domainPath: 'unused-domain',
    replyTimeout: replyTimeout, helperExitGrace: const Duration(milliseconds: 100),
    coreFailover: coreFailover, spareCore: spareCore, livenessTargets: livenessTargets, livenessInterval: livenessInterval,
    transferTargets: transferTargets, transferDelay: transferDelay, transferRecheck: transferRecheck,
    automationProbeSeconds: automationProbeSeconds, automationRetrySeconds: automationRetrySeconds,
    systemProxy: systemProxy, tcpDial: tcpDial, confirmImport: confirmImport, domainSync: domainSync ?? liveDomain, refreshInterval: refreshInterval, clock: clock,
    catalogIO: (method, payload) async {
      if (method == 'loadCatalog') return {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}};
      if (method == 'saveCatalog') {
        await onSave?.call();
        onDocument?.call(copyCatalog(catalogMap(payload['catalog'])));
        committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed']));
        return {'revision': '${++revision}'};
      }
      return {'revision': '$revision'};
    },
    platformIO: (_, _) async => {},
    domainIO: (op, payload) async {
      if (const {'compileTunnel', 'compileProfile'}.contains(op)) onCompile?.call(payload);
      return switch (op) {
        'compileTunnel' when (payload['backups'] as List).isNotEmpty => {
          'configUtf8': jsonEncode({
            'elarniTestNode': payload['nodeId'],
            'inbounds': [{'tag': 'socks-in', 'protocol': 'socks', 'listen': '127.0.0.1', 'port': socksPort}],
            'outbounds': [
              {'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}},
              for (final (i, _) in (payload['backups'] as List).indexed)
                {'tag': 'elarni-failover-$i', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1081 + i}]}},
            ],
            'routing': {'balancers': [{'tag': 'elarni-failover', 'selector': ['elarni-exact:proxy']}]},
          }),
          'failover': {
            'balancer': 'elarni-failover',
            'members': [
              {'tag': 'proxy'},
              for (final (i, _) in (payload['backups'] as List).indexed)
                {'tag': 'elarni-failover-$i', 'candidate': i},
            ],
          },
        },
        'compileTunnel' || 'compileProfile' => {
          'configUtf8': jsonEncode({
            'elarniTestNode': payload['nodeId'],
            if (dns != null) 'dns': dns,
            'inbounds': [{'tag': 'socks-in', 'protocol': 'socks', 'listen': '127.0.0.1', 'port': socksPort}],
            'outbounds': [{'tag': 'proxy', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 1080}]}}],
            ...?compiled?.call(payload['nodeId'] as String?),
          }),
        },
        'profileEndpoints' => {
          // As the domain engine does, each endpoint names the DNS it is found under.
          'endpoints': [
            for (final endpoint in endpointsFor != null
                ? endpointsFor((payload['config'] as Map?)?['elarniTestNode'] as String?)
                : endpoints)
              {if (dns != null) 'dnsSection': 0, ...endpoint},
          ],
          'dnsSections': [if (dns != null) jsonEncode({'dns': dns})],
        },
        'digests' => {for (final id in (payload['nodeIds'] as List).cast<String>()) id: '$id-off'},
        'prepareConfig' => prepare?.call(payload) ?? {'config': payload['config']},
        _ => {},
      };
    },
    startProcess: (_) async {
      late final FakeSessionProcess proc;
      proc = FakeSessionProcess((request) async {
        final method = request['method'] as String;
        if (method == 'runVPN' || method == 'stopVPN') onRuntimeCommand?.call(method);
        if (method == 'runXrayFromJson' || method == 'runVPN') {
          runtimeProcess = proc;
          activeNode = (jsonDecode(catalogMap(request['payload'])['configJSON']! as String) as Map)['elarniTestNode'] as String?;
          socksServer ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, socksPort);
          if (httpPort != null) httpServer ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, httpPort);
          proc.onExit = () async {
            if (runtimeProcess != proc) return;
            final (socks, http) = (socksServer, httpServer);
            socksServer = httpServer = null;
            await socks?.close();
            await http?.close();
          };
          return {'success': true, 'data': {'session': ?session}};
        }
        if (const {'stopVPN', 'staleVPNGuard', 'otherVPNNames', 'otherVPNs'}.contains(method)) {
          return {'success': true, 'data': {'stale': false, 'names': const [], 'vpns': const []}};
        }
        if (method == 'validateConfig') return {'success': true, 'data': {'valid': true}};
        return onCore(request, proc);
      }, keepOpen: (r) => const {'runXrayFromJson', 'runVPN', 'stopVPN', 'reserveProbeStart', 'releaseProbeStart'}.contains(r['method']));
      onStart?.call(proc);
      return proc;
    },
  );
  // dispose waits for the system proxy's restore only as long as for a helper; the restore still reads its backup.
  addTearDown(() async { await proxy.dispose(); await proxy.releaseSystemProxy(); await socksServer?.close(); await httpServer?.close(); });
  return (proxy: proxy, stored: () => committed, runtime: () => runtimeProcess, runningNode: () => activeNode);
}

// What profileEndpoints reports for an XDNS server (native/elarni-domain,
// xdns_endpoints_tests.rs): one physical endpoint per resolver address of
// its outbound at [outbound], never its logical server.
List<Map<String, Object?>> xdnsResolvers(int outbound, List<String> hosts) => [
  for (final (index, host) in hosts.indexed)
    {
      'host': host, 'port': 53,
      'addressPath': '/outbounds/$outbound/streamSettings/finalmask/udp/0/settings/resolvers/0/addrs/$index',
      'streamPath': null, 'endpointString': true, 'physical': true, 'supportsTcpProbe': false,
      'addresses': [host], 'domainStrategy': 'AsIs', 'role': 'xdnsResolver',
    },
];
const resolvers = ['192.0.2.53', '2001:db8::53'];
Matcher failsWith(String code) => throwsA(isA<PlatformException>().having((e) => e.code, 'code', code));

/// Turns automation on for [nodes], checked by one page, https://health.test/.
Future<CatalogMap> configureHealthCheck(DesktopProxy proxy, String policy, List<String> nodes, {List<String>? russianEntries}) =>
    proxy.request('configureAutomation', {
      'schemaVersion': 1, 'enabled': true, 'policy': policy, 'subscriptionID': 'source', 'nodeIDs': nodes, 'russianEntryNodeIDs': ?russianEntries,
      'targets': [{'id': 'h', 'url': 'https://health.test/', 'expectedStatus': 204, 'expectedBody': ''}],
    });

/// Looks every 20 ms whether [ready], at most [tries] times: 3 s by default.
Future<void> waitUntil(FutureOr<bool> Function() ready, {int tries = 150}) async {
  for (var i = 0; i < tries && !await ready(); i++) {
    await Future<void>.delayed(const Duration(milliseconds: 20));
  }
}
