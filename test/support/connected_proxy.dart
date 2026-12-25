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
  List<String> probeLanes = const [],
  Duration replyTimeout = const Duration(seconds: 2),
  TunnelSettings Function(TunnelSettings)? settings,
  DomainRequest? domainSync,
  // Replaces parts of the config a node compiles to.
  CatalogMap Function(String? nodeId)? compiled,
  // What prepareConfig answers; the config as it came by default.
  CatalogMap Function(CatalogMap payload)? prepare,
  String? sourceURL,
  Duration? refreshInterval,
  // The core is given backups behind node-a and moves among them by itself.
  void Function(String method)? onRuntimeCommand,
  bool coreFailover = false,
  List<String> nodes = const ['node-a', 'node-b'],
  // What the running core names itself; its probe scheduler then grants each
  // check outside it (reserveProbeStart, in [onCore]).
  String? session,
  // Runs before each save of the catalog, which fails when it does.
  Future<void> Function()? onSave,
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
  var committed = copyCatalog(catalog.data), revision = 1;
  final proxy = DesktopProxy(
    corePath: 'unused-core', domainPath: 'unused-domain',
    replyTimeout: replyTimeout, helperExitGrace: const Duration(milliseconds: 100),
    coreFailover: coreFailover, livenessTargets: livenessTargets, livenessInterval: livenessInterval,
    transferTargets: transferTargets, transferDelay: transferDelay, transferRecheck: transferRecheck,
    automationProbeSeconds: automationProbeSeconds, automationRetrySeconds: automationRetrySeconds,
    systemProxy: systemProxy, tcpDial: tcpDial, confirmImport: confirmImport, domainSync: domainSync ?? (probeLanes.isEmpty ? liveDomain : (op, payload) => op == 'profileEndpoints' ? {'probeLanes': probeLanes} : liveDomain(op, payload)), refreshInterval: refreshInterval,
    catalogIO: (method, payload) async {
      if (method == 'loadCatalog') return {'revision': '$revision', 'catalog': {'version': 1, 'committed': copyCatalog(committed)}};
      if (method == 'saveCatalog') {
        await onSave?.call();
        committed = copyCatalog(catalogMap(catalogMap(payload['catalog'])['committed']));
        return {'revision': '${++revision}'};
      }
      return {'revision': '$revision'};
    },
    platformIO: (_, _) async => {},
    domainIO: (op, payload) async => switch (op) {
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
    },
    startProcess: (_) async {
      late final FakeSessionProcess proc;
      return proc = FakeSessionProcess((request) async {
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

class FakeSessionProcess implements Process {
  FakeSessionProcess(this._handle, {required this.keepOpen}) {
    final buffer = StringBuffer();
    _stdinController.stream.listen(
      (chunk) {
        buffer.write(utf8.decode(chunk));
        while (true) {
          final text = buffer.toString();
          final newline = text.indexOf('\n');
          if (newline < 0) break;
          final line = text.substring(0, newline).trim();
          buffer
            ..clear()
            ..write(text.substring(newline + 1));
          if (line.isEmpty) continue;
          final request = jsonDecode(line) as Map<String, Object?>;
          unawaited(_dispatch(request));
        }
      },
      onDone: () => _afterListenersClosed(() {
        if (!_stdoutController.isClosed) _stdoutController.close();
        if (!_stderrController.isClosed) _stderrController.close();
        if (!_exit.isCompleted) _exit.complete(0);
      }),
    );
  }

  // Closes the core's listeners. A real core's ports are free before its exit
  // shows; a port freed after it fails the next start's port check.
  Future<void> Function()? onExit;
  Future<void>? _listenersClosed;

  void _afterListenersClosed(void Function() exit) {
    final close = onExit;
    if (close == null) return exit();
    unawaited((_listenersClosed ??= close()).then((_) => exit()));
  }

  Future<void> _dispatch(Map<String, Object?> request) async {
    final reply = await _handle(request);
    if (_stdoutController.isClosed) return;
    _stdoutController.add(utf8.encode('${jsonEncode(reply)}\n'));
    if (!keepOpen(request)) {
      if (onExit case final close?) await (_listenersClosed ??= close());
      await _stdoutController.close();
      await _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    }
  }

  // A line the core writes by itself, such as an event.
  void emit(Map<String, Object?> event) {
    if (!_stdoutController.isClosed)
      _stdoutController.add(utf8.encode('${jsonEncode(event)}\n'));
  }

  final Future<Map<String, Object?>> Function(Map<String, Object?>) _handle;
  final bool Function(Map<String, Object?>) keepOpen;
  final _stdinController = StreamController<List<int>>();
  final _stdoutController = StreamController<List<int>>();
  final _stderrController = StreamController<List<int>>();
  final _exit = Completer<int>();
  late final IOSink _stdin = IOSink(_stdinController.sink);

  @override
  IOSink get stdin => _stdin;

  @override
  Stream<List<int>> get stdout => _stdoutController.stream;

  @override
  Stream<List<int>> get stderr => _stderrController.stream;

  @override
  Future<int> get exitCode => _exit.future;

  @override
  int get pid => 1;

  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    _afterListenersClosed(() {
      if (!_stdoutController.isClosed) _stdoutController.close();
      if (!_stderrController.isClosed) _stderrController.close();
      if (!_exit.isCompleted) _exit.complete(0);
    });
    return true;
  }
}
