import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/headless.dart';
import 'package:elarni/system_proxy.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:elarni/wifi_network.dart';

import 'elarni_app_test.dart' show openNetworkRoutes, reveal;
import 'support/live_domain.dart';
import 'support/subscription_domain.dart';

// An OS setting that is either the user's own or a port Elarni pointed it at.
final class _FakeOS implements SystemProxy {
  ProxySettings current = {'user': 'pac'};

  @override
  Future<ProxySettings> read() async => {...current};

  @override
  Future<void> point(int port, List<String> direct) async =>
      current = {'port': port};

  final restored = Completer<void>();

  @override
  Future<void> write(ProxySettings settings) async {
    current = {...settings};
    if (!restored.isCompleted) restored.complete();
  }

  @override
  bool pointsAt(ProxySettings settings, int port) => settings['port'] == port;

  @override
  bool matchesPoint(ProxySettings settings, int port, List<String> direct) =>
      settings['port'] == port;
}

// A core that answers each request with [answer]'s reply, if any, and exits
// when its input closes; a [oneShot] core exits after its reply.
final class _FakeCore implements Process {
  _FakeCore(
    FutureOr<String?> Function(Map request) answer, {
    bool oneShot = false,
    bool Function(Map request)? closeAfter,
    // As the tunnel's helper, which ends when a request meets another.
    bool oneAtATime = false,
    Future<void>? Function()? flushing,
  }) {
    var answering = false;
    stdin = _Requests((line) async {
      if (oneAtATime && answering) {
        kill();
        return;
      }
      final decoded = jsonDecode(line) as Map;
      answering = true;
      final reply = await answer(decoded);
      answering = false;
      if (reply != null && !_exit.isCompleted)
        _output.add(utf8.encode('$reply\n'));
      if (oneShot || (closeAfter?.call(decoded) ?? false)) kill();
    }, kill, flushing);
  }
  final _output = StreamController<List<int>>();
  void emit(Map<String, Object?> event) {
    if (!_exit.isCompleted) {
      _output.add(utf8.encode('${jsonEncode(event)}\n'));
    }
  }
  final _exit = Completer<int>();
  @override
  late final IOSink stdin;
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
    if (!_exit.isCompleted) {
      _exit.complete(0);
      _output.close();
    }
    return true;
  }
}

final class _Requests implements IOSink {
  _Requests(this._line, this._closed, this._flushing);
  final void Function(String) _line;
  final void Function() _closed;
  final Future<void>? Function()? _flushing;
  bool _bound = false;
  @override
  void writeln([Object? object = '']) {
    if (_bound) throw StateError('StreamSink is bound to a stream');
    _line('$object');
  }

  @override
  Future<void> flush() async {
    final flushing = _flushing?.call();
    if (flushing == null) return;
    _bound = true;
    await flushing;
    _bound = false;
  }

  // Throws at once, as dart:io's sink and its writeln do while it is flushed.
  @override
  Future<void> close() {
    if (_bound) throw StateError('StreamSink is bound to a stream');
    _closed();
    return Future.value();
  }
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

// A provider's reserve group on a fake core: entry A, found by its name
// edge-a.example, and reserve B. [mapping] is what the hosts of A's DNS say of
// that name (null: nothing, so it is looked up), [lookup] the answer of each
// lookup of it, the system's before the tunnel runs and the core's after.
final class _ReserveGroup {
  _ReserveGroup({this.tun = true, this.block = false, this.reserve = true});
  final bool tun, block, reserve;
  // A's endpoint, a name or an address.
  String host = 'edge-a.example';
  Map? mapping;
  Future<List<String>> Function() lookup = () async =>
      throw const SocketException('no answer');
  // What each save waits for, and what the core's checks through the tunnel
  // answer (null: they pass).
  Future<void> Function()? saving;
  Future<String?> Function()? ping;
  CatalogMap? tracePayload;
  Future<void>? reloadReply;
  bool perApp = false, third = false;
  // B is a Trojan server with Mux on.
  bool trojanMux = false;
  // The joined Wi-Fi network, read often (null: not read).
  Future<WiFiReading> Function()? wifi;
  // B's XDNS resolvers, as profileEndpoints names them (none: B is ordinary).
  List<String> resolvers = const [];
  // The members compileTunnel took (null: both), and the core's first status,
  // sent with its start's reply.
  List<CatalogMap>? members;
  CatalogMap? verdict;
  // What the compiler says of the server's use (null: nothing).
  String? serverUse;
  final started = <CatalogMap>[], reloads = <CatalogMap>[];
  final restores = <CatalogMap>[], prepared = <CatalogMap>[];
  final stops = <CatalogMap>[];
  final methods = <String>[];
  // The core's answer to each switch (null: it took place), the event it
  // writes in the same read as the reply, the switches asked, the logins
  // compiled, the Fake DNS pool compiled into the config (null: none) and the
  // refresh clock, which times the answers of lookups.
  Future<String?> Function()? switchReply;
  CatalogMap? switchEvent;
  final switches = <CatalogMap>[];
  // The session a start or a switch answers with (null: none), and what the
  // core's probe scheduler is asked.
  String? session;
  final reserved = <CatalogMap>[], released = <CatalogMap>[];
  // What the answer to a permit waits for, and each request's flush.
  Future<void>? permitReply;
  bool stopFails = false;
  Future<void>? Function()? flushing;
  Duration exitGrace = const Duration(milliseconds: 50);
  // The server each switch was prepared for, and what each validation waits
  // for.
  final switchedTo = <Object?>[];
  Object? compiledFor;
  Future<void> Function()? validating;
  final logins = <Object?>[];
  String? pool;
  DateTime now = DateTime(2026, 12, 18);
  late CatalogMap committed;
  // The store holds a change's marker until the change is saved.
  Object? pending;
  _FakeCore? core;
  late final DesktopProxy proxy;
  static const entryPath = '/outbounds/0/settings/servers/0/address';
  static String resolverPath(int index) =>
      '/outbounds/1/streamSettings/finalmask/udp/0/settings/resolvers/0/addrs/$index';

  void emit(String event, CatalogMap data) =>
      core!.emit({'event': event, 'data': data});

  // A status of the core on B with A missing, whose [resolve]th ask for A's
  // name comes with [token].
  void ask(int resolve, String token) => emit('failover', {
    'seq': resolve + 1,
    'active': 'elarni-failover-b',
    'switches': 0,
    'exhausted': false,
    'resolve': resolve,
    'restoreToken': token,
    'members': [
      {'tag': 'proxy', 'state': 'missing'},
      {'tag': 'elarni-failover-b', 'state': 'active', 'reserve': true},
    ],
  });

  Future<void> until(bool Function() done, {int tries = 300}) async {
    for (var i = 0; i < tries && !done(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
  }

  Future<void> open() async {
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final socksPort = probe.port;
    await probe.close();
    ServerSocket? socks;
    addTearDown(() async => socks?.close());
    CatalogMap server(String host, int port) => {
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'socks',
          'settings': {
            'servers': [
              {'address': host, 'port': port},
            ],
          },
        },
      ],
    };
    committed = {
      ...DesktopCatalog.empty(),
      'selectedNodeId': 'node-a',
      'settings': {
        ...DesktopCatalog.empty()['settings']! as Map<String, Object?>,
        'xrayTunEnabled': tun,
        'blockWithoutVPN': block,
        'httpInboundEnabled': false,
        'socksPort': socksPort,
        'perAppMode': 'off',
      },
      'subscriptions': [
        {
          'id': 'sub-a',
          'name': 'Sub A',
          if (reserve)
            'reserve': {
              'primary': ['node-a'],
              'reserve': ['node-b', if (third) 'node-c'],
            },
          'status': 'ready',
          'format': 'source',
          'nodes': [
            for (final (id, host, port) in [
              ('node-a', 'edge-a.example', 1080),
              ('node-b', '127.0.0.1', 1081),
              if (third) ('node-c', '127.0.0.1', 1082),
            ])
              {
                'id': id,
                'name': id,
                'protocol': 'SOCKS',
                'transport': 'tcp',
                'security': 'none',
                'format': 'xrayProfile',
                'configurationRevision': 'cfg-$id',
                'config': trojanMux && id == 'node-b'
                    ? {
                        'outbounds': [
                          {
                            'tag': 'proxy',
                            'protocol': 'trojan',
                            'settings': {
                              'servers': [
                                {
                                  'address': host,
                                  'port': port,
                                  'password': 'fixture',
                                },
                              ],
                            },
                            'mux': {'enabled': true},
                          },
                        ],
                      }
                    : server(host, port),
              },
          ],
        },
      ],
    };
    // A server only per-app routing uses, as the compiler names it and its
    // rule for the listed apps.
    final appOnly = {
      ...(server('app.example', 1082)['outbounds']! as List).single as Map,
      'tag': 'elarni-app-1',
    };
    const appRule = {
      'ruleTag': 'elarni-per-app-listed-0',
      'outboundTag': 'elarni-app-1',
    };
    final compiled = {
      'outbounds': [
        ...server('edge-a.example', 1080)['outbounds']! as List,
        {
          ...(server('127.0.0.1', 1081)['outbounds']! as List).single as Map,
          'tag': 'elarni-failover-b',
        },
        if (third)
          {
            ...(server('127.0.0.1', 1082)['outbounds']! as List).single as Map,
            'tag': 'elarni-failover-c',
          },
        if (perApp) appOnly,
      ],
      // Hosts that may name a server: its name is mapped first.
      'dns': {
        'hosts': {'geosite:p1-only': '192.0.2.10'},
      },
      'routing': {
        'balancers': [
          {
            'tag': 'elarni-failover',
            'selector': ['elarni-exact:proxy'],
          },
        ],
        if (perApp) 'rules': [appRule],
      },
    };
    String ok(Object? data) => jsonEncode({'success': true, 'data': data});
    var revision = 1;
    proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      coreFailover: true,
      replyTimeout: const Duration(seconds: 2),
      helperExitGrace: exitGrace,
      automationProbeSeconds: 1,
      automationRetrySeconds: 1,
      clock: () => now,
      wifiNetwork: wifi,
      wifiInterval: wifi == null ? null : const Duration(milliseconds: 20),
      livenessTargets: const [
        {'id': 't1', 'url': 'http://127.0.0.1:9/204', 'expectedStatus': 204},
      ],
      hostLookup: (_) async => [
        for (final address in await lookup()) InternetAddress(address),
      ],
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') {
          return {
            'revision': '$revision',
            'catalog': {
              'version': 1,
              'committed': committed,
              'pending': ?pending,
            },
          };
        }
        if (method == 'saveCatalog') {
          await saving?.call();
          committed = catalogMap(
            (payload['catalog'] as Map)['committed'] as Map,
          );
          pending = (payload['catalog'] as Map)['pending'];
          revision++;
        }
        return {'revision': '$revision'};
      },
      platformIO: (_, _) async => {},
      domainSync: (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          (const {
                    'recoveryDecision',
                    'perAppRouting',
                  }.contains(operation) ||
                  trojanMux && operation == 'profileEndpoints'
              ? liveDomain(operation, payload)
              : const {}),
      domainIO: (operation, payload) async {
        switch (operation) {
          case 'compileProfile':
            // The logins of the tunnel's preparations only.
            final catalog = payload['catalog'] as Map;
            if ((catalog['settings'] as Map)['inboundAuthEnabled'] == true)
              logins.add(catalog['inboundCredentials']);
            compiledFor = payload['nodeId'];
            return {
              'configUtf8': jsonEncode({
                'outbounds': [
                  ...server('edge-a.example', 1080)['outbounds']! as List,
                  if (perApp) appOnly,
                ],
                if (perApp)
                  'routing': {
                    'rules': [appRule],
                  },
                if (pool case final pool?)
                  'fakeDns': [
                    {'ipPool': pool, 'poolSize': 65535},
                  ],
              }),
              'serverUse': ?serverUse,
            };
          case 'compileTunnel':
            compiledFor = payload['nodeId'];
            return {
              'configUtf8': jsonEncode(compiled),
              'serverUse': ?serverUse,
              'failover': {
                'balancer': 'elarni-failover',
                'members':
                    members ??
                    [
                      {'tag': 'proxy'},
                      {'tag': 'elarni-failover-b', 'candidate': 0},
                      if (third) {'tag': 'elarni-failover-c', 'candidate': 1},
                    ],
              },
            };
          case 'profileEndpoints':
            final reply = liveDomain(operation, payload);
            return {
              ...reply,
              'endpoints': [
                for (final endpoint in catalogList(reply['endpoints']))
                  {
                    ...endpoint,
                    if (endpoint['addressPath'] == entryPath) 'host': host,
                  },
                for (final (index, host) in resolvers.indexed)
                  {
                    'addressPath': resolverPath(index),
                    'host': host,
                    'port': 53,
                    'physical': true,
                    'addresses': [host],
                    'domainStrategy': 'AsIs',
                    'role': 'xdnsResolver',
                    'outboundTag': 'elarni-failover-b',
                    'ownerKind': 'recovery',
                    'optional': true,
                  },
              ],
            };
          case 'digests':
            return {
              for (final id in (payload['nodeIds'] as List).cast<String>())
                id: '$id-digest',
            };
          case 'prepareConfig':
            prepared.add(payload);
            final config = catalogMap(
              jsonDecode(jsonEncode(payload['config'])),
            );
            // A server whose name has no address is a closed outbound.
            if ((payload['unavailable'] as List).contains(entryPath))
              (config['outbounds'] as List)[0] = {
                'tag': 'proxy',
                'protocol': 'blackhole',
                'settings': <String, Object?>{},
              };
            return {'config': config};
        }
        throw StateError('unexpected domain op: $operation');
      },
      startProcess: (_) async {
        late final _FakeCore process;
        process = _FakeCore(
          (request) async {
            final method = request['method'] as String;
            final payload = catalogMap(request['payload'] as Map? ?? const {});
            methods.add(method);
            if (method == 'reserveProbeStart') await permitReply;
            switch (method) {
              case 'profileHostMappings':
                return ok({'edge-a.example': ?mapping});
              case 'lookupHost':
                try {
                  return ok({'addresses': await lookup()});
                } on Object {
                  return jsonEncode({'success': false, 'error': 'no_answer'});
                }
              case 'runVPN' || 'runXrayFromJson':
                started.add(payload);
                core = process;
                if (verdict case final status?) emit('failover', status);
                socks ??= await ServerSocket.bind(
                  InternetAddress.loopbackIPv4,
                  socksPort,
                );
              case 'reloadVPN':
                reloads.add(payload);
                await reloadReply;
              case 'validateConfig':
                await validating?.call();
                return ok({'valid': true});
              case 'switchVPN':
                switches.add(payload);
                switchedTo.add(compiledFor);
                final reply = await switchReply?.call();
                // A switch that ended the tunnel stopped its core.
                if (reply != null && !reply.contains('vpn_reload_restart')) {
                  await socks?.close();
                  socks = null;
                }
                return [
                  reply ?? ok({'adapter': 'elarni-tun', 'session': ?session}),
                  if (reply == null && switchEvent != null)
                    jsonEncode(switchEvent),
                ].join('\n');
              case 'reserveProbeStart':
                reserved.add(payload);
                return ok({'permitId': 'permit-${reserved.length}'});
              case 'releaseProbeStart':
                released.add(payload);
              // A running local proxy core answers no restore.
              case 'restoreFailover':
                restores.add(payload);
                return null;
              case 'stopVPN':
                stops.add(payload);
                await socks?.close();
                socks = null;
                if (stopFails) return jsonEncode({'success': false, 'error': 'vpn_failed'});
              case 'ping':
                if (payload['trace'] == true) tracePayload = payload;
                return await ping?.call() ?? ok({'delay': 5});
            }
            return ok({
              if (const {'runVPN', 'runXrayFromJson'}.contains(method))
                'session': ?session,
            });
          },
          oneAtATime: tun,
          flushing: () => flushing?.call(),
          closeAfter: (request) => !{
            'runVPN',
            'reloadVPN',
            'switchVPN',
            'stopVPN',
            'runXrayFromJson',
            'restoreFailover',
            'reserveProbeStart',
            'releaseProbeStart',
          }.contains(request['method']),
        );
        return process;
      },
    );
    addTearDown(proxy.dispose);
  }
}

/// A tunnel on node-a (profile P1, assets rev-p1) whose core can fail over to
/// node-b (P2, rev-p2). With [reserve], node-b is the reserve of node-a's
/// provider group and automation is off; without, node-b is in a subscription
/// of its own, assigned P2, under automation.
final class _Failover {
  _Failover({required this.reserve});
  final bool reserve;
  final mappingAssets = <Object?>[], methods = <String>[];
  // What each runVPN was started with.
  final started = <String>[];
  late CatalogMap committed;
  _FakeCore? vpnCore;
  late final DesktopProxy proxy;

  /// Connects on node-a, then the core fails over to node-b.
  Future<void> connectAndFailOver() async {
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final socksPort = probe.port;
    await probe.close();
    ServerSocket? socksServer;
    addTearDown(() async => socksServer?.close());
    CatalogMap profile(String id) => {
      'id': 'route-$id',
      'name': 'Profile ${id.toUpperCase()}',
      'enabled': true,
      'assetRevision': 'rev-$id',
      'profile': <String, Object?>{},
      'routeModel': {
        'rules': <Object?>[],
        'dnsServers': ['1.1.1.1'],
        'staticHosts': <String, Object?>{},
        'fallbackAction': 'proxy',
      },
    };
    CatalogMap outbound(String tag, String host, int port) => {
      'tag': tag,
      'protocol': 'socks',
      'settings': {
        'servers': [
          {'address': host, 'port': port},
        ],
      },
    };
    CatalogMap node(String id, String host, int port) => {
      'id': 'node-$id',
      'name': 'Server ${id.toUpperCase()}',
      'protocol': 'SOCKS',
      'transport': 'tcp',
      'security': 'none',
      'format': 'xrayProfile',
      'configurationRevision': 'cfg-$id',
      'config': {
        'outbounds': [outbound('proxy', host, port)],
        if (id == 'a')
          'dns': {
            'hosts': {'geosite:p1-only': '192.0.2.10'},
          },
      },
    };
    CatalogMap subscription(String id, List<CatalogMap> nodes) => {
      'id': 'sub-$id',
      'name': 'Sub ${id.toUpperCase()}',
      if (reserve)
        'reserve': {
          'primary': ['node-a'],
          'reserve': ['node-b'],
        },
      'status': 'ready',
      'format': 'source',
      'nodes': nodes,
    };
    final a = node('a', 'edge-a.example', 1080);
    final b = node('b', '127.0.0.1', 1081);
    committed = {
      ...DesktopCatalog.empty(),
      'selectedNodeId': 'node-a',
      'settings': {
        ...DesktopCatalog.empty()['settings']! as Map<String, Object?>,
        'xrayTunEnabled': true,
        'httpInboundEnabled': false,
        'socksPort': socksPort,
        'perAppMode': 'off',
      },
      'profiles': [profile('p1'), profile('p2')],
      'assignments': {'sub-a': 'route-p1', if (!reserve) 'sub-b': 'route-p2'},
      'automation': {
        'schemaVersion': 1,
        'enabled': !reserve,
        'policy': 'orderedFallback',
        'subscriptionID': 'sub-a',
        'nodeIDs': ['node-a', 'node-b'],
        'targets': [
          {
            'id': 't1',
            'url': 'http://127.0.0.1/204',
            'expectedStatus': 204,
            'expectedBody': '',
          },
        ],
      },
      'subscriptions': reserve
          ? [
              subscription('a', [a, b]),
            ]
          : [
              subscription('a', [a]),
              subscription('b', [b]),
            ],
    };
    final compiledConfig = {
      'outbounds': [
        outbound('proxy', 'edge-a.example', 1080),
        outbound('elarni-failover-b', '127.0.0.1', 1081),
      ],
      'dns': {
        'hosts': {'geosite:p1-only': '192.0.2.10'},
      },
      'routing': {
        'balancers': [
          {
            'tag': 'elarni-failover',
            'selector': ['elarni-exact:proxy'],
          },
        ],
        'rules': [
          {
            'type': 'field',
            'network': 'tcp,udp',
            'balancerTag': 'elarni-failover',
          },
        ],
      },
    };
    var revision = 1;
    proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      coreFailover: true,
      replyTimeout: const Duration(seconds: 2),
      helperExitGrace: const Duration(milliseconds: 50),
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') {
          return {
            'revision': '$revision',
            'catalog': {'version': 1, 'committed': committed},
          };
        }
        if (method == 'saveCatalog') {
          committed = catalogMap(
            (payload['catalog'] as Map)['committed'] as Map,
          );
          revision++;
          return {'revision': '$revision'};
        }
        return {'revision': '$revision'};
      },
      platformIO: (_, _) async => {},
      domainSync: reserve ? null : liveDomain,
      domainIO: (operation, payload) async {
        if (operation == 'compileTunnel') {
          return {
            'configUtf8': jsonEncode(compiledConfig),
            'failover': {
              'balancer': 'elarni-failover',
              'members': [
                {'tag': 'proxy'},
                {'tag': 'elarni-failover-b', 'candidate': 0},
              ],
            },
          };
        }
        if (operation == 'profileEndpoints') {
          return liveDomain(operation, payload);
        }
        if (operation == 'digests') {
          final ids = (payload['nodeIds'] as List).cast<String>();
          final perApp =
              ((payload['catalog'] as Map)['settings'] as Map)['perAppMode'];
          return {for (final id in ids) id: '$id-$perApp'};
        }
        if (operation == 'prepareConfig') {
          return {'config': payload['config']};
        }
        throw StateError('unexpected domain op: $operation');
      },
      startProcess: (_) async {
        late final _FakeCore core;
        core = _FakeCore(
          (request) async {
            final method = request['method'] as String;
            final payload = request['payload'] as Map? ?? const {};
            methods.add(method);
            if (method == 'profileHostMappings') {
              mappingAssets.add(payload['assetRevision']);
              // P1 has geosite:p1-only; P2 lacks it and would fail the mapping.
              if (payload['assetRevision'] != 'rev-p1') {
                return jsonEncode({
                  'success': false,
                  'error': 'missing_geosite_p1',
                });
              }
              return jsonEncode({
                'success': true,
                'data': {
                  'edge-a.example': {
                    'addresses': ['192.0.2.10'],
                  },
                },
              });
            }
            if (method == 'runVPN') {
              started.add(jsonEncode(payload));
              vpnCore = core;
              socksServer ??= await ServerSocket.bind(
                InternetAddress.loopbackIPv4,
                socksPort,
              );
              return jsonEncode({'success': true, 'data': {}});
            }
            if (method == 'reloadVPN') {
              return jsonEncode({'success': true, 'data': {}});
            }
            if (method == 'stopVPN') {
              await socksServer?.close();
              socksServer = null;
              return jsonEncode({'success': true, 'data': {}});
            }
            return jsonEncode({'success': true, 'data': {}});
          },
          closeAfter: (request) =>
              !{'runVPN', 'reloadVPN', 'stopVPN'}.contains(request['method']),
        );
        return core;
      },
    );
    addTearDown(proxy.dispose);

    // 1. Connect on node-a (P1 -> rev-p1).
    await proxy.request('connect');
    expect(mappingAssets, ['rev-p1']);
    expect(vpnCore, isNotNull);

    // 2. The core moves to backup node-b (P2 -> rev-p2).
    vpnCore!.emit({
      'event': 'failover',
      'data': {
        'seq': 1,
        'active': 'elarni-failover-b',
        'switches': 1,
        'exhausted': false,
        'members': [
          {'tag': 'proxy', 'state': 'failed', 'reason': 'dial'},
          {'tag': 'elarni-failover-b', 'state': 'active'},
        ],
      },
    });
    await pumpEventQueue();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // The system proxy's list of what stays direct is text; a reply of another
  // shape names no network.
  test('the names of other VPNs\' networks are read from the core', () async {
    Object? names = ['corp.internal', 7, 'cxtail.example'];
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (method, _) async =>
          method == 'otherVPNNames' ? {'names': names} : {},
      platformIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);
    expect(await proxy.otherVPNNames(), ['corp.internal', 'cxtail.example']);
    names = null;
    expect(await proxy.otherVPNNames(), isEmpty);
  });

  // The UI polls state every second; a locked keyring or a second instance must
  // not respawn the core or re-prompt for the keyring on every poll.
  test('a failed catalog load is retried only after a pause', () async {
    var loads = 0;
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (method, _) async {
        if (method == 'loadCatalog') loads++;
        throw PlatformException(code: 'storage_busy');
      },
      platformIO: (_, _) async => {},
    );
    addTearDown(proxy.dispose);
    for (var i = 0; i < 3; i++) {
      await expectLater(
        proxy.control.subscriptions(),
        throwsA(isA<PlatformException>()),
      );
    }
    expect(loads, 1);
  });

  Map<String, Object?> importDomain(String operation, Map<String, Object?> _) =>
      switch (operation) {
        'classifyLinkAction' => {'schemaVersion': 1, 'kind': 'nonCommand', 'action': null},
        'importQuestion' => {'kind': 'routing'},
        _ => throw UnsupportedError(operation),
      };

  // The window words the code in its language.
  test('a client link that cannot be imported is reported by code', () async {
    final notices = <String?>[];
    final asked = <String>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      domainSync: (operation, payload) {
        asked.add(operation);
        return importDomain(operation, payload);
      },
      catalogIO: (_, _) async => throw PlatformException(code: 'storage_busy'),
      platformIO: (_, _) async => {},
      confirmImport: (_) async => true,
    );
    addTearDown(proxy.dispose);
    proxy.control.setImportListener(notices.add);
    await proxy.handleLinks([
      'vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443#Fixture',
    ]);
    expect(notices, ['links_failed']);
    expect(asked, ['classifyLinkAction', 'importQuestion']);
  });

  // Both ShadowQUIC schemes the system hands over are offered for import, as
  // the other client links are; a scheme Elarni does not take is not.
  test('ShadowQUIC links from the system are offered for import', () async {
    var asked = 0;
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      domainSync: importDomain,
      catalogIO: (_, _) async => throw PlatformException(code: 'storage_busy'),
      platformIO: (_, _) async => {},
      confirmImport: (_) async {
        asked++;
        return false;
      },
    );
    addTearDown(proxy.dispose);
    await proxy.handleLinks([
      'sq://user:secret@127.0.0.1:443?sni=fixture.example#One',
      'SHADOWQUIC://user:secret@127.0.0.1:443?sni=fixture.example#Two',
      'unknown://user:secret@127.0.0.1:443#Three',
    ]);
    expect(asked, 2);
  });

  test(
    'external connect, open and toggle links require confirmation and decline in headless mode',
    () async {
      final linkCases = <String, Map<String, Object?>>{
        for (final item in ((jsonDecode(
                  File('native/elarni-domain/tests/fixtures/link_actions.json').readAsStringSync(),
                ) as Map<String, Object?>)['cases']! as List<Object?>).cast<Map<Object?, Object?>>())
          (item['payload']! as Map)['link']! as String: Map<String, Object?>.from(item['response']! as Map),
      };
      Map<String, Object?> classifyFixture(String op, Map<String, Object?> payload) {
        expect(op, 'classifyLinkAction');
        return linkCases[payload['link']! as String]!;
      }

      final asked = <String>[];
      final ioCalls = <String>[];
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        domainSync: classifyFixture,
        catalogIO: (method, _) async {
          ioCalls.add(method);
          throw PlatformException(code: 'storage_busy');
        },
        platformIO: (_, _) async => {},
        confirmLink: (prompt) async {
          asked.add(prompt);
          return false;
        },
      );
      addTearDown(proxy.dispose);
      await proxy.handleLinks([
        'elarni://connect',
        'elarni://open',
        'elarni://toggle',
      ]);
      expect(asked, ['connect', 'connect', 'connect']);
      expect(ioCalls, isEmpty);

      // Headless (confirmLink: null) declines external connect/open/toggle links.
      final headlessCalls = <String>[];
      final headless = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        domainSync: classifyFixture,
        unattended: true,
        catalogIO: (method, _) async {
          headlessCalls.add(method);
          throw PlatformException(code: 'storage_busy');
        },
        platformIO: (_, _) async => {},
      );
      addTearDown(headless.dispose);
      await headless.handleLinks([
        'elarni://connect',
        'elarni://open',
        'elarni://toggle',
      ]);
      expect(headlessCalls, isEmpty);

      // Disposing while the connect confirmation dialog is open aborts cleanly.
      final gate = Completer<bool>();
      final disposedCalls = <String>[];
      final dying = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        domainSync: classifyFixture,
        catalogIO: (method, _) async {
          disposedCalls.add(method);
          throw PlatformException(code: 'storage_busy');
        },
        platformIO: (_, _) async => {},
        confirmLink: (_) => gate.future,
      );
      final pending = dying.handleLinks(['elarni://connect']);
      await pumpEventQueue();
      await dying.dispose();
      gate.complete(true);
      await pending;
      expect(disposedCalls, isEmpty);

      // Malformed classifyLinkAction replies fail closed without prompting or acting.
      final malformedNotices = <String?>[];
      final malformedAsked = <String>[];
      final malformed = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        domainSync: (_, _) => {'schemaVersion': 2, 'kind': 'action', 'action': 'connect'},
        catalogIO: (_, _) async => throw StateError('unexpected catalogIO'),
        platformIO: (_, _) async => {},
        confirmLink: (p) async { malformedAsked.add(p); return true; },
      );
      addTearDown(malformed.dispose);
      malformed.control.setImportListener(malformedNotices.add);
      await malformed.handleLinks(['elarni://connect']);
      expect(malformedAsked, isEmpty);
      expect(malformedNotices, ['links_failed']);
    },
  );

  // The proxy setting and its backup belong to the instance that holds the
  // catalog; a second one is refused before it may "recover" them.
  test('a refused second instance leaves the system proxy alone', () async {
    final temporary = await Directory.systemTemp.createTemp('elarni-second-');
    addTearDown(() => temporary.delete(recursive: true));
    final backup = File('${temporary.path}/Elarni/system-proxy.json');
    final os = _FakeOS();
    expect(await SystemProxySession(os, backup).sync(10891), isNull);

    final second = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (_, _) async => throw PlatformException(code: 'storage_busy'),
      platformIO: (_, _) async => {},
      systemProxy: SystemProxySession(os, backup),
    );
    addTearDown(second.dispose);
    await expectLater(
      second.control.subscriptions(),
      throwsA(isA<PlatformException>()),
    );
    expect(os.current, {'port': 10891});
    expect(await backup.exists(), isTrue);
  });

  // A crashed run's setting is put back even while the catalog cannot be read.
  test('a locked catalog does not delay the system proxy recovery', () async {
    final temporary = await Directory.systemTemp.createTemp('elarni-locked-');
    addTearDown(() => temporary.delete(recursive: true));
    final backup = File('${temporary.path}/Elarni/system-proxy.json');
    final os = _FakeOS();
    expect(await SystemProxySession(os, backup).sync(10891), isNull);

    final next = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (_, _) async =>
          throw PlatformException(code: 'storage_unavailable'),
      platformIO: (_, _) async => {},
      systemProxy: SystemProxySession(os, backup),
    );
    addTearDown(next.dispose);
    await expectLater(
      next.control.subscriptions(),
      throwsA(isA<PlatformException>()),
    );
    expect(os.current, {'user': 'pac'});
    expect(await backup.exists(), isFalse);
  });

  // Reading the catalog can wait on a keyring prompt. The lease already says
  // this is the only instance, so the dead proxy setting does not wait too.
  test(
    'a crashed run\'s proxy is put back before the catalog is read',
    () async {
      final temporary = await Directory.systemTemp.createTemp('elarni-prompt-');
      addTearDown(() => temporary.delete(recursive: true));
      final backup = File('${temporary.path}/Elarni/system-proxy.json');
      final os = _FakeOS();
      expect(await SystemProxySession(os, backup).sync(10891), isNull);

      final release = Completer<void>();
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        // The lease is granted; the catalog read answers when released.
        startProcess: (_) async => _FakeCore(
          (request) => request['method'] == 'acquireCatalog'
              ? '{"success":true}'
              : release.future.then(
                  (_) => '{"success":false,"error":"storage_unavailable"}',
                ),
        ),
        platformIO: (_, _) async => {},
        systemProxy: SystemProxySession(os, backup),
      );
      final loading = proxy.control.subscriptions();
      unawaited(loading.then<void>((_) {}, onError: (Object _) {}));
      await os.restored.future.timeout(const Duration(seconds: 5));
      expect(os.current, {'user': 'pac'});

      release.complete();
      await expectLater(loading, throwsA(isA<PlatformException>()));
      expect(await backup.exists(), isFalse);
      await proxy.dispose();
    },
  );

  // A catalog that decrypts but is not a catalog says so, and stays as it is
  // on disk for a later version or a repair to read.
  test('a catalog of the wrong shape is corrupt, not a crash', () async {
    for (final document in <Object>[
      'x',
      [1],
      {'version': 1, 'committed': 'x'},
      {
        'version': 1,
        'committed': {...DesktopCatalog.empty(), 'subscriptions': 'x'},
      },
      {
        'version': 1,
        'committed': {
          ...DesktopCatalog.empty(),
          'profiles': [1],
        },
      },
    ]) {
      final calls = <String>[];
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        catalogIO: (method, _) async {
          calls.add(method);
          return {'revision': 'r', 'catalog': document};
        },
        platformIO: (_, _) async => {},
      );
      await expectLater(
        proxy.control.subscriptions(),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'storage_corrupt',
          ),
        ),
        reason: '$document',
      );
      expect(calls, ['loadCatalog'], reason: '$document');
      await proxy.dispose();
    }
  });

  // Regression: a start cleared the kill switch an earlier run had left (the
  // app was killed, or quit for an update) before its tunnel was back, so
  // traffic left outside in between. It stays while the catalog holds a
  // connection to return to under the Kill switch setting, and only then.
  test(
    'a start keeps a left kill switch only for a saved connection under it',
    () async {
      for (final (intent, block, tunnel, kept) in [
        (true, true, true, true),
        (false, true, true, false),
        (true, false, true, false),
        (true, true, false, false),
      ]) {
        final catalog = DesktopCatalog(
          DesktopCatalog.empty(),
          (_, _) async => {},
          (_, _) => {},
        );
        catalog.putSource({
          'id': 'source',
          'name': 'source',
          'format': 'source',
          'status': 'ready',
          'nodes': [
            {
              'id': 'node',
              'name': 'node',
              'format': 'xrayProfile',
              'config': {},
            },
          ],
        });
        catalog.data['selectedNodeId'] = 'node';
        catalog.data['connectionIntent'] = intent;
        catalog.data['settings'] = catalog.settings
            .copyWith(xrayTunEnabled: tunnel, blockWithoutVPN: block)
            .toMap();
        final requests = <String>[];
        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          startProcess: (_) async => _FakeCore((request) {
            requests.add(request['method'] as String);
            return jsonEncode({'success': true, 'data': {}});
          }, oneShot: true),
          catalogIO: (method, _) async {
            if (method == 'staleVPNGuard') return {'stale': true};
            if (method == 'loadCatalog')
              return {
                'revision': '1',
                'catalog': {
                  'version': 1,
                  'committed': copyCatalog(catalog.data),
                },
              };
            return {'revision': '2'};
          },
          platformIO: (_, _) async => {},
        );
        // Kept, it is reported as the block a lost tunnel leaves: the window
        // then offers Reconnect and Lift block.
        expect(
          await proxy.request('state'),
          {'state': kept ? 'failed' : 'prepared'},
          reason: 'intent $intent, block $block, tunnel $tunnel',
        );
        expect(
          requests.where((method) => method == 'clearVPNGuard'),
          kept ? isEmpty : hasLength(1),
          reason: 'intent $intent, block $block, tunnel $tunnel',
        );
        if (kept) {
          // Disconnect lifts it: a start never leaves the block out of reach.
          expect(await proxy.request('disconnect'), {'state': 'disconnected'});
          expect(
            requests.where((method) => method == 'clearVPNGuard'),
            hasLength(1),
          );
        }
        await proxy.dispose();
      }
    },
    skip: !Platform.isWindows && !Platform.isLinux,
  );

  // A catalog nothing can read again (a damaged file, a profile whose keys
  // changed, a reset keyring) blocks every command. Reset sets it aside
  // through the store and loads again, so the app starts empty.
  group('resetting unreadable storage', () {
    Matcher refused(String code) => throwsA(
      isA<PlatformException>().having((error) => error.code, 'code', code),
    );

    // The store answers from [stored] until something is set aside; then it
    // holds no catalog until the next save.
    ({DesktopProxy proxy, List<String> calls, List<CatalogMap> payloads}) store(
      Future<CatalogMap> Function() stored, {
      Future<void>? setAside,
    }) {
      final calls = <String>[], payloads = <CatalogMap>[];
      var reset = false;
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        catalogIO: (method, payload) async {
          // Windows and Linux also ask the lease about a left-over VPN block
          // once the catalog is loaded; that is no catalog command.
          if (method == 'staleVPNGuard') return {'stale': false};
          calls.add(method);
          payloads.add(payload);
          switch (method) {
            case 'setAsideCatalog':
              await setAside;
              reset = true;
              return {
                'setAside': true,
                'name': 'catalog.unreadable-20261121T120000Z.enc',
              };
            case 'saveCatalog':
              return {'revision': 'r-new'};
            case 'loadCatalog':
              return reset ? {'revision': ''} : await stored();
          }
          throw PlatformException(code: 'invalid_request');
        },
        platformIO: (_, _) async => {},
      );
      addTearDown(proxy.dispose);
      return (proxy: proxy, calls: calls, payloads: payloads);
    }

    test('a corrupt store is reset once and starts empty', () async {
      final (:proxy, :calls, :payloads) = store(
        () async => throw PlatformException(code: 'storage_corrupt'),
      );
      await expectLater(
        proxy.control.subscriptions(),
        refused('storage_corrupt'),
      );
      expect(await proxy.request('storageStatus'), {
        'code': 'storage_corrupt',
        'resettable': true,
      });
      expect(calls, ['loadCatalog'], reason: 'asking loads nothing');
      expect(await proxy.request('resetStorage'), {
        'setAside': true,
        'name': 'catalog.unreadable-20261121T120000Z.enc',
        'state': 'disconnected',
      });
      expect(calls, [
        'loadCatalog',
        'setAsideCatalog',
        'loadCatalog',
        'saveCatalog',
      ]);
      expect(payloads[1], {'revision': ''});
      final saved = catalogMap(catalogMap(payloads[3]['catalog'])['committed']);
      expect(saved['subscriptions'], isEmpty);
      expect(saved['profiles'], isEmpty);
      expect(await proxy.request('state'), {'state': 'disconnected'});
      expect((await proxy.control.subscriptions()).subscriptions, isEmpty);
      expect(await proxy.request('storageStatus'), {
        'code': null,
        'resettable': false,
      });
      // A readable store is never set aside.
      await expectLater(proxy.request('resetStorage'), refused('busy'));
      expect(calls.where((call) => call == 'setAsideCatalog'), hasLength(1));
    });

    test('a busy, locked or changed store is not reset', () async {
      for (final code in [
        'storage_busy',
        'storage_unavailable',
        'storage_conflict',
      ]) {
        final (:proxy, :calls, payloads: _) = store(
          () async => throw PlatformException(code: code),
        );
        await expectLater(proxy.control.subscriptions(), refused(code));
        expect(await proxy.request('storageStatus'), {
          'code': code,
          'resettable': false,
        }, reason: code);
        await expectLater(proxy.request('resetStorage'), refused('busy'));
        expect(calls, ['loadCatalog'], reason: code);
        await proxy.dispose();
      }
    });

    // The file decrypts, but this app cannot use it: only that revision is
    // set aside, so a catalog another copy saved meanwhile stays.
    test('a rejected catalog is set aside by its revision', () async {
      final (:proxy, :calls, :payloads) = store(
        () async => {'revision': 'r-rejected', 'catalog': 'x'},
      );
      await expectLater(
        proxy.control.subscriptions(),
        refused('storage_corrupt'),
      );
      expect((await proxy.request('storageStatus'))['resettable'], isTrue);
      expect((await proxy.request('resetStorage'))['setAside'], isTrue);
      expect(calls.take(2), ['loadCatalog', 'setAsideCatalog']);
      expect(payloads[1], {'revision': 'r-rejected'});
    });

    // Neither the retry pause nor the window's polling loads the store
    // between the set-aside and the reset's own load.
    test('nothing loads between the set-aside and its load', () async {
      final timers = <Timer>[];
      await runZoned(
        () async {
          final release = Completer<void>();
          final (:proxy, :calls, payloads: _) = store(
            () async => throw PlatformException(code: 'storage_corrupt'),
            setAside: release.future,
          );
          await expectLater(
            proxy.control.subscriptions(),
            refused('storage_corrupt'),
          );
          final retry = timers.where((timer) => timer.isActive).toList();
          expect(retry, hasLength(1), reason: 'the failed load armed a retry');
          final reset = proxy.request('resetStorage');
          await pumpEventQueue();
          expect(calls, ['loadCatalog', 'setAsideCatalog']);
          expect(retry.single.isActive, isFalse);
          final polled = proxy.request('state');
          final asked = proxy.request('storageStatus');
          await pumpEventQueue();
          expect(calls, ['loadCatalog', 'setAsideCatalog']);
          release.complete();
          expect((await reset)['setAside'], isTrue);
          expect(await polled, {'state': 'disconnected'});
          expect(await asked, {'code': null, 'resettable': false});
          expect(calls, [
            'loadCatalog',
            'setAsideCatalog',
            'loadCatalog',
            'saveCatalog',
          ]);
        },
        zoneSpecification: ZoneSpecification(
          createTimer: (self, parent, zone, duration, callback) {
            final timer = parent.createTimer(zone, duration, callback);
            timers.add(timer);
            return timer;
          },
        ),
      );
    });

    // A reset that cannot finish leaves the store as it was and retries the
    // load after the usual pause.
    test('a failed set-aside is reported and retried', () async {
      final timers = <Timer>[];
      await runZoned(
        () async {
          final calls = <String>[];
          final proxy = DesktopProxy(
            corePath: 'unused-core',
            domainPath: 'unused-domain',
            catalogIO: (method, _) async {
              calls.add(method);
              throw PlatformException(
                code: method == 'setAsideCatalog'
                    ? 'storage_unavailable'
                    : 'storage_corrupt',
              );
            },
            platformIO: (_, _) async => {},
          );
          await expectLater(
            proxy.control.subscriptions(),
            refused('storage_corrupt'),
          );
          await expectLater(
            proxy.request('resetStorage'),
            refused('storage_unavailable'),
          );
          expect(await proxy.request('storageStatus'), {
            'code': 'storage_unavailable',
            'resettable': false,
          });
          expect(timers.where((timer) => timer.isActive), hasLength(1));
          expect(calls, ['loadCatalog', 'setAsideCatalog']);
          await proxy.dispose();
        },
        zoneSpecification: ZoneSpecification(
          createTimer: (self, parent, zone, duration, callback) {
            final timer = parent.createTimer(zone, duration, callback);
            timers.add(timer);
            return timer;
          },
        ),
      );
    });
  });

  // What automation was doing when the app last stopped is not worth the catalog.
  test('an unreadable automation episode starts a new one', () async {
    for (final episode in <Object>[
      [1],
      {'attempts': '1'},
    ]) {
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        catalogIO: (method, _) async => {
          'revision': 'r',
          'catalog': {
            'version': 1,
            'committed': {
              ...DesktopCatalog.empty(),
              'automationEpisode': episode,
            },
          },
        },
        platformIO: (_, _) async => {},
      );
      expect(
        await proxy.control.subscriptions(),
        isA<SubscriptionSnapshot>(),
        reason: '$episode',
      );
      await proxy.dispose();
    }
  });

  // A daemon whose catalog never opened must exit at once, not after the retry pause.
  test('dispose cancels the retry pause of a failed load', () async {
    final timers = <Timer>[];
    await runZoned(
      () async {
        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          catalogIO: (_, _) async =>
              throw PlatformException(code: 'storage_busy'),
          platformIO: (_, _) async => {},
        );
        await expectLater(
          proxy.control.subscriptions(),
          throwsA(isA<PlatformException>()),
        );
        await proxy.dispose();
      },
      zoneSpecification: ZoneSpecification(
        createTimer: (self, parent, zone, duration, callback) {
          final timer = parent.createTimer(zone, duration, callback);
          timers.add(timer);
          return timer;
        },
      ),
    );
    expect(timers.where((timer) => timer.isActive), isEmpty);
  });

  // The host picks the path; Dart writes the bytes, as it copies a recording.
  test('a saved file gets its bytes at the picked path', () async {
    final temporary = await Directory.systemTemp.createTemp('elarni-save-');
    addTearDown(() => temporary.delete(recursive: true));
    final target = File('${temporary.path}/elarni-qr.png');
    final picks = <Object?>[];
    String? picked = target.path;
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (_, _) async => {
        'revision': 'r',
        'catalog': {'version': 1, 'committed': DesktopCatalog.empty()},
      },
      platformIO: (method, payload) async {
        expect(method, 'pickSavePath');
        picks.add(payload['kind']);
        if (picked == null) throw desktopError('cancelled');
        return {'path': picked};
      },
    );
    addTearDown(proxy.dispose);
    final bytes = Uint8List.fromList([0x89, 0x50, 0x4e, 0x47, 0, 255]);
    expect(await proxy.control.saveFile('png', bytes), isTrue);
    expect(await target.readAsBytes(), bytes);
    // A cancelled panel writes nothing and is no failure.
    picked = null;
    expect(
      await proxy.control.saveFile('json', Uint8List.fromList([1])),
      isFalse,
    );
    expect(await target.readAsBytes(), bytes);
    // A path that cannot be written is a failure.
    picked = '${temporary.path}/missing/elarni-share.txt';
    await expectLater(
      proxy.control.saveFile('text', Uint8List.fromList([1])),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'save_failed',
        ),
      ),
    );
    // A kind the hosts do not name is refused before any panel opens.
    await expectLater(
      proxy.control.saveFile('zip', Uint8List.fromList([1])),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'invalid_request',
        ),
      ),
    );
    expect(picks, ['png', 'json', 'text']);
  });

  // The old 256 TCP / 128 UDP defaults refused new TUN flows and DNS under
  // daily load. Loading raises them once; later choices survive reloads.
  test('loading a catalog raises old default session limits once', () async {
    Future<(TunnelSettings, CatalogMap?)> load(
      int tcp,
      int udp, {
      required bool migrated,
    }) async {
      final committed = DesktopCatalog.empty()
        ..['settings'] = const TunnelSettings(
          xrayTunEnabled: true,
        ).copyWith(tcpMaxConnections: tcp, udpMaxConnections: udp).toMap();
      if (!migrated) committed.remove('sessionLimitsMigrated');
      CatalogMap? saved;
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        catalogIO: (method, payload) async {
          if (method == 'saveCatalog') {
            saved = catalogMap(catalogMap(payload['catalog'])['committed']);
            return {'revision': 'r2'};
          }
          return {
            'revision': 'r1',
            'catalog': {'version': 1, 'committed': committed},
          };
        },
        platformIO: (_, _) async => {},
      );
      addTearDown(proxy.dispose);
      return (await proxy.control.tunnelSettings(), saved);
    }

    expect(const TunnelSettings().tcpMaxConnections, 2048);
    expect(TunnelSettings.fromMap({}).udpMaxConnections, 1024);

    var (settings, saved) = await load(256, 128, migrated: false);
    expect(
      [settings.tcpMaxConnections, settings.udpMaxConnections],
      [2048, 1024],
    );
    expect(saved?['sessionLimitsMigrated'], true);
    expect(
      TunnelSettings.fromMap(catalogMap(saved?['settings'])).tcpMaxConnections,
      2048,
    );

    (settings, saved) = await load(512, 128, migrated: false);
    expect(
      [settings.tcpMaxConnections, settings.udpMaxConnections],
      [512, 1024],
    );

    (settings, saved) = await load(256, 128, migrated: true);
    expect(
      [settings.tcpMaxConnections, settings.udpMaxConnections],
      [256, 128],
    );
    expect(saved, isNull);
  });

  // As on macOS, iOS and Android: a local group's servers share as links in
  // group order, each named as the list shows it. One without a link is
  // refused with its name, and only a local group's servers are shared.
  test(
    'a local group shares its servers as named links in group order',
    () async {
      CatalogMap outbound(String protocol) => {
        'protocol': protocol,
        'tag': 'proxy',
        'settings': {'address': '127.0.0.1', 'port': 1080},
      };
      CatalogMap server(
        String id,
        String name,
        List<String> protocols, {
        Map<String, Object?> extra = const {},
      }) => {
        'id': id,
        'name': name,
        'format': 'xrayProfile',
        'config': {
          'outbounds': [for (final protocol in protocols) outbound(protocol)],
        },
        ...extra,
      };
      const telegram =
          'tg://proxy?server=127.0.0.1&port=443&secret=0123456789abcdef0123456789abcdef';
      final committed = DesktopCatalog.empty()
        ..['subscriptions'] = [
          {
            'id': 'local',
            'name': 'Local profiles',
            'status': 'ready',
            'format': 'source',
            'nodes': [
              server(
                'socks',
                'Imported name',
                ['socks'],
                extra: {'manualName': 'Renamed'},
              ),
              server('chain', 'Chain', ['socks', 'socks']),
              {
                'id': 'telegram',
                'name': 'Telegram',
                'format': 'telegram',
                'config': {'url': telegram},
              },
              server('web', 'Web', ['http']),
              server('lossy', 'Lossy', ['vless']),
            ],
          },
          // A mixed local group where a lossy single-outbound server precedes a multi-outbound server.
          {
            'id': 'mixed',
            'name': 'Mixed profiles',
            'status': 'ready',
            'format': 'source',
            'nodes': [
              server('lossyFirst', 'Lossy', ['vless']),
              server('chainSecond', 'Chain', ['socks', 'socks']),
            ],
          },
          // A hidden import keeps its own local group.
          {
            'id': 'hidden',
            'name': 'Local profiles',
            'status': 'ready',
            'format': 'source',
            'nodes': [
              server('secret', 'Secret', ['socks'], extra: {'hideURL': true}),
            ],
          },
          {
            'id': 'provider',
            'name': 'Provider',
            'url': 'https://127.0.0.1/synthetic-token',
            'status': 'needsApproval',
            'format': 'source',
            'metadata': {'hideURL': false},
            'nodes': [
              server('remote', 'Remote', ['socks']),
            ],
          },
        ];
      final converted = <Object?>[];
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        domainSync: (operation, payload) =>
            subscriptionDomain(operation, payload) ??
            (throw StateError(operation)),
        catalogIO: (_, _) async => {
          'revision': 'r',
          'catalog': {'version': 1, 'committed': committed},
        },
        platformIO: (_, _) async => {},
        // The core writes a SOCKS server's link, gives a VLESS server back as
        // its JSON, as for a link that would lose settings, and has no link for
        // an HTTP proxy.
        startProcess: (_) async => _FakeCore((request) {
          if (request['method'] != 'convertXrayJsonToShareLinks')
            return '{"success":false,"error":"invalid_request"}';
          final json = (request['payload'] as Map)['xrayJson'] as String;
          converted.add(jsonDecode(json));
          final config = catalogMap(jsonDecode(json));
          final outbound = catalogList(config['outbounds']).single;
          return jsonEncode(switch (outbound['protocol']) {
            'socks' => {
              'success': true,
              'data': {'links': 'socks://127.0.0.1:1080#${outbound['tag']}'},
            },
            'vless' => {
              'success': true,
              'data': {'links': json},
            },
            _ => {'success': false, 'error': 'sharing_failed'},
          });
        }, oneShot: true),
      );
      addTearDown(proxy.dispose);
      Matcher refused(String code, [String? name]) => throwsA(
        isA<PlatformException>()
            .having((error) => error.code, 'code', code)
            .having((error) => error.details, 'details', name),
      );
      expect(
        await proxy.control.shareLinks('local', ['telegram', 'socks']),
        'socks://127.0.0.1:1080#Renamed\n$telegram',
      );
      // Only the server's outbound goes to the core, tagged with its name.
      expect(converted, [
        {
          'outbounds': [
            {...outbound('socks'), 'tag': 'Renamed'},
          ],
        },
      ]);
      await expectLater(
        proxy.control.shareLinks('local', ['socks', 'chain']),
        refused('no_share_link', 'Chain'),
      );
      await expectLater(
        proxy.control.shareLinks('local', ['web']),
        refused('no_share_link', 'Web'),
      );
      await expectLater(
        proxy.control.shareLinks('local', ['lossy']),
        refused('no_share_link', 'Lossy'),
      );
      await expectLater(
        proxy.control.shareLinks('mixed', ['lossyFirst', 'chainSecond']),
        refused('no_share_link', 'Lossy'),
      );
      await expectLater(
        proxy.control.shareLinks('local', ['chain', 'lossy']),
        refused('no_share_link', 'Chain'),
      );
      await expectLater(
        proxy.control.shareLinks('hidden', ['secret']),
        refused('sharing_disabled'),
      );
      await expectLater(
        proxy.control.shareLinks('provider', ['remote']),
        refused('invalid_profile'),
      );
      // Servers of another group are not this group's.
      await expectLater(
        proxy.control.shareLinks('local', ['remote']),
        refused('invalid_profile'),
      );
    },
  );

  test(
    'duplicateRoutingProfile returns duplicatedId and assignRoutingProfile(enable: true) is atomic',
    () async {
      Map<String, Object?> stored = {
        'version': 1,
        'committed': DesktopCatalog.empty()
          ..['subscriptions'] = [
            {
              'id': 'sub-1',
              'name': 'Provider',
              'status': 'ready',
              'format': 'source',
              'nodes': const <Object?>[],
            },
          ]
          ..['profiles'] = [
            {
              'id': 'route-1',
              'name': 'Disabled route',
              'source': 'custom',
              'edited': false,
              'enabled': false,
              'geofileStatus': 'ready',
              'profile': {
                'Name': 'Disabled route',
                'RouteOrder': 'block-direct-proxy',
                'RemoteDNSType': 'DoU',
                'RemoteDNSIP': '1.1.1.1',
                'DomesticDNSType': 'DoU',
                'DomesticDNSIP': '8.8.8.8',
              },
              'routeModel': <String, Object?>{},
            },
          ],
      };
      var rev = 1;
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': 'r$rev', 'catalog': jsonDecode(jsonEncode(stored))};
          }
          if (method == 'saveCatalog') {
            stored = jsonDecode(jsonEncode(payload['catalog'])) as Map<String, Object?>;
            rev++;
            return {'revision': 'r$rev'};
          }
          return {};
        },
        platformIO: (_, _) async => {},
        domainSync: liveDomain,
      );
      addTearDown(proxy.dispose);

      // Public duplicateRoutingProfile response must preserve duplicatedId.
      final dup = await proxy.control.duplicateRoutingProfile('route-1');
      expect(dup.duplicatedId, isNotNull);
      expect(dup.duplicatedId, isNot('route-1'));
      expect(dup.profiles.map((p) => p.id), contains(dup.duplicatedId));

      // Failing to assign with enable: true must NOT leave the profile enabled.
      await expectLater(
        proxy.control.assignRoutingProfile('missing-sub', 'route-1', enable: true),
        throwsA(isA<PlatformException>()),
      );
      final afterFail = await proxy.control.routingProfiles();
      expect(
        afterFail.profiles.firstWhere((p) => p.id == 'route-1').enabled,
        isFalse,
      );
      expect(afterFail.assignments, isEmpty);

      // Succeeding with enable: true enables and assigns in one transaction.
      final assigned = await proxy.control.assignRoutingProfile(
        'sub-1',
        'route-1',
        enable: true,
      );
      expect(
        assigned.profiles.firstWhere((p) => p.id == 'route-1').enabled,
        isTrue,
      );
      expect(assigned.assignments['sub-1'], 'route-1');
    },
  );

  test(
    'reload after core failover resolves host mappings with the started node assets, not the selected backup assets',
    () async {
      final tunnel = _Failover(reserve: false);
      await tunnel.connectAndFailOver();
      expect(tunnel.committed['selectedNodeId'], 'node-b');

      // 3. Per-app rule edit reloads the tunnel: must resolve node-a's host mappings
      // with node-a's assets (rev-p1), NOT node-b's (rev-p2), and call reloadVPN (not runVPN).
      tunnel.mappingAssets.clear();
      tunnel.methods.clear();
      await tunnel.proxy.control.updateTunnelSettings(
        TunnelSettings.fromMap(
          catalogMap(tunnel.committed['settings']! as Map),
        ).copyWith(perAppMode: 'bypass', perAppProcesses: ['app.exe']),
      );
      expect(tunnel.mappingAssets, ['rev-p1']);
      expect(tunnel.methods, contains('reloadVPN'));
      expect(tunnel.methods, isNot(contains('runVPN')));
    },
  );

  test(
    'a provider reserve group runs the core selector on its entry, and the selection stays on the entry',
    () async {
      final tunnel = _Failover(reserve: true);
      await tunnel.connectAndFailOver();
      // The core owns the choice among the group: the entry stays selected.
      expect(tunnel.committed['selectedNodeId'], 'node-a');
      expect(
        tunnel.started.single,
        contains('"reserve":["elarni-failover-b"]'),
      );
      expect(tunnel.started.single, contains('"expectedStatus":204'));
      expect(tunnel.committed['automation'], containsPair('enabled', false));
    },
  );

  test(
    'a provider group starts while its entry\'s name finds no address, and its running session takes the entry back with the core\'s token',
    () async {
      final group = _ReserveGroup();
      await group.open();

      // 1. The lookup of the entry's name fails: the group starts all the
      // same, with the entry missing.
      await group.proxy.request('connect');
      expect(group.prepared.single['failover'], {
        'balancer': 'elarni-failover',
        'members': ['proxy', 'elarni-failover-b'],
      });
      final start = group.started.single;
      final spec = catalogMap(start['failover']);
      expect(spec['members'], ['proxy', 'elarni-failover-b']);
      expect(spec['missing'], ['proxy']);
      expect(spec['reserve'], ['elarni-failover-b']);

      // 2. Another log level keeps the tunnel running.
      await group.proxy.control.updateTunnelSettings(
        TunnelSettings.fromMap(
          catalogMap(group.committed['settings']! as Map),
        ).copyWith(logLevel: start['logLevel'] == 'debug' ? 'info' : 'debug'),
      );
      expect(group.methods, isNot(contains('reloadVPN')));

      // 3. The core asks for the missing name again; it has an address now.
      group.lookup = () async => ['192.0.2.10'];
      group.ask(1, 'token-1');
      await group.until(() => group.reloads.isNotEmpty);
      // The running tunnel takes the entry's outbound through its reload, in
      // the session it was started in, with the asking status's token: no
      // restart.
      final reload = group.reloads.single;
      final outbounds =
          catalogMap(jsonDecode(reload['configJSON'] as String))['outbounds']
              as List;
      expect((outbounds[0] as Map)['protocol'], 'socks');
      expect(reload['restoreToken'], 'token-1');
      expect(
        {...reload}
          ..remove('configJSON')
          ..remove('restoreToken'),
        {...start}
          ..remove('configJSON')
          ..remove('reuseSession'),
      );
      expect(group.started, hasLength(1));
      expect(group.committed['selectedNodeId'], 'node-a');
    },
  );

  test(
    'a running local proxy core takes a provider group\'s missing entry with the core\'s token',
    () async {
      final group = _ReserveGroup(tun: false);
      await group.open();
      await group.proxy.request('connect');
      expect(catalogMap(group.started.single['failover'])['missing'], [
        'proxy',
      ]);
      // An ask without a token is not answered.
      group.lookup = () async => ['192.0.2.10'];
      group.ask(1, '');
      group.ask(2, 'token-2');
      await group.until(() => group.restores.isNotEmpty);
      await pumpEventQueue();
      final restore = group.restores.single;
      expect(restore['restoreToken'], 'token-2');
      expect(
        [for (final outbound in restore['outbounds'] as List) outbound['tag']],
        ['proxy'],
      );
      expect((await group.proxy.request('state'))['state'], 'connected');
    },
  );

  test(
    'a provider group\'s entry blocked by its DNS hosts is no group: the entry connects alone, without the reserve',
    () async {
      final group = _ReserveGroup()..mapping = {'blocked': true};
      await group.open();
      await group.proxy.request('connect');
      // A transient lookup failure keeps the group (above); a block cannot
      // pass on any network.
      expect(group.prepared.single['failover'], isNull);
      expect(group.started.single['failover'], isNull);
    },
  );

  test(
    'an XDNS reserve with one resolver its address family allows keeps the provider group whole; one with none ends it',
    () async {
      for (final (resolvers, whole) in [
        (['192.0.2.53', '2001:db8::53'], true),
        (['2001:db8::53', '2001:db8::54'], false),
      ]) {
        final reason = '$resolvers';
        final group = _ReserveGroup()
          ..mapping = {
            'addresses': ['192.0.2.10'],
          }
          ..resolvers = resolvers;
        await group.open();
        (group.committed['settings']! as Map)['preferredIP'] = 'ipv4';
        await group.proxy.request('connect');
        // The IPv6 resolvers are left out either way.
        expect(group.prepared.single['unavailable'], unorderedEquals([
          for (final (index, host) in resolvers.indexed)
            if (host.contains(':')) _ReserveGroup.resolverPath(index),
        ]), reason: reason);
        final spec = group.started.single['failover'] as Map?;
        if (whole) {
          // The resolvers are alternatives: B still takes the group's traffic.
          expect(group.prepared.single['failover'], {
            'balancer': 'elarni-failover',
            'members': ['proxy', 'elarni-failover-b'],
          }, reason: reason);
          expect(spec?['reserve'], ['elarni-failover-b'], reason: reason);
          expect(
            (spec?['targets'] as List).first,
            containsPair('expectedStatus', 204),
            reason: reason,
          );
        } else {
          expect(group.prepared.single['failover'], isNull, reason: reason);
          expect(spec, isNull, reason: reason);
        }
        await group.proxy.request('disconnect');
      }
    },
  );

  test(
    'a missing entry\'s address found before a path change is neither given to the core nor kept, and the newer ask is answered',
    () async {
      final group = _ReserveGroup();
      await group.open();
      await group.proxy.request('connect');
      group.emit('path', {'generation': 1});
      await pumpEventQueue();

      // The first ask's lookup answers only after the path changed and the
      // core asked again.
      final late = Completer<List<String>>();
      var lookups = 0;
      group.lookup = () {
        lookups++;
        return lookups == 1 ? late.future : Future.value(['192.0.2.20']);
      };
      group.ask(1, 'token-1');
      await group.until(() => lookups == 1);
      group.emit('path', {'generation': 2});
      group.ask(2, 'token-2');
      await pumpEventQueue();
      late.complete(['192.0.2.10']);
      await group.until(() => group.reloads.isNotEmpty);
      await pumpEventQueue();

      // The second ask looked the name up anew on the new path.
      expect(lookups, 2);
      final reload = group.reloads.single;
      expect(reload['restoreToken'], 'token-2');
      expect(group.prepared.last['resolved'], {
        _ReserveGroup.entryPath: '192.0.2.20',
        '/outbounds/1/settings/servers/0/address': '127.0.0.1',
      });
    },
  );

  test(
    'a provider group\'s core that finds no member working reports no traffic, and one retry stops it before the tunnel starts again',
    () async {
      final group = _ReserveGroup()
        ..mapping = {
          'addresses': ['192.0.2.10'],
        };
      await group.open();
      await group.proxy.request('connect');
      expect(group.started, hasLength(1));
      group.methods.clear();
      group.emit('failover', {
        'seq': 1,
        'active': 'proxy',
        'switches': 0,
        'exhausted': true,
        'members': [
          {'tag': 'proxy', 'state': 'failed', 'reason': 'dial'},
          {'tag': 'elarni-failover-b', 'state': 'failed', 'reason': 'dial'},
        ],
      });
      await pumpEventQueue();
      // The small checks through it may pass; the connection has no server.
      expect((await group.proxy.request('state'))['liveness'], 'noTraffic');
      await group.until(() => group.started.length == 2);
      expect(group.started, hasLength(2));
      final run = group.methods.indexOf('runVPN');
      expect(group.methods.indexOf('stopVPN'), inInclusiveRange(0, run));
      expect(group.committed['selectedNodeId'], 'node-a');
    },
  );

  test('the state says whether the running tunnel uses a server', () async {
    final group = _ReserveGroup()
      ..mapping = {
        'addresses': ['192.0.2.10'],
      }
      ..serverUse = 'unused';
    await group.open();
    expect(await group.proxy.request('state'), isNot(contains('serverUse')));
    await group.proxy.request('connect');
    expect((await group.proxy.request('state'))['serverUse'], 'unused');
    await group.proxy.request('disconnect');
    expect(await group.proxy.request('state'), isNot(contains('serverUse')));
    group.serverUse = null;
    await group.proxy.request('connect');
    expect(await group.proxy.request('state'), isNot(contains('serverUse')));
  });

  test('a provider group names the member its core is on as Trojan with Mux, not the selected entry', () async {
    final group = _ReserveGroup()
      ..trojanMux = true
      ..mapping = {
        'addresses': ['192.0.2.10'],
      };
    await group.open();
    await group.proxy.request('connect');
    Future<Object?> named(String active) async {
      group.emit('failover', {
        'seq': active == 'proxy' ? 1 : 2,
        'active': active,
        'switches': 0,
        'exhausted': true,
        'members': [
          {'tag': 'proxy', 'state': 'failed', 'reason': 'dial'},
          {'tag': 'elarni-failover-b', 'state': 'failed', 'reason': 'dial'},
        ],
      });
      await pumpEventQueue();
      final state = await group.proxy.request('state');
      expect(state['liveness'], 'noTraffic');
      return state['trojanMux'];
    }

    expect(await named('proxy'), isNull);
    expect(await named('elarni-failover-b'), {'nodeId': 'node-b', 'hidden': false});
  });

  // The core's status of a provider group that found no member working.
  CatalogMap exhausted(int seq) => {
    'seq': seq,
    'active': 'elarni-failover-b',
    'switches': 0,
    'exhausted': true,
    'members': [
      {'tag': 'proxy', 'state': 'missing'},
      {'tag': 'elarni-failover-b', 'state': 'failed', 'reason': 'dial'},
    ],
  };

  test(
    'an automatic restart of a provider group keeps the kill switch while its entry\'s name has no address',
    () async {
      final group = _ReserveGroup(block: true);
      await group.open();
      await group.proxy.request('connect');
      expect(catalogMap(group.started.single['failover'])['missing'], [
        'proxy',
      ]);
      group.stops.clear();
      group.emit('failover', exhausted(1));
      await group.until(() => group.started.length == 2);
      expect(group.started, hasLength(2));
      // No stop between the two tunnels lifts the kill switch to look the
      // entry's name up: the group starts again without it.
      expect(group.stops, isNotEmpty);
      expect(group.stops, everyElement(containsPair('hold', true)));
      expect(catalogMap(group.started.last['failover'])['missing'], [
        'proxy',
      ]);
    },
  );

  test(
    'a provider group whose entry is closed and whose selector the compiler left out does not start',
    () async {
      final group = _ReserveGroup()
        ..members = [
          {'tag': 'proxy'},
        ];
      await group.open();
      await expectLater(
        group.proxy.request('connect'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'connection_failed',
          ),
        ),
      );
      expect(group.started, isEmpty);
    },
  );

  test('an unresolved per-app target is not a closed group entry', () async {
    final group = _ReserveGroup()
      ..mapping = {'addresses': ['192.0.2.10']}
      ..perApp = true
      ..members = [
        {'tag': 'proxy'},
      ];
    await group.open();
    await group.proxy.request('connect');
    expect(group.started, hasLength(1));
    expect(group.started.single['failover'], isNull);
  });

  test('a path change during a restore reply cannot seed a protected restart', () async {
    final reply = Completer<void>();
    final group = _ReserveGroup(block: true)..reloadReply = reply.future;
    await group.open();
    await group.proxy.request('connect');
    group.emit('path', {'generation': 1});
    await pumpEventQueue();
    var lookups = 0;
    group.lookup = () async {
      if (++lookups == 1) return ['192.0.2.10'];
      throw const SocketException('no answer');
    };
    group.ask(1, 'token-1');
    await group.until(() => group.reloads.isNotEmpty);
    group.emit('path', {'generation': 2});
    group.ask(2, 'token-2');
    await pumpEventQueue();
    reply.complete();
    await group.until(() => lookups >= 2);
    group.emit('failover', exhausted(9));
    await group.until(() => group.started.length == 2);
    expect((group.prepared.last['resolved'] as Map).values, isNot(contains('192.0.2.10')));
    expect(catalogMap(group.started.last['failover'])['missing'], ['proxy']);
  });

  test('a change waits while the core takes back a server', () async {
    final reply = Completer<void>();
    final group = _ReserveGroup()..reloadReply = reply.future;
    await group.open();
    await group.proxy.request('connect');
    group.lookup = () async => ['192.0.2.10'];
    group.ask(1, 'token-1');
    await group.until(() => group.reloads.isNotEmpty);
    final favorite = group.proxy.request('setNodeFavorite', {
      'nodeId': 'node-b',
      'favorite': true,
    });
    await pumpEventQueue();
    reply.complete();
    await favorite;
    expect(jsonEncode(group.committed['subscriptions']), contains('"favorite":true'));
  });

  test('a pick waits for the connect that joining a Wi-Fi network started', () async {
    final group = _ReserveGroup(reserve: false)
      ..lookup = (() async => ['192.0.2.10'])
      ..wifi = () async => (name: 'Cafe', denied: false);
    await group.open();
    (group.committed['settings']! as Map)['connectOnUntrustedWiFi'] = true;
    final entered = Completer<void>(), saved = Completer<void>();
    group.saving = () {
      if (!entered.isCompleted) entered.complete();
      return saved.future;
    };
    await group.proxy.request('state');
    await entered.future;
    final picked = group.proxy.request('selectNode', {'id': 'node-b'});
    await pumpEventQueue();
    saved.complete();
    expect((await picked)['state'], 'connected');
    expect(group.committed['selectedNodeId'], 'node-b');
    expect(group.started, hasLength(1));
  });

  test('an old queued restore cannot cross a network change', () async {
    final group = _ReserveGroup();
    await group.open();
    await group.proxy.request('connect');
    group.emit('path', {'generation': 1});
    final gate = Completer<void>();
    group.saving = () => gate.future;
    final edit = group.proxy.control.updateTunnelSettings(
      TunnelSettings.fromMap(catalogMap(group.committed['settings']! as Map))
          .copyWith(logLevel: group.started.single['logLevel'] == 'debug' ? 'info' : 'debug'),
    );
    await pumpEventQueue();
    group.lookup = () async => ['192.0.2.10'];
    group.ask(1, 'old');
    group.emit('path', {'generation': 2});
    await pumpEventQueue();
    gate.complete();
    await edit;
    await pumpEventQueue();
    group.ask(2, 'new');
    await group.until(() => group.reloads.isNotEmpty);
    expect(group.reloads.single['restoreToken'], 'new');
  });

  test(
    'a missing entry\'s address found before a path change is not kept for a later start under the kill switch',
    () async {
      final group = _ReserveGroup(block: true);
      await group.open();
      await group.proxy.request('connect');
      group.emit('path', {'generation': 1});
      await pumpEventQueue();
      final late = Completer<List<String>>();
      var lookups = 0;
      group.lookup = () {
        lookups++;
        return lookups == 1
            ? late.future
            : Future.error(const SocketException('no answer'));
      };
      group.ask(1, 'token-1');
      await group.until(() => lookups == 1);
      group.emit('path', {'generation': 2});
      group.ask(2, 'token-2');
      await pumpEventQueue();
      late.complete(['192.0.2.10']);
      await group.until(() => lookups == 2);
      await pumpEventQueue();
      expect(group.reloads, isEmpty);
      group.emit('failover', exhausted(9));
      await group.until(() => group.started.length == 2);
      expect(group.started, hasLength(2));
      expect(
        (group.prepared.last['resolved'] as Map).values,
        isNot(contains('192.0.2.10')),
      );
      expect(catalogMap(group.started.last['failover'])['missing'], [
        'proxy',
      ]);
    },
  );

  test(
    'a missing entry\'s ask that comes while another operation runs is answered after it, with its token',
    () async {
      final group = _ReserveGroup();
      await group.open();
      await group.proxy.request('connect');
      final gate = Completer<void>();
      group.saving = () => gate.future;
      final start = group.started.single;
      final edit = group.proxy.control.updateTunnelSettings(
        TunnelSettings.fromMap(
          catalogMap(group.committed['settings']! as Map),
        ).copyWith(logLevel: start['logLevel'] == 'debug' ? 'info' : 'debug'),
      );
      await pumpEventQueue();
      group.lookup = () async => ['192.0.2.10'];
      group.ask(1, 'token-1');
      await pumpEventQueue();
      expect(group.reloads, isEmpty);
      group.saving = null;
      gate.complete();
      await edit;
      await group.until(() => group.reloads.isNotEmpty);
      expect(group.reloads.single['restoreToken'], 'token-1');
    },
  );

  test(
    'a provider group\'s start records a success only for the member its core runs on',
    () async {
      CatalogMap entry(_ReserveGroup group) => catalogList(
        catalogList(group.committed['subscriptions']).single['nodes'],
      ).firstWhere((node) => node['id'] == 'node-a');
      // The entry has no address: the core starts on the reserve.
      final reserve = _ReserveGroup();
      await reserve.open();
      await reserve.proxy.request('connect');
      expect(reserve.committed['selectedNodeId'], 'node-a');
      expect(entry(reserve)['lastSuccessAt'], isNull);
      expect(entry(reserve)['lastSuccessRevision'], isNull);
      // The core's first verdict names the entry.
      final ordinary = _ReserveGroup()
        ..mapping = {
          'addresses': ['192.0.2.10'],
        }
        ..verdict = {
          'seq': 1,
          'active': 'proxy',
          'switches': 0,
          'exhausted': false,
          'members': [
            {'tag': 'proxy', 'state': 'active'},
            {'tag': 'elarni-failover-b', 'state': 'standby'},
          ],
        };
      await ordinary.open();
      await ordinary.proxy.request('connect');
      expect(entry(ordinary)['lastSuccessRevision'], 'cfg-node-a');
    },
  );

  test('a move from B to C leaves an independent probe of A intact', () async {
    final group = _ReserveGroup()
      ..third = true
      ..mapping = {'addresses': ['192.0.2.10']};
    await group.open();
    await group.proxy.request('connect');
    void move(int seq, String tag) => group.emit('failover', {
      'active': tag, 'seq': seq, 'switches': seq, 'members': [],
    });
    move(1, 'elarni-failover-b');
    await pumpEventQueue();
    var pending = Completer<String?>();
    var calls = 0;
    group.ping = () { calls++; return pending.future; };
    Future<Object?> check(String id) async {
      try {
        final response = await group.proxy.control.pingNode(
          id, protocol: 'proxy', method: 'GET', mode: 'default',
          timeout: 5, url: 'https://127.0.0.1:9/204',
        );
        return response.nodeId;
      } on PlatformException catch (error) {
        return error.code;
      }
    }
    final entry = check('node-a'), next = check('node-c');
    await group.until(() => calls >= 2);
    move(2, 'elarni-failover-c');
    await pumpEventQueue();
    pending.complete(jsonEncode({'success': true, 'data': {'delay': 1}}));
    expect(await Future.wait([entry, next]), ['node-a', 'cancelled']);
    pending = Completer<String?>();
    final previous = calls;
    final late = check('node-a');
    await group.until(() => calls > previous);
    move(3, 'proxy');
    move(4, 'elarni-failover-b');
    await pumpEventQueue();
    pending.complete(jsonEncode({'success': true, 'data': {'delay': 1}}));
    expect(await late, 'cancelled');
  });

  test('a live reserve owns both the packet path and the exit check', () async {
    final group = _ReserveGroup()
      ..verdict = {
        'seq': 1,
        'active': 'elarni-failover-b',
        'switches': 1,
        'exhausted': false,
        'members': [
          {'tag': 'proxy', 'state': 'missing'},
          {'tag': 'elarni-failover-b', 'state': 'active', 'reserve': true},
        ],
      };
    await group.open();
    await group.proxy.request('connect');
    for (final protocol in ['activeProxy', 'proxy']) {
      final result = await group.proxy.control.pingNode(
        'node-b',
        protocol: protocol,
        method: 'GET',
        mode: 'default',
        timeout: 5,
        url: 'https://127.0.0.1:9/204',
        trace: true,
      );
      expect(result.nodeId, 'node-b');
      expect(group.tracePayload?['packetPath'], isTrue);
      expect(group.committed['selectedNodeId'], 'node-a');
    }
  });

  test(
    'checks through the tunnel that end after the core moved say nothing of the member it moved to',
    () async {
      final group = _ReserveGroup()
        ..mapping = {
          'addresses': ['192.0.2.10'],
        };
      var answer = Completer<String?>();
      var pings = 0;
      group.ping = () {
        pings++;
        return answer.future;
      };
      await group.open();
      await group.proxy.request('connect');
      CatalogMap on(int seq, String active) => {
        'seq': seq,
        'active': active,
        'switches': seq - 1,
        'exhausted': false,
        'members': [
          {'tag': 'proxy', 'state': active == 'proxy' ? 'active' : 'failed'},
          {
            'tag': 'elarni-failover-b',
            'state': active == 'proxy' ? 'standby' : 'active',
          },
        ],
      };
      group.emit('failover', on(1, 'proxy'));
      // A liveness check on the entry fails only after the core moved.
      await group.until(() => pings == 1);
      group.emit('failover', on(2, 'elarni-failover-b'));
      await pumpEventQueue();
      answer.complete(jsonEncode({'success': false, 'error': 'ping_failed'}));
      await pumpEventQueue();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(
        (await group.proxy.request('state'))['liveness'],
        isNot('noTraffic'),
      );
      // An exit check through the tunnel that ends after a move is not the
      // exit of the member the core runs on now.
      answer = Completer<String?>();
      final exit = group.proxy.control.pingNode(
        'node-b',
        protocol: 'proxy',
        method: 'GET',
        mode: 'default',
        timeout: 5,
        url: 'https://cp.cloudflare.com/cdn-cgi/trace',
        expectedStatus: 200,
        trace: true,
      );
      await group.until(() => pings == 2);
      group.emit('failover', on(3, 'proxy'));
      await pumpEventQueue();
      answer.complete(
        jsonEncode({
          'success': true,
          'data': {
            'delay': 5,
            'exit': {'ip': '203.0.113.9', 'country': 'NL'},
          },
        }),
      );
      await expectLater(exit, throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled')));
    },
  );

  test(
    'a running provider group starts again for a refresh that only moves a server between its tiers or gives a member another endpoint, and follows a new entry',
    () async {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final socksPort = probe.port;
      await probe.close();
      ServerSocket? socksServer;
      addTearDown(() async => socksServer?.close());
      final started = <CatalogMap>[];
      CatalogMap profile(String name, int port) => {
        'name': name,
        'format': 'xrayProfile',
        'config': {
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'socks',
              'settings': {
                'servers': [
                  {'address': '127.0.0.1', 'port': port},
                ],
              },
            },
          ],
        },
      };
      final profiles = [
        profile('Auto', 1080),
        profile('NL', 1081),
        profile('Mobile', 1082),
      ];
      // The feed's reserve policy by position.
      CatalogMap policy = {
        'primary': [0, 1],
        'reserve': [2],
      };
      var committed = <String, Object?>{
        ...DesktopCatalog.empty(),
        'selectedNodeId': 'node-a',
        'settings': {
          ...DesktopCatalog.empty()['settings']! as Map<String, Object?>,
          'xrayTunEnabled': true,
          'httpInboundEnabled': false,
          'socksPort': socksPort,
          'perAppMode': 'off',
        },
        'subscriptions': [
          {
            'id': 'sub',
            'name': 'Provider',
            'url': 'https://provider.example/sub',
            'status': 'ready',
            'format': 'source',
            'reserve': {
              'primary': ['node-a', 'node-b'],
              'reserve': ['node-c'],
            },
            'nodes': [
              for (final (index, id) in ['node-a', 'node-b', 'node-c'].indexed)
                {
                  ...profiles[index],
                  'id': id,
                  'configurationRevision': 'cfg-$id',
                },
            ],
          },
        ],
      };
      var revision = 1;
      // The server each outbound of the last compile is.
      var tagServers = <String, String>{};
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        coreFailover: true,
        replyTimeout: const Duration(seconds: 2),
        helperExitGrace: const Duration(milliseconds: 50),
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {
              'revision': '$revision',
              'catalog': {'version': 1, 'committed': committed},
            };
          }
          if (method == 'saveCatalog') {
            committed = catalogMap(
              (payload['catalog'] as Map)['committed'] as Map,
            );
            revision++;
            return {'revision': '$revision'};
          }
          return {'revision': '$revision'};
        },
        platformIO: (_, _) async => {},
        domainSync: (operation, payload) =>
            subscriptionDomain(operation, payload) ?? const {},
        domainIO: (operation, payload) async {
          final known = subscriptionDomain(operation, payload);
          if (known != null) return known;
          if (operation == 'compileTunnel') {
            final backups = (payload['backups'] as List).cast<String>();
            tagServers = {
              'proxy': payload['nodeId']! as String,
              for (final (i, id) in backups.indexed) 'elarni-failover-$i': id,
            };
            return {
              'configUtf8': jsonEncode({
                'outbounds': [
                  for (final tag in [
                    'proxy',
                    for (var i = 0; i < backups.length; i++)
                      'elarni-failover-$i',
                  ])
                    {'tag': tag, 'protocol': 'socks'},
                ],
                'routing': {
                  'balancers': [
                    {
                      'tag': 'elarni-failover',
                      'selector': ['elarni-exact:proxy'],
                    },
                  ],
                },
              }),
              'failover': {
                'balancer': 'elarni-failover',
                'members': [
                  {'tag': 'proxy'},
                  for (var i = 0; i < backups.length; i++)
                    {'tag': 'elarni-failover-$i', 'candidate': i},
                ],
              },
            };
          }
          if (operation == 'profileEndpoints') {
            return {'endpoints': <Object?>[]};
          }
          if (operation == 'digests') {
            return {
              for (final id in (payload['nodeIds'] as List).cast<String>())
                id: '$id-digest',
            };
          }
          if (operation == 'prepareConfig')
            return {'config': payload['config']};
          throw StateError('unexpected domain op: $operation');
        },
        startProcess: (_) async => _FakeCore(
          (request) async {
            final method = request['method'] as String;
            final payload = catalogMap(request['payload'] as Map? ?? const {});
            if (method == 'runVPN') {
              started.add(payload);
              socksServer ??= await ServerSocket.bind(
                InternetAddress.loopbackIPv4,
                socksPort,
              );
            }
            if (method == 'stopVPN') {
              await socksServer?.close();
              socksServer = null;
            }
            if (method == 'fetchSubscription') {
              return jsonEncode({
                'success': true,
                'data': {
                  'url': 'https://provider.example/sub',
                  'body': 'feed',
                  'approvedChain': <String>[],
                },
              });
            }
            if (method == 'importClientProfiles') {
              return jsonEncode({
                'success': true,
                'data': {
                  'profiles': profiles,
                  'provider': {'reserve': policy},
                },
              });
            }
            if (method == 'validateConfig') {
              return jsonEncode({
                'success': true,
                'data': {'valid': true},
              });
            }
            return jsonEncode({'success': true, 'data': {}});
          },
          closeAfter: (request) =>
              !{'runVPN', 'reloadVPN', 'stopVPN'}.contains(request['method']),
        ),
      );
      addTearDown(proxy.dispose);
      CatalogMap spec() => catalogMap(started.last['failover']);
      List<String> servers(String key) => [
        for (final tag in spec()[key] as List) tagServers[tag]!,
      ];

      await proxy.request('connect');
      expect(started, hasLength(1));
      expect(servers('members'), ['node-a', 'node-b', 'node-c']);
      expect(servers('reserve'), ['node-c']);

      // The same feed again leaves the running core alone.
      await proxy.request('refreshSubscription', {'id': 'sub'});
      expect(started, hasLength(1));

      // Only the tiers move, with the same servers in the same order: the
      // core's request is another one, and the tunnel starts again.
      policy = {
        'primary': [0],
        'reserve': [1, 2],
      };
      await proxy.request('refreshSubscription', {'id': 'sub'});
      expect(started, hasLength(2));
      expect(servers('members'), ['node-a', 'node-b', 'node-c']);
      expect(servers('reserve'), ['node-b', 'node-c']);
      expect(committed['selectedNodeId'], 'node-a');

      // The provider names another entry: the selected one follows it, and
      // the tunnel starts again on it with the group.
      policy = {
        'primary': [1, 0],
        'reserve': [2],
      };
      await proxy.request('refreshSubscription', {'id': 'sub'});
      expect(committed['selectedNodeId'], 'node-b');
      expect(started, hasLength(3));
      expect(servers('members'), ['node-b', 'node-a', 'node-c']);
      expect(servers('reserve'), ['node-c']);
      expect((await proxy.request('state'))['state'], 'connected');

      // The provider gives the reserve another endpoint under its name: the
      // same servers in the same tiers, but the core runs the old endpoint
      // until the tunnel starts again.
      profiles[2] = profile('Mobile', 1092);
      await proxy.request('refreshSubscription', {'id': 'sub'});
      expect(started, hasLength(4));
      expect(servers('reserve'), ['node-c']);
    },
  );

  for (final (:revised, :repair) in [
    (revised: false, repair: false),
    (revised: true, repair: false),
    (revised: true, repair: true),
  ])
  test(
    repair
        ? 'Mux is not blamed while a refresh keeps the tunnel for a routing rule to repair'
        : revised
        ? 'Mux is not blamed for a tunnel that a refresh kept from before the server had it'
        : 'a refresh that drops the member a provider group\'s core runs on, and keeps the tunnel for an app\'s missing server, leaves the state readable',
    () async {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final socksPort = probe.port;
      await probe.close();
      ServerSocket? socksServer;
      addTearDown(() async => socksServer?.close());
      final started = <CatalogMap>[];
      final notices = <String?>[];
      late void Function() fail;
      CatalogMap profile(String name, int port, {bool mux = false}) => {
        'name': name,
        'format': 'xrayProfile',
        'config': {
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'trojan',
              'settings': {
                'servers': [
                  {'address': '127.0.0.1', 'port': port, 'password': 'fixture'},
                ],
              },
              'mux': {'enabled': mux},
            },
          ],
        },
      };
      var profiles = [
        profile('Auto', 1080),
        profile('NL', 1081, mux: repair),
        profile('Mobile', 1082),
      ];
      CatalogMap policy = {
        'primary': [0],
        'reserve': [1, 2],
      };
      var committed = <String, Object?>{
        ...DesktopCatalog.empty(),
        'selectedNodeId': 'node-a',
        'settings': {
          ...DesktopCatalog.empty()['settings']! as Map<String, Object?>,
          'xrayTunEnabled': true,
          'httpInboundEnabled': false,
          'socksPort': socksPort,
          // An app routed through the reserve the core runs on.
          'perAppMode': 'bypass',
          'perAppProcesses': ['app.exe'],
          'perAppTargets': {
            'app.exe': revised && !repair ? 'node:node-c' : 'node:node-b',
          },
        },
        'subscriptions': [
          {
            'id': 'sub',
            'name': 'Provider',
            'url': 'https://provider.example/sub',
            'status': 'ready',
            'format': 'source',
            'reserve': {
              'primary': ['node-a'],
              'reserve': ['node-b', 'node-c'],
            },
            'nodes': [
              for (final (index, id) in ['node-a', 'node-b', 'node-c'].indexed)
                {
                  ...profiles[index],
                  'id': id,
                  'configurationRevision': 'cfg-$id',
                },
            ],
          },
        ],
      };
      var revision = 1;
      String ok(Object? data) => jsonEncode({'success': true, 'data': data});
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        // A refresh compiles the servers of an app whose server is gone in
        // workers of its own.
        domainPath: liveDomainPath,
        policyGroupsEnabled: repair,
        coreFailover: true,
        replyTimeout: const Duration(seconds: 2),
        helperExitGrace: const Duration(milliseconds: 50),
        livenessTargets: const [
          {'id': 't1', 'url': 'http://127.0.0.1:9/204', 'expectedStatus': 204},
        ],
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {
              'revision': '$revision',
              'catalog': {'version': 1, 'committed': committed},
            };
          }
          if (method == 'saveCatalog') {
            committed = catalogMap(
              (payload['catalog'] as Map)['committed'] as Map,
            );
            revision++;
          }
          return {'revision': '$revision'};
        },
        platformIO: (_, _) async => {},
        // The domain names each server's endpoints, so a pass through the
        // tunnel can speak for a member.
        domainSync: liveDomain,
        domainIO: (operation, payload) async {
          final known = subscriptionDomain(operation, payload);
          if (known != null) return known;
          if (operation == 'compileTunnel') {
            final backups = (payload['backups'] as List).cast<String>();
            return {
              'configUtf8': jsonEncode({
                'outbounds': [
                  for (final tag in [
                    'proxy',
                    for (var i = 0; i < backups.length; i++)
                      'elarni-failover-$i',
                  ])
                    {'tag': tag, 'protocol': 'socks'},
                ],
                'routing': {
                  'balancers': [
                    {
                      'tag': 'elarni-failover',
                      'selector': ['elarni-exact:proxy'],
                    },
                  ],
                },
              }),
              'failover': {
                'balancer': 'elarni-failover',
                'members': [
                  {'tag': 'proxy'},
                  for (var i = 0; i < backups.length; i++)
                    {'tag': 'elarni-failover-$i', 'candidate': i},
                ],
              },
            };
          }
          if (operation == 'profileEndpoints') {
            return {'endpoints': <Object?>[]};
          }
          if (operation == 'digests') {
            return {
              for (final id in (payload['nodeIds'] as List).cast<String>())
                id: '$id-digest',
            };
          }
          if (operation == 'prepareConfig')
            return {'config': payload['config']};
          if (operation == 'refused') return {'nodeIds': <String>[]};
          return liveDomain(operation, payload);
        },
        startProcess: (_) async {
          late final _FakeCore process;
          void failover(int seq, {required bool exhausted}) => process.emit({
            'event': 'failover',
            'data': {
              'seq': seq,
              'active': 'elarni-failover-0',
              'switches': 1,
              'exhausted': exhausted,
              'members': [
                {'tag': 'proxy', 'state': 'failed'},
                {
                  'tag': 'elarni-failover-0',
                  'state': exhausted ? 'failed' : 'active',
                  'reserve': true,
                },
                {
                  'tag': 'elarni-failover-1',
                  'state': 'standby',
                  'reserve': true,
                },
              ],
            },
          });
          process = _FakeCore(
            (request) async {
              final method = request['method'] as String;
              final payload = catalogMap(
                request['payload'] as Map? ?? const {},
              );
              switch (method) {
                case 'runVPN':
                  started.add(payload);
                  socksServer ??= await ServerSocket.bind(
                    InternetAddress.loopbackIPv4,
                    socksPort,
                  );
                  // The core runs on node-b, the first reserve.
                  failover(1, exhausted: false);
                  fail = () => failover(2, exhausted: true);
                case 'stopVPN':
                  await socksServer?.close();
                  socksServer = null;
                case 'fetchSubscription':
                  return ok({
                    'url': 'https://provider.example/sub',
                    'body': 'feed',
                    'approvedChain': <String>[],
                  });
                case 'importClientProfiles':
                  return ok({
                    'profiles': profiles,
                    'provider': {'reserve': policy},
                  });
                case 'validateConfig':
                  return ok({'valid': true});
                case 'ping':
                  return ok({'delay': 5});
              }
              return ok(<String, Object?>{});
            },
            closeAfter: (request) =>
                !{'runVPN', 'reloadVPN', 'stopVPN'}.contains(request['method']),
          );
          return process;
        },
      );
      addTearDown(proxy.dispose);
      proxy.control.setImportListener(notices.add);
      if (repair) {
        await proxy.request('importRouting', {
          'content': jsonEncode({
            'Name': 'Work',
            'GlobalProxy': 'true',
            'RouteOrder': 'block-proxy-direct',
          }),
        });
        await proxy.request('updateRoutingPolicy', {
          'id': catalogList(committed['profiles']).single['id'],
          'policy': {
            'version': 1,
            'rules': [
              {'kind': 'builtin', 'action': 'block'},
              {
                'kind': 'custom',
                'id': 'rule',
                'domains': ['domain:rule.example'],
                'ips': <String>[],
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 'sub', 'nodeId': 'node-c'},
                },
              },
              {'kind': 'builtin', 'action': 'proxy'},
              {'kind': 'builtin', 'action': 'direct'},
            ],
          },
        });
      }

      await proxy.request('connect');
      // A pass through the tunnel speaks for node-b, the member in use.
      for (
        var i = 0;
        i < 150 && (await proxy.request('state'))['liveness'] != 'ok';
        i++
      ) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect((await proxy.request('state'))['liveness'], 'ok');

      if (revised) {
        // The provider turns Mux on at node-b and drops the app's server, so
        // the running tunnel stays as it is, without Mux.
        profiles = [profile('Auto', 1080), profile('NL', 1081, mux: true)];
        policy = {
          'primary': [0],
          'reserve': [1],
        };
        await proxy.request('refreshSubscription', {'id': 'sub'});
        expect(
          notices.last,
          repair ? 'policy_reference_missing' : 'per_app_target_missing',
        );
        expect(started, hasLength(1));
        final node = catalogList(
          catalogList(committed['subscriptions']).single['nodes'],
        ).singleWhere((node) => node['id'] == 'node-b');
        expect(jsonEncode(node['config']), contains('"mux":{"enabled":true}'));
        fail();
        await pumpEventQueue();
        final state = await proxy.request('state');
        expect(state['liveness'], 'noTraffic');
        expect(state['trojanMux'], isNull);
        return;
      }

      // The provider drops node-b. The app's server is gone, so the running
      // tunnel stays as it is, still on node-b.
      profiles = [profile('Auto', 1080), profile('Mobile', 1082)];
      policy = {
        'primary': [0],
        'reserve': [1],
      };
      await proxy.request('refreshSubscription', {'id': 'sub'});
      expect(notices.last, 'per_app_target_missing');
      expect(started, hasLength(1));
      final nodes = catalogList(
        catalogList(committed['subscriptions']).single['nodes'],
      ).map((node) => node['id']);
      expect(nodes, isNot(contains('node-b')));

      // The pass no longer speaks for a server the catalog has.
      final state = await proxy.request('state');
      expect(state['state'], 'connected');
      expect(state['liveness'], isNull);
      expect((await proxy.request('runtimeMetrics'))['liveness'], isNull);
    },
  );

  test(
    'DesktopProxy serializes silent update reservation with Connect and reports local proxy listener for feed checks',
    () async {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final socksPort = probe.port;
      await probe.close();
      final httpProbe = await ServerSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final httpPort = httpProbe.port;
      await httpProbe.close();

      ServerSocket? socksServer;
      addTearDown(() async => socksServer?.close());

      var committed = <String, Object?>{
        ...DesktopCatalog.empty(),
        'selectedNodeId': 'node-a',
        'settings': {
          ...DesktopCatalog.empty()['settings']! as Map<String, Object?>,
          'xrayTunEnabled': false,
          'systemProxyEnabled': false,
          'httpInboundEnabled': false,
          'socksPort': socksPort,
          'httpPort': httpPort,
          'logLevel': 'none',
        },
        'subscriptions': [
          {
            'id': 'local',
            'name': 'Local',
            'status': 'ready',
            'format': 'source',
            'nodes': [
              {
                'id': 'node-a',
                'name': 'Node A',
                'protocol': 'SOCKS',
                'transport': 'tcp',
                'security': 'none',
                'format': 'xrayProfile',
                'configurationRevision': 'cfg-a',
                'config': {
                  'outbounds': [
                    {
                      'tag': 'proxy',
                      'protocol': 'socks',
                      'settings': {
                        'servers': [
                          {'address': '127.0.0.1', 'port': 1080},
                        ],
                      },
                    },
                  ],
                },
              },
            ],
          },
        ],
      };

      var revision = 1;
      Completer<void>? holdSave;
      final saveEntered = Completer<void>();
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        coreFailover: false,
        replyTimeout: const Duration(seconds: 2),
        helperExitGrace: const Duration(milliseconds: 50),
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {
              'revision': '$revision',
              'catalog': {'version': 1, 'committed': committed},
            };
          }
          if (method == 'saveCatalog') {
            final pendingSave = holdSave;
            if (pendingSave != null && !pendingSave.isCompleted) {
              if (!saveEntered.isCompleted) saveEntered.complete();
              await pendingSave.future;
            }
            committed = catalogMap(
              (payload['catalog'] as Map)['committed'] as Map,
            );
            revision++;
            return {'revision': '$revision'};
          }
          return {'revision': '$revision'};
        },
        platformIO: (_, _) async => {},
        domainSync: liveDomain,
        domainIO: (operation, payload) async {
          if (operation == 'compileTunnel' || operation == 'compileProfile') {
            return {
              'configUtf8': jsonEncode({
                'inbounds': <Object?>[],
                'outbounds': [
                  {'tag': 'proxy', 'protocol': 'freedom'},
                ],
              }),
            };
          }
          if (operation == 'profileEndpoints') {
            return {'endpoints': <Object?>[]};
          }
          if (operation == 'prepareConfig') {
            return {'config': payload['config']};
          }
          return {};
        },
        startProcess: (_) async => _FakeCore(
          (request) async {
            if (request['method'] == 'runXrayFromJson') {
              socksServer ??= await ServerSocket.bind(
                InternetAddress.loopbackIPv4,
                socksPort,
              );
              return jsonEncode({'success': true, 'data': {}});
            }
            return jsonEncode({'success': true, 'data': {}});
          },
          closeAfter: (request) => request['method'] != 'runXrayFromJson',
        ),
      );
      addTearDown(() async {
        final pendingSave = holdSave;
        if (pendingSave != null && !pendingSave.isCompleted) {
          pendingSave.complete();
        }
        await proxy.dispose();
      });

      // 1. Connect blocked in saveCatalog (state is still idle 'prepared'):
      //    reserveIdleUpdate MUST return false while Connect is awaiting persistence.
      holdSave = Completer<void>();
      final connecting = proxy.control.connect();
      await saveEntered.future;
      expect(await proxy.control.state(), 'prepared');
      expect(await proxy.control.reserveIdleUpdate(), isFalse);
      holdSave.complete();
      holdSave = null;
      expect(await connecting, 'connected');

      // 2. While connected in Local-Proxy mode (no TUN, no System proxy),
      //    fetchProxy returns the active SOCKS5 listener (with credentials if enabled)
      //    and reserveIdleUpdate is refused.
      final proxyUrl = await proxy.control.fetchProxy();
      expect(proxyUrl, isNotNull);
      final parsedProxy = Uri.parse(proxyUrl!);
      expect(parsedProxy.scheme, 'socks5');
      expect(parsedProxy.host, '127.0.0.1');
      expect(parsedProxy.port, socksPort);
      expect(await proxy.control.reserveIdleUpdate(), isFalse);

      // 3. After disconnect, fetchProxy is null; acquiring reserveIdleUpdate
      //    blocks any concurrent Connect with busy until released.
      expect(await proxy.control.disconnect(), 'disconnected');
      await socksServer?.close();
      socksServer = null;
      expect(await proxy.control.fetchProxy(), isNull);
      expect(await proxy.control.reserveIdleUpdate(), isTrue);
      await expectLater(
        proxy.control.connect(),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'busy'),
        ),
      );
      await proxy.control.releaseIdleUpdate();
      expect(await proxy.control.connect(), 'connected');
    },
  );

  test('a Disconnect while a check still writes its request ends the core', () async {
    final group = _ReserveGroup(tun: false)
      ..session = 'core-1'
      ..exitGrace = const Duration(seconds: 20);
    await group.open();
    await group.proxy.request('connect');
    final written = Completer<void>();
    group.flushing = () => written.future;
    int asked() => group.methods.where((m) => m == 'reserveProbeStart').length;
    final before = asked();
    final check = group.proxy.control
        .pingNode(
          'node-b', protocol: 'proxy', method: 'GET', mode: 'default',
          timeout: 5, url: 'https://127.0.0.1:9/204',
        )
        .then<void>((_) {}, onError: (Object _) {});
    await group.until(() => asked() > before);
    final disconnect = group.proxy.request('disconnect');
    await Future<void>.delayed(const Duration(milliseconds: 50));
    written.complete();
    group.flushing = null;
    await disconnect;
    await check;
    expect((await group.proxy.request('state'))['state'], 'disconnected');
  }, timeout: const Timeout(Duration(seconds: 15)));

  // The helper keeps the kill switch of the tunnel it stops, which the saved
  // settings do not have yet: no name can be looked up on the way back.
  test('a kill switch whose save failed does not stop the old tunnel from starting again', () async {
    final group = _ReserveGroup(reserve: false);
    bool blocks(CatalogMap run) =>
        catalogMap(run['routePolicy'])['blockWithoutVPN'] == true;
    group.lookup = () async =>
        group.started.isNotEmpty &&
            blocks(group.started.last) &&
            group.stops.last['hold'] == true
        ? throw const SocketException('blocked')
        : ['192.0.2.1'];
    await group.open();
    await group.proxy.request('connect');
    group.saving = () async {
      if (group.started.length != 2) return;
      group.saving = null;
      throw desktopError('storage_unavailable');
    };
    final settings = await group.proxy.control.tunnelSettings();
    await expectLater(
      group.proxy.control.updateTunnelSettings(
        settings.copyWith(blockWithoutVPN: true),
      ),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'storage_unavailable',
        ),
      ),
    );
    expect(group.started.map(blocks), [false, true, false]);
    // A server without an address cannot be connected to.
    expect(group.prepared.last['unavailable'], isEmpty);
    expect((await group.proxy.request('state'))['state'], 'connected');
  });

  // The helper lifted its kill switch, but its answer was lost: the next connect
  // finds none left and looks the server's name up again.
  test('a sleep whose stop got no answer does not keep the server\'s old address', () async {
    final group = _ReserveGroup(block: true, reserve: false);
    var address = '192.0.2.1';
    group.lookup = () async => [address];
    await group.open();
    (group.committed['settings'] as Map)['disconnectOnSleep'] = true;
    await group.proxy.request('connect');
    group.stopFails = true;
    await group.proxy.handleSleep(true);
    group.stopFails = false;
    address = '192.0.2.2';
    await group.proxy.request('connect');
    expect(jsonEncode(group.prepared.last), contains(address));
  }, skip: !Platform.isWindows && !Platform.isLinux);

  // Kill switch off, the tunnel's helper starts the other server's core over
  // the device it holds (switchVPN), so no app traffic leaves past the tunnel
  // (plan 4b). Both servers compile to the same config here: the change of
  // selection is the change of server.
  group('a server change in a running tunnel', () {
    // [setup] changes the stored catalog before the connect.
    Future<_ReserveGroup> connected({
      bool block = false,
      String? pool,
      bool reserve = false,
      bool perApp = false,
      bool third = false,
      Duration? exitGrace,
      void Function(_ReserveGroup)? setup,
    }) async {
      final group = _ReserveGroup(reserve: reserve, block: block)
        ..lookup = (() async => ['192.0.2.10'])
        ..pool = pool
        ..perApp = perApp
        ..third = third;
      if (exitGrace != null) group.exitGrace = exitGrace;
      await group.open();
      setup?.call(group);
      await group.proxy.request('connect');
      expect(group.started, hasLength(1));
      return group;
    }

    Future<void> pick(_ReserveGroup group, String id) =>
        group.proxy.request('selectNode', {'id': id});
    Future<String> state(_ReserveGroup group) async =>
        (await group.proxy.request('state'))['state']! as String;
    CatalogMap bare(CatalogMap payload) => {...payload}
      ..remove('configJSON')
      ..remove('failover')
      ..remove('reuseSession');
    String? resolved(_ReserveGroup group) =>
        (group.prepared.last['resolved'] as Map)[_ReserveGroup.entryPath]
            as String?;
    // Failover among the three servers, whose checks fail while [failing].
    _ReserveGroup Function(_ReserveGroup) failover(bool Function() failing) =>
        (group) => group
          ..committed['automation'] = {
            'schemaVersion': 1,
            'enabled': true,
            'policy': 'orderedFallback',
            'subscriptionID': 'sub-a',
            'nodeIDs': ['node-a', 'node-b', 'node-c'],
            'targets': [
              {
                'id': 'h',
                'url': 'http://127.0.0.1:9/h',
                'expectedStatus': 204,
                'expectedBody': '',
              },
            ],
          }
          ..ping = () async => failing()
              ? jsonEncode({
                  'success': false,
                  'error': 'ping_failed',
                  'data': {
                    'diagnostics': {'code': 'timeout'},
                  },
                })
              : null;

    test('switches the tunnel, with its login, and keeps the new core\'s first status', () async {
      final group = await connected();
      group.switchEvent = {
        'event': 'metrics',
        'data': {'uplinkBytes': 42},
      };
      await pick(group, 'node-b');
      expect(group.switches, hasLength(1));
      expect(group.stops, isEmpty);
      expect(group.started, hasLength(1));
      expect(bare(group.switches.single), bare(group.started.single));
      expect(group.logins, hasLength(2));
      expect(group.logins.last, group.logins.first);
      expect(group.committed['selectedNodeId'], 'node-b');
      expect(await state(group), 'connected');
      // The status the new core wrote right behind the reply.
      expect(
        (await group.proxy.request('runtimeMetrics'))['counters'],
        {'uplinkBytes': 42},
      );
    });

    test('a check of another server asks the core the switch started, not the old one', () async {
      final group = await connected(setup: (group) => group.session = 'core-1');
      Future<void> check(String id) => group.proxy.control.pingNode(
        id, protocol: 'proxy', method: 'GET', mode: 'default',
        timeout: 5, url: 'https://127.0.0.1:9/204',
      );
      List<Object?> sessions(List<CatalogMap> asked) =>
          [for (final payload in asked) payload['session']];
      await check('node-b');
      group.session = 'core-2';
      await pick(group, 'node-b');
      expect((group.switches.length, group.started.length), (1, 1));
      await check('node-a');
      final asked = group.reserved.where((payload) => payload['priority'] == 'normal').toList();
      expect(sessions(asked), ['core-1', 'core-2']);
      expect(sessions(group.released), sessions(group.reserved));
    });

    // The helper is elevated: another one is another prompt.
    test('a check that waits for its start does not cost the tunnel its helper', () async {
      TunnelSettings settings(_ReserveGroup group) => TunnelSettings.fromMap(
        catalogMap(group.committed['settings']! as Map),
      );
      for (final (name, change, commands) in <
        (String, Future<void> Function(_ReserveGroup), (int, int, int))
      >[
        ('server', (group) => pick(group, 'node-b'), (1, 0, 0)),
        (
          'per-app rules',
          (group) => group.proxy.control.updateTunnelSettings(
            settings(group).copyWith(
              perAppMode: 'bypass',
              perAppProcesses: ['fixture-app'],
            ),
          ),
          (0, 1, 0),
        ),
        (
          'restart',
          (group) => group.proxy.control.updateTunnelSettings(
            settings(group).copyWith(
              resolveServer: !settings(group).resolveServer,
            ),
          ),
          (0, 0, 1),
        ),
      ]) {
        final permit = Completer<void>();
        final group = await connected(
          exitGrace: const Duration(seconds: 20),
          setup: (group) => group
            ..session = 'core-1'
            ..permitReply = permit.future
            // As on Windows, the flush ends after the answer.
            ..flushing = () => group.methods.last == 'reserveProbeStart'
                ? permit.future.then(
                    (_) => Future<void>.delayed(
                      const Duration(milliseconds: 20),
                    ),
                  )
                : null,
        );
        var exited = false;
        unawaited(group.core!.exitCode.then((_) => exited = true));
        // The app's own check of the new connection.
        await group.until(() => group.methods.contains('reserveProbeStart'));
        expect(group.methods, contains('reserveProbeStart'), reason: name);
        final changed = change(group);
        await Future<void>.delayed(const Duration(milliseconds: 200));
        permit.complete();
        await changed;
        expect(
          (group.switches.length, group.reloads.length, group.stops.length),
          commands,
          reason: name,
        );
        expect(exited, isFalse, reason: name);
        expect(await state(group), 'connected', reason: name);
      }
    });

    test('stops and starts when the tunnel cannot take the other server', () async {
      // Kill switch on; another Fake DNS pool in the running config or in
      // the new one; a switch the helper refused.
      for (final (name, setup) in <(String, Future<_ReserveGroup> Function())>[
        ('Kill switch', () => connected(block: true)),
        ('pool that runs', () => connected(pool: '10.64.0.0/10')),
        ('new pool', () async => (await connected())..pool = '10.64.0.0/10'),
        ('refused', () async => (await connected())
          ..switchReply = () async =>
              jsonEncode({'success': false, 'error': 'vpn_reload_restart'})),
      ]) {
        final group = await setup();
        await pick(group, 'node-b');
        expect(group.switches, hasLength(name == 'refused' ? 1 : 0), reason: name);
        expect(group.stops, hasLength(1), reason: name);
        expect(group.started, hasLength(2), reason: name);
        expect(await state(group), 'connected', reason: name);
      }
    });

    test('a switch that ended the tunnel fails the change, which starts the old server again', () async {
      final group = await connected()
        ..switchReply = () async =>
            jsonEncode({'success': false, 'error': 'vpn_core_failed'});
      await expectLater(
        pick(group, 'node-b'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'connection_failed')),
      );
      expect(group.switches, hasLength(1));
      expect(group.started, hasLength(2));
      expect(group.committed['selectedNodeId'], 'node-a');
      expect(await state(group), 'connected');
    });

    test('a change whose save failed goes back to the old server through the tunnel', () async {
      final group = await connected();
      var saves = 0;
      group.saving = () async {
        if (++saves == 2) throw PlatformException(code: 'storage_unavailable');
      };
      await expectLater(pick(group, 'node-b'), throwsA(isA<PlatformException>()));
      expect(group.switches, hasLength(2));
      expect(group.stops, isEmpty);
      expect(group.started, hasLength(1));
      expect(group.committed['selectedNodeId'], 'node-a');
      expect(await state(group), 'connected');
    });

    test('asks the tunnel for the names, and takes a recent answer for a late or useless one', () async {
      final group = await connected();
      String? resolved() =>
          (group.prepared.last['resolved'] as Map)[_ReserveGroup.entryPath] as String?;
      // A Fake DNS placeholder: the answer of the connect.
      group.lookup = () async => ['198.18.0.9'];
      await pick(group, 'node-b');
      expect((group.switches.length, resolved()), (1, '192.0.2.10'));
      // A fresh answer.
      group.lookup = () async => ['192.0.2.20'];
      await pick(group, 'node-a');
      expect((group.switches.length, resolved()), (2, '192.0.2.20'));
      // Later than the 1 s a recent answer leaves it.
      group.lookup = () async {
        await Future<void>.delayed(const Duration(milliseconds: 1500));
        return ['192.0.2.30'];
      };
      await pick(group, 'node-b');
      expect((group.switches.length, resolved()), (3, '192.0.2.20'));
      // No answer, and none from the last 10 minutes: no switch.
      group.now = group.now.add(const Duration(minutes: 11));
      group.lookup = () async => throw const SocketException('no answer');
      try {
        await pick(group, 'node-a');
      } on PlatformException {
        // The stop and start find no address either.
      }
      expect(group.switches, hasLength(3));
      expect(group.stops, hasLength(1));
    });

    test('a Disconnect during a switch ends the tunnel and starts nothing', () async {
      final group = await connected();
      final held = Completer<String?>();
      group.switchReply = () => held.future;
      final change = expectLater(
        pick(group, 'node-b'),
        throwsA(isA<PlatformException>()),
      );
      await group.until(() => group.switches.isNotEmpty);
      await group.proxy.request('disconnect');
      await change;
      expect(group.started, hasLength(1));
      expect(await state(group), 'disconnected');
    });

    test('a Fake DNS placeholder is inside fc00::/18, an address past it is real', () async {
      final group = await connected(
        setup: (group) =>
            (group.committed['settings']! as Map)['preferredIP'] = 'automatic',
      );
      // Past the pool, and no recent answer to fall back on.
      group.now = group.now.add(const Duration(minutes: 11));
      group.lookup = () async => ['fc00:4000::1'];
      await pick(group, 'node-b');
      expect((group.switches.length, resolved(group)), (1, 'fc00:4000::1'));
      // The pool's last address: the recent answer instead.
      group.lookup = () async => ['fc00:3fff:ffff:ffff:ffff:ffff:ffff:ffff'];
      await pick(group, 'node-a');
      expect((group.switches.length, resolved(group)), (2, 'fc00:4000::1'));
      expect(group.stops, isEmpty);
    });

    test('a server only per-app routing uses may have no address, the selected one may not', () async {
      final group = await connected(
        perApp: true,
        setup: (group) => group
          ..host = '192.0.2.10'
          ..lookup = () async => throw const SocketException('no answer'),
      );
      await pick(group, 'node-b');
      expect(group.switches, hasLength(1));
      expect(group.stops, isEmpty);
      group.host = 'edge-a.example';
      try {
        await pick(group, 'node-a');
      } on PlatformException {
        // The stop and start find no address either.
      }
      expect(group.switches, hasLength(1));
      expect(group.stops, hasLength(1));
    });

    test('a failed check moves to the next server and back by switches', () async {
      final group = await connected(third: true, setup: failover(() => true));
      await group.until(() => group.switchedTo.length == 3, tries: 1500);
      await group.until(() => group.committed['selectedNodeId'] == 'node-a');
      expect(group.switchedTo, ['node-b', 'node-c', 'node-a']);
      expect(group.stops, isEmpty);
      expect(group.started, hasLength(1));
    });

    test('a switch that ended the tunnel is followed by the next server\'s start', () async {
      late final _ReserveGroup group;
      group = await connected(
        third: true,
        setup: failover(() => group.started.length < 2),
      );
      group.switchReply = () async =>
          jsonEncode({'success': false, 'error': 'vpn_core_failed'});
      await group.until(
        () => group.committed['selectedNodeId'] == 'node-c',
        tries: 1500,
      );
      expect(group.committed['selectedNodeId'], 'node-c');
      expect(group.switchedTo, ['node-b']);
      expect(group.started, hasLength(2));
      expect(await state(group), 'connected');
    });

    test('a newer pick cancels the next server while it is checked', () async {
      final entered = Completer<void>(), held = Completer<void>();
      final group = await connected(
        third: true,
        setup: (group) => failover(() => true)(group).validating = () async {
          if (group.compiledFor != 'node-c') return;
          if (!entered.isCompleted) entered.complete();
          await held.future;
        },
      );
      await entered.future;
      final newer = pick(group, 'node-b');
      await Future<void>.delayed(const Duration(milliseconds: 100));
      held.complete();
      await newer;
      expect(group.switchedTo.first, 'node-b');
      expect(group.switchedTo, isNot(contains('node-c')));
    });

    // Recovery saves its state as soon as the way back is done.
    test('a pick while a failed recovery goes back to the old server follows it', () async {
      final entered = Completer<void>(), held = Completer<void>();
      final group = await connected(
        third: true,
        setup: (group) => failover(() => true)(group).validating = () async {
          if (group.switchedTo.length != 2) return;
          if (!entered.isCompleted) entered.complete();
          await held.future;
        },
      );
      await entered.future;
      final newer = pick(group, 'node-b');
      held.complete();
      await newer;
      expect(group.switchedTo, ['node-b', 'node-c', 'node-a', 'node-b']);
      expect(group.committed['selectedNodeId'], 'node-b');
    });

    group('while the app saves the server the core moved to', () {
      late Completer<void> saved;
      late _ReserveGroup group;
      setUp(() async {
        saved = Completer<void>();
        group = await connected(third: true, setup: failover(() => false));
        // Before the controller's dispose, which waits for the save.
        addTearDown(() {
          if (!saved.isCompleted) saved.complete();
        });
        final entered = Completer<void>();
        group.saving = () async {
          if (entered.isCompleted) return;
          entered.complete();
          await saved.future;
        };
        group.emit('failover', {
          'seq': 2,
          'active': 'elarni-failover-b',
          'switches': 1,
          'exhausted': false,
          'members': [
            {'tag': 'proxy', 'state': 'failed'},
            {'tag': 'elarni-failover-b', 'state': 'active'},
            {'tag': 'elarni-failover-c', 'state': 'available'},
          ],
        });
        await entered.future;
      });
      Future<String> change(String method, CatalogMap arguments) => group.proxy
          .request(method, arguments)
          .then((_) => 'done', onError: (Object e) => (e as PlatformException).code);
      Map<Object?, Map> servers() => {
        for (final node
            in ((group.committed['subscriptions']! as List).single as Map)['nodes']
                as List)
          (node as Map)['id']: node,
      };

      test('changes wait for it, in their order, and see what each left', () async {
        final changes = [
          change('setNodeFavorite', {'nodeId': 'node-a', 'favorite': true}),
          change('renameNode', {'nodeId': 'node-b', 'name': 'Renamed'}),
          change('deleteNode', {'nodeId': 'node-c'}),
          change('selectNode', {'id': 'node-c'}),
          change('renameNode', {'nodeId': 'node-c', 'name': 'Gone'}),
          // Selected since: it was not when the change was asked for.
          change('deleteNode', {'nodeId': 'node-b'}),
          change('configureAutomation', {
            ...catalogMap(group.committed['automation']! as Map),
            'policy': 'fixed',
          }),
        ];
        await Future<void>.delayed(const Duration(milliseconds: 100));
        saved.complete();
        expect(await Future.wait(changes), [
          'done',
          'done',
          'done',
          'invalid_profile',
          'invalid_profile',
          'invalid_profile',
          'invalid_automation',
        ]);
        expect(group.committed['selectedNodeId'], 'node-b');
        expect(servers().keys, ['node-a', 'node-b']);
        expect(servers()['node-a']!['favorite'], isTrue);
        expect(servers()['node-b']!['manualName'], 'Renamed');
      });

      test('the window hears that changes wait until the last got its turn', () async {
        final waits = <bool>[];
        group.proxy.control.setWaitingListener(waits.add);
        // The app's own save alone is no change of the user.
        await pumpEventQueue();
        expect(waits, isEmpty);
        final changes = [
          change('setNodeFavorite', {'nodeId': 'node-a', 'favorite': true}),
          change('renameNode', {'nodeId': 'node-b', 'name': 'Renamed'}),
          change(
            'configureAutomation',
            catalogMap(group.committed['automation']! as Map),
          ),
        ];
        await pumpEventQueue();
        expect(waits, [true]);
        saved.complete();
        expect(await Future.wait(changes), everyElement('done'));
        expect(waits, [true, false]);
        // Nothing holds the controller now.
        expect(
          await change('renameNode', {'nodeId': 'node-b', 'name': 'Again'}),
          'done',
        );
        expect(waits, [true, false]);
      });

      test('a quit ends the wait the window heard of', () async {
        final waits = <bool>[];
        group.proxy.control.setWaitingListener(waits.add);
        final waiting = change('selectNode', {'id': 'node-c'});
        await pumpEventQueue();
        expect(waits, [true]);
        group.proxy.quitAsks(true);
        expect(await waiting, 'busy');
        expect(waits, [true, false]);
      });

      Future<void> command(CatalogMap settings) => HeadlessControl(
        group.proxy.request,
      ).request({'command': 'settings', 'settings': settings});
      TunnelSettings settings() =>
          TunnelSettings.fromMap(catalogMap(group.committed['settings']! as Map));

      test('two partial settings changes keep each other', () async {
        final changes = [
          command({'disconnectOnSleep': true, 'monitoringEnabled': true}),
          command({'connectOnUntrustedWiFi': true}),
          // Set back before it was saved: the later command counts.
          command({'monitoringEnabled': false}),
        ];
        await Future<void>.delayed(const Duration(milliseconds: 100));
        saved.complete();
        await Future.wait(changes);
        expect(settings().disconnectOnSleep, isTrue);
        expect(settings().connectOnUntrustedWiFi, isTrue);
        expect(settings().monitoringEnabled, isFalse);
      });

      // Settings and the log level on the Logs page.
      test('the window\'s settings keep a change they wait behind', () async {
        final window = group.proxy.control;
        final shown = await window.tunnelSettings();
        final changes = [
          command({'disconnectOnSleep': true}),
          window.updateTunnelSettings(
            shown.copyWith(connectOnUntrustedWiFi: true),
          ),
          window.updateTunnelSettings(shown.copyWith(monitoringEnabled: true)),
        ];
        await Future<void>.delayed(const Duration(milliseconds: 100));
        saved.complete();
        await Future.wait(changes);
        expect(settings().disconnectOnSleep, isTrue);
        expect(settings().connectOnUntrustedWiFi, isTrue);
        expect(settings().monitoringEnabled, isTrue);
      });

      test('a change follows it also when it fails', () async {
        final favourite = change('setNodeFavorite', {
          'nodeId': 'node-a',
          'favorite': true,
        });
        saved.completeError(const FileSystemException('disk full'));
        expect(await favourite, 'done');
        expect(servers()['node-a']!['favorite'], isTrue);
      });

      for (final method in ['disconnect', 'repairTunnel'])
        test('$method goes before a waiting pick, which is then only saved', () async {
          final newer = change('selectNode', {'id': 'node-c'});
          await Future<void>.delayed(Duration.zero);
          final stop = change(method, {});
          await group.until(() => group.stops.isNotEmpty);
          expect(group.stops, hasLength(1));
          saved.complete();
          expect(await stop, 'done');
          expect(await newer, 'done');
          expect(group.committed['selectedNodeId'], 'node-c');
          expect(group.committed['connectionIntent'], isFalse);
          expect(await state(group), 'prepared');
          expect(group.started, hasLength(1));
          expect(group.switches, isEmpty);
        });

      test('changes are refused as busy while a quit asks, and wait again after it', () async {
        final waiting = [
          change('selectNode', {'id': 'node-c'}),
          change('renameNode', {'nodeId': 'node-b', 'name': 'Renamed'}),
          change(
            'configureAutomation',
            catalogMap(group.committed['automation']! as Map),
          ),
        ];
        await Future<void>.delayed(Duration.zero);
        group.proxy.quitAsks(true);
        expect(await Future.wait(waiting), everyElement('busy'));
        expect(
          await change('renameNode', {'nodeId': 'node-b', 'name': 'Renamed'}),
          'busy',
        );
        // The quit was refused.
        group.proxy.quitAsks(false);
        final after = change('renameNode', {'nodeId': 'node-b', 'name': 'Kept'});
        await Future<void>.delayed(Duration.zero);
        saved.complete();
        expect(await after, 'done');
        expect(servers()['node-b']!['manualName'], 'Kept');
        expect(group.committed['selectedNodeId'], 'node-b');
      }, timeout: const Timeout(Duration(seconds: 10)));

      testWidgets('the window answers a quit at once while its save waits', (
        tester,
      ) async {
        await tester.binding.setSurfaceSize(const Size(1280, 1100));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final gate = QuitGate(onAsking: group.proxy.quitAsks);
        await tester.pumpWidget(
          ElarniApp(
            // Without the pings the window starts, whose timers outlast it.
            tunnelControl: NativeTunnelControl(
              invoke: (method, arguments) async => method == 'pingNode'
                  ? throw PlatformException(code: 'ping_failed')
                  : await group.proxy.request(method, arguments ?? {}),
              macOS: false,
            ),
            windows: true,
            quitGate: gate,
          ),
        );
        // The controller works in real time, the window in the test's.
        Future<bool> until(bool Function() done, {int tries = 100}) async {
          for (var i = 0; i < tries && !done(); i++) {
            await tester.runAsync(
              () => Future<void>.delayed(const Duration(milliseconds: 10)),
            );
            await tester.pump(const Duration(milliseconds: 10));
          }
          return done();
        }

        final before = settings().includeAllNetworks;
        await until(() => false);
        await openNetworkRoutes(tester);
        await reveal(tester, find.text('Include all networks'));
        await tester.tap(find.text('Include all networks'));
        await tester.pump();
        await tester.tap(find.byKey(const Key('per-app-save')));
        // The save now waits for the work.
        await until(() => false, tries: 20);

        bool? answer;
        try {
          unawaited(gate.allows().then((value) => answer = value));
          expect(await until(() => answer != null), isTrue);
          // Refused, as a save refused before the quit asks.
          expect(answer, isFalse);
          expect(find.textContaining('Another operation'), findsOneWidget);

          // The next quit asks about the switch; its Save does not wait either.
          answer = null;
          unawaited(gate.allows().then((value) => answer = value));
          expect(
            await until(() => find.text('Save changes?').evaluate().isNotEmpty),
            isTrue,
          );
          // An installing update asks meanwhile, and the user stays there.
          bool? update;
          unawaited(gate.allows().then((value) => update = value));
          expect(
            await until(
              () => find.text('Save changes?').evaluate().length == 2,
            ),
            isTrue,
          );
          await tester.tap(find.byKey(const Key('per-app-leave-stay')).last);
          expect(await until(() => update != null), isTrue);
          expect(update, isFalse);
          await until(
            () => find.text('Save changes?').evaluate().length == 1,
          );
          await tester.tap(find.byKey(const Key('per-app-leave-save')));
          expect(await until(() => answer != null), isTrue);
          expect(answer, isFalse);
          expect(saved.isCompleted, isFalse);
          expect(settings().includeAllNetworks, before);
        } finally {
          // A save that still waits ends only while the window is pumped.
          saved.complete();
          await until(() => answer != null);
          await tester.pumpWidget(const SizedBox());
        }
      });

      test('a quit ends the wait of a pick', () async {
        String? ended;
        unawaited(
          change('selectNode', {'id': 'node-c'}).then((code) => ended = code),
        );
        await Future<void>.delayed(Duration.zero);
        final quit = group.proxy.dispose();
        saved.complete();
        await quit;
        expect(ended, 'cancelled');
        expect(group.committed['selectedNodeId'], 'node-b');
      });
    });

    test('other geofiles take the stop and start', () async {
      final group = await connected(
        setup: (group) {
          // node-x's subscription has a routing profile of its own.
          final source =
              (group.committed['subscriptions']! as List).single as Map;
          final node = (source['nodes']! as List)[1] as Map;
          group.committed['subscriptions'] = [
            source,
            {
              ...source,
              'id': 'sub-b',
              'nodes': [
                {...node, 'id': 'node-x', 'name': 'node-x'},
              ],
            },
          ];
          group.committed['profiles'] = [
            {
              'id': 'route-x',
              'name': 'Profile X',
              'enabled': true,
              'assetRevision': 'rev-x',
              'profile': <String, Object?>{},
              'routeModel': {
                'rules': <Object?>[],
                'dnsServers': ['1.1.1.1'],
                'staticHosts': <String, Object?>{},
                'fallbackAction': 'proxy',
              },
            },
          ];
          group.committed['assignments'] = {'sub-b': 'route-x'};
        },
      );
      await pick(group, 'node-x');
      expect(group.switches, isEmpty);
      expect(group.stops, hasLength(1));
      expect(group.started.last['assetRevision'], 'rev-x');
    });

    test('a reserve only in the old selector still switches, and the new core\'s first status is read with its servers', () async {
      // The group runs the core's selector on node-a, with node-b in reserve.
      final group = await connected(reserve: true)
        ..switchEvent = {
          'event': 'failover',
          'data': {
            'seq': 1,
            'active': 'proxy',
            'switches': 1,
            'exhausted': false,
            'members': [
              {'tag': 'proxy', 'state': 'active'},
            ],
          },
        };
      await pick(group, 'node-b');
      expect(group.switches, hasLength(1));
      expect(group.stops, isEmpty);
      await pumpEventQueue();
      // To the old core, "proxy" was node-a.
      expect(group.committed['selectedNodeId'], 'node-b');
      expect((await group.proxy.request('automationStatus'))['core'], isNull);
    });

    test('the new core\'s first status, right behind the reply, is read with its own servers', () async {
      // Both cores run a selector: "proxy" is node-a's in the old one and
      // node-b's in the new one.
      final group = await connected(third: true, setup: failover(() => false))
        ..switchEvent = {
          'event': 'failover',
          'data': {
            'seq': 1,
            'active': 'proxy',
            'switches': 0,
            'exhausted': false,
            'members': [
              {'tag': 'proxy', 'state': 'active'},
            ],
          },
        };
      await pick(group, 'node-b');
      expect(group.switches, hasLength(1));
      expect(group.stops, isEmpty);
      await pumpEventQueue();
      expect(
        (await group.proxy.request('automationStatus'))['core'],
        containsPair('activeNodeID', 'node-b'),
      );
    });

    test('a way back whose save fails too stops the server it restored', () async {
      final group = await connected();
      var saves = 0;
      group.saving = () async {
        if (++saves >= 2) throw PlatformException(code: 'storage_unavailable');
      };
      // Reported as failed: the storage that lost the catalog answers no more.
      await expectLater(
        pick(group, 'node-b'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'rollback_failed')),
      );
      expect(group.switches, hasLength(2));
      expect(group.stops, hasLength(1));
    });
  });
}
