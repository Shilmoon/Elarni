import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/system_proxy.dart';

/// A loopback port that was free a moment ago.
Future<int> freeLoopbackPort() async {
  final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = probe.port;
  await probe.close();
  return port;
}

/// A desktop backend in VPN mode over one server, node-a, with its SOCKS
/// inbound on [socksPort], as the kill-switch tests use it: [startProcess]
/// starts the stand-in core, and [stale] tells whether a kill-switch guard was
/// left behind. Without [tunnel] it is a local proxy, with an HTTP inbound on
/// [httpPort] and [systemProxy] pointed at it where given. [onSave] runs before
/// each save of the catalog.
final class TunGuardFixture {
  TunGuardFixture({
    required int socksPort,
    required Duration helperExitGrace,
    required Future<Process> Function(String) startProcess,
    bool? blockWithoutVPN,
    bool? disconnectOnSleep,
    FutureOr<bool> Function()? stale,
    bool ownerEnds = false,
    DomainRequest? domainSync,
    DateTime Function()? clock,
    bool tunnel = true,
    int? httpPort,
    SystemProxySession? systemProxy,
    Future<void> Function()? onSave,
  }) {
    catalog.putSource({
      'id': 'source',
      'name': 'Provider',
      'format': 'source',
      'status': 'ready',
      'nodes': [
        {
          'id': 'node-a',
          'name': 'Node A',
          'format': 'xrayProfile',
          'configurationRevision': 'rev-a',
          'config': {'protocol': 'vless'},
        },
      ],
    });
    catalog.data['selectedNodeId'] = 'node-a';
    catalog.data['settings'] = catalog.settings
        .copyWith(
          xrayTunEnabled: tunnel,
          blockWithoutVPN: blockWithoutVPN,
          disconnectOnSleep: disconnectOnSleep,
          socksPort: socksPort,
          httpInboundEnabled: httpPort != null,
          httpPort: httpPort,
          systemProxyEnabled: systemProxy != null,
        )
        .toMap();
    committed = copyCatalog(catalog.data);
    var revision = 1;
    final compiledConfig = {
      'inbounds': [
        if (tunnel) {'tag': 'elarni-tun', 'protocol': 'tun', 'settings': {}},
        {
          'tag': 'socks-in',
          'protocol': 'socks',
          'listen': '127.0.0.1',
          'port': socksPort,
        },
      ],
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
    };
    proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      replyTimeout: const Duration(seconds: 2),
      helperExitGrace: helperExitGrace,
      clock: clock,
      systemProxy: systemProxy,
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') {
          return {
            'revision': '$revision',
            'catalog': {'version': 1, 'committed': copyCatalog(committed)},
          };
        }
        if (method == 'saveCatalog') {
          await onSave?.call();
          committed = copyCatalog(
            catalogMap(catalogMap(payload['catalog'])['committed']),
          );
          revision++;
          return {'revision': '$revision'};
        }
        if (method == 'staleVPNGuard') {
          return {
            'stale': await stale?.call() ?? false,
            if (payload['quit'] == true) 'wait': ownerEnds,
          };
        }
        return {'revision': '$revision'};
      },
      platformIO: (_, _) async => {},
      domainSync: domainSync,
      domainIO: (operation, payload) async {
        if (operation == 'compileTunnel' || operation == 'compileProfile') {
          return {'configUtf8': jsonEncode(compiledConfig)};
        }
        if (operation == 'profileEndpoints') {
          return {'endpoints': <Object?>[]};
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
        return {};
      },
      startProcess: startProcess,
    );
  }

  final catalog = DesktopCatalog(
    DesktopCatalog.empty(),
    (_, _) async => {},
    (_, _) => {},
  );

  /// The catalog the backend saved last.
  late CatalogMap committed;
  late final DesktopProxy proxy;
}
