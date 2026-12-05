import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';

// Probe lane extraction (chains, WireGuard peers, XHTTP downloadSettings,
// TLS/REALITY/ShadowQUIC SNI, static dns.hosts addresses, and normalization)
// lives in native/elarni-domain (profileEndpoints / profile_tests.rs).
void main() {
  test('the snapshot reads and caches a server\'s probeLanes from profileEndpoints', () {
    final asked = <CatalogMap>[];
    var replyLanes = <Object?>['hop.example.net', 'hop-sni.example', 'hop.example.net'];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => switch (operation) {
        'profileEndpoints' => () {
          asked.add(payload);
          return {'endpoints': <Object?>[], 'probeLanes': replyLanes};
        }(),
        'catalogIdentity' => {'identity': '${payload.hashCode}'},
        _ => throw StateError(operation),
      },
    );
    final config = {
      'outbounds': [
        {
          'tag': 'proxy',
          'protocol': 'vless',
          'settings': {'address': 'inner.example', 'port': 443},
          'streamSettings': {
            'security': 'reality',
            'realitySettings': {'serverName': 'inner-sni.example'},
            'sockopt': {'dialerProxy': 'hop'},
          },
        },
        {
          'tag': 'hop',
          'protocol': 'trojan',
          'settings': {
            'servers': [
              {'address': 'Hop.Example.NET', 'port': 443},
            ],
          },
          'streamSettings': {
            'security': 'tls',
            'tlsSettings': {'serverName': 'Hop-SNI.example'},
          },
        },
      ],
    };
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
          'config': config,
        },
      ],
    });
    List<Object?> keys() => catalogList(
      catalogList(catalog.snapshot()['subscriptions']).single['nodes'],
    ).single['probeKeys']! as List<Object?>;
    expect(keys(), ['hop-sni.example', 'hop.example.net']);
    expect(
      catalogList(catalogMap(asked.single['config'])['outbounds']),
      hasLength(2),
    );
    // A second snapshot of the same config does not ask again.
    keys();
    expect(asked, hasLength(1));

    // Replacing the server's config map asks profileEndpoints again.
    replyLanes = <Object?>['192.0.2.9', '', null, 42, 'cover.example'];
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
          'config': copyCatalog(config),
        },
      ],
    });
    expect(keys(), ['192.0.2.9', 'cover.example']);
    expect(asked, hasLength(2));
  });

  test('probeLanes returns empty on rejected, missing, or malformed replies', () {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => switch (operation) {
        'profileEndpoints' => () {
          final config = catalogMap(payload['config']);
          if (config.containsKey('throw')) throw StateError('invalid_outbound');
          if (config.containsKey('missing')) return <String, Object?>{'endpoints': <Object?>[]};
          return <String, Object?>{
            'endpoints': <Object?>[],
            'probeLanes': <Object?>['', null, 123],
          };
        }(),
        _ => throw StateError(operation),
      },
    );
    expect(catalog.probeLanes({'config': null}), isEmpty);
    expect(catalog.probeLanes({'config': {'throw': true}}), isEmpty);
    expect(catalog.probeLanes({'config': {'missing': true}}), isEmpty);
    expect(catalog.probeLanes({'config': {'onlyInvalid': true}}), isEmpty);
  });
}
