import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';

// profileEndpoints, as the Rust domain answers it for these fixtures: each
// client outbound's endpoint, physical when nothing but a direct outbound
// dials it, and one endpoint per WireGuard peer.
CatalogMap endpoint(
  int index,
  String host, {
  bool physical = true,
  String? streamPath,
  bool hasStream = true,
  List<String> addresses = const [],
}) => {
  'host': host,
  'port': 443,
  'addressPath': '/outbounds/$index/settings/address',
  'streamPath': streamPath ?? (hasStream ? '/outbounds/$index/streamSettings' : null),
  'physical': physical,
  'addresses': addresses,
};

void main() {
  final chain = [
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
  ];
  final chainEndpoints = [
    endpoint(0, 'inner.example', physical: false),
    endpoint(1, 'Hop.Example.NET'),
  ];

  test('probe lanes name what the device dials: a chain\'s first hop', () {
    // The proxy's own address and name travel inside the hop's connection.
    expect(DesktopCatalog.probeLanesOf(chain, chainEndpoints), {
      'hop-sni.example',
      'hop.example.net',
    });
  });

  test('probe lanes name each WireGuard peer, never its interface address', () {
    final wireguard = [
      {
        'protocol': 'wireguard',
        'settings': {
          'address': ['10.0.0.2/32', 'fd00::2/128'],
          'peers': [
            {'endpoint': '[2001:DB8::1]:51820'},
            {'endpoint': 'Peer.Example:443'},
          ],
        },
      },
    ];
    expect(
      DesktopCatalog.probeLanesOf(wireguard, [
        endpoint(0, '2001:DB8::1', hasStream: false),
        endpoint(0, 'Peer.Example', hasStream: false),
      ]),
      {'2001:db8::1', 'peer.example'},
    );
  });

  test('probe lanes read each XHTTP download streamPath and static addresses', () {
    final xhttp = [
      {
        'protocol': 'vless',
        'settings': {'address': 'up.example', 'port': 443},
        'streamSettings': {
          'network': 'xhttp',
          'security': 'reality',
          'realitySettings': {'serverName': 'Up-SNI.example'},
          'xhttpSettings': {
            'extra': {
              'downloadSettings': {
                'address': 'down.example',
                'port': 443,
                'security': 'tls',
                'tlsSettings': {'serverName': 'Down-SNI.example'},
              },
            },
          },
        },
      },
    ];
    expect(
      DesktopCatalog.probeLanesOf(xhttp, [
        endpoint(
          0,
          'up.example',
          streamPath: '/outbounds/0/streamSettings',
          addresses: ['192.0.2.10', '2001:DB8::10'],
        ),
        endpoint(
          0,
          'down.example',
          streamPath:
              '/outbounds/0/streamSettings/xhttpSettings/extra/downloadSettings',
          addresses: ['192.0.2.20'],
        ),
      ]),
      {
        'up.example',
        'up-sni.example',
        '192.0.2.10',
        '2001:db8::10',
        'down.example',
        'down-sni.example',
        '192.0.2.20',
      },
    );
  });

  test('TLS without a name sends the address; plain servers send none', () {
    expect(
      DesktopCatalog.probeLanesOf(
        [
          {
            'protocol': 'vmess',
            'settings': {
              'vnext': [
                {'address': 'Edge.Example'},
              ],
            },
            'streamSettings': {'security': 'tls'},
          },
        ],
        [endpoint(0, 'Edge.Example')],
      ),
      {'edge.example'},
    );
    expect(
      DesktopCatalog.probeLanesOf(
        [
          {
            'protocol': 'shadowquic',
            'settings': {'address': '192.0.2.4', 'serverName': 'Cover.Example'},
          },
        ],
        [endpoint(0, '192.0.2.4')],
      ),
      {'192.0.2.4', 'cover.example'},
    );
  });

  test('the snapshot lists a server\'s lanes from profileEndpoints', () {
    final asked = <CatalogMap>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => switch (operation) {
        'profileEndpoints' => () {
          asked.add(payload);
          return {'endpoints': chainEndpoints};
        }(),
        'catalogIdentity' => {'identity': '${payload.hashCode}'},
        _ => throw StateError(operation),
      },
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
          'config': {'outbounds': chain},
        },
      ],
    });
    List<Object?> keys() => catalogList(
      catalogList(catalog.snapshot()['subscriptions']).single['nodes'],
    ).single['probeKeys']! as List<Object?>;
    expect(keys(), ['hop-sni.example', 'hop.example.net']);
    expect(catalogList(catalogMap(asked.single['config'])['outbounds']), hasLength(2));
    // A second snapshot of the same config does not ask again.
    keys();
    expect(asked, hasLength(1));
  });
}
