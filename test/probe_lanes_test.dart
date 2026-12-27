import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/tunnel_channel.dart' show SubscriptionSnapshot;

// Probe lane extraction (chains, WireGuard peers, XHTTP downloadSettings,
// TLS/REALITY/ShadowQUIC SNI, static dns.hosts addresses, and normalization)
// lives in native/elarni-domain (profileEndpoints / profile_tests.rs).
void main() {
  test('the snapshot reads and caches a server\'s probeLanes from profileEndpoints', () {
    final asked = <CatalogMap>[];
    var replyLanes = <Object?>['hop.example.net', 'hop-sni.example', 'hop.example.net'];
    var replyAddresses = <Object?>['hop.example.net', 'hop.example.net'];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => switch (operation) {
        'profileEndpoints' => () {
          asked.add(payload);
          return {
            'endpoints': <Object?>[],
            'probeLanes': replyLanes,
            'probeAddressLanes': replyAddresses,
          };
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
    CatalogMap node() => catalogList(
      catalogList(catalog.snapshot()['subscriptions']).single['nodes'],
    ).single;
    List<Object?> keys() => node()['probeKeys']! as List<Object?>;
    expect(keys(), ['hop-sni.example', 'hop.example.net']);
    // What a test without a handshake waits for: no name.
    expect(node()['probeAddressKeys'], ['hop.example.net']);
    expect(
      catalogList(catalogMap(asked.single['config'])['outbounds']),
      hasLength(2),
    );
    // A second snapshot of the same config does not ask again.
    keys();
    expect(asked, hasLength(1));

    // Replacing the server's config map asks profileEndpoints again.
    replyLanes = <Object?>['192.0.2.9', '', null, 42, 'cover.example'];
    replyAddresses = <Object?>['192.0.2.9', '', null, 42];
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
    expect(node()['probeAddressKeys'], ['192.0.2.9']);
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

  // An XDNS server's endpoints are its resolvers, which profileEndpoints names
  // with a role; a check that names no outbound cannot verify such a server.
  test('whether a server names role endpoints comes from the reply its lanes come from', () {
    final asked = <CatalogMap>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) {
        if (operation != 'profileEndpoints') throw StateError(operation);
        final config = catalogMap(payload['config']);
        asked.add(config);
        if (config.containsKey('throw')) throw StateError('invalid_outbound');
        return {
          if (config['missing'] != true)
            'endpoints': [
              {'host': '192.0.2.1', 'physical': true},
              if (config['xdns'] == true) {'host': '192.0.2.53', 'port': 53, 'physical': true, 'role': 'xdnsResolver'},
              if (config['malformed'] == true) 'endpoint',
              if (config['empty'] == true) <String, Object?>{},
              if (config['blank'] == true) {'host': '', 'physical': true},
            ],
          'probeLanes': <Object?>['192.0.2.1'],
        };
      },
    );
    final xdns = {'config': {'xdns': true}}, ordinary = {'config': <String, Object?>{}};
    expect(catalog.resolverRoles(xdns), isTrue);
    expect(catalog.resolverRoles(ordinary), isFalse);
    // One reply per config serves both the lanes and the roles.
    expect(catalog.probeLanes(xdns), {'192.0.2.1'});
    expect(asked, hasLength(2));
    // A refresh replaces the config map, which is asked anew.
    final refreshed = {'config': <String, Object?>{'xdns': true}};
    expect(catalog.resolverRoles(refreshed), isTrue);
    expect(asked, hasLength(3));
    // Only a reply that names each endpoint, none with a role, makes a server
    // role-free: one the domain rejects, or whose reply cannot be read, is
    // unknown, and has no roles to name either.
    expect(catalog.roleFree(ordinary), isTrue);
    expect(catalog.roleFree(xdns), isFalse);
    for (final unknown in [{'throw': true}, null, {'malformed': true}, {'empty': true}, {'blank': true}, {'missing': true}]) {
      expect(catalog.resolverRoles({'config': unknown}), isFalse, reason: '$unknown');
      expect(catalog.roleFree({'config': unknown}), isFalse, reason: '$unknown');
    }
  });

  // The transport summary names a DNS tunnel for the server's own outbound
  // only: the one whose transport it shows (validated XDNS is always the first)
  // sending to endpoints the domain gives the xdnsResolver role.
  test('the snapshot marks a DNS tunnel only where the first outbound sends to xdnsResolver endpoints', () {
    final asked = <String>[];
    CatalogMap resolver(int outbound, {String role = 'xdnsResolver'}) => {
      'host': '192.0.2.53', 'port': 53, 'physical': true, 'supportsTcpProbe': false,
      'addressPath': '/outbounds/$outbound/streamSettings/finalmask/udp/0/settings/resolvers/0/addrs/0',
      'addresses': ['192.0.2.53'], 'domainStrategy': 'AsIs', 'role': role,
    };
    const server = {
      'host': '192.0.2.10', 'port': 443, 'physical': true, 'supportsTcpProbe': false,
      'addressPath': '/outbounds/0/settings/vnext/0/address',
    };
    final replies = <String, List<Object?>>{
      'xdns': [resolver(0), {...resolver(0), 'host': '2001:db8::53'}],
      // mKCP without XDNS, a resolver of a later outbound (a hop or backup
      // standing in), and another role.
      'kcp': [server],
      'later': [server, resolver(1)],
      'other': [resolver(0, role: 'resolver')],
      // What the catalog stores is no evidence.
      'stored': [server],
      'missingPath': [{...resolver(0)}..remove('addressPath')],
    };
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) {
        if (operation != 'profileEndpoints') throw StateError(operation);
        final name = catalogMap(payload['config'])['remarks']! as String;
        asked.add(name);
        if (name == 'rejected') throw StateError('invalid_outbound');
        return {'endpoints': replies[name], 'probeLanes': <Object?>[]};
      },
    );
    CatalogMap node(String name, {Map<String, Object?> extra = const {}}) => {
      'id': name,
      'name': 'Server $name',
      'format': 'xrayProfile',
      ...extra,
      'config': {
        'remarks': name,
        if (name == 'stored') 'dnsTunnel': true,
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'vless',
            'settings': {'vnext': [{'address': '192.0.2.10', 'port': 443}]},
            'streamSettings': {
              'network': 'kcp',
              'security': 'tls',
              if (name == 'xdns')
                'finalmask': {
                  'udp': [
                    {
                      'type': 'xdns',
                      'settings': {
                        'domains': [{'names': ['t.example.com'], 'types': [16]}],
                        'resolvers': [{'addrs': ['udp://192.0.2.53:53', 'udp://[2001:db8::53]:53']}],
                      },
                    },
                  ],
                },
            },
          },
        ],
      },
    };
    catalog.putSource({
      'id': 'source',
      'name': 'Provider',
      'format': 'source',
      'status': 'ready',
      'nodes': [
        for (final name in [...replies.keys, 'rejected'])
          node(name, extra: name == 'stored' ? {'dnsTunnel': true} : const {}),
      ],
    });
    final snapshot = catalog.snapshot();
    final nodes = catalogList(catalogList(snapshot['subscriptions']).single['nodes']);
    expect({for (final node in nodes) node['id']: node['dnsTunnel']}, {
      'xdns': true, 'kcp': null, 'later': null, 'other': null,
      'stored': null, 'missingPath': null, 'rejected': null,
    });
    // The summary it qualifies is the outbound's own, unchanged.
    expect(nodes.first['transport'], 'kcp');
    expect(nodes.first['security'], 'tls');
    // The window reads the same fact, and only a true one.
    final parsed = SubscriptionSnapshot.fromMap(snapshot).subscriptions.single.nodes;
    expect({for (final node in parsed) node.id: node.dnsTunnel}, {
      for (final node in nodes) node['id']: node['id'] == 'xdns',
    });
    // Nothing of the resolvers or the tunnel's names reaches the window.
    final shown = jsonEncode(snapshot);
    for (final secret in ['192.0.2.53', '2001:db8::53', 'udp://', 't.example.com', 'finalmask'])
      expect(shown, isNot(contains(secret)), reason: secret);
    // The reply the probe lanes come from: a later snapshot asks nothing.
    expect(asked, hasLength(replies.length + 1));
    catalog.snapshot();
    expect(asked, hasLength(replies.length + 1));
  });
}
