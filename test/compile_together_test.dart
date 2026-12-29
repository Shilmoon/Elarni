import 'dart:convert';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_core.dart';
import 'support/live_domain.dart';

// Servers that share their rules are compiled together (compileDigests).
// Compiling each alone says what it has to find.

CatalogMap vless(String tag, int index) => {
  'tag': tag,
  'protocol': 'vless',
  'settings': {
    'address': 's$index.example.com',
    'port': 443,
    'id': '00000000-0000-4000-8000-${'$index'.padLeft(12, '0')}',
    'encryption': 'none',
  },
  'streamSettings': {
    'network': 'raw',
    'security': 'tls',
    'tlsSettings': {'serverName': 'www.example.org'},
  },
};

CatalogMap plain(int index) => {
  'outbounds': [vless('proxy', index)],
};

// A provider's whole config, whose own DNS a tunnel reads by default.
CatalogMap whole(int index) => {
  'dns': {
    'servers': ['8.8.8.8'],
  },
  'outbounds': [
    vless('proxy', index),
    {'tag': 'direct', 'protocol': 'freedom', 'settings': <String, Object?>{}},
  ],
  'routing': {
    'rules': [
      {
        'type': 'field',
        'domain': ['domain:d.example.net'],
        'outboundTag': 'direct',
      },
    ],
  },
};

CatalogMap nested(int index, int depth) {
  Object value = 1;
  for (var i = 0; i < depth; i++) value = [value];
  final server = vless('proxy', index);
  final stream = catalogMap(server['streamSettings']);
  return {
    'outbounds': [
      {
        ...server,
        'streamSettings': {
          ...stream,
          'tlsSettings': {...catalogMap(stream['tlsSettings']), 'deep': value},
        },
      },
    ],
  };
}

String routing(
  List<String> direct, {
  List<String> names = const [],
}) => jsonEncode({
  'Name': 'Mine',
  'GlobalProxy': 'true',
  'RouteOrder': 'block-direct-proxy',
  'RemoteDNSType': 'DoU',
  'RemoteDNSIP': '1.1.1.1',
  'DomesticDNSType': 'DoU',
  'DomesticDNSIP': '9.9.9.9',
  'DirectSites': direct,
  if (names.isNotEmpty) 'DomesticDNSDomains': names,
});

void main() {
  late CatalogMap committed;
  late DesktopProxy proxy;

  CatalogMap source(String id, List<CatalogMap> configs) => {
    'id': id,
    'name': id,
    'url': 'https://provider.example/$id',
    'status': 'ready',
    'format': 'source',
    'nodes': [
      for (final (index, config) in configs.indexed)
        {
          'id': '$id-$index',
          'name': 'Server $index',
          'format': 'xrayProfile',
          'feedIndex': index,
          'config': config,
          'configurationRevision': 'cfg-$id-$index',
        },
    ],
  };

  void open(List<CatalogMap> sources, {List<CatalogMap> feed = const []}) {
    committed = {...DesktopCatalog.empty(), 'subscriptions': sources};
    var revision = 1;
    proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: liveDomainPath,
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') {
          return {
            'revision': '$revision',
            'catalog': {'version': 1, 'committed': committed},
          };
        }
        if (method == 'saveCatalog') {
          committed = catalogMap((payload['catalog'] as Map)['committed']);
          revision++;
        }
        return {'revision': '$revision'};
      },
      platformIO: (_, _) async => {},
      startProcess: (_) async => FakeSessionProcess(
        (request) => {
          'success': true,
          'data': switch (request['method']) {
            'fetchSubscription' => {
              'url': (request['payload']! as Map)['url'],
              'body': 'feed',
              'headers': <String, Object?>{},
            },
            'importClientProfiles' => {
              'profiles': [
                for (final (index, config) in feed.indexed)
                  {
                    'format': 'xrayProfile',
                    'name': 'New $index',
                    'config': config,
                  },
              ],
            },
            _ => <String, Object?>{},
          },
        },
      ),
    );
    addTearDown(proxy.dispose);
  }

  // What each server compiles to alone, and its revision.
  Map<String, (String, Object?)> servers() {
    final catalog = DesktopCatalog(
      copyCatalog(committed),
      (_, _) async => {},
      liveDomain,
      portableDefaults: DesktopProxy.portableDefaults(liveDomain),
    );
    final compiled = <String, String>{};
    String alone(CatalogMap node) => DesktopCatalog.identity(
      jsonDecode(
        DesktopProxy.compileProfileForTest(liveDomain, catalog, node)['configUtf8']!
            as String,
      ),
    );
    return {
      for (final source in catalog.sources)
        for (final node in catalogList(source['nodes']))
          node['id']! as String: (
            compiled[jsonEncode([
              source['id'],
              node['ipPreference'],
              node['config'],
            ])] ??= alone(node),
            node['configurationRevision'],
          ),
    };
  }

  test('a change revises exactly the servers whose config it changes', () async {
    // The deepest server that compiles alone is too deep for a request of many.
    bool compiles(String operation, CatalogMap payload) {
      try {
        liveDomain(operation, payload);
        return true;
      } on PlatformException {
        return false;
      }
    }

    bool alone(int depth) =>
        compiles('compileProfile', {'socksPort': 1080, 'profile': nested(7, depth)});
    var depth = 100;
    while (alone(depth + 1)) depth++;
    expect(alone(depth), isTrue);
    expect(
      compiles('compileDigests', {
        'shared': {'socksPort': 1080},
        'profiles': [nested(7, depth)],
      }),
      isFalse,
    );

    open([
      source('a', [
        for (var i = 0; i < 270; i++) plain(i % 10),
        whole(1),
        nested(7, depth),
        plain(3),
      ]),
      source('b', [plain(1), whole(2)]),
    ]);
    Future<Set<String>> changed(String method, CatalogMap arguments) async {
      final before = servers();
      await proxy.request(method, arguments);
      final after = servers();
      final revised = {
        for (final id in after.keys)
          if (after[id]!.$2 != before[id]!.$2) id,
      };
      expect(revised, {
        for (final id in after.keys)
          if (after[id]!.$1 != before[id]!.$1) id,
      }, reason: '$method $arguments');
      return revised;
    }

    await proxy.request('subscriptions');
    const site = 'domain:one.example';
    expect(
      await changed('createRoutingProfile', {
        'content': routing([site]),
      }),
      isEmpty,
    );
    final id = catalogList(committed['profiles']).last['id'];
    expect(
      await changed('assignRoutingProfile', {
        'subscriptionId': 'a',
        'profileId': id,
        'enable': true,
      }),
      hasLength(273),
    );
    Future<Set<String>> edit(String content) =>
        changed('updateRoutingProfile', {'id': id, 'content': content});
    expect(await edit(routing([site, 'domain:two.example'])), hasLength(273));
    expect(await edit(routing([site, 'domain:.ru'])), hasLength(273));
    expect(await edit(routing([site, 'domain:ru'])), isEmpty);
    expect(
      await edit(routing([site], names: ['domain:lan.example'])),
      hasLength(273),
    );
    expect(
      await edit(routing([site], names: ['domain:lan2.example'])),
      hasLength(273),
    );
    expect(
      await changed('setNodeIPPreference', {
        'nodeId': 'a-5',
        'preference': 'ipv6',
      }),
      {'a-5'},
    );
    expect(await edit(routing([site])), hasLength(273));
    expect(
      await changed('renameNode', {'nodeId': 'a-1', 'name': 'Home'}),
      isEmpty,
    );
    // The app's own DNS leaves the profile's names out of every config.
    expect(
      await changed('updateTunnelSettings', {'profileDNSMode': 'default'}),
      isNotEmpty,
    );
    expect(
      await edit(routing([site], names: ['domain:lan.example'])),
      isEmpty,
    );
    expect(
      await changed('updateTunnelSettings', {'sniffingEnabled': false}),
      hasLength(275),
    );
  });

  test('a refresh leaves out the servers that are refused, and no other', () async {
    final refused = plain(2);
    (refused['outbounds']! as List).first['protocol'] = 'nope';
    open([source('a', [plain(1)])], feed: [plain(1), refused, plain(3), refused, plain(5)]);
    await proxy.request('refreshSubscription', {'id': 'a'});
    final nodes = catalogList(catalogList(committed['subscriptions']).single['nodes']);
    expect(
      [for (final node in nodes) node['config']],
      [plain(1), plain(3), plain(5)],
    );
  });

  test('a stored server that is refused fails a change with its code', () async {
    final refused = plain(2);
    (refused['outbounds']! as List).first['protocol'] = 'nope';
    open([
      source('a', [plain(1), refused, plain(3)]),
    ]);
    await proxy.request('subscriptions');
    await expectLater(
      proxy.request('renameNode', {'nodeId': 'a-0', 'name': 'Home'}),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'unsupported_profile',
        ),
      ),
    );
  });
}
