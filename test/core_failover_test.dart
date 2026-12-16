import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/routing_policy.dart';

// The core changes servers by itself (Vendor/libXray/xray/failover.go). These
// are the parts of it that Dart decides: which servers it may move to, what it
// is told about them, and what its status says to the app.
void main() {
  DesktopCatalog catalog(
    String? selected, {
    int servers = 4,
    String? localRoute,
  }) => DesktopCatalog(
    {
      'selectedNodeId': selected,
      'profiles': [
        {'id': 'r', 'enabled': true},
      ],
      'assignments': {'local': ?localRoute},
      'subscriptions': [
        {
          'id': 'provider',
          'nodes': [
            for (final id in ['a', 'b', 'c', 'd'].take(servers))
              {'id': id, 'format': 'xrayProfile'},
            {'id': 'text', 'format': 'unsupported'},
          ],
        },
        {
          'id': 'local',
          'nodes': [
            for (var i = 0; i < 20; i++)
              {'id': 'local-$i', 'format': 'xrayProfile'},
          ],
        },
      ],
    },
    (_, _) async => {},
    (_, _) => {},
  );
  CatalogMap automation(
    List<String> ids, {
    bool enabled = true,
    String policy = 'orderedFallback',
  }) => {
    'schemaVersion': 1,
    'enabled': enabled,
    'policy': policy,
    'subscriptionID': 'provider',
    'nodeIDs': ids,
    'targets': [
      {
        'id': 'check',
        'url': 'https://check.test/generate_204',
        'expectedStatus': 204,
        'expectedBody': '',
      },
    ],
  };

  test('the core may move to the allowed servers after the selected one, in '
      'the user\'s order', () {
    expect(
      DesktopAutomation.coreBackups(
        automation(['c', 'a', 'local-3', 'b']),
        catalog('a'),
      ),
      ['c', 'local-3', 'b'],
    );
    // A server the catalog no longer has, or one no core runs, is no backup.
    expect(
      DesktopAutomation.coreBackups(
        automation(['a', 'gone', 'text', 'b']),
        catalog('a'),
      ),
      ['b'],
    );
    // The compiler takes the first eight that can stand in; the rest of a
    // long list is not sent to it.
    expect(
      DesktopAutomation.coreBackups(
        automation(['a', for (var i = 0; i < 20; i++) 'local-$i']),
        catalog('a'),
      ),
      [for (var i = 0; i < 16; i++) 'local-$i'],
    );
  });

  // A backup is compiled as its own tunnel, and joins the selected server's
  // with what its tunnel has otherwise: other rules and another DNS come as a
  // rule set the core changes to with the server
  // (native/elarni-domain/src/rule_sets.rs). So every allowed server is a
  // backup, and the compiler is given what its own start would compile from.
  test('a server under other rules stands behind the selected one as the '
      'tunnel its own start would compile', () {
    CatalogMap route(
      String id,
      String site, {
      String geosite = '',
      bool enabled = true,
      String status = 'ready',
      String? digest = 'digest-v1',
    }) => {
      'id': id,
      'enabled': enabled,
      'profile': {'Geositeurl': geosite},
      'geofileStatus': status,
      if (geosite.isNotEmpty && digest != null)
        'geofiles': [
          {'name': 'geosite', 'originalSha256': digest},
        ],
      'routeModel': {
        'rules': [
          {
            'action': 'direct',
            'domains': [site],
            'ips': <String>[],
          },
        ],
        'dnsServers': ['1.1.1.1'],
      },
    };
    CatalogMap server(String id, [String? preference]) => {
      'id': id,
      'format': 'xrayProfile',
      'ipPreference': ?preference,
      'config': {
        'outbounds': [
          {'tag': id},
        ],
      },
    };
    const lists = 'https://fixture.invalid/geosite.dat';
    // [unready] are the profiles whose geofiles are not there, each with the
    // status it has.
    DesktopCatalog made(
      String selected, {
      CatalogMap? settings,
      Map<String, String> unready = const {},
    }) => DesktopCatalog(
      {
        'selectedNodeId': selected,
        'settings': ?settings,
        'profiles': [
          for (final profile in [
            route('r1', 'full:example.com'),
            route('r3', 'full:example.org'),
            route('r4', 'full:example.com', geosite: lists),
            route('r5', 'full:example.net', geosite: lists),
            route('off', 'full:example.com', enabled: false),
          ])
            {...profile, 'geofileStatus': unready[profile['id']] ?? 'ready'},
        ],
        'assignments': {
          'one': 'r1',
          'three': 'r3',
          'four': 'r4',
          'five': 'r5',
          'six': 'off',
        },
        'subscriptions': [
          {
            'id': 'one',
            'nodes': [server('a'), server('v4', 'ipv4')],
          },
          {
            'id': 'three',
            'nodes': [server('c')],
          },
          {
            'id': 'four',
            'nodes': [server('d')],
          },
          {
            'id': 'five',
            'nodes': [server('e')],
          },
          {
            'id': 'six',
            'nodes': [server('f')],
          },
          {
            'id': 'none',
            'nodes': [server('g')],
          },
        ],
      },
      (_, _) async => {},
      (_, _) => {},
    );
    final ids = ['a', 'v4', 'c', 'd', 'e', 'f', 'g'];
    Map<String, CatalogMap> candidates(
      String selected, {
      CatalogMap? settings,
      Map<String, String> unready = const {},
    }) {
      final catalog = made(selected, settings: settings, unready: unready);
      final backups = DesktopAutomation.coreBackups(automation(ids), catalog);
      // Every allowed server but the selected one, in the user's order.
      expect(backups, [...ids]..remove(selected));
      final given = DesktopAutomation.coreCandidates(catalog, backups);
      expect(given, hasLength(backups.length));
      return {
        for (final (index, id) in backups.indexed) id: catalogMap(given[index]),
      };
    }

    Object? model(String id) => route(id, switch (id) {
      'r3' => 'full:example.org',
      'r5' => 'full:example.net',
      _ => 'full:example.com',
    })['routeModel'];
    final behind = candidates('a');
    // Its own server, the routing profile that is on for it, the IP
    // preference it has by itself.
    expect(behind['v4'], {
      'server': server('v4')['config'],
      'routes': model('r1'),
      'preferredIp': 'ipv4',
      'sameGeofiles': true,
    });
    expect(behind['c'], {
      'server': server('c')['config'],
      'routes': model('r3'),
      'sameGeofiles': true,
    });
    // A routing profile that is off is none, as for a subscription without one.
    for (final id in ['f', 'g'])
      expect(behind[id], {
        'server': server(id)['config'],
        'routes': null,
        'sameGeofiles': true,
      });
    // The core reads the geofiles of the selected server's profile. Rules that
    // name lists of other links would read other lists there.
    expect(behind['d']!['routes'], model('r4'));
    expect(behind['d']!['sameGeofiles'], false);
    expect(candidates('d')['a']!['sameGeofiles'], false);
    expect(candidates('d')['g']!['sameGeofiles'], false);
    // Another profile over the same links reads the same lists.
    expect(candidates('d')['e'], {
      'server': server('e')['config'],
      'routes': model('r5'),
      'sameGeofiles': true,
    });
    // The files the core holds keep that profile's lists once its own
    // preparation found them all (DesktopProxy._assetSelectors). Until then
    // its rules would read lists that may be empty there.
    for (final status in ['failed', 'pending'])
      expect(
        candidates('d', unready: {'r5': status})['e']!['sameGeofiles'],
        false,
        reason: status,
      );
    // The selected server's own profile is the one whose files the core has,
    // as they are: for the servers under it, and for another whose own
    // preparation was complete.
    expect(
      candidates('a', unready: {'r1': 'failed'})['v4']!['sameGeofiles'],
      true,
    );
    expect(
      candidates('d', unready: {'r4': 'failed'})['e']!['sameGeofiles'],
      true,
    );
    // The preference the settings give the servers that have none of their own.
    final settled = candidates(
      'a',
      settings: {'profilePreferredIP': 'ipv6', 'preferredIP': 'ipv4'},
    );
    expect(settled['c']!['preferredIp'], 'ipv6');
    expect(settled['v4']!['preferredIp'], 'ipv4');
    // A core that runs servers of two profiles keeps them when their rules
    // change: that is a change of a tunnel's config (DesktopProxy), not of
    // the servers recovery may use.
    expect(
      DesktopAutomation.coreServersChanged(
        ['a', 'c'],
        automation(ids),
        made('c'),
        revised: (_) => false,
      ),
      isFalse,
    );
  });

  // The core reads the selected server's files for a backup's rules too. A list
  // those files lack is an empty one in them, where a rule matches nothing and
  // a negated one everything; the preparation of each profile's files says
  // which ("skippedGeodata").
  test('a backup whose rules name a list that only one of the two profiles\' '
      'files have does not read the same lists', () {
    const links = {'Geoipurl': 'https://fixture.invalid/geoip.dat'};
    bool same({
      List<String> held = const [],
      List<String> own = const [],
      List<String> ips = const [],
      List<String> domains = const [],
      Object? config,
      String? heldDigest = 'geoip-v1',
      String? ownDigest = 'geoip-v1',
    }) {
      CatalogMap route(
        String id,
        CatalogMap rule,
        List<String> empty,
        String? digest,
      ) => {
        'id': id,
        'enabled': true,
        'profile': links,
        'geofileStatus': 'ready',
        'skippedGeodata': empty,
        if (digest != null)
          'geofiles': [
            {'name': 'geoip', 'originalSha256': digest},
          ],
        'routeModel': {
          'rules': [rule],
        },
      };
      final catalog = DesktopCatalog(
        {
          'selectedNodeId': 'a',
          'profiles': [
            route('r1', {
              'action': 'direct',
              'domains': <String>[],
              'ips': ['geoip:us'],
            }, held, heldDigest),
            route('r2', {
              'action': 'direct',
              'domains': domains,
              'ips': ips,
            }, own, ownDigest),
          ],
          'assignments': {'one': 'r1', 'two': 'r2'},
          'subscriptions': [
            {
              'id': 'one',
              'nodes': [
                {
                  'id': 'a',
                  'format': 'xrayProfile',
                  'config': <String, Object?>{},
                },
              ],
            },
            {
              'id': 'two',
              'nodes': [
                {
                  'id': 'b',
                  'format': 'xrayProfile',
                  'config': config ?? <String, Object?>{},
                },
              ],
            },
          ],
        },
        (_, _) async => {},
        (_, _) => {},
      );
      return DesktopAutomation.coreCandidates(catalog, [
            'b',
          ]).single['sameGeofiles']!
          as bool;
    }

    expect(same(ips: ['geoip:ru']), true);
    // Independently refreshed files from the same link with different contents
    // (or missing digests across revisions) must not be shared.
    expect(same(ips: ['geoip:ru'], heldDigest: 'geoip-v1', ownDigest: 'geoip-v2'), false);
    expect(same(ips: ['geoip:ru'], heldDigest: 'geoip-v1', ownDigest: null), false);
    expect(same(ips: ['geoip:ru'], heldDigest: null, ownDigest: 'geoip-v1'), false);
    // Empty in the files the core holds, the list itself in its own: however
    // its rule writes the name.
    for (final name in ['geoip:ru', '!geoip:RU', 'geoip:!ru'])
      expect(
        same(held: ['geoip:ru'], ips: [name]),
        false,
        reason: name,
      );
    expect(same(held: ['geosite:test'], domains: ['geosite:TEST@ads']), false);
    // And a list its own server's profile names, in a rule or a DNS hosts key.
    expect(
      same(
        held: ['geoip:ru'],
        config: {
          'routing': {
            'rules': [
              {
                'ip': ['geoip:ru'],
                'outboundTag': 'proxy',
              },
            ],
          },
        },
      ),
      false,
    );
    expect(
      same(
        held: ['geosite:ads'],
        config: {
          'dns': {
            'hosts': {'GeoSite:ads': '127.0.0.1'},
          },
        },
      ),
      false,
    );
    // The list itself in the files the core holds, empty in its own.
    expect(same(own: ['geoip:ru'], ips: ['geoip:ru']), false);
    // Empty in both, as its own tunnel reads it.
    expect(
      same(held: ['geoip:ru'], own: ['geoip:ru'], ips: ['geoip:ru']),
      true,
    );
    // A list its rules do not name, and a file they name whole.
    expect(same(held: ['geoip:ru'], ips: ['geoip:us']), true);
    expect(same(held: ['geoip:ru'], ips: ['ext:geoip.dat:ru']), true);
  });

  // The core keeps the servers it was started with, whatever the selection has
  // followed it to since. A tunnel starts again for one of them that recovery
  // may no longer use, or that the user changed: the core would still move to
  // it as it was.
  test('a running core starts again for a server it may no longer move to', () {
    final ids = [for (var i = 0; i < 18; i++) 'local-$i'];
    // Started on the last of eighteen with the first sixteen behind it; the
    // core moved to the first, and the selection followed.
    final running = ['local-17', ...ids.take(16)];
    bool changed(
      List<String> allowed, {
      bool enabled = true,
      String policy = 'orderedFallback',
      Set<String> revised = const {},
      String selected = 'local-0',
      String? localRoute,
    }) => DesktopAutomation.coreServersChanged(
      running,
      automation(allowed, enabled: enabled, policy: policy),
      catalog(selected, localRoute: localRoute),
      revised: revised.contains,
    );
    expect(changed(ids), false);
    // What a new start would take leaves out the server this core started on.
    expect(
      DesktopAutomation.coreBackups(automation(ids), catalog('local-0')),
      ids.skip(1).take(16),
    );
    expect(changed([...ids]..remove('local-17')), true);
    expect(changed([...ids]..remove('local-7')), true);
    expect(changed(ids, revised: {'local-5'}), true);
    // The selected server's own change is the tunnel's, compared as such.
    expect(changed(ids, revised: {'local-0'}), false);
    expect(changed(ids, enabled: false), true);
    expect(changed(ids, policy: 'fixed'), true);
    expect(changed([...ids]..remove('local-0')), true);
    // One that got another routing profile than the selected server's is
    // still a server recovery may use.
    expect(changed(['a', ...ids], selected: 'a'), false);
    expect(changed(['a', ...ids], selected: 'a', localRoute: 'r'), false);
    // A core with its own server alone has none to leave.
    expect(
      DesktopAutomation.coreServersChanged(
        const ['a'],
        automation(const ['a'], enabled: false),
        catalog('a'),
        revised: (_) => false,
      ),
      false,
    );
  });

  // Each backup is written into the compiler's request with its config and
  // its routing profile, which managed lists make megabytes.
  test('the core is given the servers that fit its request together', () {
    final heavy = DesktopCatalog(
      {
        'selectedNodeId': 's',
        'profiles': [
          {
            'id': 'big',
            'enabled': true,
            'routeModel': {
              'rules': [
                {
                  'action': 'direct',
                  'domains': ['x' * 1000],
                },
              ],
            },
          },
        ],
        'assignments': {'heavy': 'big'},
        'subscriptions': [
          {
            'id': 'light',
            'nodes': [
              for (final id in ['s', 'a', 'c'])
                {
                  'id': id,
                  'format': 'xrayProfile',
                  'config': {'outbounds': []},
                },
            ],
          },
          {
            'id': 'heavy',
            'nodes': [
              {
                'id': 'b',
                'format': 'xrayProfile',
                'config': {'outbounds': []},
              },
            ],
          },
        ],
      },
      (_, _) async => {},
      (_, _) => {},
    );
    final ids = ['s', 'a', 'b', 'c'];
    List<String> backups([int? budget]) => budget == null
        ? DesktopAutomation.coreBackups(automation(ids), heavy)
        : DesktopAutomation.coreBackups(automation(ids), heavy, budget: budget);
    expect(backups(), ['a', 'b', 'c']);
    // One that does not fit is passed over, not the ones after it.
    expect(backups(500), ['a', 'c']);
    expect(backups(20), ['a']);
    expect(backups(10), isEmpty);
    expect(DesktopAutomation.coreServersBytes, 8 * 1024 * 1024);
  });

  test(
    'the core moves nowhere by itself without failover the user allowed',
    () {
      final ids = ['a', 'b'];
      expect(
        DesktopAutomation.coreBackups(
          automation(ids, enabled: false),
          catalog('a'),
        ),
        isEmpty,
      );
      expect(
        DesktopAutomation.coreBackups(
          automation(ids, policy: 'fixed'),
          catalog('a'),
        ),
        isEmpty,
      );
      expect(
        DesktopAutomation.coreBackups(automation(ids), catalog(null)),
        isEmpty,
      );
      // The list starts from the selected server; a selection outside it is not
      // what the user allowed failover for.
      expect(
        DesktopAutomation.coreBackups(automation(ids), catalog('c')),
        isEmpty,
      );
      expect(
        DesktopAutomation.coreBackups(automation(['a']), catalog('a')),
        isEmpty,
      );
    },
  );

  // What compileProfile reports beside a config with failover candidates, and
  // that config after prepareConfig.
  const compiled = {
    'balancer': 'elarni-failover',
    'members': [
      {'tag': 'proxy'},
      {'tag': 'elarni-failover-00000000000000b1', 'candidate': 0},
      // The compiler left the second server out: a copy of the first. The
      // third runs under rules of its own.
      {
        'tag': 'elarni-failover-00000000000000d3',
        'candidate': 2,
        'set': 'elarni-rules-1',
      },
    ],
  };
  CatalogMap prepared({Set<String> closed = const {}, bool balancer = true}) =>
      {
        'outbounds': [
          for (final tag in [
            'proxy',
            'direct',
            'elarni-failover-00000000000000b1',
            'elarni-failover-00000000000000d3',
          ])
            {
              'tag': tag,
              'protocol': closed.contains(tag)
                  ? 'blackhole'
                  : tag == 'direct'
                  ? 'freedom'
                  : 'vless',
            },
        ],
        'routing': {
          'rules': [
            {'ruleTag': 'fallback', 'balancerTag': 'elarni-failover'},
          ],
          if (balancer)
            'balancers': [
              {
                'tag': 'elarni-failover',
                'selector': ['elarni-exact:proxy'],
              },
            ],
        },
      };
  const targets = [
    {
      'id': 'one',
      'url': 'https://one.test/generate_204',
      'expectedStatus': 204,
    },
    {
      'id': 'two',
      'url': 'https://two.test/generate_204',
      'expectedStatus': 204,
    },
  ];
  const transfers = [
    {'id': 'big', 'url': 'https://big.test/file.js'},
  ];
  ({CatalogMap spec, Map<String, String> nodes})? plan({
    Object? compiled = compiled,
    CatalogMap? config,
    List<CatalogMap> targets = targets,
    List<CatalogMap> transfers = transfers,
  }) => DesktopAutomation.corePlan(
    prepared: config ?? prepared(),
    compiled: compiled,
    selected: 'a',
    backups: const ['b', 'c', 'd'],
    targets: targets,
    transfers: transfers,
  );

  test('the core is told the servers by their outbounds, and the app keeps '
      'which server each one is', () {
    final made = plan()!;
    expect(made.spec, {
      'balancer': 'elarni-failover',
      'members': [
        'proxy',
        'elarni-failover-00000000000000b1',
        'elarni-failover-00000000000000d3',
      ],
      'targets': [
        {'url': 'https://one.test/generate_204'},
        {'url': 'https://two.test/generate_204'},
      ],
      'transfers': [
        {'url': 'https://big.test/file.js'},
      ],
    });
    expect(made.nodes, {
      'proxy': 'a',
      'elarni-failover-00000000000000b1': 'b',
      'elarni-failover-00000000000000d3': 'd',
    });
    // The backups by their outbounds, before any address is resolved.
    expect(DesktopAutomation.coreServers(compiled, const ['b', 'c', 'd']), {
      'elarni-failover-00000000000000b1': 'b',
      'elarni-failover-00000000000000d3': 'd',
    });
    // A proxy built without transfer targets checks no transfers.
    expect(plan(transfers: const [])!.spec.containsKey('transfers'), false);
  });

  test('a backup whose address did not resolve is closed, and the core is not '
      'told to move to it', () {
    final made = plan(
      config: prepared(closed: {'elarni-failover-00000000000000b1'}),
    )!;
    expect(made.spec['members'], ['proxy', 'elarni-failover-00000000000000d3']);
    expect(made.nodes, {'proxy': 'a', 'elarni-failover-00000000000000d3': 'd'});
    // With no backup left there is nothing to move to.
    expect(
      plan(
        config: prepared(
          closed: {
            'elarni-failover-00000000000000b1',
            'elarni-failover-00000000000000d3',
          },
        ),
      ),
      null,
    );
  });

  test('no failover is asked of a config that cannot hold it', () {
    // The profile had no failover servers, or none that can stand in.
    expect(plan(compiled: null), null);
    expect(
      plan(
        compiled: {
          'balancer': 'elarni-failover',
          'members': [
            {'tag': 'proxy'},
          ],
        },
      ),
      null,
    );
    // prepareConfig took the balancer out with the rules that named it.
    expect(plan(config: prepared(balancer: false)), null);
    // The selector asks its pages through a server to tell that it answers.
    expect(plan(targets: const []), null);
    // A reply this app does not read as it expects asks for nothing.
    expect(plan(compiled: 'elarni-failover'), null);
    expect(
      plan(
        compiled: {
          'balancer': 'elarni-failover',
          'members': [
            {'tag': 'proxy'},
            {'tag': 'elarni-failover-00000000000000b1', 'candidate': 7},
            {'tag': 'missing', 'candidate': 1},
          ],
        },
      ),
      null,
    );
  });

  test('the status names servers, never outbounds', () {
    const nodes = {
      'proxy': 'a',
      'elarni-failover-00000000000000b1': 'b',
      'elarni-failover-00000000000000d3': 'd',
    };
    final status = DesktopAutomation.coreStatus({
      'seq': 4,
      'active': 'elarni-failover-00000000000000b1',
      'since': 1764633600000,
      'switches': 1,
      'checks': 3,
      'transfers': 1,
      'exhausted': false,
      'members': [
        {'tag': 'proxy', 'state': 'failed', 'reason': 'silent', 'failedAt': 9},
        {'tag': 'elarni-failover-00000000000000b1', 'state': 'active'},
        {'tag': 'elarni-failover-00000000000000d3', 'state': 'standby'},
        {'tag': 'unknown', 'state': 'standby'},
      ],
    }, nodes);
    expect(status, {
      'activeNodeID': 'b',
      'switches': 1,
      'exhausted': false,
      'members': [
        {'nodeID': 'a', 'state': 'failed', 'reason': 'silent'},
        {'nodeID': 'b', 'state': 'active'},
        {'nodeID': 'd', 'state': 'standby'},
      ],
    });
    expect('$status', isNot(contains('elarni-failover')));
    // A status of another tunnel's outbounds says nothing of these servers.
    expect(
      DesktopAutomation.coreStatus({
        'active': 'other',
        'members': [
          {'tag': 'other', 'state': 'active'},
        ],
      }, nodes),
      null,
    );
    expect(DesktopAutomation.coreStatus({'active': 7}, nodes), null);
  });

  group('DesktopProxy policy runtime IPC, F3 repair, budget, and probe pacing', () {
    Future<({int socks, int http})> allocPorts() async {
      final s1 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final socks = s1.port;
      await s1.close();
      final s2 = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final http = s2.port;
      await s2.close();
      return (socks: socks, http: http);
    }

    CatalogMap buildPolicyCatalog({
      required int socksPort,
      required int httpPort,
      required bool tun,
      bool blockWithoutVPN = false,
      bool connectOnUntrustedWiFi = false,
      String selectedMemberId = 'mA',
    }) {
      CatalogMap node(String id, String host, String sni) => {
        'id': id,
        'name': 'Node $id',
        'format': 'xrayProfile',
        'configurationRevision': 'rev-$id',
        'config': {
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'vless',
              'settings': {
                'vnext': [
                  {
                    'address': host,
                    'port': 443,
                    'users': [
                      {
                        'id': '00000000-0000-4000-8000-000000000001',
                        'encryption': 'none',
                      },
                    ],
                  },
                ],
              },
              'streamSettings': {
                'network': 'tcp',
                'security': 'tls',
                'tlsSettings': {'serverName': sni},
              },
            },
          ],
        },
      };
      return {
        ...DesktopCatalog.empty(),
        'version': catalogVersionV2,
        'revision': 1,
        'selectedNodeId': 'primary',
        'settings': {
          ...catalogMap(DesktopCatalog.empty()['settings']),
          'xrayTunEnabled': tun,
          'socksPort': socksPort,
          'httpPort': httpPort,
          'httpInboundEnabled': false,
          'inboundAuthEnabled': false,
          'blockWithoutVPN': blockWithoutVPN,
          'connectOnUntrustedWiFi': connectOnUntrustedWiFi,
        },
        'subscriptions': [
          {
            'id': 'sub1',
            'name': 'Local',
            'status': 'ready',
            'nodes': [
              node('primary', '127.0.0.1', 'primary.example'),
              node('memA', '127.0.0.1', 'shared-sni.example'),
              node('memB', 'member-b.example', 'shared-sni.example'),
            ],
            'hiddenNodes': const <Object?>[],
          },
        ],
        'profiles': [
          {
            'id': 'route1',
            'name': 'Policy Route',
            'enabled': true,
            'profile': {'Name': 'Policy Route', 'RouteOrder': 'block-direct-proxy'},
            'original': {'Name': 'Policy Route', 'RouteOrder': 'block-direct-proxy'},
            'source': 'local',
            'edited': false,
            'lists': <String, Object?>{},
            'managedRevisions': <String, Object?>{},
            'routeModel': {'rules': const <Object?>[]},
            'geofileStatus': 'ready',
            'geofiles': const <Object?>[],
            'policy': {
              'version': 1,
              'rules': [
                {'kind': 'builtin', 'action': 'block'},
                {'kind': 'builtin', 'action': 'direct'},
                {'kind': 'builtin', 'action': 'proxy'},
                {
                  'kind': 'custom',
                  'id': 'r0',
                  'domains': ['full:policy.example'],
                  'target': {'kind': 'group', 'groupId': 'g1'},
                },
              ],
            },
          },
        ],
        'assignments': {'sub1': 'route1'},
        'policyGroups': [
          {
            'id': 'g1',
            'name': 'Manual Group',
            'strategy': 'select',
            'selectedMemberId': selectedMemberId,
            'members': [
              {'id': 'mA', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memA'}},
              {'id': 'mB', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memB'}},
            ],
          },
        ],
        'policyBindings': const <Object?>[],
      };
    }

    CatalogMap makeCompiledPolicyReply(CatalogMap catalogData, {String? nodeId}) {
      final rev = (catalogData['revision'] as num?)?.toInt() ?? 1;
      final groups = catalogList(catalogData['policyGroups']);
      if (groups.isEmpty) {
        String host = '127.0.0.1';
        for (final sub in catalogList(catalogData['subscriptions'])) {
          for (final n in catalogList(sub['nodes'])) {
            if (nodeId == null || n['id'] == nodeId) {
              final cfg = catalogMap(n['config']);
              final obs = catalogList(cfg['outbounds']);
              if (obs.isNotEmpty) {
                final vnext = catalogList(catalogMap(obs.first['settings'])['vnext']);
                if (vnext.isNotEmpty) host = vnext.first['address']! as String;
              }
            }
          }
        }
        final cfg = {
          'outbounds': [
            {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [{'address': host, 'port': 443}]}},
          ],
        };
        return {'configUtf8': jsonEncode(cfg)};
      }
      final g = groups.first;
      final members = catalogList(g['members']);
      final selectedId = g['selectedMemberId'] as String?;
      var selectedSlot = 0;
      for (var i = 0; i < members.length; i++) {
        if (members[i]['id'] == selectedId) selectedSlot = i;
      }
      final cfg = {
        'outbounds': [
          {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': 443}]}},
          {'tag': 'elarni-policy-s0', 'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': 443}]}},
          if (members.length > 1)
            {'tag': 'elarni-policy-s1', 'protocol': 'vless', 'settings': {'vnext': [{'address': 'member-b.example', 'port': 443}]}},
          {'tag': 'elarni-policy-block', 'protocol': 'blackhole', 'settings': {'response': {'type': 'none'}}},
        ],
        'routing': {
          'balancers': [
            {'tag': 'elarni-policy-g0', 'selector': ['elarni-exact:elarni-policy-block']},
          ],
          'rules': [
            {'type': 'field', 'domain': ['full:policy.example'], 'balancerTag': 'elarni-policy-g0', 'ruleTag': 'elarni-policy-r0'},
          ],
        },
        'elarniPolicy': {'version': 1, 'revision': rev, 'blockTag': 'elarni-policy-block'},
      };
      final raw = jsonEncode(cfg);
      final digest = sha256.convert(utf8.encode(raw)).toString();
      return {
        'policyVersion': 1,
        'configUtf8': raw,
        'policyGroupSlots': [g['id']],
        'policyServerSlots': [
          for (final m in members) m['server'],
        ],
        'policyManifest': {
          'version': 1,
          'revision': rev,
          'configDigest': digest,
          'blockTag': 'elarni-policy-block',
          'requiresDefaultProxy': true,
          'groups': [
            {
              'slot': 0,
              'balancer': 'elarni-policy-g0',
              'strategy': g['strategy'],
              'selected': selectedSlot,
              'members': [
                for (var i = 0; i < members.length; i++)
                  {'slot': i, 'tag': 'elarni-policy-s$i', 'prepared': true},
              ],
            },
          ],
          'rules': [
            {'slot': 0, 'tags': ['elarni-policy-r0'], 'group': 0},
          ],
          'owners': [
            for (var i = 0; i < members.length; i++)
              {'tag': 'elarni-policy-s$i', 'group': 0, 'member': i},
          ],
        },
      };
    }

    DesktopRequest makeFakeDomain({
      bool Function(CatalogMap payload)? budgetAdmitted,
      List<CatalogMap>? budgetCalls,
    }) {
      return (String op, CatalogMap payload) async {
        switch (op) {
          case 'compileProfile' || 'compileTunnel':
            return makeCompiledPolicyReply(
              catalogMap(payload['catalog']),
              nodeId: payload['nodeId'] as String?,
            );
          case 'profileEndpoints':
            final cfg = payload['configUtf8'] is String
                ? catalogMap(jsonDecode(payload['configUtf8']! as String))
                : catalogMap(payload['config']);
            final outbounds = catalogList(cfg['outbounds']);
            final eps = <CatalogMap>[];
            final lanes = <String>[];
            for (var i = 0; i < outbounds.length; i++) {
              final ob = outbounds[i];
              if (ob['protocol'] != 'vless') continue;
              final vnext = catalogList(catalogMap(ob['settings'])['vnext']).first;
              final host = vnext['address']! as String;
              final tag = ob['tag']! as String;
              final isPolicy = tag.startsWith('elarni-policy-s');
              final slot = isPolicy ? int.parse(tag.substring('elarni-policy-s'.length)) : null;
              eps.add({
                'host': host,
                'port': 443,
                'addressPath': '/outbounds/$i/settings/vnext/0/address',
                'physical': true,
                'supportsTcpProbe': true,
                'outboundTag': tag,
                'ownerKind': isPolicy ? 'policyGroup' : 'defaultPrimary',
                if (slot != null)
                  'memberSlots': [
                    {'group': 0, 'member': slot},
                  ],
              });
              lanes.add(host);
              if (ob['streamSettings'] case {'tlsSettings': {'serverName': final String sni}}) {
                lanes.add(sni);
              }
            }
            return {'schemaVersion': 1, 'endpoints': eps, 'probeLanes': lanes};
          case 'prepareConfig':
            if (payload['policyManifest'] is! Map) {
              final cfg = payload['configUtf8'] is String
                  ? catalogMap(jsonDecode(payload['configUtf8']! as String))
                  : copyCatalog(catalogMap(payload['config']));
              return {'schemaVersion': 1, 'config': cfg, 'configUtf8': jsonEncode(cfg)};
            }
            final rawText = payload['configUtf8']! as String;
            final cfg = copyCatalog(catalogMap(jsonDecode(rawText)));
            final manifest = copyCatalog(catalogMap(payload['policyManifest']));
            final resolved = catalogMap(payload['resolved'] ?? const {});
            final unavailable = Set<String>.from(payload['unavailable'] as List? ?? const []);
            final outbounds = cfg['outbounds']! as List;
            final preparedMembers = <int, bool>{};
            for (var i = 0; i < outbounds.length; i++) {
              final ob = outbounds[i] as Map;
              final tag = ob['tag'] as String? ?? '';
              final path = '/outbounds/$i/settings/vnext/0/address';
              if (tag.startsWith('elarni-policy-s')) {
                final slot = int.parse(tag.substring('elarni-policy-s'.length));
                if (unavailable.contains(path)) {
                  preparedMembers[slot] = false;
                } else {
                  preparedMembers[slot] = true;
                  if (resolved[path] case final String ip) {
                    (((ob['settings'] as Map)['vnext'] as List).first as Map)['address'] = ip;
                  }
                }
              }
            }
            for (final g in manifest['groups']! as List) {
              for (final m in (g as Map)['members']! as List) {
                final member = m as Map;
                final slot = (member['slot']! as num).toInt();
                member['prepared'] = preparedMembers[slot] ?? false;
              }
            }
            final nextText = jsonEncode(cfg);
            manifest['configDigest'] = sha256.convert(utf8.encode(nextText)).toString();
            final prepDigest = sha256
                .convert(utf8.encode(jsonEncode({'r': resolved, 'u': unavailable.toList()..sort()})))
                .toString();
            return {
              'schemaVersion': 1,
              'configUtf8': nextText,
              'policyManifest': manifest,
              'readiness': {'defaultReady': true},
              'preparationDigest': prepDigest,
            };
          case 'routingPolicyBudget':
            budgetCalls?.add(copyCatalog(payload));
            final ok = budgetAdmitted?.call(payload) ?? true;
            return {
              'policyVersion': 1,
              'admitted': ok,
              if (!ok) 'code': 'policy_budget_exceeded',
            };
          case 'digests':
            final cat = catalogMap(payload['catalog']);
            return {
              for (final id in payload['nodeIds'] as List)
                '$id': 'digest-$id-${cat['revision']}',
            };
          default:
            return {'policyVersion': 1};
        }
      };
    }

    CatalogMap fakeDomainSync(String op, CatalogMap payload) {
      switch (op) {
        case 'validateRoutingPolicy':
          return {'policyVersion': 1, 'valid': true};
        case 'profileEndpoints':
          final cfg = catalogMap(payload['config']);
          final outbounds = catalogList(cfg['outbounds']);
          final lanes = <String>[];
          for (final ob in outbounds) {
            if (ob['settings'] case {'vnext': final List vnext} when vnext.isNotEmpty) {
              lanes.add(catalogMap(vnext.first)['address']! as String);
            }
            if (ob['streamSettings'] case {'tlsSettings': {'serverName': final String sni}}) {
              lanes.add(sni);
            }
          }
          return {'schemaVersion': 1, 'endpoints': const <Object?>[], 'probeLanes': lanes};
        case 'routingPolicyImpact':
          return {
            'policyVersion': 1,
            'revision': payload['revision'],
            'affectedRules': const <Object?>[],
            'affectedGroups': const <Object?>[],
            'affectedPerApp': const <Object?>[],
            'affectedAssignments': const <Object?>[],
          };
        default:
          return {'policyVersion': 1};
      }
    }

    test('live selectPolicyMember switches without restart and F3 recovers member B on stable network', () async {
      final ports = await allocPorts();
      ServerSocket? listener;
      var memberBResolved = false;
      final events = <String>[];
      final liveCores = <_RuntimeFakeCore>[];
      var coreStarts = 0;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyRepairBackoff: const Duration(milliseconds: 60),
        livenessTargets: const [],
        hostLookup: (host) async {
          if (host == 'member-b.example') {
            if (!memberBResolved) throw const SocketException('NXDOMAIN');
            return [InternetAddress('192.0.2.22')];
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRevision', 'catalog': copyCatalog(storedEnvelope)};
          }
          if (method == 'saveCatalog') {
            storedEnvelope = copyCatalog(catalogMap(payload['catalog']));
            storedRevision++;
            return {'revision': '$storedRevision'};
          }
          return {'stale': false};
        },
        domainIO: makeFakeDomain(),
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            events.add(method);
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'runXrayFromJson':
                coreStarts++;
                listener ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-$coreStarts');
                return {
                  'session': proc.sessionId,
                  'networkGeneration': 0,
                  'policy': proc.snapshot(),
                };
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                return proc.selectMember(payload);
              case 'reloadRoutingWithPolicy':
                return proc.reloadPolicy(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          liveCores.add(proc);
          return proc;
        },
      );
      addTearDown(() async {
        await proxy.dispose();
        await listener?.close();
      });

      await proxy.request('connect');
      expect(coreStarts, 1);

      // Initial snapshot: member A (slot 0) active, member B (slot 1) unavailable due to startup DNS failure.
      final initial = await proxy.request('readPolicyGroups');
      expect(initial['active'], isTrue);
      expect('$initial', isNot(contains('elarni-policy-')));
      final g0 = catalogList(initial['groups']).single;
      expect(g0['id'], 'g1');
      expect(g0['activeMemberId'], 'mA');
      expect(catalogList(g0['members'])[1]['state'], 'unavailable');

      // Now DNS for member B recovers on the SAME stable network (no user action, no network move!).
      memberBResolved = true;
      final deadline = DateTime.now().add(const Duration(seconds: 5));
      var recovered = false;
      while (DateTime.now().isBefore(deadline)) {
        final snap = await proxy.request('readPolicyGroups');
        final members = catalogList(catalogList(snap['groups']).single['members']);
        if (members[1]['state'] == 'available') {
          recovered = true;
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
      expect(recovered, isTrue, reason: 'F3 background repair did not promote recovered member B on stable network');
      expect(coreStarts, 1, reason: 'F3 repair must reload atomically without restarting core');
      expect(events, contains('reloadRoutingWithPolicy'));

      // Live manual switch to newly-recovered member B must NOT restart the tunnel.
      await proxy.request('selectPolicyMember', {'id': 'g1', 'memberId': 'mB'});
      expect(coreStarts, 1);
      final afterSwitch = await proxy.request('readPolicyGroups');
      expect(catalogList(afterSwitch['groups']).single['activeMemberId'], 'mB');
      expect(events, contains('selectPolicyMember'));
    });

    test('F3 stale DNS completion is discarded after path move and membership removal and never resurrects removed member', () async {
      final ports = await allocPorts();
      ServerSocket? listener;
      final pathMoveDnsStarted = Completer<void>();
      final releasePathMoveDns = Completer<List<InternetAddress>>();
      final removeDnsStarted = Completer<void>();
      final releaseRemoveDns = Completer<List<InternetAddress>>();
      var lookupCount = 0;
      final reloads = <CatalogMap>[];
      _RuntimeFakeCore? runningCore;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyRepairBackoff: const Duration(milliseconds: 40),
        livenessTargets: const [],
        hostLookup: (host) async {
          if (host == 'member-b.example') {
            lookupCount++;
            if (lookupCount == 1) {
              throw const SocketException('NXDOMAIN');
            }
            if (lookupCount == 2) {
              if (!pathMoveDnsStarted.isCompleted) pathMoveDnsStarted.complete();
              return releasePathMoveDns.future;
            }
            if (!removeDnsStarted.isCompleted) removeDnsStarted.complete();
            return releaseRemoveDns.future;
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRevision', 'catalog': copyCatalog(storedEnvelope)};
          }
          if (method == 'saveCatalog') {
            storedEnvelope = copyCatalog(catalogMap(payload['catalog']));
            storedRevision++;
            return {'revision': '$storedRevision'};
          }
          return {'stale': false};
        },
        domainIO: makeFakeDomain(),
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'runXrayFromJson':
                await listener?.close();
                listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, ports.socks);
                unawaited(proc.exitCode.then((_) => listener?.close()));
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-stale-${proc.hashCode}');
                runningCore = proc;
                return {'session': proc.sessionId, 'networkGeneration': 0, 'policy': proc.snapshot()};
              case 'validateConfig':
                return {'valid': true};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'reloadRoutingWithPolicy':
                reloads.add(copyCatalog(payload));
                return proc.reloadPolicy(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(() async {
        if (!releasePathMoveDns.isCompleted) {
          releasePathMoveDns.complete([InternetAddress('192.0.2.88')]);
        }
        if (!releaseRemoveDns.isCompleted) {
          releaseRemoveDns.complete([InternetAddress('192.0.2.99')]);
        }
        await proxy.dispose();
        await listener?.close();
      });

      await proxy.request('connect');
      // 1. Wait for first F3 retry lookup to enter flight, then trigger a network path move.
      await pathMoveDnsStarted.future.timeout(const Duration(seconds: 5));
      runningCore!.emitEvent('path', {'generation': 1});
      await Future<void>.delayed(const Duration(milliseconds: 20));
      releasePathMoveDns.complete([InternetAddress('192.0.2.88')]);
      await Future<void>.delayed(const Duration(milliseconds: 80));
      // Stale pre-move lookup must NOT apply a reload on the new network.
      expect(reloads, isEmpty);

      // 2. Wait for next F3 retry lookup on the new path, then remove member B before it completes.
      await removeDnsStarted.future.timeout(const Duration(seconds: 5));
      await proxy.request('updatePolicyGroup', {
        'id': 'g1',
        'members': [
          {'id': 'mA', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memA'}},
        ],
        'selectedMemberId': 'mA',
      });
      final reloadsBeforeLateDns = reloads.length;
      releaseRemoveDns.complete([InternetAddress('192.0.2.99')]);
      await Future<void>.delayed(const Duration(milliseconds: 200));

      // Stale completion must NOT trigger a reload or resurrect member B!
      expect(reloads.length, reloadsBeforeLateDns);
      final snap = await proxy.request('readPolicyGroups');
      final members = catalogList(catalogList(snap['groups']).single['members']);
      expect(members.map((m) => m['id']).toList(), ['mA']);
      expect(runningCore, isNotNull);
    });

    test('post-TUN-DNS budget rejection aborts VPN startup before elevation and preserves Wi-Fi/Kill Switch invariants', () async {
      final ports = await allocPorts();
      final budgetCalls = <CatalogMap>[];
      var coreLaunchedForRunVpn = false;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: true,
          blockWithoutVPN: true,
          connectOnUntrustedWiFi: true,
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        linux: true,
        wifiNetwork: () async => (name: 'TrustedHome', denied: false),
        hostLookup: (_) async => [InternetAddress('127.0.0.1')],
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRevision', 'catalog': copyCatalog(storedEnvelope)};
          }
          if (method == 'saveCatalog') {
            storedEnvelope = copyCatalog(catalogMap(payload['catalog']));
            storedRevision++;
            return {'revision': '$storedRevision'};
          }
          return {'stale': false};
        },
        domainIO: makeFakeDomain(
          budgetAdmitted: (_) => false,
          budgetCalls: budgetCalls,
        ),
        domainSync: fakeDomainSync,
        startProcess: (_) async => _RuntimeFakeCore((method, payload) async {
          if (method == 'runVPN') coreLaunchedForRunVpn = true;
          if (method == 'policyCapabilities') {
            return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
          }
          return {};
        }),
      );
      addTearDown(proxy.dispose);

      await expectLater(
        proxy.request('connect'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_budget_exceeded')),
      );
      expect(coreLaunchedForRunVpn, isFalse, reason: 'Post-TUN-DNS budget refusal must happen before starting elevated VPN');
      expect(budgetCalls, hasLength(1));
      final helpers = catalogList(budgetCalls.single['helpers']);
      expect(helpers.map((h) => h['kind']).toList(), ['dns', 'platform']);
      expect(helpers[0]['outbounds'], 2);
    });

    test('external probe pacing shares SNI/host key caps via reserveProbeStart/releaseProbeStart and survives helper crash', () async {
      final ports = await allocPorts();
      ServerSocket? listener;
      var activePermits = 0;
      var maxConcurrentPermits = 0;
      var permitSeq = 0;
      final activeByKey = <String, int>{};
      final permits = <String, List<String>>{};
      final pingGate1 = Completer<void>();
      final pingGate2 = Completer<void>();
      var pingCount = 0;
      _RuntimeFakeCore? liveCore;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        livenessTargets: const [],
        hostLookup: (_) async => [InternetAddress('127.0.0.1')],
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRevision', 'catalog': copyCatalog(storedEnvelope)};
          }
          if (method == 'saveCatalog') {
            storedEnvelope = copyCatalog(catalogMap(payload['catalog']));
            storedRevision++;
            return {'revision': '$storedRevision'};
          }
          return {'stale': false};
        },
        domainIO: makeFakeDomain(),
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'runXrayFromJson':
                listener ??= await ServerSocket.bind(InternetAddress.loopbackIPv4, ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-pace');
                liveCore = proc;
                return {'session': proc.sessionId, 'networkGeneration': 0, 'policy': proc.snapshot()};
              case 'reserveProbeStart':
                final keys = ['shared-sni.example'];
                for (final k in keys) {
                  if ((activeByKey[k] ?? 0) >= 2) {
                    throw PlatformException(code: 'probe_queue_timeout');
                  }
                }
                final id = 'permit-${++permitSeq}';
                permits[id] = keys;
                activePermits++;
                if (activePermits > maxConcurrentPermits) {
                  maxConcurrentPermits = activePermits;
                }
                for (final k in keys) {
                  activeByKey[k] = (activeByKey[k] ?? 0) + 1;
                }
                return {'permitId': id, 'session': proc.sessionId, 'networkGeneration': 0};
              case 'releaseProbeStart':
                final id = payload['permitId'] as String?;
                final held = id == null ? null : permits.remove(id);
                if (held != null) {
                  activePermits--;
                  for (final k in held) {
                    activeByKey[k] = (activeByKey[k] ?? 1) - 1;
                  }
                }
                return {'released': held != null};
              case 'ping':
                final idx = ++pingCount;
                if (idx == 1) await pingGate1.future;
                if (idx == 2) await pingGate2.future;
                return {'delay': 12 + idx};
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(() async {
        if (!pingGate1.isCompleted) pingGate1.complete();
        if (!pingGate2.isCompleted) pingGate2.complete();
        await proxy.dispose();
        await listener?.close();
      });

      await proxy.request('connect');
      // Fire 3 simultaneous external probes sharing SNI key "shared-sni.example".
      final p1 = proxy.request('pingNode', {
        'nodeId': 'memA',
        'protocol': 'proxy',
        'url': 'https://check.test/generate_204',
        'method': 'GET',
        'mode': 'default',
        'timeout': 5,
      });
      final p2 = proxy.request('pingNode', {
        'nodeId': 'memB',
        'protocol': 'proxy',
        'url': 'https://check.test/generate_204',
        'method': 'GET',
        'mode': 'default',
        'timeout': 5,
      });
      final p3 = proxy.request('pingNode', {
        'nodeId': 'memA',
        'protocol': 'proxy',
        'url': 'https://check.test/generate_204',
        'method': 'GET',
        'mode': 'default',
        'timeout': 5,
      });

      await Future<void>.delayed(const Duration(milliseconds: 120));
      // At most 2 overlapping SNI probes may hold permits simultaneously.
      expect(maxConcurrentPermits, lessThanOrEqualTo(2));
      expect(activePermits, 2);

      // Releasing the first probe releases its permit and admits the 3rd probe.
      pingGate1.complete();
      pingGate2.complete();
      final results = await Future.wait([p1, p2, p3]);
      expect(results.every((r) => r['status'] == 'success'), isTrue);
      expect(activePermits, 0);
      expect(maxConcurrentPermits, 2);

      // Simulate sudden helper crash: state transitions cleanly to failed and clears policy session.
      liveCore!.crash();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect((await proxy.request('state'))['state'], 'failed');
      expect((await proxy.request('readPolicyGroups'))['active'], isFalse);
    });
  });
}

final class _RuntimeFakeCore implements Process {
  _RuntimeFakeCore(
    this._handler, {
    this.keepAliveOn = const {},
  });

  final Future<CatalogMap> Function(String method, CatalogMap payload) _handler;
  final Set<String> keepAliveOn;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();
  bool _keepAlive = false;

  String sessionId = '';
  int revision = 0;
  int policySeq = 0;
  int groupGen = 1;
  int activeMember = 0;
  List<CatalogMap> manifestMembers = const [];

  void installPolicy(CatalogMap manifest, {required String sessionId}) {
    this.sessionId = sessionId;
    revision = (manifest['revision'] as num?)?.toInt() ?? 1;
    final g0 = catalogList(manifest['groups']).first;
    activeMember = (g0['selected'] as num?)?.toInt() ?? 0;
    manifestMembers = catalogList(g0['members']);
    policySeq = 1;
    groupGen = 1;
  }

  CatalogMap snapshot() => {
    'session': sessionId,
    'revision': revision,
    'policySequence': policySeq,
    'groups': [
      {
        'slot': 0,
        'generation': groupGen,
        'strategy': 'select',
        'state': 'ready',
        'active': activeMember,
        'members': [
          for (final m in manifestMembers)
            {
              'slot': (m['slot']! as num).toInt(),
              'state': m['prepared'] != true
                  ? 'unavailable'
                  : (m['slot']! as num).toInt() == activeMember
                  ? 'active'
                  : 'available',
            },
        ],
      },
    ],
  };

  CatalogMap selectMember(CatalogMap payload) {
    if (payload['session'] != sessionId) {
      throw PlatformException(code: 'policy_session_changed');
    }
    if ((payload['expectedGroupGeneration'] as num?)?.toInt() != groupGen) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
    final member = (payload['member']! as num).toInt();
    final entry = manifestMembers
        .where((m) => (m['slot']! as num).toInt() == member)
        .firstOrNull;
    if (entry == null || entry['prepared'] != true) {
      throw PlatformException(code: 'policy_member_unavailable');
    }
    activeMember = member;
    groupGen++;
    policySeq++;
    return snapshot();
  }

  CatalogMap reloadPolicy(CatalogMap payload) {
    if (payload['session'] != sessionId) {
      throw PlatformException(code: 'policy_session_changed');
    }
    final expected = (payload['expectedRevision'] as num?)?.toInt() ?? -1;
    if (expected != revision) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
    final nextManifest = catalogMap(payload['policyManifest']);
    final nextRev = (nextManifest['revision'] as num?)?.toInt() ?? revision;
    if (nextRev <= revision) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
    final g0 = catalogList(nextManifest['groups']).first;
    final nextMembers = catalogList(g0['members']);
    if (nextMembers.length != manifestMembers.length) {
      throw PlatformException(code: 'vpn_reload_restart');
    }
    revision = nextRev;
    manifestMembers = nextMembers;
    policySeq++;
    return snapshot();
  }

  void emitEvent(String event, CatalogMap data) {
    if (!_output.isClosed) {
      _output.add(utf8.encode('${jsonEncode({'event': event, 'data': data})}\n'));
    }
  }

  void crash() {
    if (!_exit.isCompleted) {
      _exit.complete(1);
      unawaited(_output.close());
    }
  }

  @override
  late final IOSink stdin = _RuntimeCoreSink(
    (line) async {
      final req = catalogMap(jsonDecode(line));
      final method = req['method']! as String;
      final payload = catalogMap(req['payload'] ?? const {});
      try {
        final res = await _handler(method, payload);
        if (keepAliveOn.contains(method)) _keepAlive = true;
        if (!_output.isClosed) {
          _output.add(
            utf8.encode('${jsonEncode({'success': true, 'data': res})}\n'),
          );
        }
      } on PlatformException catch (error) {
        if (!_output.isClosed) {
          _output.add(
            utf8.encode(
              '${jsonEncode({'success': false, 'error': error.code})}\n',
            ),
          );
        }
      } finally {
        if (!_keepAlive) kill();
      }
    },
    () => kill(),
  );

  @override
  Stream<List<int>> get stdout => _output.stream;
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  Future<int> get exitCode => _exit.future;
  @override
  int get pid => 99;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exit.isCompleted) {
      _exit.complete(0);
      unawaited(_output.close());
    }
    return true;
  }
}

final class _RuntimeCoreSink implements IOSink {
  _RuntimeCoreSink(this._onLine, this._onClose);
  final Future<void> Function(String) _onLine;
  final void Function() _onClose;

  @override
  void writeln([Object? object = '']) {
    unawaited(_onLine('$object'));
  }

  @override
  Future<void> flush() async {}

  @override
  Future<void> close() async {
    _onClose();
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
