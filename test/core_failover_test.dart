import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/routing_policy.dart';
import 'support/live_domain.dart';
import 'support/subscription_domain.dart';

// The core changes servers by itself (Vendor/libXray/xray/failover.go). These
// are the parts of it that Dart decides: which servers it may move to, what it
// is told about them, and what its status says to the app.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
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
      final given = DesktopAutomation.coreCandidates(
        catalog,
        backups,
        own: catalog.routes
            .where(
              (route) =>
                  route['enabled'] == true &&
                  route['id'] ==
                      catalog.assignments[catalog.sources.firstWhere(
                        (source) => catalogList(
                          source['nodes'],
                        ).any((node) => node['id'] == selected),
                      )['id']],
            )
            .firstOrNull,
      );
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
      List<String> held = const [], List<String> own = const [],
      List<String> ips = const [], List<String> domains = const [],
      Object? config, List<String> lists = const [],
      String? heldDigest = 'geoip-v1', String? ownDigest = 'geoip-v1',
      bool expectDomainCall = true,
    }) {
      CatalogMap route(String id, CatalogMap rule, List<String> empty, String? digest) => {
        'id': id, 'enabled': true, 'profile': links, 'geofileStatus': 'ready', 'skippedGeodata': empty,
        if (digest != null) 'geofiles': [{'name': 'geoip', 'originalSha256': digest}],
        'routeModel': {'rules': [rule]},
      };
      final r2Route = route('r2', {'action': 'direct', 'domains': domains, 'ips': ips}, own, ownDigest);
      final serverConfig = config ?? <String, Object?>{};
      var calls = 0;
      final catalog = DesktopCatalog(
        {
          'selectedNodeId': 'a',
          'profiles': [route('r1', {'action': 'direct', 'domains': <String>[], 'ips': ['geoip:us']}, held, heldDigest), r2Route],
          'assignments': {'one': 'r1', 'two': 'r2'},
          'subscriptions': [
            {'id': 'one', 'nodes': [{'id': 'a', 'format': 'xrayProfile', 'config': <String, Object?>{}}]},
            {'id': 'two', 'nodes': [{'id': 'b', 'format': 'xrayProfile', 'config': serverConfig}]},
          ],
        },
        (_, _) async => {},
        (op, payload) {
          calls++;
          expect(op, 'geodataRequirements');
          expect(payload['includeRelated'], isFalse);
          expect(payload['routeModel'], r2Route['routeModel']);
          expect(payload['servers'], [serverConfig]);
          return {'schemaVersion': 1, 'selectors': lists, 'optional': const <String>[], 'lists': lists, 'hasExternal': false, 'digest': 'stub-digest'};
        },
      );
      final result = DesktopAutomation.coreCandidates(catalog, ['b'], own: catalog.route('r1')).single['sameGeofiles']! as bool;
      expect(calls, expectDomainCall ? 1 : 0);
      return result;
    }

    expect(same(ips: ['geoip:ru'], expectDomainCall: false), true);
    // Independently refreshed files from the same link with different contents
    // (or missing digests across revisions) must not be shared.
    expect(same(ips: ['geoip:ru'], heldDigest: 'geoip-v1', ownDigest: 'geoip-v2', expectDomainCall: false), false);
    expect(same(ips: ['geoip:ru'], heldDigest: 'geoip-v1', ownDigest: null, expectDomainCall: false), false);
    expect(same(ips: ['geoip:ru'], heldDigest: null, ownDigest: 'geoip-v1', expectDomainCall: false), false);
    // Empty in the files the core holds, the list itself in its own: however its rule writes the name.
    for (final name in ['geoip:ru', '!geoip:RU', 'geoip:!ru']) {
      expect(same(held: ['geoip:ru'], ips: [name], lists: ['geoip:ru']), false, reason: name);
    }
    expect(same(held: ['geosite:test'], domains: ['geosite:TEST@ads'], lists: ['geosite:test']), false);
    // And a list its own server's profile names, in a rule or a DNS hosts key.
    expect(same(held: ['geoip:ru'], config: {'routing': {'rules': [{'ip': ['geoip:ru'], 'outboundTag': 'proxy'}]}}, lists: ['geoip:ru']), false);
    expect(same(held: ['geosite:ads'], config: {'dns': {'hosts': {'GeoSite:ads': '127.0.0.1'}}}, lists: ['geosite:ads']), false);
    // The list itself in the files the core holds, empty in its own.
    expect(same(own: ['geoip:ru'], ips: ['geoip:ru'], lists: ['geoip:ru']), false);
    // Empty in both, as its own tunnel reads it (fast-path skips domain call).
    expect(same(held: ['geoip:ru'], own: ['geoip:ru'], ips: ['geoip:ru'], expectDomainCall: false), true);
    // A list its rules do not name, and a file they name whole.
    expect(same(held: ['geoip:ru'], ips: ['geoip:us'], lists: ['geoip:us']), true);
    expect(same(held: ['geoip:ru'], ips: ['ext:geoip.dat:ru'], lists: const []), true);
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

  // A provider's reserve group (docs/PROVIDERS.md): its automatic entry runs the
  // core's selector over the group, while the user's own recovery stays off.
  group('a provider reserve group', () {
    const builtIn = [
      {
        'id': 'gstatic',
        'url': 'https://www.gstatic.com/generate_204',
        'expectedStatus': 204,
        'expectedBody': '',
      },
    ];
    DesktopCatalog provider(
      String? selected, {
      CatalogMap? automation,
      List<String> shown = const ['a', 'b', 'c', 'd'],
    }) => DesktopCatalog(
      {
        'selectedNodeId': selected,
        'automation': ?automation,
        'subscriptions': [
          {
            'id': 'provider',
            'nodes': [
              for (final id in shown) {'id': id, 'format': 'xrayProfile'},
            ],
            'reserve': {
              'primary': ['a', 'b'],
              'reserve': ['d'],
            },
          },
        ],
      },
      (_, _) async => {},
      (_, _) => {},
    );

    test('runs only on the selected automatic entry', () {
      final config = DesktopAutomation.coreConfig(provider('a'), builtIn);
      expect(config['enabled'], true);
      expect(config['nodeIDs'], ['a', 'b', 'd']);
      expect(config['reserveNodeIDs'], ['d']);
      expect(config['targets'], builtIn);
      expect(DesktopAutomation.coreBackups(config, provider('a')), ['b', 'd']);
      // Another server of the group, picked by hand, connects as it is.
      expect(DesktopAutomation.providerGroup(provider('b')), null);
      expect(
        DesktopAutomation.coreBackups(
          DesktopAutomation.coreConfig(provider('d'), builtIn),
          provider('d'),
        ),
        isEmpty,
      );
      // The saved recovery is never turned on.
      expect(provider('a').data.containsKey('automation'), false);
    });

    test('gives way to the user\'s own recovery, and ends with a member', () {
      final own = automation(['a', 'c']);
      expect(
        DesktopAutomation.coreConfig(provider('a', automation: own), builtIn),
        own,
      );
      // A fixed recovery the user turned on wins too.
      expect(
        DesktopAutomation.providerGroup(
          provider('a', automation: automation(['a'], policy: 'fixed')),
        ),
        null,
      );
      // A member the user hid or deleted ends the group.
      expect(
        DesktopAutomation.providerGroup(provider('a', shown: ['a', 'b', 'c'])),
        null,
      );
    });

    test('names the reserve outbounds and the strict pages to the core', () {
      final made = DesktopAutomation.corePlan(
        prepared: prepared(),
        compiled: compiled,
        selected: 'a',
        backups: const ['b', 'c', 'd'],
        targets: targets,
        transfers: transfers,
        reserve: const {'d'},
        group: const ['b', 'd'],
      )!;
      expect(made.spec['reserve'], ['elarni-failover-00000000000000d3']);
      expect(made.spec['targets'], [
        {'url': 'https://one.test/generate_204', 'expectedStatus': 204},
        {'url': 'https://two.test/generate_204', 'expectedStatus': 204},
      ]);
      // A member the compiler left out ends the reserve: the ordinary servers
      // carry on without it.
      final left = DesktopAutomation.corePlan(
        prepared: prepared(),
        compiled: compiled,
        selected: 'a',
        backups: const ['b', 'c', 'd'],
        targets: targets,
        transfers: transfers,
        reserve: const {'d'},
        group: const ['b', 'c', 'd', 'e'],
      )!;
      expect(left.spec.containsKey('reserve'), false);
      expect(left.spec['members'], [
        'proxy',
        'elarni-failover-00000000000000b1',
      ]);
      expect(left.spec['targets'], [
        {'url': 'https://one.test/generate_204'},
        {'url': 'https://two.test/generate_204'},
      ]);
    });

    // A name that had no address now is not a member the group lost: the core
    // keeps it as missing, starts on another and asks for it again.
    test('keeps members whose names had no address, the selected one too', () {
      ({CatalogMap spec, Map<String, String> nodes})? made(
        Set<String> closed,
      ) => DesktopAutomation.corePlan(
        prepared: prepared(closed: closed),
        compiled: compiled,
        selected: 'a',
        backups: const ['b', 'c', 'd'],
        targets: targets,
        transfers: transfers,
        reserve: const {'d'},
        group: const ['b', 'd'],
      );
      const b = 'elarni-failover-00000000000000b1',
          d = 'elarni-failover-00000000000000d3';
      final anchor = made({'proxy'})!;
      expect(anchor.spec['members'], ['proxy', b, d]);
      expect(anchor.spec['missing'], ['proxy']);
      expect(anchor.spec['reserve'], [d]);
      expect(anchor.nodes, {'proxy': 'a', b: 'b', d: 'd'});
      final ordinary = made({'proxy', b})!;
      expect(ordinary.spec['missing'], ['proxy', b]);
      expect(ordinary.spec['reserve'], [d]);
      expect(made({d})!.spec['missing'], [d]);
      expect(made({'proxy', b, d}), null);
      // Without a group the selected server's own outbound is still needed.
      expect(plan(config: prepared(closed: {'proxy'})), null);
      expect(DesktopAutomation.preparedFailover(compiled, const {'d'}), {
        'balancer': 'elarni-failover',
        'members': ['proxy', b, d],
      });
      expect(DesktopAutomation.preparedFailover(compiled, const {}), null);
    });

    // A member that cannot have an address on any network ends the group, but
    // its reserve stays the provider's metered server: no ordinary failover
    // takes it.
    test('keeps the reserve out once the group is no longer whole', () {
      const b = 'elarni-failover-00000000000000b1';
      ({CatalogMap spec, Map<String, String> nodes})? made(
        Set<String> closed,
      ) => DesktopAutomation.corePlan(
        prepared: prepared(closed: closed),
        compiled: compiled,
        selected: 'a',
        backups: const ['b', 'c', 'd'],
        targets: targets,
        transfers: transfers,
        reserve: const {'d'},
        group: const ['b', 'd'],
        whole: false,
      );
      final left = made({})!;
      expect(left.spec['members'], ['proxy', b]);
      expect(left.nodes.values, isNot(contains('d')));
      expect(left.spec.containsKey('reserve'), false);
      // Without the other primary only the metered server is left.
      expect(made({b}), null);
      expect(made({'proxy'}), null);
    });
  });

  group('DesktopProxy policy runtime IPC, F3 repair, budget, and probe pacing', () {
    // How long a test waits for something the proxy does by itself: a loaded machine needs most of it.
    const patience = Duration(seconds: 20);

    // The groups of the second core, once [proxy] runs on it: a core has its start before the proxy has the answer, and
    // until then no session takes a command.
    Future<CatalogMap> restarted(DesktopProxy proxy, int Function() starts) async {
      final deadline = DateTime.now().add(patience);
      for (;;) {
        final groups = await proxy.request('readPolicyGroups');
        if (starts() == 2 && groups['active'] == true) return groups;
        expect(DateTime.now().isBefore(deadline), isTrue, reason: '${starts()} starts, $groups');
        await Future<void>.delayed(const Duration(milliseconds: 40));
      }
    }

    // Below the range systems hand out for port 0 (Linux starts at 32768), so no other test can be given a port between
    // this look and the listener's bind.
    Future<int> freePort() async {
      for (;;) {
        final port = 20000 + Random().nextInt(12000);
        try {
          await (await ServerSocket.bind(InternetAddress.loopbackIPv4, port)).close();
          return port;
        } on SocketException {
          continue;
        }
      }
    }

    Future<({int socks, int http})> allocPorts() async {
      final socks = await freePort();
      var http = await freePort();
      while (http == socks) {
        http = await freePort();
      }
      return (socks: socks, http: http);
    }

    CatalogMap buildPolicyCatalog({
      required int socksPort,
      required int httpPort,
      required bool tun,
      bool blockWithoutVPN = false,
      bool connectOnUntrustedWiFi = false,
      bool disconnectOnSleep = false,
      String primaryPreferredIP = 'inherit',
      String memAHost = '127.0.0.1',
      String memBHost = 'member-b.example',
      String selectedMemberId = 'mA',
      String groupStrategy = 'select',
      bool includeUrlTestGroup = false,
      String? fixedV6Host,
    }) {
      CatalogMap node(
        String id,
        String host,
        String sni, {
        String? ipPreference,
      }) => {
        'id': id,
        'name': 'Node $id',
        'format': 'xrayProfile',
        'configurationRevision': 'rev-$id',
        if (ipPreference != null && ipPreference != 'inherit')
          'ipPreference': ipPreference,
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
          'disconnectOnSleep': disconnectOnSleep,
        },
        'subscriptions': [
          {
            'id': 'sub1',
            'name': 'Local',
            'status': 'ready',
            'nodes': [
              node(
                'primary',
                '127.0.0.1',
                'primary.example',
                ipPreference: primaryPreferredIP,
              ),
              node('memA', memAHost, 'shared-sni.example'),
              node('memB', memBHost, 'shared-sni.example'),
              if (fixedV6Host != null)
                node(
                  'fixedV6',
                  fixedV6Host,
                  'fixed-v6.example',
                  ipPreference: 'ipv6',
                ),
            ],
            'hiddenNodes': const <Object?>[],
          },
        ],
        'profiles': [
          {
            'id': 'route1',
            'name': 'Policy Route',
            'enabled': true,
            'profile': {
              'Name': 'Policy Route', 'RouteOrder': 'block-direct-proxy',
              'RemoteDNSType': 'DoU', 'RemoteDNSIP': '1.1.1.1', 'DomesticDNSType': 'DoU', 'DomesticDNSIP': '1.1.1.1',
            },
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
                if (includeUrlTestGroup)
                  {
                    'kind': 'custom',
                    'id': 'r1',
                    'domains': ['full:latency.example'],
                    'target': {'kind': 'group', 'groupId': 'g2'},
                  },
                if (fixedV6Host != null)
                  {
                    'kind': 'custom',
                    'id': 'r-fixed',
                    'domains': ['full:fixed.example'],
                    'target': {
                      'kind': 'server',
                      'server': {'subscriptionId': 'sub1', 'nodeId': 'fixedV6'},
                    },
                  },
              ],
            },
          },
        ],
        'assignments': {'sub1': 'route1'},
        'policyGroups': [
          {
            'id': 'g1',
            'name': 'Group 1',
            'strategy': groupStrategy,
            if (groupStrategy == 'select') 'selectedMemberId': selectedMemberId,
            'members': [
              {'id': 'mA', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memA'}},
              {'id': 'mB', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memB'}},
            ],
          },
          if (includeUrlTestGroup)
            {
              'id': 'g2',
              'name': 'Latency Group',
              'strategy': 'url-test',
              'members': [
                {'id': 'mA2', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memA'}},
                {'id': 'mB2', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memB'}},
              ],
            },
        ],
        'policyBindings': const <Object?>[],
      };
    }

    CatalogMap makeCompiledPolicyReply(CatalogMap catalogData, {String? nodeId}) {
      final rev = (catalogData['revision'] as num?)?.toInt() ?? 1;
      final groups = catalogList(catalogData['policyGroups']);
      String hostOf(String id, String fallback) {
        for (final sub in catalogList(catalogData['subscriptions'])) {
          for (final n in catalogList(sub['nodes'])) {
            if (n['id'] == id) {
              final obs = catalogList(catalogMap(n['config'])['outbounds']);
              if (obs.isNotEmpty) {
                final vnext = catalogList(catalogMap(obs.first['settings'])['vnext']);
                if (vnext.isNotEmpty) return vnext.first['address']! as String;
              }
            }
          }
        }
        return fallback;
      }

      if (groups.isEmpty) {
        final host = nodeId != null ? hostOf(nodeId, '127.0.0.1') : '127.0.0.1';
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
      final hasFixedV6 = catalogList(catalogData['subscriptions']).any(
        (s) => catalogList(s['nodes']).any((n) => n['id'] == 'fixedV6'),
      );
      final fixedV6Addr = hasFixedV6 ? hostOf('fixedV6', 'fixed-v6.example') : null;
      final outbounds = <CatalogMap>[
        {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': 443}]}},
        for (var i = 0; i < members.length; i++)
          {
            'tag': 'elarni-policy-s$i',
            'protocol': 'vless',
            'settings': {
              'vnext': [
                {
                  'address': hostOf(
                    catalogMap(members[i]['server'])['nodeId']! as String,
                    i == 0 ? '127.0.0.1' : 'member-b.example',
                  ),
                  'port': 443,
                },
              ],
            },
          },
        if (fixedV6Addr != null)
          {
            'tag': 'elarni-policy-fixed-0123456789abcdef',
            'protocol': 'vless',
            'settings': {'vnext': [{'address': fixedV6Addr, 'port': 443}]},
            'streamSettings': {
              'sockopt': {'domainStrategy': 'ForceIPv6'},
            },
          },
        {'tag': 'elarni-policy-block', 'protocol': 'blackhole', 'settings': {'response': {'type': 'none'}}},
      ];
      final balancers = <CatalogMap>[
        for (var gi = 0; gi < groups.length; gi++)
          {'tag': 'elarni-policy-g$gi', 'selector': ['elarni-exact:elarni-policy-block']},
      ];
      final rules = <CatalogMap>[
        {'type': 'field', 'domain': ['full:policy.example'], 'balancerTag': 'elarni-policy-g0', 'ruleTag': 'elarni-policy-r0'},
        if (groups.length > 1)
          {'type': 'field', 'domain': ['full:latency.example'], 'balancerTag': 'elarni-policy-g1', 'ruleTag': 'elarni-policy-r1'},
        if (fixedV6Addr != null)
          {
            'type': 'field',
            'domain': ['full:fixed.example'],
            'outboundTag': 'elarni-policy-fixed-0123456789abcdef',
            'ruleTag': 'elarni-policy-fixed-rule-4-domain',
          },
      ];
      final cfg = {
        'outbounds': outbounds,
        'routing': {'balancers': balancers, 'rules': rules},
        'elarniPolicy': {'version': 1, 'revision': rev, 'blockTag': 'elarni-policy-block'},
      };
      final raw = jsonEncode(cfg);
      final digest = sha256.convert(utf8.encode(raw)).toString();
      return {
        'policyVersion': 1,
        'configUtf8': raw,
        'policyGroupSlots': [for (final grp in groups) grp['id']],
        'policyManifest': {
          'version': 1,
          'revision': rev,
          'configDigest': digest,
          'blockTag': 'elarni-policy-block',
          'requiresDefaultProxy': true,
          'groups': [
            for (var gi = 0; gi < groups.length; gi++)
              {
                'slot': gi,
                'balancer': 'elarni-policy-g$gi',
                'strategy': groups[gi]['strategy'],
                if (groups[gi]['strategy'] == 'select') 'selected': selectedSlot,
                'members': [
                  for (var i = 0; i < members.length; i++)
                    {'slot': i, 'tag': 'elarni-policy-s$i', 'prepared': true},
                ],
              },
          ],
          'rules': [
            for (var gi = 0; gi < groups.length; gi++)
              {'slot': gi, 'tags': ['elarni-policy-r$gi'], 'group': gi},
          ],
          'owners': [
            for (var gi = 0; gi < groups.length; gi++)
              for (var i = 0; i < members.length; i++)
                {'tag': 'elarni-policy-s$i', 'group': gi, 'member': i},
          ],
        },
      };
    }

    DesktopRequest makeFakeDomain({
      List<CatalogMap>? desktopTunnels,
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
              final isPolicyGroup = tag.startsWith('elarni-policy-s');
              final isPolicyFixed = tag.startsWith('elarni-policy-fixed-');
              final slot = isPolicyGroup ? int.parse(tag.substring('elarni-policy-s'.length)) : null;
              final strategy =
                  (ob['streamSettings'] is Map &&
                          (ob['streamSettings'] as Map)['sockopt'] is Map)
                      ? ((ob['streamSettings'] as Map)['sockopt']
                              as Map)['domainStrategy']
                          as String?
                      : null;
              eps.add({
                'host': host,
                'port': 443,
                'addressPath': '/outbounds/$i/settings/vnext/0/address',
                'physical': true,
                'supportsTcpProbe': true,
                'outboundTag': tag,
                if (strategy != null) 'domainStrategy': strategy,
                'ownerKind': isPolicyGroup
                    ? 'policyGroup'
                    : isPolicyFixed
                    ? 'policyFixed'
                    : 'defaultPrimary',
                if (isPolicyGroup || isPolicyFixed) 'optional': true,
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
            if (desktopTunnels != null && payload['desktopTunnel'] == true) {
              desktopTunnels.add(copyCatalog(payload));
              throw PlatformException(code: 'policy_budget_exceeded');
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
              } else if (tag.startsWith('elarni-policy-fixed-')) {
                if (unavailable.contains(path)) {
                  ob['protocol'] = 'blackhole';
                  ob['settings'] = {'response': {'type': 'none'}};
                } else if (resolved[path] case final String ip) {
                  (((ob['settings'] as Map)['vnext'] as List).first as Map)['address'] = ip;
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
          case 'digests':
            final cat = catalogMap(payload['catalog']);
            return {
              for (final id in payload['nodeIds'] as List)
                '$id': 'digest-$id-${cat['revision']}',
            };
          case 'settingsPlan':
          case 'routePlan':
            return subscriptionDomain(op, payload) ?? const {};
          case 'recoveryDecision':
          case 'recoveryLifecycle':
            return liveDomain(op, payload);
          default:
            return {'policyVersion': 1};
        }
      };
    }

    CatalogMap fakeDomainSync(String op, CatalogMap payload) {
      switch (op) {
        case 'settingsPlan':
        case 'routePlan':
          return subscriptionDomain(op, payload) ?? const {};
        case 'recoveryDecision':
        case 'recoveryLifecycle':
        case 'policyNodeFacts':
        case 'policyPlan':
        case 'policyLiveStatus':
        case 'reconcileRoutingPolicy':
        case 'routingPolicyImpact':
        case 'routingOverview':
          return liveDomain(op, payload);
        case 'mergeManagedRouting':
          return {'routeModel': const {'rules': <Object?>[]}};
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
        default:
          return {'policyVersion': 1};
      }
    }

    test('live selectPolicyMember switches without restart and F3 recovers member B on stable network', () async {
      final ports = await allocPorts();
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
        policyGroupsEnabled: true,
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
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-$coreStarts');
                return {
                  'session': proc.sessionId,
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
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      expect(coreStarts, 1);

      // Initial snapshot: member A (slot 0) active, member B (slot 1) unavailable due to startup DNS failure.
      final initial = await proxy.request('readPolicyGroups');
      expect(initial['active'], isTrue);
      expect('$initial', isNot(contains('elarni-policy-')));
      final g0 = catalogList(initial['groups']).single;
      expect(g0['groupId'], 'g1');
      expect(g0['activeMemberId'], 'mA');
      expect(catalogList(g0['members'])[1]['state'], 'unavailable');

      // Now DNS for member B recovers on the SAME stable network (no user action, no network move!).
      memberBResolved = true;
      final deadline = DateTime.now().add(patience);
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
        policyGroupsEnabled: true,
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
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-stale-${proc.hashCode}');
                runningCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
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
      });

      await proxy.request('connect');
      // The core reports its path generation when it starts.
      runningCore!.emitEvent('path', {'generation': 0});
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
      expect(members.map((m) => m['memberId']).toList(), ['mA']);
      expect(runningCore, isNotNull);
    });

    test('a config without room for the tunnel DNS stops VPN startup before elevation and preserves Wi-Fi/Kill Switch invariants', () async {
      final ports = await allocPorts();
      final desktopTunnels = <CatalogMap>[];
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
        domainIO: makeFakeDomain(desktopTunnels: desktopTunnels),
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
      expect(coreLaunchedForRunVpn, isFalse, reason: 'the refusal comes before the elevated VPN');
      expect(desktopTunnels.single['policyManifest'], isNotEmpty);
    });

    test('external probe pacing shares SNI/host key caps via reserveProbeStart/releaseProbeStart and survives helper crash', () async {
      final ports = await allocPorts();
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
        policyGroupsEnabled: true,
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
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-pace');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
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
                return {'permitId': id, 'session': proc.sessionId};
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

    // Finding 1: F3 restart recovery must keep saved live manual selection B
    // when originally-selected member A later recovers DNS on a stable network.
    test('F3 restart recovery preserves saved live manual selection B when member A DNS recovers', () async {
      final ports = await allocPorts();
      var memberAResolved = false;
      var coreStarts = 0;
      final startPayloads = <CatalogMap>[];

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memAHost: 'member-a.example',
          memBHost: '127.0.0.1',
          selectedMemberId: 'mA',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(milliseconds: 40),
        livenessTargets: const [],
        hostLookup: (host) async {
          if (host == 'member-a.example') {
            if (!memberAResolved) throw const SocketException('NXDOMAIN');
            return [InternetAddress('192.0.2.11')];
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
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                coreStarts++;
                startPayloads.add(copyCatalog(payload));
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f1-$coreStarts');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                return proc.selectMember(payload);
              case 'reloadRoutingWithPolicy':
                // Simulate Go reload.go:214 blackhole-to-client on retained tag requiring restart.
                throw PlatformException(code: 'vpn_reload_restart');
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      expect(coreStarts, 1);
      final initial = await proxy.request('readPolicyGroups');
      final gInit = catalogList(initial['groups']).single;
      expect(gInit['activeMemberId'], isNull);
      expect(catalogList(gInit['members'])[0]['state'], 'unavailable');

      // Live manual switch to B without restarting core.
      await proxy.request('selectPolicyMember', {'id': 'g1', 'memberId': 'mB'});
      expect(coreStarts, 1);
      expect(catalogList((await proxy.request('readPolicyGroups'))['groups']).single['activeMemberId'], 'mB');

      // Now member A's DNS recovers on the stable network -> reload refuses with
      // vpn_reload_restart -> F3 performs protected replacement startup.
      memberAResolved = true;
      final afterRestart = await restarted(proxy, () => coreStarts);
      final gAfter = catalogList(afterRestart['groups']).single;
      expect(gAfter['activeMemberId'], 'mB', reason: 'F3 restart must preserve saved live selection B');
      expect(catalogList(gAfter['members'])[0]['state'], 'available', reason: 'Recovered member A must become eligible');
      expect(catalogList(gAfter['members'])[1]['state'], 'active');
      expect(
        catalogList(catalogMap(startPayloads.last['policyManifest'])['groups']).single['selected'],
        1,
      );
    });

    // Finding 2: Failed persistence after live selection to B when prior member A
    // is blocked/unavailable must never silently clear the pending journal while
    // core keeps routing through unauthorized B.
    test('failed catalog persistence after live switch from blocked A to B prevents silent divergence and preserves journal on persistent failure', () async {
      final ports = await allocPorts();
      var coreStarts = 0;
      var failCommitWrites = 0;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memAHost: 'member-a.example',
          memBHost: '127.0.0.1',
          selectedMemberId: 'mA',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(hours: 1),
        livenessTargets: const [],
        hostLookup: (host) async {
          if (host == 'member-a.example') throw const SocketException('NXDOMAIN');
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRevision', 'catalog': copyCatalog(storedEnvelope)};
          }
          if (method == 'saveCatalog') {
            final doc = catalogMap(payload['catalog']);
            if (doc['pending'] == null && failCommitWrites > 0) {
              failCommitWrites--;
              throw PlatformException(code: 'storage_unavailable');
            }
            storedEnvelope = copyCatalog(doc);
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
                coreStarts++;
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f2-$coreStarts');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                return proc.selectMember(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      expect(coreStarts, 1);

      // Sub-case 2a: committed save fails once, rollback save succeeds.
      // Compensation to unavailable A is refused -> Dart must restart from `before`
      // so live core returns to blocked A instead of staying on unauthorized B.
      failCommitWrites = 1;
      await expectLater(
        proxy.request('selectPolicyMember', {'id': 'g1', 'memberId': 'mB'}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'storage_unavailable')),
      );
      expect(coreStarts, 2, reason: 'Uncompensatable live selection must restart from before');
      final afterRollback = await proxy.request('readPolicyGroups');
      expect(catalogList(afterRollback['groups']).single['activeMemberId'], isNull);
      expect(storedEnvelope['pending'], isNull);

      // Sub-case 2b: persistent write failure after pending journal was written.
      // Core must stop (no unauthorized B traffic) and pending journal must NOT be cleared.
      failCommitWrites = 0;
      await proxy.request('state');
      var sawPending = false;
      var liveCore2Exited = false;
      final proxy2 = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(hours: 1),
        livenessTargets: const [],
        hostLookup: (host) async {
          if (host == 'member-a.example') throw const SocketException('NXDOMAIN');
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRevision', 'catalog': copyCatalog(storedEnvelope)};
          }
          if (method == 'saveCatalog') {
            final doc = catalogMap(payload['catalog']);
            if (doc['pending'] != null) {
              sawPending = true;
              storedEnvelope = copyCatalog(doc);
              storedRevision++;
              return {'revision': '$storedRevision'};
            }
            if (sawPending) {
              throw PlatformException(code: 'storage_unavailable');
            }
            storedEnvelope = copyCatalog(doc);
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
                await proc.listen(ports.socks);
                unawaited(proc.exitCode.then((_) => liveCore2Exited = true));
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f2-persist');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                return proc.selectMember(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy2.dispose);
      await proxy.dispose();
      await proxy2.request('connect');
      await expectLater(
        proxy2.request('selectPolicyMember', {'id': 'g1', 'memberId': 'mB'}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'rollback_failed')),
      );
      expect(liveCore2Exited, isTrue, reason: 'Unauthorized live core must be stopped on uncompensatable save failure');
      expect(storedEnvelope['pending'], isNotNull, reason: 'Pending journal must stay preserved when rollback save fails');
      await expectLater(
        proxy2.request('readPolicyGroups'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'storage_unavailable')),
      );
    });

    // Finding 3: a delayed selectPolicyMember reply reconciles via requestId replay without misassociating late
    // replies; when the replay is lost too, nobody knows what the core has.
    test('delayed selectPolicyMember ack reconciles via requestId replay, a twice lost one restarts the saved choice', () async {
      final ports = await allocPorts();
      final seenRequestIds = <String>[];
      var selectCalls = 0;
      var starts = 0;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memAHost: '127.0.0.1',
          memBHost: '127.0.0.1',
          selectedMemberId: 'mA',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        replyTimeout: const Duration(milliseconds: 120),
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
                starts++;
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f3');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                selectCalls++;
                final reqId = payload['requestId'] as String? ?? '';
                seenRequestIds.add(reqId);
                if (selectCalls == 1) {
                  // Apply B immediately in the core, but delay ack past replyTimeout
                  // so attempt 1 times out and attempt 2 replays the same requestId.
                  final applied = proc.selectMember(payload);
                  await Future<void>.delayed(const Duration(milliseconds: 220));
                  return applied;
                }
                if (selectCalls == 3 || selectCalls == 4) {
                  // Apply A, but both replies come after the timeout.
                  final applied = proc.selectMember(payload);
                  await Future<void>.delayed(const Duration(milliseconds: 220));
                  return applied;
                }
                return proc.selectMember(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      // Switch 1: attempt 1 times out while core applies B; attempt 2 replays same requestId.
      await proxy.request('selectPolicyMember', {'id': 'g1', 'memberId': 'mB'});
      expect(seenRequestIds.length, 2);
      expect(seenRequestIds[0], seenRequestIds[1], reason: 'Retry must replay identical requestId');
      expect(catalogList(catalogMap(storedEnvelope['committed'])['policyGroups']).single['selectedMemberId'], 'mB');
      // Wait past late reply delivery and ensure subsequent readPolicyGroups stays synchronized.
      await Future<void>.delayed(const Duration(milliseconds: 250));
      final snapAfter1 = await proxy.request('readPolicyGroups');
      expect(catalogList(snapAfter1['groups']).single['activeMemberId'], 'mB');

      // Switch 2: both replies lost. The choice is refused and the tunnel starts again on the saved server.
      expect(starts, 1);
      await expectLater(
        proxy.request('selectPolicyMember', {'id': 'g1', 'memberId': 'mA'}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'operation_failed')),
      );
      expect(seenRequestIds, hasLength(4));
      expect(seenRequestIds[2], seenRequestIds[3]);
      expect(starts, 2);
      expect(catalogList(catalogMap(storedEnvelope['committed'])['policyGroups']).single['selectedMemberId'], 'mB');
      final snapAfter2 = await proxy.request('readPolicyGroups');
      expect(catalogList(snapAfter2['groups']).single['activeMemberId'], 'mB');
    });

    // Finding 4: F3 restart recovery must carry policyFallback and policyLatency
    // controller specs into replacement startup.
    test('F3 restart recovery preserves automatic policyFallback and policyLatency controller specs', () async {
      final ports = await allocPorts();
      var memberBResolved = false;
      var coreStarts = 0;
      final startPayloads = <CatalogMap>[];
      final checkedGroups = <int>[];

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          groupStrategy: 'fallback',
          includeUrlTestGroup: true,
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(milliseconds: 40),
        livenessTargets: const [
          {'id': 'probe1', 'url': 'https://probe.test/204', 'expectedStatus': 204, 'expectedBody': ''},
        ],
        transferTargets: const [
          {'id': 'page1', 'url': 'https://transfer.test/file'},
        ],
        hostLookup: (host) async {
          if (host == 'member-b.example') {
            if (!memberBResolved) throw const SocketException('NXDOMAIN');
            return [InternetAddress('192.0.2.44')];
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
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                coreStarts++;
                startPayloads.add(copyCatalog(payload));
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f4-$coreStarts');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'reloadRoutingWithPolicy':
                throw PlatformException(code: 'vpn_reload_restart');
              case 'checkPolicyGroup':
                checkedGroups.add((payload['group']! as num).toInt());
                return proc.checkGroup(payload);
              case 'reserveProbeStart':
                return {'permitId': 'p-f4', 'session': proc.sessionId};
              case 'releaseProbeStart':
                return {'released': true};
              case 'ping':
                return {'delay': 15};
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      expect(coreStarts, 1);
      // The core refuses a target with any key but `url`.
      const spec = {
        'targets': [
          {'url': 'https://probe.test/204'},
        ],
        'transfers': [
          {'url': 'https://transfer.test/file'},
        ],
      };
      expect(startPayloads[0]['policyFallback'], spec);
      expect(startPayloads[0]['policyLatency'], spec);

      memberBResolved = true;
      await restarted(proxy, () => coreStarts);
      expect(startPayloads[1]['policyFallback'], spec, reason: 'F3 restart must preserve policyFallback spec');
      expect(startPayloads[1]['policyLatency'], spec, reason: 'F3 restart must preserve policyLatency spec');
      await proxy.request('checkPolicyGroup', {'id': 'g1'});
      expect(checkedGroups, contains(0));
    });

    // Nothing runs between F3's two cores: a sleep that cancels the restart
    // there must leave a failed connection, which the wake starts again.
    for (final stage in ['the old core stops', 'the new core starts'])
      test('a sleep while $stage in an F3 restart does not keep a connection without a core', () async {
        final ports = await allocPorts();
        var memberBResolved = false, coreStarts = 0;
        final slept = Completer<void>();
        var storedEnvelope = <String, Object?>{
          'version': 1,
          'committed': buildPolicyCatalog(
            socksPort: ports.socks,
            httpPort: ports.http,
            tun: false,
            disconnectOnSleep: false,
          ),
        };
        late final DesktopProxy proxy;
        Future<void> sleep() async {
          await proxy.handleSleep(true);
          slept.complete();
        }

        proxy = DesktopProxy(
          corePath: '/fake/core',
          domainPath: '/fake/domain',
          coreFailover: false,
          policyGroupsEnabled: true,
          policyRepairBackoff: const Duration(milliseconds: 40),
          automationRetrySeconds: 1,
          livenessTargets: const [],
          hostLookup: (host) async {
            if (host == 'member-b.example' && !memberBResolved)
              throw const SocketException('NXDOMAIN');
            return [InternetAddress('192.0.2.44')];
          },
          catalogIO: (method, payload) async {
            if (method == 'saveCatalog')
              storedEnvelope = copyCatalog(catalogMap(payload['catalog']));
            return {'revision': '1', if (method == 'loadCatalog') 'catalog': copyCatalog(storedEnvelope)};
          },
          domainIO: makeFakeDomain(),
          domainSync: fakeDomainSync,
          startProcess: (_) async {
            late _RuntimeFakeCore proc;
            proc = _RuntimeFakeCore((method, payload) async {
              switch (method) {
                case 'policyCapabilities':
                  return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
                case 'validateConfig':
                  return {'valid': true};
                case 'runXrayFromJson':
                  final start = ++coreStarts;
                  await proc.listen(ports.socks);
                  proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-$start');
                  if (start == 1 && stage == 'the old core stops') {
                    unawaited(proc.exitCode.then((_) => sleep()));
                  } else if (start == 2 && stage == 'the new core starts') {
                    await sleep();
                  }
                  return {'session': proc.sessionId, 'policy': proc.snapshot()};
                case 'readPolicyGroups':
                  return proc.snapshot();
                case 'reloadRoutingWithPolicy':
                  throw PlatformException(code: 'vpn_reload_restart');
                default:
                  return {};
              }
            }, keepAliveOn: const {'runXrayFromJson'});
            return proc;
          },
        );
        addTearDown(proxy.dispose);
        Future<Object?> state() async => (await proxy.request('state'))['state'];
        Future<void> reaches(String wanted) async {
          final deadline = DateTime.now().add(patience);
          while (DateTime.now().isBefore(deadline) && await state() != wanted) {
            await Future<void>.delayed(const Duration(milliseconds: 20));
          }
          expect(await state(), wanted);
        }

        await proxy.request('connect');
        memberBResolved = true;
        await slept.future.timeout(patience);
        await reaches('failed');
        await proxy.handleSleep(false);
        await reaches('connected');
      });

    // Finding 5: Sleep/wake with disconnectOnSleep == false cancels pre-sleep
    // in-flight DNS lookup and rearms F3 repair on the retained session.
    test('sleep/wake with disconnectOnSleep disabled invalidates pre-sleep F3 lookup and recovers member B after wake', () async {
      final ports = await allocPorts();
      final preSleepDnsStarted = Completer<void>();
      final releasePreSleepDns = Completer<List<InternetAddress>>();
      var lookupCount = 0;
      var wakeResolved = false;
      final reloadIps = <String>[];

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          disconnectOnSleep: false,
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(milliseconds: 40),
        livenessTargets: const [],
        hostLookup: (host) async {
          if (host == 'member-b.example') {
            lookupCount++;
            if (lookupCount == 1) throw const SocketException('NXDOMAIN');
            if (lookupCount == 2) {
              if (!preSleepDnsStarted.isCompleted) preSleepDnsStarted.complete();
              return releasePreSleepDns.future;
            }
            if (!wakeResolved) throw const SocketException('NXDOMAIN');
            return [InternetAddress('192.0.2.55')];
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
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f5');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'reloadRoutingWithPolicy':
                reloadIps.add(payload['configJSON']! as String);
                return proc.reloadPolicy(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(() async {
        if (!releasePreSleepDns.isCompleted) {
          releasePreSleepDns.complete([InternetAddress('192.0.2.1')]);
        }
        await proxy.dispose();
      });

      await proxy.request('connect');
      await preSleepDnsStarted.future.timeout(const Duration(seconds: 5));

      // Enter sleep while keeping session connected: increments _generation & cancels pre-sleep lookup.
      await proxy.handleSleep(true);
      releasePreSleepDns.complete([InternetAddress('192.0.2.1')]);
      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(reloadIps, isEmpty, reason: 'Pre-sleep in-flight DNS completion must be discarded');

      // Wake up and allow DNS to resolve: F3 repair must still be armed and recover member B.
      wakeResolved = true;
      await proxy.handleSleep(false);
      final deadline = DateTime.now().add(patience);
      var recovered = false;
      while (DateTime.now().isBefore(deadline)) {
        final snap = await proxy.request('readPolicyGroups');
        if (catalogList(catalogList(snap['groups']).single['members'])[1]['state'] == 'available') {
          recovered = true;
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 40));
      }
      expect(recovered, isTrue, reason: 'Retained session F3 repair must recover member B after sleep/wake');
      expect(reloadIps.single, contains('192.0.2.55'));
      expect(reloadIps.single, isNot(contains('192.0.2.1')));
    });

    // Finding 6: IPv6-only fixed policy target with hash-based tag must NOT inherit
    // IPv4-only primary preference during startup or F3 repair.
    test('fixed policy target with hash-based tag preserves IPv6 preference under IPv4-only primary during startup and F3 repair', () async {
      final ports = await allocPorts();
      var fixedResolved = false;
      String? startedConfig;
      String? reloadedConfig;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          primaryPreferredIP: 'ipv4',
          memBHost: '127.0.0.1',
          fixedV6Host: 'fixed-v6.example',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(milliseconds: 40),
        livenessTargets: const [],
        hostLookup: (host) async {
          if (host == 'fixed-v6.example') {
            if (!fixedResolved) throw const SocketException('NXDOMAIN');
            return [InternetAddress('2001:db8::42')];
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
                startedConfig = payload['configJSON']! as String;
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f6');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'reloadRoutingWithPolicy':
                reloadedConfig = payload['configJSON']! as String;
                return proc.reloadPolicy(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      // Part A: Startup with IPv6-only fixed target already resolvable under IPv4-only primary.
      fixedResolved = true;
      await proxy.request('connect');
      expect(startedConfig, contains('2001:db8::42'));
      expect(
        catalogList(catalogMap(jsonDecode(startedConfig!))['outbounds'])
            .firstWhere((o) => o['tag'] == 'elarni-policy-fixed-0123456789abcdef')['protocol'],
        'vless',
      );
      await proxy.request('disconnect');

      // Part B: Startup with fixed target NXDOMAIN -> F3 repair recovers IPv6 address.
      fixedResolved = false;
      reloadedConfig = null;
      await proxy.request('connect');
      expect(
        catalogList(catalogMap(jsonDecode(startedConfig!))['outbounds'])
            .firstWhere((o) => o['tag'] == 'elarni-policy-fixed-0123456789abcdef')['protocol'],
        'blackhole',
      );
      fixedResolved = true;
      final deadline = DateTime.now().add(patience);
      while (DateTime.now().isBefore(deadline) && reloadedConfig == null) {
        await Future<void>.delayed(const Duration(milliseconds: 40));
      }
      expect(reloadedConfig, isNotNull);
      expect(reloadedConfig, contains('2001:db8::42'));
    });

    // Finding 7: Connected-session external probes must fail closed without
    // launching any ping when reserveProbeStart refuses or omits permitId.
    test('external probes issue zero ping commands when connected session scheduler refuses or omits permitId', () async {
      final ports = await allocPorts();
      var pingIssued = 0;
      var reserveMode = 'closed';

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '127.0.0.1',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        policyGroupsEnabled: true,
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
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f7');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'reserveProbeStart':
                if (reserveMode == 'closed') {
                  throw PlatformException(code: 'probe_scheduler_closed');
                }
                if (reserveMode == 'missing') {
                  return {'session': proc.sessionId};
                }
                throw PlatformException(code: 'policy_invalid');
              case 'ping':
                pingIssued++;
                return {'delay': 10};
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      for (final modeAndCode in const [
        ('closed', 'probe_scheduler_closed'),
        ('missing', 'probe_scheduler_closed'),
        ('invalid', 'policy_invalid'),
      ]) {
        reserveMode = modeAndCode.$1;
        await expectLater(
          proxy.request('pingNode', {
            'nodeId': 'memA',
            'protocol': 'proxy',
            'url': 'https://check.test/generate_204',
            'method': 'GET',
            'mode': 'default',
            'timeout': 5,
          }),
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', modeAndCode.$2)),
        );
      }
      expect(pingIssued, 0, reason: 'No ping subprocess may launch without a valid session permit');
    });

    // Finding 8: Scheduler cancellation and queue timeouts must be inconclusive
    // in both liveness monitoring and optimization candidate scoring.
    test('scheduler cancellation and queue timeout do not trigger liveness failure or candidate cooldown', () async {
      final ports = await allocPorts();
      var livenessReserveCount = 0;
      var candidateReserveCount = 0;
      var pingCount = 0;
      var now = DateTime.utc(2026, 12, 17, 0, 0, 0);

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '127.0.0.1',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        policyGroupsEnabled: true,
        coreFailover: false,
        clock: () => now,
        automationProbeSeconds: 1,
        livenessInterval: const Duration(milliseconds: 50),
        livenessTargets: const [
          {'id': 'live', 'url': 'https://live.test/204', 'expectedStatus': 204, 'expectedBody': ''},
        ],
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
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f8');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'reserveProbeStart':
                final target = catalogMap(payload['target'] ?? const {});
                // Candidate memA (group 0, member 0) gets scheduler cancellation/queue timeout.
                if (target['group'] == 0 && target['member'] == 0) {
                  candidateReserveCount++;
                  throw PlatformException(
                    code: candidateReserveCount == 1 ? 'probe_cancelled' : 'probe_queue_timeout',
                  );
                }
                // Primary liveness checks before automation is enabled get probe_cancelled.
                if (candidateReserveCount == 0 && livenessReserveCount < 3) {
                  livenessReserveCount++;
                  throw PlatformException(code: 'probe_cancelled');
                }
                return {'permitId': 'p-f8-$livenessReserveCount', 'session': proc.sessionId};
              case 'releaseProbeStart':
                return {'released': true};
              case 'ping':
                pingCount++;
                return {'delay': 12, 'delays': [12, 13]};
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      // Let several liveness ticks hit probe_cancelled: must stay connected with zero noTraffic/ping.
      final liveDeadline = DateTime.now().add(patience);
      while (DateTime.now().isBefore(liveDeadline) && livenessReserveCount < 2) {
        now = now.add(const Duration(seconds: 2));
        await Future<void>.delayed(const Duration(milliseconds: 80));
      }
      expect(livenessReserveCount, greaterThanOrEqualTo(2));
      expect(pingCount, 0);
      final stateDuringLiveness = await proxy.request('state');
      expect(stateDuringLiveness['state'], 'connected');
      expect(stateDuringLiveness['liveness'], isNot('noTraffic'));

      // Now enable lowestLatency automation so candidate scoring probes memA and hits
      // probe_cancelled / probe_queue_timeout: candidateFailures must stay empty (no cooldown).
      await proxy.request('configureAutomation', {
        'schemaVersion': 1,
        'enabled': true,
        'policy': 'lowestLatency',
        'subscriptionID': 'sub1',
        'nodeIDs': ['primary', 'memA'],
        'targets': [
          {'id': 'h', 'url': 'https://health.test/204', 'expectedStatus': 204, 'expectedBody': ''},
        ],
      });
      now = now.add(const Duration(seconds: 400));
      final scoreDeadline = DateTime.now().add(patience);
      while (DateTime.now().isBefore(scoreDeadline) && candidateReserveCount < 1) {
        now = now.add(const Duration(seconds: 10));
        await Future<void>.delayed(const Duration(milliseconds: 80));
      }
      expect(candidateReserveCount, greaterThanOrEqualTo(1));
      await Future<void>.delayed(const Duration(milliseconds: 120));
      final autoStatus = await proxy.request('automationStatus');
      expect(
        catalogMap(autoStatus['candidateFailures']),
        isEmpty,
        reason: 'Scheduler refusal/cancellation must not record candidate failure or cooldown',
      );
    });

    // R2 Finding 1: Live manual selection committed while F3 prepareConfig is
    // already in-flight must invalidate the stale F3 attempt and keep B active.
    test('R2 #1: concurrent live manual selection during in-flight F3 preparation never reverts to A', () async {
      final ports = await allocPorts();
      var memAResolved = false;
      var now = DateTime.utc(2026, 12, 17, 0, 0, 0);
      var prepareCount = 0;
      final repairPrepareEntered = Completer<void>();
      final releaseStalePrepare = Completer<void>();
      final startManifests = <CatalogMap>[];
      _RuntimeFakeCore? liveCore;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memAHost: 'unresolved-r2-f1.invalid',
          memBHost: '127.0.0.1',
          selectedMemberId: 'mA',
        ),
      };

      final baseDomain = makeFakeDomain();
      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        clock: () => now,
        policyRepairBackoff: const Duration(milliseconds: 40),
        hostLookup: (host) async {
          if (host == 'unresolved-r2-f1.invalid') {
            if (!memAResolved) throw const SocketException('NXDOMAIN');
            return [InternetAddress('198.51.100.41')];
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
        domainIO: (op, payload) async {
          if (op == 'prepareConfig') {
            prepareCount++;
            if (prepareCount == 2) {
              // First F3 repair attempt (with pre-switch manifest selecting m-a):
              // pause here while user live-switches to m-b!
              if (!repairPrepareEntered.isCompleted) {
                repairPrepareEntered.complete();
              }
              await releaseStalePrepare.future;
            }
          }
          return baseDomain(op, payload);
        },
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                await proc.listen(ports.socks);
                final manifest = copyCatalog(catalogMap(payload['policyManifest']));
                startManifests.add(manifest);
                proc.installPolicy(manifest, sessionId: 'sess-r2-f1-${startManifests.length}');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                return proc.selectMember(payload);
              case 'reloadRoutingWithPolicy':
                // Force replacement startup to verify installed manifest selection.
                throw PlatformException(code: 'vpn_reload_restart');
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(() async {
        if (!releaseStalePrepare.isCompleted) releaseStalePrepare.complete();
        await proxy.dispose();
      });

      await proxy.request('connect');
      expect(startManifests, hasLength(1));
      expect(liveCore!.activeMember, isNull);

      // DNS for member A becomes resolvable and F3 repair begins prepareConfig (selecting A).
      memAResolved = true;
      now = now.add(const Duration(seconds: 5));
      await proxy.request('automationStatus');
      await repairPrepareEntered.future.timeout(const Duration(seconds: 5));

      // While F3 prepareConfig is paused with stale manifest (selected=0), user switches live to B.
      await proxy.request('selectPolicyMember', {
        'id': 'g1',
        'memberId': 'mB',
      });
      expect(liveCore!.activeMember, 1);

      // Resume the stale F3 prepareConfig: it must be discarded without reverting to A,
      // and the subsequent fresh F3 attempt must keep B active with A newly available.
      releaseStalePrepare.complete();
      final deadline = DateTime.now().add(patience);
      while (DateTime.now().isBefore(deadline) && startManifests.length < 2) {
        now = now.add(const Duration(seconds: 5));
        await proxy.request('automationStatus');
        await Future<void>.delayed(const Duration(milliseconds: 40));
      }
      expect(startManifests, hasLength(2));
      final g0 = catalogList(startManifests.last['groups']).first;
      expect(g0['selected'], 1, reason: 'Replacement session must keep saved live choice B');
      expect(liveCore!.activeMember, 1);
      final members = catalogList(g0['members']);
      expect(members[0]['prepared'], isTrue, reason: 'Member A must still become prepared/available');
      expect(members[1]['prepared'], isTrue);
    });

    // R2 Finding 3: Sleep invalidating generation during selectPolicyMember
    // acknowledgement replay must compensate or stop unauthorized live choice.
    test('R2 #3: sleep during selectPolicyMember replay compensates healthy A or stops core when A is blocked', () async {
      // Subcase A: healthy A -> live switch to B times out -> replay succeeds while
      // sleep invalidates generation -> compensation restores A on surviving core.
      for (final blockedA in [false, true]) {
        final ports = await allocPorts();
        var selectCalls = 0;
        final replayEntered = Completer<void>();
        final releaseReplay = Completer<void>();
        final compensationCalled = <int>[];
        _RuntimeFakeCore? liveCore;

        var storedRevision = 1;
        CatalogMap storedEnvelope = {
          'version': 1,
          'committed': buildPolicyCatalog(
            socksPort: ports.socks,
            httpPort: ports.http,
            tun: false,
            memAHost: blockedA ? 'blocked-r2-f3.invalid' : '127.0.0.1',
            memBHost: '127.0.0.1',
            selectedMemberId: 'mA',
          ),
        };

        final proxy = DesktopProxy(
          corePath: '/fake/core',
          domainPath: '/fake/domain',
          coreFailover: false,
          policyGroupsEnabled: true,
          replyTimeout: const Duration(milliseconds: 120),
          hostLookup: (host) async {
            if (host == 'blocked-r2-f3.invalid') throw const SocketException('NXDOMAIN');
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
                  await proc.listen(ports.socks);
                  proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-r2-f3-$blockedA');
                  liveCore = proc;
                  return {'session': proc.sessionId, 'policy': proc.snapshot()};
                case 'readPolicyGroups':
                  return proc.snapshot();
                case 'selectPolicyMember':
                  selectCalls++;
                  if (selectCalls == 1) {
                    // Apply B in core, then delay reply past replyTimeout.
                    final ack = proc.selectMember(payload);
                    await Future<void>.delayed(const Duration(milliseconds: 220));
                    return ack;
                  }
                  if (selectCalls == 2) {
                    // Identical-ID replay: pause while host enters sleep!
                    if (!replayEntered.isCompleted) replayEntered.complete();
                    await releaseReplay.future;
                    return proc.selectMember(payload);
                  }
                  compensationCalled.add((payload['member']! as num).toInt());
                  return proc.selectMember(payload);
                default:
                  return {};
              }
            }, keepAliveOn: const {'runXrayFromJson'});
            return proc;
          },
        );
        addTearDown(() async {
          if (!releaseReplay.isCompleted) releaseReplay.complete();
          await proxy.dispose();
        });

        await proxy.request('connect');
        expect(liveCore!.activeMember, blockedA ? isNull : 0);

        final selectFuture = proxy.request('selectPolicyMember', {
          'id': 'g1',
          'memberId': 'mB',
        });
        await replayEntered.future.timeout(const Duration(seconds: 5));
        // Host enters sleep while identical-ID replay is in flight (core survives, generation bumps).
        await proxy.handleSleep(true);
        releaseReplay.complete();

        await expectLater(
          selectFuture,
          throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'cancelled')),
        );
        final committedGroups = catalogList(catalogMap(storedEnvelope['committed'])['policyGroups']);
        expect(committedGroups.first['selectedMemberId'], 'mA', reason: 'Catalog must keep A');
        expect(storedEnvelope.containsKey('pending'), isFalse);

        final afterState = await proxy.request('state');
        if (!blockedA) {
          expect(compensationCalled, [0], reason: 'Healthy A must be compensated back on surviving core');
          expect(liveCore!.activeMember, 0, reason: 'Surviving core must be back on A, not B');
          expect(afterState['state'], 'connected');
        } else {
          expect(afterState['state'], 'disconnected', reason: 'Uncompensable live B must be stopped');
          await liveCore!.exitCode.timeout(const Duration(seconds: 2));
        }
      }
    });

    // R2 Finding 8: Mixed liveness outcomes (ping_failed then probe_cancelled)
    // and ping_failed carrying diagnostics.code == 'probe_busy' must remain
    // inconclusive across liveness, health, and candidate scoring.
    test('R2 #8: mixed liveness cancellation and wrapped diagnostics probe_busy stay inconclusive', () async {
      final ports = await allocPorts();
      var livenessCalls = 0;
      var pingCalls = 0;
      var now = DateTime.utc(2026, 12, 17, 0, 0, 0);

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '127.0.0.1',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        policyGroupsEnabled: true,
        coreFailover: false,
        clock: () => now,
        automationProbeSeconds: 1,
        livenessInterval: const Duration(milliseconds: 50),
        livenessTargets: const [
          {'id': 'live1', 'url': 'https://live1.test/204', 'expectedStatus': 204, 'expectedBody': ''},
          {'id': 'live2', 'url': 'https://live2.test/204', 'expectedStatus': 204, 'expectedBody': ''},
        ],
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
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-r2-f8');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'reserveProbeStart':
                livenessCalls++;
                // Round 1 target 2: scheduler cancels after target 1 returned ping_failed!
                if (livenessCalls == 2) {
                  throw PlatformException(code: 'probe_cancelled');
                }
                return {'permitId': 'p-r2-f8-$livenessCalls', 'session': proc.sessionId};
              case 'releaseProbeStart':
                return {'released': true};
              case 'ping':
                pingCalls++;
                if (pingCalls == 1) {
                  // Target 1 fails normally with ping_failed.
                  throw PlatformException(
                    code: 'ping_failed',
                    details: {'diagnostics': {'code': 'timeout'}},
                  );
                }
                // Subsequent calls return Go's real wrapped diagnostics.code == 'probe_busy'!
                throw PlatformException(
                  code: 'ping_failed',
                  details: {'diagnostics': {'code': 'probe_busy'}},
                );
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      // Wait for round 1 (target 1 ping_failed + target 2 probe_cancelled) AND
      // round 2 (wrapped diagnostics.code == 'probe_busy').
      final deadline = DateTime.now().add(patience);
      while (DateTime.now().isBefore(deadline) && pingCalls < 2) {
        now = now.add(const Duration(seconds: 2));
        await Future<void>.delayed(const Duration(milliseconds: 60));
      }
      expect(pingCalls, greaterThanOrEqualTo(2));
      await Future<void>.delayed(const Duration(milliseconds: 100));
      final state = await proxy.request('state');
      expect(state['state'], 'connected');
      expect(
        state['liveness'],
        isNot('noTraffic'),
        reason: 'Mixed ping_failed + probe_cancelled and wrapped probe_busy must stay inconclusive',
      );
      // Direct pingNode with wrapped diagnostics.code == 'probe_busy' must also surface probe_busy.
      await expectLater(
        proxy.request('pingNode', {
          'nodeId': 'memA',
          'protocol': 'proxy',
          'url': 'https://check.test/204',
          'method': 'GET',
          'mode': 'default',
          'timeout': 5,
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'probe_busy')),
      );
    });

    // R2 Finding 8 (verify): Replacement candidate returning ping_failed with
    // diagnostics.code == 'probe_busy' during _recoverAllowed must NOT record
    // candidateFailures or apply a 60s cooldown.
    test('R2 #8 verify: recovery candidate hitting wrapped diagnostics probe_busy is not penalized', () async {
      final ports = await allocPorts();
      var activeStartCount = 0;
      var replacementPingCount = 0;
      var replacementProbeBusySeen = false;
      var now = DateTime.utc(2026, 12, 17, 0, 0, 0);

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '127.0.0.1',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        policyGroupsEnabled: true,
        coreFailover: false,
        clock: () => now,
        automationProbeSeconds: 1,
        automationRetrySeconds: 1,
        livenessTargets: const [],
        transferTargets: const [],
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
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                activeStartCount++;
                await proc.listen(ports.socks);
                if (payload['policyManifest'] is Map) {
                  proc.installPolicy(
                    catalogMap(payload['policyManifest']),
                    sessionId: 'sess-r2-f8-rec-$activeStartCount',
                  );
                }
                return {
                  'session': 'sess-r2-f8-rec-$activeStartCount',
                  if (payload['policyManifest'] is Map) 'policy': proc.snapshot(),
                };
              case 'reserveProbeStart':
                return {
                  'permitId': 'p-rec-$activeStartCount',
                  'session': payload['session'] ?? 'sess-r2-f8-rec-$activeStartCount',
                };
              case 'releaseProbeStart':
                return {'released': true};
              case 'ping':
                if (activeStartCount == 1) {
                  // Primary fails health checks with timeout -> triggers _recoverAllowed for memA.
                  throw PlatformException(
                    code: 'ping_failed',
                    details: {'diagnostics': {'code': 'timeout'}},
                  );
                }
                // Replacement candidate memA: target 1 returns target_dns_failed (sets invalidTarget=true),
                // then target 2 encounters scheduler-busy diagnostic!
                replacementPingCount++;
                if (replacementPingCount == 1) {
                  throw PlatformException(
                    code: 'ping_failed',
                    details: {'diagnostics': {'code': 'target_dns_failed'}},
                  );
                }
                replacementProbeBusySeen = true;
                throw PlatformException(
                  code: 'ping_failed',
                  details: {'diagnostics': {'code': 'probe_busy'}},
                );
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      await proxy.request('configureAutomation', {
        'schemaVersion': 1,
        'enabled': true,
        'policy': 'orderedFallback',
        'subscriptionID': 'sub1',
        'nodeIDs': ['primary', 'memA'],
        'targets': [
          {'id': 'h1', 'url': 'https://health1.test/204', 'expectedStatus': 204, 'expectedBody': ''},
          {'id': 'h2', 'url': 'https://health2.test/204', 'expectedStatus': 204, 'expectedBody': ''},
        ],
      });

      final deadline = DateTime.now().add(patience);
      while (DateTime.now().isBefore(deadline) && !replacementProbeBusySeen) {
        now = now.add(const Duration(seconds: 5));
        await proxy.request('automationStatus');
        await Future<void>.delayed(const Duration(milliseconds: 60));
      }
      expect(replacementProbeBusySeen, isTrue, reason: 'Recovery must test replacement candidate memA');
      expect(replacementPingCount, greaterThanOrEqualTo(2), reason: 'Both target_dns_failed and wrapped probe_busy targets must run');
      // Wait for _recoverAllowed rollback to settle.
      final settleDeadline = DateTime.now().add(patience);
      while (DateTime.now().isBefore(settleDeadline)) {
        final st = await proxy.request('automationStatus');
        if (st['status'] != 'replacing') break;
        await Future<void>.delayed(const Duration(milliseconds: 40));
      }
      final status = await proxy.request('automationStatus');
      expect(
        catalogMap(status['candidateFailures']),
        isEmpty,
        reason: 'Recovery candidate hitting wrapped probe_busy must NOT be recorded in candidateFailures',
      );
    });

    // PR 34B R1 Finding 1: Consecutive live selections (A -> B -> A) must
    // succeed without reconnecting when catalog revision advances while Go
    // retains the installed manifest revision, while still enforcing concurrency
    // guards on both catalog expectedRevision and live expectedLiveRevision/gen.
    test('PR 34B R1 #1: consecutive live selectPolicyMember A -> B -> A succeeds without reconnecting and enforces both revision guards', () async {
      final ports = await allocPorts();
      var coreStarts = 0;
      _RuntimeFakeCore? liveCore;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '127.0.0.1',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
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
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                coreStarts++;
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-r1-f1');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                return proc.selectMember(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      expect(coreStarts, 1);
      final initialGroups = await proxy.request('policyGroups');
      final initialCatalogRev = (initialGroups['revision']! as num).toInt();
      final initialLive = await proxy.request('readPolicyGroups');
      final manifestRev = (initialLive['revision']! as num).toInt();
      expect(manifestRev, initialCatalogRev);
      expect(catalogList(initialLive['groups']).single['activeMemberId'], 'mA');
      expect(catalogList(initialLive['groups']).single['generation'], 1);

      // First switch A -> B: catalog revision bumps, manifest revision stays pinned.
      final first = await proxy.request('selectPolicyMember', {
        'id': 'g1',
        'memberId': 'mB',
        'session': 'sess-r1-f1',
        'expectedRevision': initialCatalogRev,
        'expectedLiveRevision': manifestRev,
        'expectedGroupGeneration': 1,
        'requestId': 'req-a-to-b',
      });
      expect(coreStarts, 1);
      final revAfterFirst = (first['revision']! as num).toInt();
      expect(revAfterFirst, initialCatalogRev + 1);
      final firstLive = catalogMap(first['live']);
      expect(firstLive['revision'], manifestRev);
      expect(catalogList(firstLive['groups']).single['activeMemberId'], 'mB');
      expect(catalogList(firstLive['groups']).single['generation'], 2);

      // Second switch B -> A: passes bumped catalog revision + pinned live revision.
      final second = await proxy.request('selectPolicyMember', {
        'id': 'g1',
        'memberId': 'mA',
        'session': 'sess-r1-f1',
        'expectedRevision': revAfterFirst,
        'expectedLiveRevision': manifestRev,
        'expectedGroupGeneration': 2,
        'requestId': 'req-b-to-a',
      });
      expect(coreStarts, 1, reason: 'Repeated A -> B -> A live selections must never reconnect');
      final revAfterSecond = (second['revision']! as num).toInt();
      expect(revAfterSecond, initialCatalogRev + 2);
      final secondLive = catalogMap(second['live']);
      expect(secondLive['revision'], manifestRev);
      expect(catalogList(secondLive['groups']).single['activeMemberId'], 'mA');
      expect(catalogList(secondLive['groups']).single['generation'], 3);
      expect(liveCore!.activeMember, 0);

      // Stale catalog expectedRevision must still be rejected.
      await expectLater(
        proxy.request('selectPolicyMember', {
          'id': 'g1',
          'memberId': 'mB',
          'session': 'sess-r1-f1',
          'expectedRevision': revAfterFirst,
          'expectedLiveRevision': manifestRev,
          'expectedGroupGeneration': 3,
          'requestId': 'req-stale-cat',
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_revision_conflict')),
      );
      // Stale live expectedLiveRevision must still be rejected.
      await expectLater(
        proxy.request('selectPolicyMember', {
          'id': 'g1',
          'memberId': 'mB',
          'session': 'sess-r1-f1',
          'expectedRevision': revAfterSecond,
          'expectedLiveRevision': manifestRev + 99,
          'expectedGroupGeneration': 3,
          'requestId': 'req-stale-live',
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_revision_conflict')),
      );
      // Stale expectedGroupGeneration must still be rejected.
      await expectLater(
        proxy.request('selectPolicyMember', {
          'id': 'g1',
          'memberId': 'mB',
          'session': 'sess-r1-f1',
          'expectedRevision': revAfterSecond,
          'expectedLiveRevision': manifestRev,
          'expectedGroupGeneration': 2,
          'requestId': 'req-stale-gen',
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_revision_conflict')),
      );

      // R2 #1: Reselecting already-saved member mA with stale live revision,
      // stale group generation, or wrong session must ALSO fail closed without
      // persisting a catalog revision bump.
      await expectLater(
        proxy.request('selectPolicyMember', {
          'id': 'g1',
          'memberId': 'mA',
          'session': 'sess-r1-f1',
          'expectedRevision': revAfterSecond,
          'expectedLiveRevision': manifestRev + 99,
          'expectedGroupGeneration': 3,
          'requestId': 'req-reselect-stale-live',
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_revision_conflict')),
      );
      await expectLater(
        proxy.request('selectPolicyMember', {
          'id': 'g1',
          'memberId': 'mA',
          'session': 'sess-r1-f1',
          'expectedRevision': revAfterSecond,
          'expectedLiveRevision': manifestRev,
          'expectedGroupGeneration': 2,
          'requestId': 'req-reselect-stale-gen',
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_revision_conflict')),
      );
      await expectLater(
        proxy.request('selectPolicyMember', {
          'id': 'g1',
          'memberId': 'mA',
          'session': 'sess-wrong',
          'expectedRevision': revAfterSecond,
          'expectedLiveRevision': manifestRev,
          'expectedGroupGeneration': 3,
          'requestId': 'req-reselect-stale-session',
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_session_changed')),
      );
      final afterRejectedReselect = await proxy.request('policyGroups');
      expect(
        (afterRejectedReselect['revision']! as num).toInt(),
        revAfterSecond,
        reason: 'Rejected unchanged reselect must not persist a catalog revision increment',
      );
      expect(coreStarts, 1);
    });

    // PR 34B R1 Finding 4: the core compares what the caller read with what it has; the desktop hands the caller's
    // revision and generation on and never answers from its cache.
    test('PR 34B R1 #4: checkPolicyGroup hands the caller guards to the core, which refuses a stale generation', () async {
      final ports = await allocPorts();
      _RuntimeFakeCore? liveCore;
      var readPolicyGroupsCalls = 0;
      final checks = <CatalogMap>[];
      var failFreshRead = false;

      var storedRevision = 1;
      CatalogMap storedEnvelope = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '127.0.0.1',
          groupStrategy: 'fallback',
        ),
      };

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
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
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-r1-f4');
                proc.groupGen = 3;
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                readPolicyGroupsCalls++;
                if (failFreshRead) {
                  throw PlatformException(code: 'operation_failed');
                }
                return proc.snapshot();
              case 'checkPolicyGroup':
                checks.add(payload);
                return proc.checkGroup(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      final cachedSnap = await proxy.request('readPolicyGroups');
      final rev = (cachedSnap['revision']! as num).toInt();
      expect(catalogList(cachedSnap['groups']).single['generation'], 3);

      // Native core silently advances to generation 4 while DesktopProxy's cache holds gen 3.
      liveCore!.groupGen = 4;
      readPolicyGroupsCalls = 0;

      await expectLater(
        proxy.request('checkPolicyGroup', {
          'id': 'g1',
          'session': 'sess-r1-f4',
          'expectedRevision': rev,
          'expectedGroupGeneration': 3,
        }),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_revision_conflict')),
      );
      expect(checks.single, {
        'session': 'sess-r1-f4',
        'revision': rev,
        'expectedGroupGeneration': 3,
        'group': 0,
      });

      // The present generation passes.
      final checked = await proxy.request('checkPolicyGroup', {
        'id': 'g1',
        'session': 'sess-r1-f4',
        'expectedRevision': rev,
        'expectedGroupGeneration': 4,
      });
      expect(checks, hasLength(2));
      expect(readPolicyGroupsCalls, 0);
      expect(catalogList(checked['groups']).single['generation'], 4);

      // A caller that read nothing gets the present generation; an unreadable status sends no check.
      failFreshRead = true;
      await expectLater(
        proxy.request('checkPolicyGroup', {'id': 'g1'}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'operation_failed')),
      );
      expect(readPolicyGroupsCalls, 1);
      expect(checks, hasLength(2));
    });

    // PR 34B R1 Finding 3(c): DesktopProxy._capturePolicyRevisionLabels must map
    // authoritative manifest group/member slots and PolicyRuleManifest {slot, tags, group}
    // (NOT catalog order and NOT nonexistent `server` field) for [unused, used] catalogs.
    test('PR 34B R1 #3: DesktopProxy resolves historical connection labels from real manifest slots for [unused, used] catalog', () async {
      final ports = await allocPorts();
      _RuntimeFakeCore? liveCore;

      final cat = buildPolicyCatalog(
        socksPort: ports.socks,
        httpPort: ports.http,
        tun: false,
        memBHost: '127.0.0.1',
      );
      // Prepend an unused group in catalog order BEFORE the actually compiled group `g1`.
      final usedGroup = catalogList(cat['policyGroups']).single;
      usedGroup['name'] = 'Used Media Group';
      cat['policyGroups'] = [
        {
          'id': 'g-unused',
          'name': 'Unused First Group',
          'strategy': 'select',
          'selectedMemberId': 'mUnused',
          'members': [
            {'id': 'mUnused', 'server': {'subscriptionId': 'sub1', 'nodeId': 'memA'}},
          ],
        },
        usedGroup,
      ];
      // Give memA a manualName so install-time display name is verified too.
      for (final node in ((cat['subscriptions']! as List).single as Map)['nodes'] as List) {
        final map = node as Map;
        if (map['id'] == 'memA') map['manualName'] = 'DE-Install-Time';
        if (map['id'] == 'memB') map['name'] = 'NL-Install-Time';
      }

      var storedRevision = 1;
      CatalogMap storedEnvelope = {'version': 1, 'committed': cat};

      final baseDomain = makeFakeDomain();
      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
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
        domainIO: (op, payload) async {
          if (op == 'compileProfile' || op == 'compileTunnel') {
            // Compile ONLY the referenced group `g1` into runtime slot 0 (matching Rust),
            // leaving `g-unused` out of the manifest, and emit PolicyRuleManifest
            // `{slot: 2, tags: [...], group: 0}` matching `policy_manifest.rs:268`.
            final c = copyCatalog(catalogMap(payload['catalog']));
            c['policyGroups'] = [
              for (final g in catalogList(c['policyGroups']))
                if (g['id'] == 'g1') g,
            ];
            final compiled = await baseDomain(op, {...payload, 'catalog': c});
            final manifest = copyCatalog(catalogMap(compiled['policyManifest']));
            manifest['rules'] = [
              {'slot': 2, 'tags': ['elarni-policy-r2'], 'group': 0},
            ];
            compiled['policyManifest'] = manifest;
            return compiled;
          }
          return baseDomain(op, payload);
        },
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-r1-f3');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      final installedRev = liveCore!.revision;

      // Rename the server node AFTER connect; installed revision labels must stay frozen.
      await proxy.request('renameNode', {'nodeId': 'memA', 'name': 'DE-Renamed-Later'});

      // Emit two connections under installedRev:
      // 1) Group-slot ownership: slot 0 must resolve to Used Media Group (NOT Unused First Group).
      // 2) Rule-slot-only ownership: rule slot 2 maps via PolicyRuleManifest {slot: 2, group: 0}.
      liveCore!.emitEvent('connections', {
        'epoch': 1,
        'connections': [
          {
            'key': 1,
            'seq': 1,
            'time': 1700000000000,
            'network': 'tcp',
            'host': 'media.example',
            'port': 443,
            'outbound': 'elarni-policy-client',
            'kind': 'proxy',
            'policyRevision': installedRev,
            'policyGroupSlot': 0,
            'policyMemberSlot': 0,
          },
          {
            'key': 2,
            'seq': 2,
            'time': 1700000001000,
            'network': 'tcp',
            'host': 'rule.example',
            'port': 443,
            'outbound': 'elarni-policy-client',
            'kind': 'proxy',
            'policyRevision': installedRev,
            'policyRuleSlot': 2,
            'policyMemberSlot': 1,
          },
        ],
      });
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final read = await proxy.request('readConnections', {'epoch': 0, 'after': 0});
      final rows = catalogList(read['connections']);
      expect(rows, hasLength(2));
      expect(rows[0]['policyGroupLabel'], 'Used Media Group');
      expect(rows[0]['policyMemberLabel'], 'DE-Install-Time');
      expect(rows[1]['policyGroupLabel'], 'Used Media Group');
      expect(rows[1]['policyMemberLabel'], 'NL-Install-Time');
    });

    // Helper for provider-reserve + v2 policyManifest tests (Defects #1, #2, #3).
    ({
      CatalogMap catalog,
      DesktopRequest domainIO,
      List<CatalogMap> preparePayloads,
    }) makeReservePolicyFixture({
      required int socksPort,
      required int httpPort,
      required bool tun,
      bool includeReserve = true,
      bool ordinaryFailover = false,
      bool secondMissingEntry = false,
      bool includeDnsHosts = false,
      String primaryHost = 'edge-a.example',
      String entry2Host = 'edge-b.example',
      String reserveHost = '127.0.0.1',
    }) {
      final preparePayloads = <CatalogMap>[];
      final base = buildPolicyCatalog(
        socksPort: socksPort,
        httpPort: httpPort,
        tun: tun,
        memAHost: '127.0.0.1',
        memBHost: 'member-b.example',
      );
      final sub = catalogList(base['subscriptions']).first;
      final nodes = catalogList(sub['nodes']);
      final primaryNode = nodes.firstWhere((n) => n['id'] == 'primary');
      (((primaryNode['config'] as Map)['outbounds'] as List).first['settings']['vnext']
              as List)
          .first['address'] = primaryHost;
      CatalogMap extraNode(String id, String host) => {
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
                'tlsSettings': {'serverName': '$id.example'},
              },
            },
          ],
        },
      };
      if (secondMissingEntry) {
        nodes.add(extraNode('entry2', entry2Host));
      }
      nodes.add(extraNode('reserveNode', reserveHost));
      sub['nodes'] = nodes;
      if (includeReserve) {
        sub['reserve'] = {
          'primary': ['primary', if (secondMissingEntry) 'entry2'],
          'reserve': ['reserveNode'],
        };
      }
      base['subscriptions'] = [sub];
      if (ordinaryFailover) {
        base['automation'] = {
          'schemaVersion': 1,
          'enabled': true,
          'policy': 'orderedFallback',
          'subscriptionID': 'sub1',
          'nodeIDs': ['primary', 'reserveNode'],
          'targets': [
            {
              'id': 'check',
              'url': 'https://check.test/generate_204',
              'expectedStatus': 204,
              'expectedBody': '',
            },
          ],
        };
      }
      final baseDomain = makeFakeDomain();

      Future<CatalogMap> domainIO(String op, CatalogMap payload) async {
        switch (op) {
          case 'compileProfile' || 'compileTunnel':
            final compiled = copyCatalog(
              await baseDomain('compileProfile', payload),
            );
            final backups = List<String>.from(
              payload['backups'] as List? ?? const [],
            );
            final cfg = copyCatalog(
              catalogMap(jsonDecode(compiled['configUtf8']! as String)),
            );
            final outbounds = catalogList(cfg['outbounds']);
            (((outbounds.first['settings'] as Map)['vnext'] as List).first as Map)['address'] =
                primaryHost;
            final members = <CatalogMap>[
              {'tag': 'proxy'},
            ];
            final extra = <CatalogMap>[];
            for (var i = 0; i < backups.length; i++) {
              final id = backups[i];
              final tag = 'elarni-failover-$id';
              members.add({'tag': tag, 'candidate': i});
              final host = id == 'entry2' ? entry2Host : reserveHost;
              extra.add({
                'tag': tag,
                'protocol': 'vless',
                'settings': {
                  'vnext': [
                    {'address': host, 'port': 443},
                  ],
                },
              });
            }
            outbounds.insertAll(1, extra);
            cfg['outbounds'] = outbounds;
            if (includeDnsHosts) {
              cfg['dns'] = {
                'hosts': {primaryHost: '0.0.0.0'},
              };
            }
            if (backups.isNotEmpty) {
              final routing = copyCatalog(catalogMap(cfg['routing']));
              final balancers = catalogList(routing['balancers']);
              balancers.add({
                'tag': 'elarni-failover',
                'selector': [for (final m in members) m['tag']],
              });
              routing['balancers'] = balancers;
              cfg['routing'] = routing;
            }
            final raw = jsonEncode(cfg);
            final manifest = copyCatalog(catalogMap(compiled['policyManifest']));
            manifest['configDigest'] = sha256.convert(utf8.encode(raw)).toString();
            compiled['configUtf8'] = raw;
            compiled['policyManifest'] = manifest;
            if (backups.isNotEmpty) {
              compiled['failover'] = {
                'balancer': 'elarni-failover',
                'members': members,
              };
            }
            return compiled;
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
              final isPolicyGroup = tag.startsWith('elarni-policy-s');
              final isFailover = tag.startsWith('elarni-failover-');
              final slot = isPolicyGroup
                  ? int.parse(tag.substring('elarni-policy-s'.length))
                  : null;
              eps.add({
                'host': host,
                'port': 443,
                'addressPath': '/outbounds/$i/settings/vnext/0/address',
                'physical': true,
                'supportsTcpProbe': true,
                'outboundTag': tag,
                'ownerKind': isPolicyGroup
                    ? 'policyGroup'
                    : isFailover
                    ? 'recovery'
                    : 'defaultPrimary',
                if (isPolicyGroup || isFailover) 'optional': true,
                if (cfg['dns'] != null) 'dnsSection': 0,
                if (slot != null)
                  'memberSlots': [
                    {'group': 0, 'member': slot},
                  ],
              });
              lanes.add(host);
            }
            return {
              'schemaVersion': 1,
              'endpoints': eps,
              'probeLanes': lanes,
              'dnsSections': [
                if (cfg['dns'] != null) jsonEncode({'dns': cfg['dns']}),
              ],
            };
          case 'prepareConfig':
            preparePayloads.add(copyCatalog(payload));
            final rawText = payload['configUtf8']! as String;
            final cfg = copyCatalog(catalogMap(jsonDecode(rawText)));
            final manifest = copyCatalog(catalogMap(payload['policyManifest']));
            final resolved = catalogMap(payload['resolved'] ?? const {});
            final unavailable = Set<String>.from(
              payload['unavailable'] as List? ?? const [],
            );
            final preserveFailover = payload['preserveFailoverMembers'] == true;
            final allowFallback = payload['allowRecoveryFallback'] != false;
            final outbounds = cfg['outbounds']! as List;
            final preparedMembers = <int, bool>{};
            var primaryUsable = true;
            var usableRecovery = 0;
            for (var i = 0; i < outbounds.length; i++) {
              final ob = outbounds[i] as Map;
              final tag = ob['tag'] as String? ?? '';
              final path = '/outbounds/$i/settings/vnext/0/address';
              if (tag == 'proxy') {
                if (unavailable.contains(path)) {
                  primaryUsable = false;
                  ob['protocol'] = 'blackhole';
                  ob['settings'] = {'response': {'type': 'none'}};
                } else if (resolved[path] case final String ip) {
                  (((ob['settings'] as Map)['vnext'] as List).first as Map)['address'] = ip;
                }
              } else if (tag.startsWith('elarni-failover-')) {
                if (unavailable.contains(path)) {
                  ob['protocol'] = 'blackhole';
                  ob['settings'] = {'response': {'type': 'none'}};
                } else {
                  usableRecovery++;
                  if (resolved[path] case final String ip) {
                    (((ob['settings'] as Map)['vnext'] as List).first as Map)['address'] = ip;
                  }
                }
              } else if (tag.startsWith('elarni-policy-s')) {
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
            final reserveReady =
                preserveFailover && !primaryUsable && usableRecovery > 0;
            final fallbackReady =
                !preserveFailover && allowFallback && !primaryUsable && usableRecovery > 0;
            final defaultReady = primaryUsable || reserveReady || fallbackReady;
            for (final g in manifest['groups']! as List) {
              for (final m in (g as Map)['members']! as List) {
                final member = m as Map;
                final slot = (member['slot']! as num).toInt();
                member['prepared'] = preparedMembers[slot] ?? false;
              }
            }
            final nextText = jsonEncode(cfg);
            manifest['configDigest'] =
                sha256.convert(utf8.encode(nextText)).toString();
            final prepDigest = sha256
                .convert(
                  utf8.encode(
                    jsonEncode({'r': resolved, 'u': unavailable.toList()..sort()}),
                  ),
                )
                .toString();
            return {
              'schemaVersion': 1,
              'configUtf8': nextText,
              'policyManifest': manifest,
              'readiness': {'defaultReady': defaultReady},
              'preparationDigest': prepDigest,
            };
          default:
            return baseDomain(op, payload);
        }
      }

      return (
        catalog: base,
        domainIO: domainIO,
        preparePayloads: preparePayloads,
      );
    }

    test('Defect #1a: TUN _restoreOnce with policyManifest rebinds configDigest, sends policySession/expectedRevision/restoreToken, serializes with _controlQueue, and updates _coreSession/_coreReady', () async {
      final ports = await allocPorts();
      final fixture = makeReservePolicyFixture(
        socksPort: ports.socks,
        httpPort: ports.http,
        tun: true,
        secondMissingEntry: true,
      );
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(fixture.catalog)};
      var storedRev = 1;
      var primaryResolvable = false;
      var entry2Resolvable = false;
      final reloads = <CatalogMap>[];
      final controlOrder = <String>[];
      Completer<void>? readGate;
      _RuntimeFakeCore? liveCore;

      const reserveTargets = <CatalogMap>[
        {
          'id': 'check',
          'url': 'https://check.test/generate_204',
          'expectedStatus': 204,
          'expectedBody': '',
        },
      ];
      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: true,
        policyGroupsEnabled: true,
        livenessTargets: reserveTargets,
        livenessInterval: const Duration(hours: 1),
        transferTargets: const [],
        hostLookup: (host) async {
          if (host == 'edge-a.example') {
            if (primaryResolvable) return [InternetAddress('192.0.2.10')];
            throw const SocketException('no answer');
          }
          if (host == 'edge-b.example') {
            if (entry2Resolvable) return [InternetAddress('192.0.2.20')];
            throw const SocketException('no answer');
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            storedRev++;
            return {'revision': '$storedRev'};
          }
          return {'stale': false};
        },
        domainIO: fixture.domainIO,
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'profileHostMappings':
                return {};
              case 'lookupHost':
                final host = payload['host'] as String?;
                if (host == 'edge-a.example') {
                  if (primaryResolvable) return {'addresses': ['192.0.2.10']};
                  throw PlatformException(code: 'no_answer');
                }
                if (host == 'edge-b.example') {
                  if (entry2Resolvable) return {'addresses': ['192.0.2.20']};
                  throw PlatformException(code: 'no_answer');
                }
                return {'addresses': ['127.0.0.1']};
              case 'validateConfig':
                return {'valid': true};
              case 'runVPN':
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-tun-restore');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                controlOrder.add('readPolicyGroups:start');
                if (readGate case final gate?) await gate.future;
                controlOrder.add('readPolicyGroups:end');
                return proc.snapshot();
              case 'reloadVPN':
                controlOrder.add('reloadVPN');
                reloads.add(copyCatalog(payload));
                return proc.snapshot();
              case 'stopVPN':
                await proc.freePort();
                return {};
              default:
                return {};
            }
          }, keepAliveOn: const {'runVPN', 'reloadVPN', 'readPolicyGroups'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      expect(liveCore, isNotNull);

      // Hold an in-flight control call on _controlQueue while restore fires.
      readGate = Completer<void>();
      final inFlightRead = proxy.request('policyGroupStatus');
      while (!controlOrder.contains('readPolicyGroups:start')) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }

      // First missing member resolves -> _restoreOnce must serialize behind readPolicyGroups.
      primaryResolvable = true;
      liveCore!.emitEvent('failover', {
        'seq': 1,
        'active': 'elarni-failover-reserveNode',
        'switches': 0,
        'exhausted': false,
        'resolve': 1,
        'restoreToken': 'tok-1',
        'members': [
          {'tag': 'proxy', 'state': 'missing'},
          {'tag': 'elarni-failover-entry2', 'state': 'missing'},
          {'tag': 'elarni-failover-reserveNode', 'state': 'active'},
        ],
      });
      await Future<void>.delayed(const Duration(milliseconds: 40));
      expect(reloads, isEmpty);

      readGate.complete();
      await inFlightRead;
      while (reloads.isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(controlOrder, [
        'readPolicyGroups:start',
        'readPolicyGroups:end',
        'reloadVPN',
      ]);

      final reload1 = reloads.single;
      final cfg1 = reload1['configJSON']! as String;
      final manifest1 = catalogMap(reload1['policyManifest']);
      expect(reload1['restoreToken'], 'tok-1');
      expect(reload1['policySession'], 'sess-tun-restore');
      expect(reload1['expectedRevision'], liveCore!.revision);
      expect(manifest1['configDigest'], sha256.convert(utf8.encode(cfg1)).toString());
      final obs1 = catalogList(catalogMap(jsonDecode(cfg1))['outbounds']);
      expect(obs1.first['protocol'], 'vless');

      // Second missing member resolves -> verifies _coreReady and _coreSession retained the first restore.
      entry2Resolvable = true;
      liveCore!.emitEvent('failover', {
        'seq': 2,
        'active': 'proxy',
        'switches': 1,
        'exhausted': false,
        'resolve': 2,
        'restoreToken': 'tok-2',
        'members': [
          {'tag': 'proxy', 'state': 'active'},
          {'tag': 'elarni-failover-entry2', 'state': 'missing'},
          {'tag': 'elarni-failover-reserveNode', 'state': 'idle'},
        ],
      });
      while (reloads.length < 2) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      final reload2 = reloads[1];
      final cfg2 = reload2['configJSON']! as String;
      final manifest2 = catalogMap(reload2['policyManifest']);
      expect(reload2['restoreToken'], 'tok-2');
      expect(manifest2['configDigest'], sha256.convert(utf8.encode(cfg2)).toString());
      final obs2 = catalogList(catalogMap(jsonDecode(cfg2))['outbounds']);
      expect(obs2[0]['protocol'], 'vless');
      expect(obs2[1]['protocol'], 'vless');
    });

    test('Defect #1b: local proxy _restoreOnce updates _coreReady.policyManifest configDigest', () async {
      final ports = await allocPorts();
      final fixture = makeReservePolicyFixture(
        socksPort: ports.socks,
        httpPort: ports.http,
        tun: false,
      );
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(fixture.catalog)};
      var storedRev = 1;
      var primaryResolvable = false;
      final restores = <CatalogMap>[];
      _RuntimeFakeCore? liveCore;

      const reserveTargets = <CatalogMap>[
        {
          'id': 'check',
          'url': 'https://check.test/generate_204',
          'expectedStatus': 204,
          'expectedBody': '',
        },
      ];
      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: true,
        policyGroupsEnabled: true,
        livenessTargets: reserveTargets,
        livenessInterval: const Duration(hours: 1),
        transferTargets: const [],
        hostLookup: (host) async {
          if (host == 'edge-a.example') {
            if (primaryResolvable) return [InternetAddress('192.0.2.10')];
            throw const SocketException('no answer');
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            storedRev++;
            return {'revision': '$storedRev'};
          }
          return {'stale': false};
        },
        domainIO: fixture.domainIO,
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'profileHostMappings':
                return {};
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-proxy-restore');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'restoreFailover':
                restores.add(copyCatalog(payload));
                return null;
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson', 'restoreFailover'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      final beforeRestore = proxy.runningCoreSnapshot!;
      expect(
        beforeRestore.manifestDigest,
        sha256.convert(utf8.encode(beforeRestore.config)).toString(),
      );
      primaryResolvable = true;
      liveCore!.emitEvent('failover', {
        'seq': 1,
        'active': 'elarni-failover-reserveNode',
        'switches': 0,
        'exhausted': false,
        'resolve': 1,
        'restoreToken': 'tok-proxy',
        'members': [
          {'tag': 'proxy', 'state': 'missing'},
          {'tag': 'elarni-failover-reserveNode', 'state': 'active'},
        ],
      });
      while (restores.isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      await Future<void>.delayed(const Duration(milliseconds: 25));
      expect(restores.single['restoreToken'], 'tok-proxy');
      expect((await proxy.request('state'))['state'], 'connected');
      final afterRestore = proxy.runningCoreSnapshot!;
      expect(afterRestore.config, isNot(beforeRestore.config));
      expect(afterRestore.manifestDigest, isNot(beforeRestore.manifestDigest));
      expect(
        afterRestore.manifestDigest,
        sha256.convert(utf8.encode(afterRestore.config)).toString(),
      );
    });

    test('Defect #1c: _reloadTunnel updates _coreSession so subsequent TUN _restoreOnce sends reloaded config and manifest', () async {
      final ports = await allocPorts();
      final fixture = makeReservePolicyFixture(
        socksPort: ports.socks,
        httpPort: ports.http,
        tun: true,
      );
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(fixture.catalog)};
      var storedRev = 1;
      var primaryResolvable = false;
      final reloads = <CatalogMap>[];
      _RuntimeFakeCore? liveCore;

      const reserveTargets = <CatalogMap>[
        {
          'id': 'check',
          'url': 'https://check.test/generate_204',
          'expectedStatus': 204,
          'expectedBody': '',
        },
      ];
      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: true,
        policyGroupsEnabled: true,
        livenessTargets: reserveTargets,
        livenessInterval: const Duration(hours: 1),
        transferTargets: const [],
        hostLookup: (host) async {
          if (host == 'edge-a.example') {
            if (primaryResolvable) return [InternetAddress('192.0.2.10')];
            throw const SocketException('no answer');
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            storedRev++;
            return {'revision': '$storedRev'};
          }
          return {'stale': false};
        },
        domainIO: fixture.domainIO,
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'profileHostMappings':
                return {};
              case 'lookupHost':
                if (payload['host'] == 'edge-a.example') {
                  if (primaryResolvable) return {'addresses': ['192.0.2.10']};
                  throw PlatformException(code: 'no_answer');
                }
                return {'addresses': ['127.0.0.1']};
              case 'validateConfig':
                return {'valid': true};
              case 'runVPN':
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-reload-sync');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'reloadVPN':
                reloads.add(copyCatalog(payload));
                if (payload['restoreToken'] == null) {
                  return proc.reloadPolicy({
                    ...payload,
                    'session': payload['policySession'],
                  });
                }
                return proc.snapshot();
              case 'stopVPN':
                await proc.freePort();
                return {};
              default:
                return {};
            }
          }, keepAliveOn: const {'runVPN', 'reloadVPN'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      // Live policy edit triggers _reloadTunnel and advances manifest revision.
      await proxy.request('updateRoutingPolicy', {
        'id': 'route1',
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'direct'},
            {'kind': 'builtin', 'action': 'block'},
            {'kind': 'builtin', 'action': 'proxy'},
            {
              'kind': 'custom',
              'id': 'r0',
              'domains': ['full:policy.example'],
              'target': {'kind': 'group', 'groupId': 'g1'},
            },
          ],
        },
      });
      expect(reloads, hasLength(1));
      final reloadedRev =
          (catalogMap(reloads.first['policyManifest'])['revision']! as num).toInt();
      expect(reloadedRev, greaterThan(1));

      // Now trigger _restoreOnce; it must use the reloaded manifest revision and session config.
      primaryResolvable = true;
      liveCore!.emitEvent('failover', {
        'seq': 1,
        'active': 'elarni-failover-reserveNode',
        'switches': 0,
        'exhausted': false,
        'resolve': 1,
        'restoreToken': 'tok-after-reload',
        'members': [
          {'tag': 'proxy', 'state': 'missing'},
          {'tag': 'elarni-failover-reserveNode', 'state': 'active'},
        ],
      });
      while (reloads.length < 2) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      final restoreReload = reloads[1];
      final restoreManifest = catalogMap(restoreReload['policyManifest']);
      expect(restoreReload['restoreToken'], 'tok-after-reload');
      expect(restoreReload['expectedRevision'], reloadedRev);
      expect(restoreManifest['revision'], reloadedRev);
      expect(
        restoreManifest['configDigest'],
        sha256.convert(utf8.encode(restoreReload['configJSON']! as String)).toString(),
      );
    });

    test('Defect #2: _prepare passes allowRecoveryFallback: false with policyManifest so broken reserve groups (whole==false) and ordinary failover throw connection_failed', () async {
      // 2a. Broken provider reserve group (member blocked by DNS hosts -> whole == false)
      final portsA = await allocPorts();
      final brokenReserve = makeReservePolicyFixture(
        socksPort: portsA.socks,
        httpPort: portsA.http,
        tun: true,
        includeDnsHosts: true,
      );
      var brokenRev = 1;
      CatalogMap brokenStored = {
        'version': 1,
        'committed': copyCatalog(brokenReserve.catalog),
      };
      final proxyA = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: true,
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
        hostLookup: (_) async => [InternetAddress('127.0.0.1')],
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$brokenRev', 'catalog': copyCatalog(brokenStored)};
          }
          if (method == 'saveCatalog') {
            brokenStored = copyCatalog(catalogMap(payload['catalog']));
            brokenRev++;
            return {'revision': '$brokenRev'};
          }
          return {'stale': false};
        },
        domainIO: brokenReserve.domainIO,
        domainSync: fakeDomainSync,
        startProcess: (_) async => _RuntimeFakeCore((method, payload) async {
          switch (method) {
            case 'policyCapabilities':
              return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
            case 'profileHostMappings':
              return {'edge-a.example': {'blocked': true}};
            default:
              return {};
          }
        }),
      );
      addTearDown(proxyA.dispose);
      await expectLater(
        proxyA.request('connect'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'connection_failed')),
      );
      expect(brokenReserve.preparePayloads.single['allowRecoveryFallback'], isFalse);
      expect(brokenReserve.preparePayloads.single.containsKey('preserveFailoverMembers'), isFalse);

      // 2b. Ordinary failover + policyManifest + failed primary DNS -> throws connection_failed
      final portsB = await allocPorts();
      final ordinary = makeReservePolicyFixture(
        socksPort: portsB.socks,
        httpPort: portsB.http,
        tun: true,
        includeReserve: false,
        ordinaryFailover: true,
      );
      var ordRev = 1;
      CatalogMap ordStored = {
        'version': 1,
        'committed': copyCatalog(ordinary.catalog),
      };
      final proxyB = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: true,
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
        hostLookup: (host) async {
          if (host == 'edge-a.example') {
            throw const SocketException('no answer');
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$ordRev', 'catalog': copyCatalog(ordStored)};
          }
          if (method == 'saveCatalog') {
            ordStored = copyCatalog(catalogMap(payload['catalog']));
            ordRev++;
            return {'revision': '$ordRev'};
          }
          return {'stale': false};
        },
        domainIO: ordinary.domainIO,
        domainSync: fakeDomainSync,
        startProcess: (_) async => _RuntimeFakeCore((method, payload) async {
          switch (method) {
            case 'policyCapabilities':
              return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
            case 'profileHostMappings':
              return {};
            case 'lookupHost':
              if (payload['host'] == 'edge-a.example') {
                throw PlatformException(code: 'no_answer');
              }
              return {'addresses': ['127.0.0.1']};
            default:
              return {};
          }
        }),
      );
      addTearDown(proxyB.dispose);
      await expectLater(
        proxyB.request('connect'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'connection_failed')),
      );
      expect(ordinary.preparePayloads.single['allowRecoveryFallback'], isFalse);
      expect(ordinary.preparePayloads.single.containsKey('preserveFailoverMembers'), isFalse);
    });

    test('Defect #3: F3 _policyRepairTick preserves nonPolicyUnavailable, preserveFailoverMembers, allowRecoveryFallback: false, and provider-reserve failover across reload and restart', () async {
      // 3a. Verify missing provider-reserve member alone does NOT arm _policyRepair.
      final portsAlone = await allocPorts();
      final reserveOnly = makeReservePolicyFixture(
        socksPort: portsAlone.socks,
        httpPort: portsAlone.http,
        tun: true,
      );
      var aloneRev = 1;
      CatalogMap aloneStored = {
        'version': 1,
        'committed': copyCatalog(reserveOnly.catalog),
      };
      const reserveTargets = <CatalogMap>[
        {
          'id': 'check',
          'url': 'https://check.test/generate_204',
          'expectedStatus': 204,
          'expectedBody': '',
        },
      ];
      final proxyAlone = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: true,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(milliseconds: 25),
        livenessTargets: reserveTargets,
        livenessInterval: const Duration(hours: 1),
        transferTargets: const [],
        hostLookup: (host) async {
          if (host == 'edge-a.example') {
            throw const SocketException('no answer');
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$aloneRev', 'catalog': copyCatalog(aloneStored)};
          }
          if (method == 'saveCatalog') {
            aloneStored = copyCatalog(catalogMap(payload['catalog']));
            aloneRev++;
            return {'revision': '$aloneRev'};
          }
          return {'stale': false};
        },
        domainIO: reserveOnly.domainIO,
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'profileHostMappings':
                return {};
              case 'lookupHost':
                if (payload['host'] == 'edge-a.example') {
                  throw PlatformException(code: 'no_answer');
                }
                return {'addresses': ['127.0.0.1']};
              case 'runVPN':
                await proc.listen(portsAlone.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-no-arm');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'stopVPN':
                await proc.freePort();
                return {};
              default:
                return {};
            }
          }, keepAliveOn: const {'runVPN'});
          return proc;
        },
      );
      addTearDown(proxyAlone.dispose);
      await proxyAlone.request('connect');
      expect(reserveOnly.preparePayloads, hasLength(1));
      await Future<void>.delayed(const Duration(milliseconds: 90));
      expect(reserveOnly.preparePayloads, hasLength(1));

      // 3b. Provider-reserve primary missing + policy member B unresolved -> F3 repair
      // preserves nonPolicyUnavailable, preserveFailoverMembers, allowRecoveryFallback: false,
      // and reserve failover across reload and restart fallback.
      final ports = await allocPorts();
      final fixture = makeReservePolicyFixture(
        socksPort: ports.socks,
        httpPort: ports.http,
        tun: true,
      );
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(fixture.catalog)};
      var storedRev = 1;
      var memberBResolvable = false;
      final runPayloads = <CatalogMap>[];
      final reloadPayloads = <CatalogMap>[];

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: true,
        policyGroupsEnabled: true,
        policyRepairBackoff: const Duration(milliseconds: 30),
        livenessTargets: reserveTargets,
        livenessInterval: const Duration(hours: 1),
        transferTargets: const [],
        hostLookup: (host) async {
          if (host == 'edge-a.example') {
            throw const SocketException('no answer');
          }
          if (host == 'member-b.example') {
            if (memberBResolvable) return [InternetAddress('192.0.2.30')];
            throw const SocketException('no answer');
          }
          return [InternetAddress('127.0.0.1')];
        },
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            storedRev++;
            return {'revision': '$storedRev'};
          }
          return {'stale': false};
        },
        domainIO: fixture.domainIO,
        domainSync: fakeDomainSync,
        startProcess: (_) async {
          late _RuntimeFakeCore proc;
          proc = _RuntimeFakeCore((method, payload) async {
            switch (method) {
              case 'policyCapabilities':
                return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
              case 'profileHostMappings':
                return {};
              case 'lookupHost':
                final host = payload['host'] as String?;
                if (host == 'edge-a.example') {
                  throw PlatformException(code: 'no_answer');
                }
                if (host == 'member-b.example') {
                  if (memberBResolvable) return {'addresses': ['192.0.2.30']};
                  throw PlatformException(code: 'no_answer');
                }
                return {'addresses': ['127.0.0.1']};
              case 'validateConfig':
                return {'valid': true};
              case 'runVPN':
                runPayloads.add(copyCatalog(payload));
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-f3-${runPayloads.length}');
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'reloadVPN':
                reloadPayloads.add(copyCatalog(payload));
                // Force restart fallback to pin BOTH reload payload AND restart runVPN payload.
                throw PlatformException(code: 'vpn_reload_restart');
              case 'stopVPN':
                await proc.freePort();
                return {};
              default:
                return {};
            }
          }, keepAliveOn: const {'runVPN', 'reloadVPN'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      expect(runPayloads, hasLength(1));
      final startFailover = catalogMap(runPayloads.first['failover']);
      expect(startFailover['reserve'], ['elarni-failover-reserveNode']);
      expect(startFailover['missing'], ['proxy']);

      // Member B now resolves; wait for F3 repair tick to rebuild, try reload, and restart.
      memberBResolvable = true;
      while (runPayloads.length < 2) {
        await Future<void>.delayed(const Duration(milliseconds: 15));
      }

      // Repair prepareConfig must preserve nonPolicyUnavailable, allowRecoveryFallback: false,
      // and preserveFailoverMembers: true.
      final repairPrep = fixture.preparePayloads.last;
      expect(repairPrep['allowRecoveryFallback'], isFalse);
      expect(repairPrep['preserveFailoverMembers'], isTrue);
      expect(
        repairPrep['unavailable'],
        contains('/outbounds/0/settings/vnext/0/address'),
      );

      // Both the attempted live reloadVPN and the fallback runVPN must keep reserve failover.
      final reloadFailover = catalogMap(reloadPayloads.single['failover']);
      expect(reloadFailover['reserve'], ['elarni-failover-reserveNode']);
      expect(reloadFailover['missing'], ['proxy']);
      expect(reloadFailover['targets'], isNotEmpty);

      final restartFailover = catalogMap(runPayloads[1]['failover']);
      expect(restartFailover['reserve'], ['elarni-failover-reserveNode']);
      expect(restartFailover['missing'], ['proxy']);
      expect(restartFailover['targets'], isNotEmpty);
    });

    // The provider's main server and a rule group's member have no address at the start. The core is given the main one
    // back first; then the member's name resolves, or one of the two it has, or the rules are edited.
    for (final (name, :tun, :taken, :then) in [
      ('a restart for a rule group keeps the server the tunnel was given back', tun: true, taken: true, then: 'whole'),
      ('a restart for a rule group keeps the server the local proxy was given back', tun: false, taken: true, then: 'whole'),
      // On another network its address may be another one.
      ('a restart for a rule group leaves out a server the core refused to take back', tun: false, taken: false, then: 'whole'),
      ('a restart for a rule group has the address the core took after it refused one', tun: false, taken: false, then: 'again'),
      ('a tunnel with a server it was given back runs on when a rule group gets none', tun: true, taken: true, then: 'half'),
      ('an edit of the rules does not restart a tunnel with a server it was given back', tun: true, taken: true, then: 'edit'),
    ]) {
      test(name, () async {
        const otherPath = '/other/address';
        final half = then == 'half';
        var memberPath = '';
        final ports = await allocPorts();
        final fixture = makeReservePolicyFixture(socksPort: ports.socks, httpPort: ports.http, tun: tun);
        CatalogMap stored = {'version': 1, 'committed': copyCatalog(fixture.catalog)};
        final addresses = <String, String>{'127.0.0.1': '127.0.0.1'};
        final starts = <CatalogMap>[], reloads = <({CatalogMap payload, bool taken})>[];
        CatalogMap running = {};
        var given = 0, takesBack = taken;
        // The core's answer to the repair's question.
        final asked = Completer<void>(), answer = Completer<void>();
        if (then != 'again') answer.complete();
        List<CatalogMap> outbounds(CatalogMap payload) =>
            catalogList(catalogMap(jsonDecode(payload['configJSON']! as String))['outbounds']);
        bool closed(Object? outbound) => (outbound! as Map)['protocol'] == 'blackhole';
        // As the tunnel's helper compares the session and the core its outbounds: a closed one opens only for a restore.
        bool takes(CatalogMap next) {
          String session(CatalogMap payload) => jsonEncode({
            for (final key in payload.keys.toList()..sort())
              if (!const {
                'configJSON', 'reuseSession', 'restoreToken', 'policyManifest', 'policySession', 'expectedRevision',
              }.contains(key))
                key: payload[key],
          });
          final now = {for (final outbound in outbounds(running)) outbound['tag']: outbound};
          return (!tun || session(next) == session(running)) &&
              outbounds(next).every(
                (outbound) =>
                    jsonEncode(outbound) == jsonEncode(now[outbound['tag']]) ||
                    closed(now[outbound['tag']]) && !closed(outbound) && next['restoreToken'] != null,
              );
        }

        late _RuntimeFakeCore core;
        final proxy = DesktopProxy(
          corePath: '/fake/core',
          domainPath: '/fake/domain',
          coreFailover: true,
          policyGroupsEnabled: true,
          policyRepairBackoff: const Duration(milliseconds: 25),
          livenessTargets: const [
            {'id': 'check', 'url': 'https://check.test/generate_204', 'expectedStatus': 204, 'expectedBody': ''},
          ],
          livenessInterval: const Duration(hours: 1),
          transferTargets: const [],
          hostLookup: (host) async => [
            InternetAddress(addresses[host] ?? (throw const SocketException('no answer'))),
          ],
          catalogIO: (method, payload) async {
            if (method == 'loadCatalog') return {'revision': '1', 'catalog': copyCatalog(stored)};
            if (method == 'saveCatalog') stored = copyCatalog(catalogMap(payload['catalog']));
            return {'revision': '1', 'stale': false};
          },
          domainIO: (op, payload) async {
            // A member with two names, as an XHTTP server with its own download server: closed until both resolve.
            if (half && op == 'prepareConfig') {
              final unavailable = [...payload['unavailable'] as List? ?? const []];
              if (unavailable.contains(otherPath)) unavailable.add(memberPath);
              payload = {...payload, 'unavailable': unavailable};
            }
            final reply = await fixture.domainIO(op, payload);
            if (half && op == 'profileEndpoints') {
              final endpoints = catalogList(reply['endpoints']);
              final member = endpoints.singleWhere((endpoint) => endpoint['host'] == 'member-b.example');
              memberPath = member['addressPath']! as String;
              return {
                ...reply,
                'endpoints': [...endpoints, {...member, 'host': 'other.example', 'addressPath': otherPath}],
              };
            }
            return reply;
          },
          domainSync: fakeDomainSync,
          startProcess: (_) async {
            late final _RuntimeFakeCore process;
            return process = _RuntimeFakeCore((method, payload) async {
              switch (method) {
                case 'policyCapabilities':
                  return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
                case 'validateConfig':
                  return {'valid': true};
                case 'lookupHost':
                  return {
                    'addresses': [addresses[payload['host']] ?? (throw PlatformException(code: 'no_answer'))],
                  };
                case 'runVPN' || 'runXrayFromJson':
                  core = process;
                  await core.listen(ports.socks);
                  starts.add(running = copyCatalog(payload));
                  core.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-${starts.length}');
                  return {'session': core.sessionId, 'policy': core.snapshot()};
                case 'reloadVPN' || 'reloadRoutingWithPolicy':
                  reloads.add((payload: copyCatalog(payload), taken: takes(payload)));
                  if (!reloads.last.taken) throw PlatformException(code: 'vpn_reload_restart');
                  running = {...running, 'configJSON': payload['configJSON']};
                  if (payload['restoreToken'] == null) {
                    return core.reloadPolicy({...payload, 'session': payload['session'] ?? payload['policySession']});
                  }
                  given++;
                  return core.snapshot();
                case 'restoreFailover':
                  final opened = {for (final outbound in catalogList(payload['outbounds'])) outbound['tag']: outbound};
                  if (takesBack) {
                    running = {
                      ...running,
                      'configJSON': jsonEncode({
                        'outbounds': [for (final outbound in outbounds(running)) opened[outbound['tag']] ?? outbound],
                      }),
                    };
                  }
                  given++;
                  return null;
                case 'readFailover':
                  if (!asked.isCompleted) asked.complete();
                  await answer.future;
                  return {
                    'running': true,
                    'status': {
                      'members': [
                        for (final outbound in outbounds(running))
                          {'tag': outbound['tag'], 'state': closed(outbound) ? 'missing' : 'standby'},
                      ],
                    },
                  };
                case 'stopVPN':
                  await core.freePort();
              }
              return {};
            }, keepAliveOn: const {'runVPN', 'runXrayFromJson'});
          },
        );
        addTearDown(proxy.dispose);
        Future<void> until(bool Function() done, String what) async {
          for (final waited = Stopwatch()..start(); !done();) {
            if (waited.elapsed > patience) fail('no $what');
            await Future<void>.delayed(const Duration(milliseconds: 10));
          }
        }

        // The core asks for its missing server, whose name has [address] now.
        Future<void> giveBack(int number, String address) async {
          addresses['edge-a.example'] = address;
          core.emitEvent('failover', {
            'seq': number,
            'active': 'elarni-failover-reserveNode',
            'switches': 0,
            'exhausted': false,
            'resolve': number,
            'restoreToken': 'tok-$number',
            'members': [
              {'tag': 'proxy', 'state': 'missing'},
              {'tag': 'elarni-failover-reserveNode', 'state': 'active'},
            ],
          });
          // Nothing answers a local proxy's restore: the app has noted it before the core's next word.
          await until(() => given == number && proxy.runningCoreSnapshot!.config.contains(address), 'restore');
        }

        await proxy.request('connect');
        core.emitEvent('path', {'generation': 0});
        await giveBack(1, '192.0.2.10');
        if (!taken) {
          addresses.remove('edge-a.example');
          core.emitEvent('path', {'generation': 1});
        }
        final restores = reloads.length;
        if (then == 'edit') {
          await proxy.request('updateRoutingPolicy', {
            'id': 'route1',
            'policy': {
              'version': 1,
              'rules': [
                for (final action in ['direct', 'block', 'proxy']) {'kind': 'builtin', 'action': action},
                {
                  'kind': 'custom',
                  'id': 'r0',
                  'domains': ['full:policy.example'],
                  'target': {'kind': 'group', 'groupId': 'g1'},
                },
              ],
            },
          });
          expect(reloads, hasLength(restores + 1));
        } else {
          addresses['member-b.example'] = '192.0.2.30';
        }
        if (then == 'again') {
          await asked.future.timeout(patience);
          takesBack = true;
          await giveBack(2, '192.0.2.20');
          answer.complete();
        }
        await until(() => reloads.length > restores, 'repair');
        // The core opens a rule group's server only in a new start.
        expect(reloads.last.taken, then == 'half' || then == 'edit');
        if (reloads.last.taken) {
          expect((await proxy.request('state'))['state'], 'connected');
          expect(starts, hasLength(1));
          return;
        }
        await until(() => starts.length == 2, 'restart');
        expect(starts.last['configJSON'], contains('192.0.2.30'));
        final main = outbounds(starts.last).first;
        expect(main['tag'], 'proxy');
        expect(
          jsonEncode(main),
          contains(
            then == 'again'
                ? '192.0.2.20'
                : taken
                ? '192.0.2.10'
                : 'blackhole',
          ),
        );
        expect(
          catalogMap(starts.last['failover'])['missing'] ?? const [],
          taken || then == 'again' ? isEmpty : ['proxy'],
        );
      });
    }

    for (final reload in [false, true])
      test('a ${reload ? 'live reload' : 'reconnect'} on the current catalog ends the previous-configuration notice', () async {
        final ports = await allocPorts();
        final catalog = buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '192.0.2.22',
        );
        final subs = catalogList(catalog['subscriptions']);
        final gone = copyCatalog(catalogList(subs.first['nodes']).last);
        gone['id'] = 'gone';
        gone['name'] = 'Gone';
        subs.add({
          'id': 'sub2',
          'name': 'Remote',
          'url': 'https://sub.example/feed',
          'format': 'source',
          'status': 'ready',
          'nodes': [gone],
          'hiddenNodes': const <Object?>[],
        });
        catalog['subscriptions'] = subs;
        final profs = catalogList(catalog['profiles']);
        (catalogMap(profs.first['policy'])['rules']! as List).add({
          'kind': 'custom',
          'id': 'r-gone',
          'domains': ['full:gone.example'],
          'target': {
            'kind': 'server',
            'server': {'subscriptionId': 'sub2', 'nodeId': 'gone'},
          },
        });
        catalog['profiles'] = profs;
        final routeId = profs.first['id'];
        final repaired = copyCatalog(catalogMap(profs.first['policy']));
        (repaired['rules']! as List).removeLast();
        CatalogMap stored = {'version': 1, 'committed': copyCatalog(catalog)};
        var storedRev = 1;
        final started = <Object?>[];
        final proxy = DesktopProxy(
          corePath: '/fake/core',
          domainPath: '/fake/domain',
          coreFailover: false,
          policyGroupsEnabled: true,
          livenessTargets: const [],
          transferTargets: const [],
          hostLookup: (_) async => [InternetAddress('127.0.0.1')],
          catalogIO: (method, payload) async {
            if (method == 'loadCatalog') {
              return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
            }
            if (method == 'saveCatalog') {
              stored = copyCatalog(catalogMap(payload['catalog']));
              return {'revision': '${++storedRev}'};
            }
            return {'stale': false};
          },
          domainIO: makeFakeDomain(),
          domainSync: (op, payload) => switch (op) {
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            'subscriptionMerge' => {
              'policyVersion': 1,
              ...?subscriptionDomain(op, payload),
            },
            _ => subscriptionDomain(op, payload) ?? fakeDomainSync(op, payload),
          },
          startProcess: (_) async {
            late _RuntimeFakeCore proc;
            return proc = _RuntimeFakeCore((method, payload) async {
              switch (method) {
                case 'policyCapabilities':
                  return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
                case 'runXrayFromJson':
                  final manifest = catalogMap(payload['policyManifest']);
                  started.add(manifest['revision']);
                  await proc.listen(ports.socks);
                  proc.installPolicy(manifest, sessionId: 'sess-${started.length}');
                  return {'session': proc.sessionId, 'policy': proc.snapshot()};
                case 'readPolicyGroups':
                  return proc.snapshot();
                case 'reloadRoutingWithPolicy':
                  return proc.reloadPolicy(payload);
                case 'fetchSubscription':
                  return {'url': payload['url'], 'body': 'feed'};
                case 'importClientProfiles':
                  // The feed no longer has the server the rule names.
                  return {
                    'profiles': [
                      {
                        'name': 'Other',
                        'protocol': 'VLESS',
                        'transport': 'tcp',
                        'security': 'tls',
                        'format': 'xrayProfile',
                        'config': {
                          'outbounds': [
                            {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [{'address': '192.0.2.77', 'port': 443}]}},
                          ],
                        },
                      },
                    ],
                  };
                default:
                  return {};
              }
            }, keepAliveOn: const {'runXrayFromJson'});
          },
        );
        addTearDown(proxy.dispose);

        await proxy.request('connect');
        expect((await proxy.request('policyRepairState'))['usingPreviousConfig'], isFalse);
        await proxy.request('refreshSubscription', {'id': 'sub2'});
        // The running tunnel is kept, and the notice says so.
        expect(started, hasLength(1));
        expect((await proxy.request('policyRepairState'))['usingPreviousConfig'], isTrue);

        if (reload) {
          // The rule whose server left is taken out.
          await proxy.request('updateRoutingPolicy', {
            'id': routeId,
            'policy': repaired,
          });
          expect(started, hasLength(1), reason: 'a live reload');
        } else {
          await proxy.request('disconnect');
          await proxy.request('connect');
          expect(started, hasLength(2));
          expect(started.last, catalogMap(stored['committed'])['revision']);
        }
        expect((await proxy.request('state'))['state'], 'connected');
        expect((await proxy.request('policyRepairState'))['usingPreviousConfig'], isFalse);
      });

    test('approvedImpact deletes a server that a rule uses', () async {
      final catalog = buildPolicyCatalog(socksPort: 1080, httpPort: 1081, tun: false);
      final profiles = catalogList(catalog['profiles']);
      (catalogMap(profiles.first['policy'])['rules']! as List).add({
        'kind': 'custom',
        'id': 'r-server',
        'domains': ['full:work.example'],
        'target': {
          'kind': 'server',
          'server': {'subscriptionId': 'sub1', 'nodeId': 'memB'},
        },
      });
      catalog['profiles'] = profiles;
      CatalogMap stored = {'version': 1, 'committed': catalog};
      var storedRev = 1;
      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        policyGroupsEnabled: true,
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            return {'revision': '${++storedRev}'};
          }
          return {'stale': false};
        },
        domainIO: makeFakeDomain(),
        domainSync: (op, payload) =>
            subscriptionDomain(op, payload) ?? fakeDomainSync(op, payload),
        startProcess: (_) async => _RuntimeFakeCore((_, _) async => {}),
      );
      addTearDown(proxy.dispose);
      List<Object?> servers() => [
        for (final node in catalogList(
          catalogList(catalogMap(stored['committed'])['subscriptions']).first['nodes'],
        ))
          node['id'],
      ];
      await expectLater(
        proxy.request('deleteNode', {'nodeId': 'memB'}),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_reference_missing')),
      );
      expect(servers(), contains('memB'));
      await proxy.request('deleteNode', {'nodeId': 'memB', 'approvedImpact': true});
      expect(servers(), isNot(contains('memB')));
    });

    test('Defect #6: refreshSubscription and importClientProfiles still filter refused servers when semantics records a policy error', () async {
      final ports = await allocPorts();
      final catalog = buildPolicyCatalog(
        socksPort: ports.socks,
        httpPort: ports.http,
        tun: false,
      );
      // Add a subscription with a URL and break the policy rule target so _semantics
      // records a policyErrorCodes entry instead of compiling the nodes.
      final subs = catalogList(catalog['subscriptions']);
      subs.first['url'] = 'https://sub.example/feed';
      subs.first['format'] = 'source';
      subs.add({
        'id': 'local',
        'name': 'Local',
        'status': 'ready',
        'nodes': const <Object?>[],
        'hiddenNodes': const <Object?>[],
      });
      catalog['subscriptions'] = subs;
      // Assign route1 to both sub1 and local, and mark a policy rule unavailable
      // so _compileInputs records policy_reference_missing in _semantics.
      catalog['assignments'] = {'sub1': 'route1', 'local': 'route1'};
      final profs = catalogList(catalog['profiles']);
      profs.first['policy'] = {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {'kind': 'builtin', 'action': 'direct'},
          {'kind': 'builtin', 'action': 'proxy'},
          {
            'kind': 'custom',
            'id': 'r-broken',
            'domains': ['full:broken.example'],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 'sub1', 'nodeId': 'gone-node'},
            },
          },
        ],
      };
      catalog['profiles'] = profs;
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(catalog)};
      var storedRev = 1;
      final refusedChecks = <List<String>>[];

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            storedRev++;
            return {'revision': '$storedRev'};
          }
          return {'stale': false};
        },
        domainIO: (op, payload) async {
          if (op == 'digests') {
            return {
              for (final id in (payload['nodeIds'] as List).cast<String>())
                id: 'digest-$id',
            };
          }
          if (op == 'refused') {
            final ids = List<String>.from(payload['nodeIds'] as List);
            refusedChecks.add(ids);
            final cat = catalogMap(payload['catalog']);
            final bad = <String>[];
            for (final s in catalogList(cat['subscriptions'])) {
              for (final n in [
                ...catalogList(s['nodes']),
                ...catalogList(s['hiddenNodes'] ?? const []),
              ]) {
                if (ids.contains(n['id']) &&
                    '${n['name']}'.contains('Bad')) {
                  bad.add(n['id']! as String);
                }
              }
            }
            return {'nodeIds': bad};
          }
          return subscriptionDomain(op, payload) ?? {'policyVersion': 1};
        },
        domainSync: (op, payload) {
          if (op == 'decodeRouting') {
            throw PlatformException(code: 'invalid_routing');
          }
          if (op == 'catalogIdentity') {
            return {'identity': jsonEncode(payload)};
          }
          if (op == 'subscriptionMerge') {
            return {'policyVersion': 1, ...?subscriptionDomain(op, payload)};
          }
          if (op == 'reconcileRoutingPolicy') {
            return {
              'policyVersion': 1,
              'revision': payload['revision'],
              'profiles': payload['profiles'],
              'policyGroups': payload['policyGroups'],
              'bindings': payload['bindings'],
            };
          }
          return subscriptionDomain(op, payload) ?? fakeDomainSync(op, payload);
        },
        startProcess: (_) async => _RuntimeFakeCore((method, payload) async {
          switch (method) {
            case 'policyCapabilities':
              return {'manifest': 1, 'selection': 1, 'reload': 1, 'dns': 1, 'clashGroupImport': 0};
            case 'fetchSubscription':
              return {
                'url': payload['url'],
                'body': 'feed-body',
              };
            case 'normalizeClientInput':
              return {'kind': 'nodes', 'text': payload['text']};
            case 'importClientProfiles':
              final text = payload['text'] as String? ?? '';
              final isFeed = text == 'feed-body';
              return {
                'profiles': [
                  {
                    'name': isFeed ? 'Good Node' : 'Imported Good',
                    'protocol': 'VLESS',
                    'transport': 'tcp',
                    'security': 'tls',
                    'format': 'xrayProfile',
                    'config': {
                      'outbounds': [
                        {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [{'address': isFeed ? '192.0.2.1' : '192.0.2.3', 'port': 443}]}},
                      ],
                    },
                  },
                  {
                    'name': isFeed ? 'Bad Node' : 'Imported Bad',
                    'protocol': 'VLESS',
                    'transport': 'tcp',
                    'security': 'tls',
                    'format': 'xrayProfile',
                    'config': {
                      'outbounds': [
                        {'tag': 'proxy', 'protocol': 'vless', 'settings': {'vnext': [{'address': isFeed ? '192.0.2.2' : '192.0.2.4', 'port': 443}]}},
                      ],
                    },
                  },
                ],
              };
            default:
              return {};
          }
        }),
      );
      addTearDown(proxy.dispose);

      // 1) refreshSubscription must check unchecked policy-error nodes and drop 'Bad Node'.
      await proxy.request('refreshSubscription', {'id': 'sub1'});
      expect(refusedChecks, isNotEmpty);
      final refreshedSub = catalogList(catalogMap(stored['committed'])['subscriptions'])
          .firstWhere((s) => s['id'] == 'sub1');
      final refreshedNames = [
        for (final n in catalogList(refreshedSub['nodes'])) n['name'],
      ];
      expect(refreshedNames, contains('Good Node'));
      expect(refreshedNames, isNot(contains('Bad Node')));

      // 2) importClientProfiles must also check unchecked policy-error nodes and drop 'Imported Bad'.
      refusedChecks.clear();
      await proxy.request('importClientProfiles', {
        'source': 'text',
        'content': 'vless://good\nvless://bad',
      });
      expect(refusedChecks, isNotEmpty);
      final allNames = [
        for (final s in catalogList(catalogMap(stored['committed'])['subscriptions']))
          for (final n in catalogList(s['nodes'])) n['name'],
      ];
      expect(allNames, contains('Imported Good'));
      expect(allNames, isNot(contains('Imported Bad')));
    });

    // Without its own server an app's rule keeps every server from being compiled first.
    for (final gone in [false, true])
    test('a refresh and an import leave out only the server its routing policy cannot carry${gone ? ', with a per-app server gone' : ''}', () async {
      final ports = await allocPorts();
      final catalog = buildPolicyCatalog(
        socksPort: ports.socks,
        httpPort: ports.http,
        tun: gone,
      );
      final subs = catalogList(catalog['subscriptions']);
      subs.first['url'] = 'https://sub.example/feed';
      subs.first['format'] = 'source';
      subs.add({
        'id': 'local',
        'name': 'Local',
        'status': 'ready',
        'nodes': const <Object?>[],
        'hiddenNodes': const <Object?>[],
      });
      catalog['subscriptions'] = subs;
      catalog['assignments'] = {'sub1': 'route1', 'local': 'route1'};
      catalog['policyGroups'] = const <Object?>[];
      if (gone) {
        catalog['settings'] = {
          ...catalogMap(catalog['settings']),
          'perAppMode': 'bypass',
          'perAppProcesses': ['app.exe'],
          'perAppTargets': {'app.exe': 'node:gone'},
        };
      }
      // Its only resolvers use UDP, which an HTTP proxy does not carry.
      final decoded = catalogMap(
        liveDomain('decodeRouting', {
          'content': jsonEncode({
            'Name': 'Policy Route',
            'RouteOrder': 'block-direct-proxy',
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '1.1.1.1',
          }),
        })['import'],
      );
      final profs = catalogList(catalog['profiles']);
      profs.first['profile'] = decoded['profile'];
      profs.first['routeModel'] = decoded['routeModel'];
      profs.first['policy'] = {
        'version': 1,
        'rules': [
          for (final action in ['block', 'direct', 'proxy'])
            {'kind': 'builtin', 'action': action},
        ],
      };
      catalog['profiles'] = profs;
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(catalog)};
      var revision = 1;

      final vless = catalogList(subs.first['nodes']).first['config'];
      const http = {
        'outbounds': [
          {
            'tag': 'proxy',
            'protocol': 'http',
            'settings': {
              'servers': [
                {'address': '192.0.2.2', 'port': 8080},
              ],
            },
          },
        ],
      };
      final feed = {'VLESS': vless, 'HTTP': http};
      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: File(liveDomainPath).absolute.path,
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$revision', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            return {'revision': '${++revision}'};
          }
          return {'stale': false};
        },
        platformIO: (_, _) async => const {},
        domainSync: liveDomain,
        startProcess: (_) async => _RuntimeFakeCore(
          (method, payload) async => switch (method) {
            'policyCapabilities' => {
              'manifest': 1,
              'selection': 1,
              'reload': 1,
              'dns': 1,
              'clashGroupImport': 0,
            },
            'fetchSubscription' => {'url': payload['url'], 'body': 'feed'},
            'normalizeClientInput' => {
              'kind': 'nodes',
              'text': payload['text'],
            },
            'importClientProfiles' => {
              'profiles': [
                for (final MapEntry(:key, :value) in feed.entries)
                  {
                    'name': '${payload['text']} $key',
                    'protocol': key,
                    'transport': 'tcp',
                    'security': 'none',
                    'format': 'xrayProfile',
                    'config': value,
                  },
              ],
            },
            _ => {},
          },
        ),
      );
      addTearDown(proxy.dispose);

      await proxy.request('refreshSubscription', {'id': 'sub1'});
      await proxy.request('importClientProfiles', {
        'source': 'text',
        'content': 'pasted',
      });
      expect([
        for (final source in catalogList(
          catalogMap(stored['committed'])['subscriptions'],
        ))
          for (final node in catalogList(source['nodes'])) node['name'],
      ], ['feed VLESS', 'pasted VLESS']);

      // With none the policy can carry it is the policy that is wrong.
      feed.remove('VLESS');
      for (final (method, args) in [
        ('refreshSubscription', {'id': 'sub1'}),
        ('importClientProfiles', {'source': 'text', 'content': 'pasted'}),
      ]) {
        await expectLater(
          proxy.request(method, args),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'policy_dns_conflict',
            ),
          ),
          reason: method,
        );
      }
    });

    test('Defect #7: idempotent selectPolicyMember with groupId alias and expectedGroupGeneration succeeds cleanly', () async {
      final ports = await allocPorts();
      CatalogMap stored = {
        'version': 1,
        'committed': buildPolicyCatalog(
          socksPort: ports.socks,
          httpPort: ports.http,
          tun: false,
          memBHost: '127.0.0.1',
          selectedMemberId: 'mA',
        ),
      };
      var storedRev = 1;
      _RuntimeFakeCore? liveCore;

      final proxy = DesktopProxy(
        corePath: '/fake/core',
        domainPath: '/fake/domain',
        coreFailover: false,
        policyGroupsEnabled: true,
        livenessTargets: const [],
        transferTargets: const [],
        hostLookup: (_) async => [InternetAddress('127.0.0.1')],
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'revision': '$storedRev', 'catalog': copyCatalog(stored)};
          }
          if (method == 'saveCatalog') {
            stored = copyCatalog(catalogMap(payload['catalog']));
            storedRev++;
            return {'revision': '$storedRev'};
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
              case 'validateConfig':
                return {'valid': true};
              case 'runXrayFromJson':
                await proc.listen(ports.socks);
                proc.installPolicy(catalogMap(payload['policyManifest']), sessionId: 'sess-alias');
                liveCore = proc;
                return {'session': proc.sessionId, 'policy': proc.snapshot()};
              case 'readPolicyGroups':
                return proc.snapshot();
              case 'selectPolicyMember':
                return proc.selectMember(payload);
              default:
                return {};
            }
          }, keepAliveOn: const {'runXrayFromJson'});
          return proc;
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('connect');
      // Idempotent selection of already-selected 'mA' using 'groupId' alias + matching expectedGroupGeneration.
      final res = await proxy.request('selectPolicyMember', {
        'groupId': 'g1',
        'memberId': 'mA',
        'session': 'sess-alias',
        'expectedGroupGeneration': liveCore!.groupGen,
      });
      expect(catalogMap(res['group'])['selectedMemberId'], 'mA');

      // Mismatched expectedGroupGeneration with 'groupId' alias must still fail with policy_revision_conflict.
      await expectLater(
        proxy.request('selectPolicyMember', {
          'groupId': 'g1',
          'memberId': 'mA',
          'session': 'sess-alias',
          'expectedGroupGeneration': liveCore!.groupGen + 99,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_revision_conflict',
          ),
        ),
      );
    });
  });
}

final class _RuntimeFakeCore implements Process {
  _RuntimeFakeCore(
    this._handler, {
    this.keepAliveOn = const {},
  });

  final Future<CatalogMap?> Function(String method, CatalogMap payload) _handler;
  final Set<String> keepAliveOn;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();
  ServerSocket? _listener;
  bool _ended = false;
  bool _keepAlive = false;

  String sessionId = '';
  int revision = 0;
  int policySeq = 0;
  int groupGen = 1;
  String groupStrategy = 'select';
  int? activeMember = 0;
  List<CatalogMap> manifestMembers = const [];
  final Map<String, int> _selectAcks = {};

  void installPolicy(CatalogMap manifest, {required String sessionId}) {
    this.sessionId = sessionId;
    revision = (manifest['revision'] as num?)?.toInt() ?? 1;
    final g0 = catalogList(manifest['groups']).first;
    groupStrategy = g0['strategy'] as String? ?? 'select';
    manifestMembers = catalogList(g0['members']);
    final desired = (g0['selected'] as num?)?.toInt();
    if (groupStrategy == 'select') {
      final selectedEntry = desired == null
          ? null
          : manifestMembers
                .where((m) => (m['slot']! as num).toInt() == desired)
                .firstOrNull;
      activeMember =
          selectedEntry != null && selectedEntry['prepared'] == true
          ? desired
          : null;
    } else {
      final firstPrepared = manifestMembers
          .where((m) => m['prepared'] == true)
          .firstOrNull;
      activeMember = (firstPrepared?['slot'] as num?)?.toInt();
    }
    _selectAcks.clear();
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
        'strategy': groupStrategy,
        'state': activeMember == null ? 'blocked' : 'ready',
        if (activeMember != null) 'active': activeMember,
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

  /// Refuses a command read from another session, revision or generation, as the core does.
  void _checkGuards(CatalogMap payload) {
    if (payload['session'] != sessionId) {
      throw PlatformException(code: 'policy_session_changed');
    }
    if (payload['revision'] != revision ||
        payload['expectedGroupGeneration'] != groupGen) {
      throw PlatformException(code: 'policy_revision_conflict');
    }
  }

  CatalogMap checkGroup(CatalogMap payload) {
    _checkGuards(payload);
    return snapshot();
  }

  CatalogMap selectMember(CatalogMap payload) {
    final reqId = payload['requestId'] as String?;
    if (payload['session'] == sessionId &&
        payload['revision'] == revision &&
        reqId != null &&
        _selectAcks[reqId] == groupGen) {
      return snapshot();
    }
    _checkGuards(payload);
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
    if (reqId != null && reqId.isNotEmpty) _selectAcks[reqId] = groupGen;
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

  Future<void> listen(int port) async {
    _listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
  }

  Future<void> freePort() async => _listener?.close();

  /// As a process does, frees its port before its exit is known.
  Future<void> _end(int code) async {
    if (_ended) return;
    _ended = true;
    unawaited(_output.close());
    await freePort();
    _exit.complete(code);
  }

  void crash() => unawaited(_end(1));

  @override
  late final IOSink stdin = _RuntimeCoreSink(
    (line) async {
      final req = catalogMap(jsonDecode(line));
      final method = req['method']! as String;
      final id = req['id'] as String?;
      final payload = catalogMap(req['payload'] ?? const {});
      try {
        final res = await _handler(method, payload);
        if (keepAliveOn.contains(method)) _keepAlive = true;
        if (res != null && !_output.isClosed) {
          _output.add(
            utf8.encode(
              '${jsonEncode({if (id != null) 'id': id, 'success': true, 'data': res})}\n',
            ),
          );
        }
      } on PlatformException catch (error) {
        if (!_output.isClosed) {
          _output.add(
            utf8.encode(
              '${jsonEncode({if (id != null) 'id': id, 'success': false, 'error': error.code, if (error.details != null) 'data': error.details})}\n',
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
    unawaited(_end(0));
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
