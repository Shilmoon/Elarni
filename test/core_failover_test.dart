import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';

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
      final result = DesktopAutomation.coreCandidates(catalog, ['b']).single['sameGeofiles']! as bool;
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
}
