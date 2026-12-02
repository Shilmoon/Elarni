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

  // A backup is compiled into the selected server's tunnel, and the selection
  // follows the core to it: one whose own tunnel would run under other rules
  // is reached by a restart. What the rules say decides, not which routing
  // profile gives them.
  test('a server under the same rules stands behind the selected one, '
      'whichever routing profile gives them', () {
    CatalogMap route(
      String id,
      String site, {
      String geosite = '',
      bool enabled = true,
    }) => {
      'id': id,
      'enabled': enabled,
      'profile': {'Geositeurl': geosite},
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
    };
    DesktopCatalog made(String selected, {CatalogMap? settings}) =>
        DesktopCatalog(
          {
            'selectedNodeId': selected,
            'settings': ?settings,
            'profiles': [
              route('r1', 'full:example.com'),
              // What r1 says, with its keys in another order.
              {
                'profile': {'Geositeurl': '', 'Name': 'Second'},
                'routeModel': {
                  'dnsServers': ['1.1.1.1'],
                  'rules': [
                    {
                      'ips': <String>[],
                      'domains': ['full:example.com'],
                      'action': 'direct',
                    },
                  ],
                },
                'enabled': true,
                'id': 'r2',
              },
              route('r3', 'full:example.org'),
              route(
                'r4',
                'full:example.com',
                geosite: 'https://fixture.invalid/geosite.dat',
              ),
              route('off', 'full:example.com', enabled: false),
            ],
            'assignments': {
              'one': 'r1',
              'two': 'r2',
              'three': 'r3',
              'four': 'r4',
              'five': 'off',
            },
            'subscriptions': [
              {
                'id': 'one',
                'nodes': [server('a'), server('v4', 'ipv4')],
              },
              {
                'id': 'two',
                'nodes': [server('b')],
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
                'id': 'none',
                'nodes': [server('f')],
              },
            ],
          },
          (_, _) async => {},
          (_, _) => {},
        );
    final ids = ['a', 'v4', 'b', 'c', 'd', 'e', 'f'];
    List<String> backups(String selected, {CatalogMap? settings}) =>
        DesktopAutomation.coreBackups(
          automation(ids),
          made(selected, settings: settings),
        );
    // A server under another profile with the same rules stands in.
    expect(backups('a'), ['b']);
    expect(backups('b'), ['a']);
    // Other rules, or the same rules over other geofiles, are another tunnel.
    expect(backups('c'), isEmpty);
    expect(backups('d'), isEmpty);
    // A routing profile that is off is none, as for a subscription without one.
    expect(backups('e'), ['f']);
    expect(backups('f'), ['e']);
    // A server's own IP preference is the one the settings give the others.
    const both = {'profilePreferredIP': 'ipv4', 'preferredIP': 'ipv4'};
    expect(backups('a', settings: both), ['v4', 'b']);
    expect(backups('v4', settings: both), ['a', 'b']);
    // Not while the settings leave it to each profile, nor with another.
    expect(backups('v4'), isEmpty);
    expect(
      backups(
        'v4',
        settings: {'profilePreferredIP': 'ipv6', 'preferredIP': 'ipv6'},
      ),
      isEmpty,
    );
    // A core that runs servers of two profiles starts again once their rules
    // part: the one it started on no longer stands in for the selected one.
    bool changed(DesktopCatalog catalog) =>
        DesktopAutomation.coreServersChanged(
          ['a', 'b'],
          automation(ids),
          catalog,
          revised: (_) => false,
        );
    expect(changed(made('b')), isFalse);
    final parted = made('b');
    final second = parted.routes.firstWhere((route) => route['id'] == 'r2');
    (second['routeModel']! as Map)['dnsServers'] = ['9.9.9.9'];
    parted.data['profiles'] = [
      for (final route in parted.routes) route['id'] == 'r2' ? second : route,
    ];
    expect(changed(parted), isTrue);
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
    // Nor does one that got another routing profile than the selected server's.
    expect(changed(['a', ...ids], selected: 'a'), false);
    expect(changed(['a', ...ids], selected: 'a', localRoute: 'r'), true);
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

  // What compileProfile reports beside a config with failover servers, and
  // that config after prepareConfig.
  const compiled = {
    'balancer': 'elarni-failover',
    'members': [
      {'tag': 'proxy'},
      {'tag': 'elarni-failover-00000000000000b1', 'server': 0},
      // The compiler left the second server out: a copy of the first.
      {'tag': 'elarni-failover-00000000000000d3', 'server': 2},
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
            {'tag': 'elarni-failover-00000000000000b1', 'server': 7},
            {'tag': 'missing', 'server': 1},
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
}
