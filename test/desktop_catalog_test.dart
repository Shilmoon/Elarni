import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/tunnel_channel.dart';

import 'catalog_backup_contract_test.dart' show fakeCatalogBackup;
import 'support/routing_explain_fixture.dart';
import 'support/subscription_domain.dart';

void main() {
  test('a new catalog requires a generated login for its local listeners', () {
    final first = DesktopCatalog.empty(), second = DesktopCatalog.empty();
    final catalog = DesktopCatalog(
      first,
      (method, payload) async => throw StateError(method),
      (operation, payload) => throw StateError(operation),
    )..validate();
    expect(catalog.settings.inboundAuthEnabled, isTrue);
    expect(catalog.settings.inboundCredentialsConfigured, isTrue);
    final login = catalogMap(first['inboundCredentials']);
    expect(login['username'], matches(RegExp(r'^[0-9a-f]{32}$')));
    expect(login['password'], matches(RegExp(r'^[0-9a-f]{32}$')));
    expect(second['inboundCredentials'], isNot(login));
    // Installs from before keep their listeners as they were.
    final upgraded = DesktopCatalog.empty()
      ..remove('inboundCredentials')
      ..['settings'] = const TunnelSettings(xrayTunEnabled: true).toMap();
    final kept = DesktopCatalog(
      upgraded,
      (method, payload) async => throw StateError(method),
      (operation, payload) => throw StateError(operation),
    )..validate();
    expect(kept.settings.inboundAuthEnabled, isFalse);
    expect(kept.data['inboundCredentials'], isNull);
  });

  test('geofiles prepared before originals were named get their path', () {
    const revision =
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    final data = DesktopCatalog.empty()
      ..['profiles'] = [
        {
          'id': 'old',
          'assetRevision': revision,
          'geofiles': [
            {'name': 'geoip', 'bytes': 10},
            {'name': 'geosite', 'bytes': 20},
          ],
        },
        {
          'id': 'new',
          'assetRevision': revision,
          'geofiles': [
            {'name': 'geoip', 'original': '/kept/geoip.original.dat'},
          ],
        },
        // Not a revision the core makes: no path is made from it.
        {
          'id': 'odd',
          'assetRevision': '../outside',
          'geofiles': [
            {'name': 'geoip'},
          ],
        },
      ];
    final catalog = DesktopCatalog(
      data,
      (method, payload) async => throw StateError(method),
      (operation, payload) => throw StateError(operation),
    );
    expect(catalog.backfillOriginals(r'C:\Cache\Elarni\assets', r'\'), isTrue);
    final routes = catalog.routes;
    expect(catalogList(routes[0]['geofiles']).map((file) => file['original']), [
      'C:\\Cache\\Elarni\\assets\\$revision\\geoip.original.dat',
      'C:\\Cache\\Elarni\\assets\\$revision\\geosite.original.dat',
    ]);
    expect(
      catalogList(routes[1]['geofiles']).single['original'],
      '/kept/geoip.original.dat',
    );
    expect(catalogList(routes[2]['geofiles']).single['original'], isNull);
    // Named once: a second pass changes nothing.
    expect(catalog.backfillOriginals('/cache', '/'), isFalse);
  });

  // A server test compiles one server. Its catalog used to be a JSON copy of the
  // whole catalog, made for every server of a bulk test.
  test('a server test gets a catalog of that server alone, without a copy', () {
    Map<String, Object?> node(String id) => {
      'id': id,
      'name': id,
      'format': 'xrayProfile',
      'config': {'tag': id},
    };
    final data = {
      ...DesktopCatalog.empty(),
      'selectedNodeId': 'a-1',
      'subscriptions': [
        {
          'id': 'a',
          'nodes': [node('a-1'), node('a-2')],
          'hiddenNodes': [node('a-3')],
        },
        {
          'id': 'b',
          'nodes': [node('b-1')],
        },
      ],
      'profiles': [
        {'id': 'route-a', 'enabled': true, 'assetRevision': 'ra'},
        {'id': 'route-b', 'enabled': true, 'assetRevision': 'rb'},
      ],
      'assignments': {'a': 'route-a', 'b': 'route-b'},
    };
    final before = jsonEncode(data);
    final catalog = DesktopCatalog(
      data,
      (method, payload) async => throw StateError(method),
      (operation, payload) => throw StateError(operation),
    );
    final settings = catalog.settings.copyWith(socksPort: 23456).toMap();
    final first = catalog.only('a-2', {
      'selectedNodeId': 'a-2',
      'settings': settings,
      'inboundCredentials': {'username': 'one', 'password': 'one'},
    });
    final second = catalog.only('b-1', {'selectedNodeId': 'b-1'});
    expect(first.selected, 'a-2');
    expect(first.settings.socksPort, 23456);
    expect(catalogMap(first.data['inboundCredentials'])['username'], 'one');
    expect(first.sources.map((source) => source['id']), ['a']);
    expect(
      [
        for (final source in first.sources)
          for (final item in catalogList(source['nodes'])) item['id'],
      ],
      ['a-2'],
    );
    expect(first.sources.single['hiddenNodes'], isEmpty);
    expect(first.routes.map((route) => route['id']), ['route-a']);
    expect(first.assignments['a'], 'route-a');
    // The server and its routing profile are the catalog's own, not copies.
    expect(
      identical(first.node('a-2')['config'], catalog.node('a-2')['config']),
      isTrue,
    );
    expect(second.selected, 'b-1');
    expect(second.routes.map((route) => route['id']), ['route-b']);
    expect(
      second.settings.socksPort,
      catalog.settings.socksPort,
      reason: 'one test changed the settings of another',
    );
    expect(jsonEncode(data), before, reason: 'a test changed the catalog');
    expect(
      () => catalog.only('missing', const {}),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'invalid_profile',
        ),
      ),
    );
  });

  group('a backup', () {
    CatalogMap node(String id, String address, {bool hideURL = false}) => {
      'id': id,
      'name': id,
      'format': 'xrayProfile',
      'config': {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'address': address, 'port': 443},
          },
        ],
      },
      if (hideURL) 'hideURL': true,
    };
    CatalogMap source(
      String id,
      String name,
      List<CatalogMap> nodes, {
      String? url,
      Object? hideURL,
    }) => {
      'id': id,
      'name': name,
      'url': ?url,
      'metadata': {'hideURL': ?hideURL},
      'nodes': nodes,
    };
    CatalogMap route(String id, {String? provider}) => {
      'id': id,
      'name': id,
      'profile': {'Name': id},
      'original': {'Name': id},
      'routeModel': <String, Object?>{},
      'enabled': true,
      'edited': false,
      'providerSubscriptionId': ?provider,
    };
    DesktopCatalog catalogOf(CatalogMap data) => DesktopCatalog(
      {...DesktopCatalog.empty(), ...data},
      (method, payload) async => throw StateError(method),
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogBackup' => fakeCatalogBackup(payload),
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            'decodeRouting' => {
              'import': {'profile': jsonDecode(payload['content']! as String)},
            },
            'mergeManagedRouting' => {'routeModel': <String, Object?>{}},
            _ => throw StateError(operation),
          },
    );
    Matcher refused(String code) => throwsA(
      isA<PlatformException>().having((error) => error.code, 'code', code),
    );

    // One subscription whose provider forbids backups, or that was never
    // updated, used to refuse the backup of everything else.
    test('leaves out and names the subscriptions it may not contain', () {
      final catalog = catalogOf({
        'selectedNodeId': 'forbidden-1',
        'subscriptions': [
          source('local', 'My servers', [
            node('local-1', 'local.example'),
          ], hideURL: false),
          source(
            'provider',
            'Allowed provider',
            [node('provider-1', 'allowed.example')],
            url: 'https://allowed.example/sub',
            hideURL: false,
          ),
          source(
            'forbidden',
            'No backups',
            [node('forbidden-1', 'forbidden.example')],
            url: 'https://forbidden.example/sub',
            hideURL: true,
          ),
          // A hidden import keeps its own local group, flagged per server.
          source('hidden', 'Hidden import', [
            node('hidden-1', 'hidden.example', hideURL: true),
          ]),
          // Never updated: whether its provider allows backups is unknown.
          source('fresh', 'Never updated', [
            node('fresh-1', 'fresh.example'),
          ], url: 'https://fresh.example/sub'),
        ],
        'profiles': [
          route('route-local'),
          route('route-provider', provider: 'provider'),
          route('route-forbidden', provider: 'forbidden'),
          route('route-fresh', provider: 'fresh'),
        ],
        'assignments': {
          'local': 'route-forbidden',
          'provider': 'route-provider',
          'forbidden': 'route-forbidden',
          'fresh': 'route-local',
        },
      })..validate();
      final (:document, :excluded) = catalog.backup();
      expect(excluded, [
        {'name': 'No backups', 'reason': 'sharing_disabled'},
        {'name': 'Hidden import', 'reason': 'sharing_disabled'},
        {'name': 'Never updated', 'reason': 'sharing_refresh_required'},
      ]);
      final subscriptions = catalogList(document['subscriptions']);
      expect(subscriptions.map((source) => source['id']), [
        'local',
        'provider',
      ]);
      // Nothing of a left-out subscription is in the file: no server, no
      // link, no routing profile of its provider.
      final text = jsonEncode(document);
      for (final private in [
        'forbidden.example',
        'hidden.example',
        'fresh.example',
        'route-forbidden',
        'route-fresh',
      ])
        expect(text, isNot(contains(private)), reason: private);
      // The selection was a left-out server, so the backup selects none.
      expect(document.containsKey('selectedNodeId'), isFalse);
      expect(catalogList(document['routes']).map((route) => route['id']), [
        'route-local',
        'route-provider',
      ]);
      expect(document['assignments'], {'provider': 'route-provider'});
      // The catalog itself is unchanged.
      expect(catalog.sources.length, 5);
      expect(catalog.selected, 'forbidden-1');

      final restored = catalogOf({})..restoreBackup(document);
      restored.validate();
      expect(restored.sources.map((source) => source['name']), [
        'My servers',
        'Allowed provider',
      ]);
      expect(restored.routes.length, 2);
      final provider = restored.sources.last['id'];
      expect(
        restored.routes.singleWhere(
          (route) => route['name'] == 'route-provider',
        )['id'],
        restored.assignments[provider],
      );
      expect(restored.assignments.length, 1);
    });

    test('keeps a selection the backup contains', () {
      final (:document, :excluded) = catalogOf({
        'selectedNodeId': 'local-1',
        'subscriptions': [
          source('local', 'My servers', [node('local-1', 'local.example')]),
          source('forbidden', 'No backups', [
            node('forbidden-1', 'forbidden.example'),
          ], hideURL: true),
        ],
      }).backup();
      expect(document['selectedNodeId'], 'local-1');
      expect(excluded.single['name'], 'No backups');
    });

    test('with nothing left to save still fails with the first refusal', () {
      expect(
        () => catalogOf({
          'subscriptions': [
            source(
              'forbidden',
              'No backups',
              [node('forbidden-1', 'forbidden.example')],
              url: 'https://forbidden.example/sub',
              hideURL: true,
            ),
            source('fresh', 'Never updated', [
              node('fresh-1', 'fresh.example'),
            ], url: 'https://fresh.example/sub'),
          ],
          // A left-out provider's routing profile is not left to save.
          'profiles': [route('route-forbidden', provider: 'forbidden')],
          'assignments': {'forbidden': 'route-forbidden'},
        }).backup(),
        refused('sharing_disabled'),
      );
      expect(
        () => catalogOf({
          'subscriptions': [
            source('fresh', 'Never updated', [
              node('fresh-1', 'fresh.example'),
            ], url: 'https://fresh.example/sub'),
          ],
        }).backup(),
        refused('sharing_refresh_required'),
      );
      // A routing profile of the user's own is worth saving alone.
      final (:document, :excluded) = catalogOf({
        'subscriptions': [
          source('fresh', 'Never updated', [
            node('fresh-1', 'fresh.example'),
          ], url: 'https://fresh.example/sub'),
        ],
        'profiles': [route('route-local')],
        'assignments': {'fresh': 'route-local'},
      }).backup();
      expect(document['subscriptions'], isEmpty);
      expect(catalogList(document['routes']).single['id'], 'route-local');
      expect(document['assignments'], isEmpty);
      expect(excluded.single['reason'], 'sharing_refresh_required');
      // An empty catalog has nothing left out and saves as before.
      expect(catalogOf({}).backup().excluded, isEmpty);
    });

    test('replaceNodeConfig requires refresh on unrefreshed remotes', () async {
      final edited = node('e', 'edited.example')['config']! as CatalogMap;
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'subscriptions': [
            source('local', 'Local', [node('local-1', 'local.example')]),
            source('provider', 'Allowed', [node('provider-1', 'ok.example')],
                url: 'https://ok.example/sub', hideURL: false),
            source('forbidden', 'Hidden', [node('forbidden-1', 'no.example')],
                url: 'https://no.example/sub', hideURL: true),
            source('fresh', 'Fresh', [node('fresh-1', 'fresh.example')],
                url: 'https://fresh.example/sub'),
          ],
        },
        (m, _) async => m == 'importClientProfiles'
            ? {'profiles': [{'format': 'xrayProfile', 'config': edited}]}
            : throw StateError(m),
        (op, payload) =>
            subscriptionDomain(op, payload) ?? (throw StateError(op)),
      );
      await expectLater(
        catalog.replaceNodeConfig('fresh-1', '{}'),
        refused('sharing_refresh_required'),
      );
      await expectLater(
        catalog.replaceNodeConfig('forbidden-1', '{}'),
        refused('sharing_disabled'),
      );
      for (final id in ['local-1', 'provider-1']) {
        await catalog.replaceNodeConfig(id, '{}');
        expect(catalog.node(id)['config'], edited);
      }
    });
  });

  test(
    'per-app server targets resolve to their server and survive a restore',
    () {
      final server = {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'address': 'nl.example.com', 'port': 443},
          },
        ],
      };
      final data = {
        ...DesktopCatalog.empty(),
        'subscriptions': [
          {
            'id': 'provider',
            'name': 'Provider',
            'nodes': [
              {
                'id': 'nl-4',
                'name': 'NL-4',
                'format': 'xrayProfile',
                'config': server,
              },
            ],
          },
        ],
      };
      final catalog = DesktopCatalog(
        data,
        (method, payload) async => throw StateError(method),
        (operation, payload) =>
            subscriptionDomain(operation, payload) ??
            switch (operation) {
              'catalogBackup' => fakeCatalogBackup(payload),
              'catalogIdentity' => {'identity': jsonEncode(payload)},
              'perAppRouting' => _perAppTargetStandIn(payload),
              _ => throw StateError(operation),
            },
      );
      const settings = TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: [
          'telegram.exe',
          'game.exe',
          'browser.exe',
          'steam.exe',
        ],
        perAppTargets: {
          'telegram.exe': 'node:nl-4',
          'game.exe': 'block',
          'browser.exe': 'proxy:socks5://127.0.0.1:1080',
        },
      );
      expect(catalog.perAppTargets(settings), [
        {'process': 'telegram.exe', 'target': 'server', 'server': server},
        {'process': 'game.exe', 'target': 'block'},
        {
          'process': 'browser.exe',
          'target': 'proxy',
          'proxy': 'socks5://127.0.0.1:1080',
        },
      ]);
      // Off keeps the targets but sends none, so a deleted server cannot block a connect.
      expect(
        catalog.perAppTargets(settings.copyWith(perAppMode: 'off')),
        isEmpty,
      );
      expect(
        () => catalog.perAppTargets(
          settings.copyWith(perAppTargets: {'telegram.exe': 'node:gone'}),
        ),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'per_app_target_missing',
          ),
        ),
      );
      // A restore gives servers new IDs; the targets follow them.
      data['settings'] = settings.toMap();
      catalog.restoreBackup(catalog.backup().document);
      final restored = catalog.sources.single;
      final id = catalogList(restored['nodes']).single['id']! as String;
      expect(id, isNot('nl-4'));
      expect(catalog.settings.perAppTargets['telegram.exe'], 'node:$id');
      expect(catalog.settings.perAppTargets['game.exe'], 'block');
    },
  );

  // The compiler refuses a chained per-app server without saying for which
  // rule, so the window said "an app" whichever of several it was.
  test('the per-app targets on a chained server are named in order', () {
    final fixture = _PerAppEligibilityFixture.load();
    final path1 = fixture.byName(
      'path 1: streamSettings.sockopt.dialerProxy wrapped and bare',
    );
    final malformed = fixture.byName('malformed server shapes are unchained');
    final servers1 = catalogMap(catalogMap(path1['payload'])['servers']);
    final malformedServers = catalogMap(
      catalogMap(malformed['payload'])['servers'],
    );
    final sharedChained = servers1['wrapped-chained'];
    var calls = 0;
    CatalogMap? lastPayload;
    CatalogMap replay(String operation, CatalogMap payload) {
      calls++;
      lastPayload = payload;
      return fixture.replay(operation, payload);
    }

    expect(
      DesktopCatalog.chainedPerAppTargets([
        {'process': 'plain.exe', 'target': 'server', 'server': servers1['wrapped-plain']},
        {'process': 'telegram.exe', 'target': 'server', 'server': sharedChained},
        {'process': 'game.exe', 'target': 'block'},
        {'process': 'discord.exe', 'target': 'server', 'server': sharedChained},
        {'process': 'steam.exe', 'target': 'server', 'server': servers1['bare-chained']},
        {'process': 'empty.exe', 'target': 'server', 'server': malformedServers['empty-outbounds']},
      ], domain: replay),
      ['telegram.exe', 'discord.exe', 'steam.exe'],
    );
    expect(calls, 1);
    // Shared server object is deduplicated into one entry in payload['servers'].
    expect(catalogMap(lastPayload!['servers']).length, 4);
    expect(catalogList(lastPayload!['rules']).length, 5);

    // Empty targets and non-server targets short-circuit without calling FFI.
    expect(
      DesktopCatalog.chainedPerAppTargets(
        const [],
        domain: (op, _) => throw StateError('unexpected $op'),
      ),
      isEmpty,
    );
    expect(
      DesktopCatalog.chainedPerAppTargets(
        const [
          {'process': 'game.exe', 'target': 'block'},
          {'process': 'curl.exe', 'target': 'proxy', 'proxy': 'socks5://127.0.0.1:2080'},
        ],
        domain: (op, _) => throw StateError('unexpected $op'),
      ),
      isEmpty,
    );

    final error = desktopError(
      'per_app_target_chained',
      missing: ['telegram.exe'],
    );
    expect(error.details, ['telegram.exe']);
    // Other codes keep their details as before.
    expect(desktopError('busy', missing: ['telegram.exe']).details, isNull);
  });

  // Per-app settings stay on the device, so a backup made on another catalog
  // holds none of the IDs their server targets name. Such a target kept its
  // old ID, and every Connect failed, although the same server came back.
  group('a restore of a backup made elsewhere', () {
    CatalogMap node(String id, String host) => {
      'id': id,
      'name': id,
      'format': 'xrayProfile',
      'config': {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'address': host, 'port': 443},
          },
        ],
      },
    };
    CatalogMap source(
      String id,
      List<CatalogMap> nodes, [
      List<CatalogMap> hidden = const [],
    ]) => {
      'id': id,
      'name': id,
      'status': 'ready',
      'metadata': {'hideURL': false},
      'nodes': nodes,
      'hiddenNodes': hidden,
    };
    var identities = 0;
    DesktopCatalog catalogOf(
      List<CatalogMap> sources, [
      Map<String, String> targets = const {},
    ]) => DesktopCatalog(
      {
        ...DesktopCatalog.empty(),
        'subscriptions': sources,
        'settings': TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: targets.keys.toList(),
          perAppTargets: targets,
        ).toMap(),
      },
      (method, payload) async => throw StateError(method),
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogBackup' => fakeCatalogBackup(payload),
            'catalogIdentity' => () {
              identities++;
              // As the core refuses a configuration it cannot read.
              if (jsonEncode(payload).contains('broken.example'))
                throw desktopError('invalid_routing');
              return {'identity': jsonEncode(payload)};
            }(),
            'perAppRouting' => _perAppTargetStandIn(payload),
            _ => throw StateError(operation),
          },
    );
    String restoredID(DesktopCatalog catalog, String name) =>
        [
              for (final source in catalog.sources) ...[
                ...catalogList(source['nodes']),
                ...catalogList(source['hiddenNodes'] ?? []),
              ],
            ].singleWhere((node) => node['name'] == name)['id']!
            as String;

    test('points a per-app target at the same server from the backup', () {
      final device = catalogOf(
        [
          source('mine', [
            node('device-a', 'a.example'),
            node('device-h', 'h.example'),
          ]),
        ],
        {
          'telegram.exe': 'node:device-a',
          'game.exe': 'node:device-h',
          'mail.exe': 'direct',
        },
      );
      // The same servers under other IDs: a.example hidden in the first
      // subscription and shown twice in the second, h.example only hidden.
      final backup = catalogOf([
        source(
          'first',
          [node('other-c', 'c.example')],
          [node('other-a-hidden', 'a.example'), node('other-h', 'h.example')],
        ),
        source('second', [
          node('other-a', 'a.example'),
          node('other-a-copy', 'a.example'),
        ]),
      ]).backup().document;
      device.restoreBackup(backup);
      final targets = device.settings.perAppTargets;
      // The first shown server with that configuration, not a hidden one.
      expect(targets['telegram.exe'], 'node:${restoredID(device, 'other-a')}');
      // A server only hidden in the backup is no target: per-app routing
      // compiles shown servers alone, so every Connect would fail for it.
      expect(targets['game.exe'], 'routing');
      expect(targets['mail.exe'], 'direct');
      expect(device.settings.perAppProcesses, [
        'telegram.exe',
        'game.exe',
        'mail.exe',
      ]);
      // What Connect checks: no target names a server that is not there.
      expect(device.missingPerAppTargets(device.settings), isEmpty);
      expect(
        device
            .perAppTargets(device.settings)
            .map((target) => [target['process'], target['target']]),
        [
          ['telegram.exe', 'server'],
          ['game.exe', 'routing'],
          ['mail.exe', 'direct'],
        ],
      );
    });

    test('of the device itself follows visible backup IDs without comparing '
        'configurations, and never maps per-app targets onto hidden nodes', () {
      final catalog = catalogOf(
        [
          source(
            'mine',
            [node('device-a', 'a.example'), node('device-b', 'b.example')],
            [node('device-h', 'h.example')],
          ),
        ],
        {
          'telegram.exe': 'node:device-a',
          'browser.exe': 'node:device-b',
          'game.exe': 'node:device-h',
          'mail.exe': 'direct',
        },
      );
      final backup = catalog.backup().document;
      identities = 0;
      catalog.restoreBackup(backup);
      expect(catalog.settings.perAppTargets, {
        'telegram.exe': 'node:${restoredID(catalog, 'device-a')}',
        'browser.exe': 'node:${restoredID(catalog, 'device-b')}',
        // Even though device-h kept the same backup ID in hiddenNodes,
        // per-app targets must never point at a hidden node.
        'game.exe': 'routing',
        'mail.exe': 'direct',
      });
      expect(catalog.missingPerAppTargets(catalog.settings), isEmpty);
      expect(
        catalog.perAppTargets(catalog.settings).map((t) => [t['process'], t['target']]),
        [
          ['telegram.exe', 'server'],
          ['browser.exe', 'server'],
          ['game.exe', 'routing'],
          ['mail.exe', 'direct'],
        ],
      );
      // Visible same-device nodes match by direct ID without identity fallback;
      // only the hidden target fell through to check whether a visible copy existed.
      final visibleOnly = catalogOf(
        [
          source('mine', [
            node('device-a', 'a.example'),
            node('device-b', 'b.example'),
          ]),
        ],
        {'telegram.exe': 'node:device-a', 'browser.exe': 'node:device-b'},
      );
      final visibleBackup = visibleOnly.backup().document;
      identities = 0;
      visibleOnly.restoreBackup(visibleBackup);
      expect(identities, 0);
    });

    test(
      'perAppTargetEligibility replays the shared Rust golden fixture and validates schemaVersion',
      () {
        final fixture = _PerAppEligibilityFixture.load();
        expect(fixture.cases.length, greaterThanOrEqualTo(14));

        for (final entry in fixture.cases) {
          final name = entry['name']! as String;
          final payload = catalogMap(entry['payload']);
          final servers = catalogMap(payload['servers']);
          final rules = catalogList(payload['rules']);
          final response = catalogMap(entry['response']);
          var calls = 0;
          final decoded = DesktopCatalog.perAppTargetEligibility(
            servers: servers,
            rules: rules,
            domain: (operation, sent) {
              calls++;
              expect(operation, 'perAppTargetEligibility', reason: name);
              expect(sent, {'servers': servers, 'rules': rules}, reason: name);
              return response;
            },
          );
          expect(calls, rules.isEmpty ? 0 : 1, reason: name);
          expect(decoded.chained, response['chained'], reason: name);
          expect(decoded.missing, response['missing'], reason: name);
          expect(
            decoded.chainedServers,
            response['chainedServers'],
            reason: name,
          );

          // Replay existing-server rules through DesktopCatalog.chainedPerAppTargets
          // and DesktopCatalog.chainedPerAppTargetRules in a single batched call.
          final existingTargets = <CatalogMap>[
            for (final rule in rules)
              if (servers.containsKey(rule['serverId']))
                {
                  'process': rule['id']! as String,
                  'target': 'server',
                  'server': servers[rule['serverId']],
                },
          ];
          var targetCalls = 0;
          final targetChained = DesktopCatalog.chainedPerAppTargets(
            existingTargets,
            domain: (op, sent) {
              targetCalls++;
              return fixture.replay(op, sent);
            },
          );
          expect(targetCalls, existingTargets.isEmpty ? 0 : 1, reason: name);
          expect(targetChained, response['chained'], reason: name);

          final catalog = DesktopCatalog(
            {
              ...DesktopCatalog.empty(),
              'subscriptions': [
                {
                  'id': 'sub',
                  'nodes': [
                    for (final MapEntry(:key, :value) in servers.entries)
                      {
                        'id': key,
                        'name': key,
                        'format': 'xrayProfile',
                        'config': value,
                      },
                  ],
                },
              ],
            },
            (method, _) async => throw StateError(method),
            fixture.replay,
          );
          // TunnelSettings perAppTargets is keyed by unique process name.
          final targetMap = <String, String>{
            for (final rule in rules)
              rule['id']! as String: 'node:${rule['serverId']}',
          };
          final active = TunnelSettings(
            xrayTunEnabled: true,
            perAppMode: 'bypass',
            perAppProcesses: targetMap.keys.toList(),
            perAppTargets: targetMap,
          );
          expect(
            catalog.chainedPerAppTargetRules(active),
            response['chained'],
            reason: name,
          );
          expect(
            catalog.chainedPerAppTargetRules(active.copyWith(perAppMode: 'off')),
            isEmpty,
            reason: '$name off',
          );
        }

        for (final bad in <CatalogMap>[
          {'chained': <String>[], 'missing': <String>[], 'chainedServers': <String>[]},
          {'schemaVersion': 2, 'chained': <String>[], 'missing': <String>[], 'chainedServers': <String>[]},
          {'schemaVersion': '1', 'chained': <String>[], 'missing': <String>[], 'chainedServers': <String>[]},
          {'schemaVersion': 1, 'chained': 'not-a-list', 'missing': <String>[], 'chainedServers': <String>[]},
          {'schemaVersion': 1, 'chained': [1], 'missing': <String>[], 'chainedServers': <String>[]},
          {'schemaVersion': 1, 'chained': <String>[], 'missing': [null], 'chainedServers': <String>[]},
          {'schemaVersion': 1, 'chained': <String>[], 'missing': <String>[], 'chainedServers': [true]},
        ]) {
          expect(
            () => DesktopCatalog.decodePerAppTargetEligibility(bad),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'invalid_configuration',
              ),
            ),
          );
        }
        expect(
          domainFailureCode('perAppTargetEligibility', StateError('bad')),
          'invalid_configuration',
        );
      },
    );

    // A rule left on a server that is not there failed every Connect; with no
    // target at all, Bypass would send its app around the VPN.
    test('gives the routing target to an app whose server the backup does '
        'not have, or that named none', () {
      final device = catalogOf(
        [
          source('mine', [
            node('device-a', 'a.example'),
            node('device-b', 'b.example'),
          ]),
        ],
        {
          'telegram.exe': 'node:device-a',
          'browser.exe': 'node:device-b',
          'steam.exe': 'node:missing-before',
          'mail.exe': 'direct',
        },
      );
      final backup = catalogOf([
        source('other', [node('other-a', 'a.example')]),
      ]).backup().document;
      device.restoreBackup(backup);
      expect(device.settings.perAppTargets, {
        'telegram.exe': 'node:${restoredID(device, 'other-a')}',
        // The backup has no b.example.
        'browser.exe': 'routing',
        // This server was gone before the restore.
        'steam.exe': 'routing',
        'mail.exe': 'direct',
      });
      expect(device.settings.perAppProcesses, [
        'telegram.exe',
        'browser.exe',
        'steam.exe',
        'mail.exe',
      ]);
    });

    test('a configuration the core cannot read matches no server, and the '
        'restore goes on', () {
      final device = catalogOf(
        [
          source('mine', [
            node('device-a', 'a.example'),
            node('device-x', 'broken.example'),
          ]),
        ],
        {'telegram.exe': 'node:device-a', 'game.exe': 'node:device-x'},
      );
      // It stands first, so a failure on it would also hide the server after
      // it.
      final backup = catalogOf([
        source('other', [
          node('other-x', 'broken.example'),
          node('other-a', 'a.example'),
        ]),
      ]).backup().document;
      device.restoreBackup(backup);
      expect(device.settings.perAppTargets, {
        'telegram.exe': 'node:${restoredID(device, 'other-a')}',
        'game.exe': 'routing',
      });
      expect(device.settings.perAppProcesses, ['telegram.exe', 'game.exe']);
    });

    // Only the core's refusal means a server matches none. Any other error
    // turned the app's server into the routing rules without a trace.
    test('an error other than the core refusing a configuration fails the '
        'restore', () {
      final device = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'subscriptions': [
            source('mine', [node('device-a', 'a.example')]),
          ],
          'settings': TunnelSettings(
            xrayTunEnabled: true,
            perAppMode: 'bypass',
            perAppProcesses: ['telegram.exe'],
            perAppTargets: {'telegram.exe': 'node:device-a'},
          ).toMap(),
        },
        (method, payload) async => throw StateError(method),
        (operation, payload) => throw StateError('$operation fixture'),
      );
      final backup = catalogOf([
        source('other', [node('other-a', 'a.example')]),
      ]).backup().document;
      expect(
        () => device.restoreBackup(backup),
        throwsA(
          isA<StateError>().having(
            (error) => error.message,
            'message',
            'catalogIdentity fixture',
          ),
        ),
      );
    });
  });

  // Connect names the apps whose server is gone, so the user knows which rule
  // to fix; the rules travel in the error's details, the text stays English.
  test('a per-app server that is gone names its rules in the error', () {
    final catalog = DesktopCatalog(
      {
        ...DesktopCatalog.empty(),
        'subscriptions': [
          {
            'id': 'provider',
            'name': 'Provider',
            'nodes': [
              {
                'id': 'nl-4',
                'name': 'NL-4',
                'format': 'xrayProfile',
                'config': {'protocol': 'vless'},
              },
            ],
          },
        ],
      },
      (method, payload) async => throw StateError(method),
      (operation, payload) => throw StateError(operation),
    );
    const settings = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: [
        'telegram.exe',
        'children:C:/Games/game.exe',
        'browser.exe',
        'steam.exe',
      ],
      perAppTargets: {
        'telegram.exe': 'node:gone',
        'children:C:/Games/game.exe': 'node:also-gone',
        'browser.exe': 'node:nl-4',
        'steam.exe': 'direct',
      },
    );
    expect(
      () => catalog.perAppTargets(settings),
      throwsA(
        isA<PlatformException>()
            .having((error) => error.code, 'code', 'per_app_target_missing')
            .having((error) => error.details, 'details', [
              'telegram.exe',
              'children:C:/Games/game.exe',
            ])
            .having(
              (error) => error.message,
              'message',
              desktopError('per_app_target_missing').message,
            ),
      ),
    );
    // A subscription refresh compares these before and after.
    expect(catalog.missingPerAppTargets(settings), [
      'telegram.exe',
      'children:C:/Games/game.exe',
    ]);
    // Off sends no target, so none is missing.
    expect(
      catalog.missingPerAppTargets(settings.copyWith(perAppMode: 'off')),
      isEmpty,
    );
    expect(
      catalog.missingPerAppTargets(
        settings.copyWith(
          perAppTargets: {'browser.exe': 'node:nl-4', 'steam.exe': 'direct'},
        ),
      ),
      isEmpty,
    );
  });

  // A refresh while the tunnel is down says once that it took a per-app
  // server: only for a rule whose server was there before it.
  test('the per-app rules a change left without their server', () {
    DesktopCatalog catalog(List<String> nodes, TunnelSettings settings) =>
        DesktopCatalog(
          {
            ...DesktopCatalog.empty(),
            'settings': settings.toMap(),
            'subscriptions': [
              {
                'id': 'provider',
                'name': 'Provider',
                'nodes': [
                  for (final id in nodes)
                    {
                      'id': id,
                      'name': id,
                      'format': 'xrayProfile',
                      'config': {'protocol': 'vless'},
                    },
                ],
              },
            ],
          },
          (method, payload) async => throw StateError(method),
          (operation, payload) => throw StateError(operation),
        );
    const settings = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: ['telegram.exe', 'game.exe', 'steam.exe'],
      perAppTargets: {
        'telegram.exe': 'node:nl-4',
        'game.exe': 'node:gone',
        'steam.exe': 'node:de-1',
      },
    );
    final before = catalog(['nl-4', 'de-1'], settings);
    expect(before.missingPerAppTargets(before.settings), ['game.exe']);
    // The same servers: game.exe was missing before too.
    expect(
      catalog(['nl-4', 'de-1'], settings).perAppTargetsGoneSince(before),
      isEmpty,
    );
    final refreshed = catalog(['de-1'], settings);
    expect(refreshed.missingPerAppTargets(refreshed.settings), [
      'telegram.exe',
      'game.exe',
    ]);
    // game.exe's server was already gone.
    expect(refreshed.perAppTargetsGoneSince(before), ['telegram.exe']);
    expect(refreshed.perAppTargetsGoneSince(refreshed), isEmpty);
    final off = settings.copyWith(perAppMode: 'off');
    expect(
      catalog(['de-1'], off).perAppTargetsGoneSince(catalog(['nl-4'], off)),
      isEmpty,
    );
    // Retargeting an app from chained server A to chained server B is newly chained.
    final eligibilityFixture = _PerAppEligibilityFixture.load();
    final chainedConfig = catalogMap(
      catalogMap(
        eligibilityFixture.byName(
          'path 1: streamSettings.sockopt.dialerProxy wrapped and bare',
        )['payload'],
      )['servers'],
    )['wrapped-chained'];
    DesktopCatalog chainedCat(String id) => DesktopCatalog({
      ...DesktopCatalog.empty(),
      'settings': settings.copyWith(perAppProcesses: ['telegram.exe'], perAppTargets: {'telegram.exe': 'node:$id'}).toMap(),
      'subscriptions': [{'id': 'sub', 'nodes': [for (final n in ['a', 'b']) {'id': n, 'name': n, 'format': 'xrayProfile', 'config': chainedConfig}]}],
    }, (m, p) async => throw StateError(m), eligibilityFixture.replay);
    expect(chainedCat('a').perAppTargetsChainedSince(chainedCat('a')), isEmpty);
    expect(chainedCat('b').perAppTargetsChainedSince(chainedCat('a')), ['telegram.exe']);
  });

  // A per-app server whose name does not resolve is closed in the tunnel;
  // the window says that app has no network.
  test('an endpoint of a server only per-app routing uses', () {
    CatalogMap outbound(String tag, String protocol) => {
      'tag': tag,
      'protocol': protocol,
      'settings': {
        'vnext': [
          {'address': '$tag.example', 'port': 443},
        ],
      },
    };
    // elarni1- is chosen beside a profile's own elarni- tags, such as one
    // that looks like the compiler's.
    String own(String prefix) =>
        prefix == 'elarni-' ? 'provider-app' : 'elarni-app-0';
    CatalogMap config(String prefix) => {
      'outbounds': [
        outbound('proxy', 'vless'),
        outbound(own(prefix), 'vless'),
        {'tag': '${prefix}direct', 'protocol': 'freedom'},
        outbound('${prefix}app-0', 'vless'),
        outbound('${prefix}app-1', 'socks'),
        {
          'tag': 'elarni-apps-0',
          'protocol': 'loopback',
          'settings': {'inboundTag': 'elarni-apps-0'},
        },
      ],
      'routing': {
        'rules': [
          {'ruleTag': 'elarni-per-app-dns', 'outboundTag': 'elarni-apps-0'},
          {
            'ruleTag': 'elarni-per-app-listed-0',
            'outboundTag': '${prefix}app-0',
          },
          {
            'ruleTag': 'elarni-per-app-listed-1',
            'outboundTag': '${prefix}direct',
          },
          {'ruleTag': 'elarni-per-app-other', 'outboundTag': 'elarni-apps-0'},
          {'ruleTag': 'provider-rule', 'outboundTag': own(prefix)},
          {'outboundTag': 'proxy'},
        ],
      },
    };
    String path(int index) => '/outbounds/$index/settings/vnext/0/address';
    for (final prefix in ['elarni-', 'elarni1-']) {
      final compiled = config(prefix);
      expect(perAppOnlyEndpoint(compiled, [path(3)]), isTrue, reason: prefix);
      expect(
        perAppOnlyEndpoint(compiled, [path(0), path(3)]),
        isTrue,
        reason: prefix,
      );
      // The selected server, the profile's own outbounds, and those no
      // listed app's rule sends to.
      expect(
        perAppOnlyEndpoint(compiled, [
          path(0),
          path(1),
          path(2),
          path(4),
          path(5),
        ]),
        isFalse,
        reason: prefix,
      );
      expect(perAppOnlyEndpoint(compiled, []), isFalse, reason: prefix);
      expect(
        perAppOnlyEndpoint(compiled, ['/outbounds/99/address', 'host']),
        isFalse,
        reason: prefix,
      );
    }
    // Without per-app routing there is no such rule.
    expect(
      perAppOnlyEndpoint(
        {
          'outbounds': config('elarni-')['outbounds'],
          'routing': {'rules': []},
        },
        [path(3)],
      ),
      isFalse,
    );
    // The compiler may name them by 16 hex digits of the target instead,
    // with "-N" after a name that would repeat.
    final hashed = {
      'outbounds': [
        outbound('proxy', 'vless'),
        outbound('elarni-app-9f86d081884c7d65', 'vless'),
        outbound('elarni2-app-9f86d081884c7d65-1', 'vless'),
        outbound('elarni-app-gateway', 'vless'),
        outbound('elarni-app-4e07408562bedb8b', 'vless'),
      ],
      'routing': {
        'rules': [
          {
            'ruleTag': 'elarni-per-app-listed-0',
            'outboundTag': 'elarni-app-9f86d081884c7d65',
          },
          {
            'ruleTag': 'elarni-per-app-listed-1',
            'outboundTag': 'elarni2-app-9f86d081884c7d65-1',
          },
          {
            'ruleTag': 'elarni-per-app-listed-2',
            'outboundTag': 'elarni-app-gateway',
          },
          {
            'ruleTag': 'provider-rule',
            'outboundTag': 'elarni-app-4e07408562bedb8b',
          },
          {'outboundTag': 'proxy'},
        ],
      },
    };
    expect(perAppOnlyEndpoint(hashed, [path(1)]), isTrue);
    expect(perAppOnlyEndpoint(hashed, [path(2)]), isTrue);
    // No hex after "app-", or only the profile's own rule sends to it.
    expect(perAppOnlyEndpoint(hashed, [path(3)]), isFalse);
    expect(perAppOnlyEndpoint(hashed, [path(4)]), isFalse);
    expect(perAppOnlyEndpoint(hashed, [path(0)]), isFalse);
  });

  // Bulk tests cap probes per SNI, the name TSPU counts handshakes by.
  test('each server names the SNI its probes handshake with', () {
    CatalogMap node(String id, CatalogMap outbound) => {
      'id': id,
      'name': id,
      'format': 'xrayProfile',
      'config': {
        'outbounds': [outbound],
      },
    };
    final catalog = DesktopCatalog(
      {
        ...DesktopCatalog.empty(),
        'subscriptions': [
          {
            'id': 'provider',
            'name': 'Provider',
            'nodes': [
              node('reality', {
                'protocol': 'vless',
                'settings': {'address': '192.0.2.1', 'port': 443},
                'streamSettings': {
                  'security': 'reality',
                  'realitySettings': {'serverName': 'Shared.Example'},
                },
              }),
              node('tls', {
                'protocol': 'trojan',
                'settings': {
                  'servers': [
                    {'address': '192.0.2.2', 'port': 443},
                  ],
                },
                'streamSettings': {
                  'security': 'tls',
                  'tlsSettings': {'serverName': 'shared.example'},
                },
              }),
              // TLS without a server name sends the address as its SNI.
              node('address', {
                'protocol': 'vmess',
                'settings': {
                  'vnext': [
                    {'address': 'Address.Example', 'port': 443},
                  ],
                },
                'streamSettings': {'security': 'tls'},
              }),
              // Without TLS there is no SNI to count.
              node('plain', {
                'protocol': 'vless',
                'settings': {'address': '192.0.2.3', 'port': 80},
              }),
              // ShadowQUIC has no stream settings; its name is in its own.
              node('shadowquic', {
                'protocol': 'shadowquic',
                'settings': {
                  'address': '192.0.2.4',
                  'port': 443,
                  'serverName': 'Shared.Example',
                },
              }),
            ],
          },
        ],
      },
      (method, payload) async => throw StateError(method),
      // profileEndpoints as the domain answers with normalized probeLanes.
      (operation, payload) => switch (operation) {
        'profileEndpoints' => () {
          final outbound = catalogList(
            catalogMap(payload['config'])['outbounds'],
          ).single;
          final settings = catalogMap(outbound['settings']);
          final server = catalogList(
            settings['vnext'] ?? settings['servers'] ?? [],
          ).firstOrNull;
          final host = (settings['address'] ?? server!['address']) as String;
          final lanes = switch (host) {
            '192.0.2.1' => ['shared.example', '192.0.2.1'],
            '192.0.2.2' => ['192.0.2.2', 'shared.example'],
            'Address.Example' => ['address.example'],
            '192.0.2.3' => ['192.0.2.3'],
            '192.0.2.4' => ['shared.example', '192.0.2.4', 'shared.example'],
            _ => throw StateError(host),
          };
          return {'endpoints': <Object?>[], 'probeLanes': lanes};
        }(),
        _ => throw StateError(operation),
      },
    );
    final nodes = catalogList(
      catalogList(catalog.snapshot()['subscriptions']).single['nodes'],
    );
    expect(nodes.map((node) => node['probeKeys']), [
      ['192.0.2.1', 'shared.example'],
      ['192.0.2.2', 'shared.example'],
      ['address.example'],
      ['192.0.2.3'],
      ['192.0.2.4', 'shared.example'],
    ]);
  });

  group('provider message lines', () {
    CatalogMap line(String name) => {
      'format': 'xrayProfile',
      'name': name,
      'config': {
        'outbounds': [
          {
            'protocol': 'socks',
            'settings': {'address': '$name.example', 'port': 1080},
          },
        ],
      },
    };
    late List<CatalogMap> feed;
    late List<String> notices;
    final sourceURLs = <Object?>[];
    DesktopCatalog catalog(String url) =>
        DesktopCatalog(
          DesktopCatalog.empty(),
          (method, payload) async {
            if (method == 'importClientProfiles') {
              sourceURLs.add(payload['sourceURL']);
            }
            return switch (method) {
              'fetchSubscription' => {
                'body': 'feed',
                'headers': {},
                'url': payload['url'],
              },
              'importClientProfiles' => {
                'profiles': feed,
                if (notices.isNotEmpty) 'notices': notices,
              },
              _ => throw StateError(method),
            };
          },
          (operation, payload) =>
              subscriptionDomain(operation, payload) ??
              switch (operation) {
                'catalogIdentity' ||
                'catalogStableIdentity' => {'identity': jsonEncode(payload)},
                _ => throw StateError(operation),
              },
        )..putSource({
          'id': 'feed',
          'name': 'Feed',
          'url': url,
          'format': 'source',
          'status': 'ready',
          'nodes': <CatalogMap>[],
        });
    SubscriptionGroup shown(DesktopCatalog catalog) =>
        SubscriptionGroup.fromMap(
          catalogList(catalog.snapshot()['subscriptions']).single,
        );

    test('are the notices the core returns, beside the servers', () async {
      sourceURLs.clear();
      feed = [line('DE-1'), line('NL-1')];
      notices = ['📊 10GB left', 'Device limit reached'];
      final subscriptions = catalog('https://sub.example/feed');
      expect(await subscriptions.refresh('feed'), isNull);
      // The core applies its feed-host rule to the URL desktop fetched.
      expect(sourceURLs, ['https://sub.example/feed']);
      final group = shown(subscriptions);
      expect(group.notices, ['📊 10GB left', 'Device limit reached']);
      expect(subscriptions.source('feed')['notices'], hasLength(2));
      expect([for (final node in group.nodes) node.name], ['DE-1', 'NL-1']);
      // A refresh the user did not start as an import selects nothing (D-6).
      expect(subscriptions.selected, isNull);
    });

    test('alone refresh a subscription to no server, and the next refresh '
        'replaces them', () async {
      feed = [];
      notices = ['Device limit reached', '✖ Package Ended'];
      final subscriptions = catalog('https://sub.example/feed');
      expect(await subscriptions.refresh('feed'), isNull);
      expect(subscriptions.source('feed')['status'], 'ready');
      expect(shown(subscriptions).nodes, isEmpty);
      expect(shown(subscriptions).notices, [
        'Device limit reached',
        '✖ Package Ended',
      ]);
      expect(subscriptions.selected, isNull);
      feed = [line('DE-1')];
      notices = ['📊 9GB left'];
      await subscriptions.refresh('feed');
      expect(shown(subscriptions).notices, ['📊 9GB left']);
      expect(shown(subscriptions).nodes, hasLength(1));
      notices = [];
      await subscriptions.refresh('feed');
      expect(subscriptions.source('feed').containsKey('notices'), isFalse);
      expect(shown(subscriptions).notices, isEmpty);
    });

    test('pasted by hand are servers', () async {
      sourceURLs.clear();
      feed = [line('📊 10GB left')];
      notices = [];
      final subscriptions = catalog('https://sub.example/feed');
      final local = await subscriptions.importLocal(
        'socks://127.0.0.1:1080#📊 10GB left',
      );
      // No feed URL: the core keeps every line a server.
      expect(sourceURLs, [null]);
      expect([for (final node in local.added) node['name']], ['📊 10GB left']);
      expect(subscriptions.source(local.id).containsKey('notices'), isFalse);
    });
  });

  test('a refresh that drops the selected server selects the next', () async {
    CatalogMap server(String name) => {
      'format': 'xrayProfile',
      'name': name,
      'config': {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'address': '$name.example', 'port': 443, 'id': name},
          },
        ],
      },
    };
    var feed = [server('a'), server('b')];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {'profiles': feed},
        _ => throw StateError(method),
      },
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            'catalogStableIdentity' => {'identity': jsonEncode(payload)},
            _ => throw StateError(operation),
          },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    await catalog.refresh('feed');
    final nodes = catalogList(catalog.source('feed')['nodes']);
    final removed = nodes.first['id']! as String;
    catalog.data['selectedNodeId'] = removed;
    // The window says the server changed only when the refresh replaced it.
    await catalog.refresh('feed');
    expect(catalog.replacedSelection(removed), isFalse);
    feed = [server('b')];
    await catalog.refresh('feed');
    expect(catalog.selected, nodes.last['id']);
    expect(catalog.replacedSelection(removed), isTrue);
    expect(catalog.replacedSelection(null), isFalse);
    expect(catalog.replacedSelection(catalog.selected), isFalse);
    catalog.data['selectedNodeId'] = null;
    expect(catalog.replacedSelection(removed), isFalse);
  });

  // A resolver's own sites only choose who answers a name, as the domestic
  // resolver's do: a file that lacks their lists is read as empty ones.
  test('resolver sites are passed through to geodataRequirements', () {
    CatalogMap? captured;
    final routeModel = {
      'rules': [{'action': 'proxy', 'domains': ['geosite:youtube'], 'ips': <String>[]}],
      'dnsPolicy': {
        'remote': {'address': '1.1.1.1'},
        'domestic': {'address': '8.8.8.8'},
        'lookups': [{'address': '1.1.1.1'}, {'address': '8.8.8.8', 'domains': ['geosite:category-ru']}],
      },
    };
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) {
        expect(operation, 'geodataRequirements');
        captured = payload;
        return {'schemaVersion': 1, 'selectors': ['geosite:youtube'], 'optional': ['geosite:category-ru'], 'lists': ['geosite:category-ru', 'geosite:youtube'], 'hasExternal': false, 'digest': 'resolver-lookups-digest'};
      },
    );
    final req = DesktopAutomation.geodataRequirements(catalog, {'id': 'r', 'enabled': true, 'routeModel': routeModel});
    expect(captured?['routeModel'], routeModel);
    expect(captured?['includeRelated'], isFalse);
    expect(req.selectors, ['geosite:youtube']);
    expect(req.optional, ['geosite:category-ru']);
  });

  // Only the user turns System DNS on: their own save of a profile keeps its
  // names; an import or a provider's profile has the decoder drop them.
  test('only the user\'s own save keeps System DNS names', () {
    final kept = <bool>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => switch (operation) {
        'decodeRouting' => () {
          kept.add(payload['keepSystemDns'] == true);
          return {
            'import': {
              'action': 'add',
              'profile': jsonDecode(payload['content']! as String),
            },
          };
        }(),
        'mergeManagedRouting' => {'routeModel': <String, Object?>{}},
        _ => throw StateError(operation),
      },
    );
    final id = catalog.importRouting(jsonEncode({'Name': 'Mine'}))!;
    catalog.importRouting(jsonEncode({'Name': 'Mine'}), update: id);
    catalog.putSource({'id': 'feed', 'name': 'Feed', 'nodes': <Object?>[]});
    catalog.importRouting(jsonEncode({'Name': 'Theirs'}), provider: 'feed');
    expect(kept, [false, true, false]);
  });

  // The core lists the provider's routing links, the header's first and links
  // addressed to Elarni over other clients' (3x-ui #5999). As on every
  // platform, only the last one Elarni accepts applies (N-4).
  test('the last provider routing link Elarni accepts applies', () async {
    var routing = <String>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {
          'profiles': [
            {
              'format': 'xrayProfile',
              'name': 'a',
              'config': {
                'outbounds': [
                  {
                    'protocol': 'vless',
                    'settings': {'address': 'a.example', 'port': 443},
                  },
                ],
              },
            },
          ],
          'provider': {'routing': routing},
        },
        _ => throw StateError(method),
      },
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'decodeRouting'
                when !(payload['content']! as String).endsWith('/Unreadable') =>
              {
                'import': {
                  'action': 'add',
                  'profile': {
                    'Name': (payload['content']! as String).split('/').last,
                  },
                },
              },
            'decodeRouting' => throw desktopError('invalid_routing'),
            'mergeManagedRouting' => {'routeModel': {}},
            _ => throw StateError(operation),
          },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    String? provided() =>
        catalog.routes
                .where((route) => route['providerSubscriptionId'] == 'feed')
                .singleOrNull?['name']
            as String?;
    CatalogMap metadata() => catalogMap(catalog.source('feed')['metadata']);
    routing = ['elarni://routing/onadd/First', 'elarni://routing/onadd/Last'];
    await catalog.refresh('feed');
    expect(provided(), 'Last');
    expect(metadata()['directiveNotice'], isNull);
    // A last link Elarni refuses leaves the one before it, and says so.
    routing = ['elarni://routing/onadd/Kept', 'elarni://routing/Unreadable'];
    await catalog.refresh('feed');
    expect(provided(), 'Kept');
    expect(metadata()['directiveNotice'], 'Unsupported provider directives');
    // Every link is decoded: a refused one before the applied one is noted
    // too (N-4).
    routing = ['elarni://routing/Unreadable', 'elarni://routing/onadd/Again'];
    await catalog.refresh('feed');
    expect(provided(), 'Again');
    expect(metadata()['directiveNotice'], 'Unsupported provider directives');
  });

  // A provider's routing that Elarni refuses costs only that routing: the
  // servers still update, the subscription says so, and nothing of the
  // refused profile (such as an assignment to it) is left behind. Routing
  // that decodes but cannot be applied is not a refused directive (N-4): it
  // fails the refresh, which the backend then rolls back.
  test('a refused provider routing directive keeps the refresh', () async {
    var routing = '';
    var name = 'a';
    var directives = <String>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {
          'profiles': [
            {
              'format': 'xrayProfile',
              'name': name,
              'config': {
                'outbounds': [
                  {
                    'protocol': 'vless',
                    'settings': {'address': '$name.example', 'port': 443},
                  },
                ],
              },
            },
          ],
          'directives': directives,
          'provider': {
            'routing': [if (routing.isNotEmpty) routing],
          },
        },
        _ => throw StateError(method),
      },
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            'catalogStableIdentity' => {'identity': jsonEncode(payload)},
            // "Unreadable" does not decode; "Large" decodes but does not merge,
            // as a profile over the routing limits.
            'decodeRouting'
                when !(payload['content']! as String).endsWith('/Unreadable') =>
              {
                'import': {
                  'action': 'add',
                  'activate': true,
                  'profile': {
                    'Name': (payload['content']! as String).split('/').last,
                  },
                },
              },
            'mergeManagedRouting'
                when catalogMap(payload['profile'])['Name'] != 'Large' =>
              {'routeModel': <String, Object?>{}},
            'decodeRouting' ||
            'mergeManagedRouting' => throw desktopError('invalid_routing'),
            _ => throw StateError(operation),
          },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    CatalogMap metadata() => catalogMap(catalog.source('feed')['metadata']);
    List<Object?> names() => [
      for (final node in catalogList(catalog.source('feed')['nodes']))
        node['name'],
    ];

    Matcher failsToApply() => throwsA(
      isA<PlatformException>().having(
        (error) => error.code,
        'code',
        'invalid_routing',
      ),
    );
    // As the backend does with a failed refresh, the catalog goes back.
    Future<void> expectFailure() async {
      final before = copyCatalog(catalog.data);
      await expectLater(catalog.refresh('feed'), failsToApply());
      catalog.data
        ..clear()
        ..addAll(before);
    }

    // A first download whose routing does not merge fails (N-4).
    routing = 'happ://routing/onadd/Large';
    await expectFailure();
    expect(catalog.routes, isEmpty);
    expect(catalog.assignments, isEmpty);
    // A refused directive keeps the refresh and says so.
    routing = 'happ://routing/Unreadable';
    await catalog.refresh('feed');
    expect(names(), ['a']);
    expect(metadata()['directiveNotice'], 'Unsupported provider directives');
    expect(catalog.routes, isEmpty);
    expect(catalog.assignments, isEmpty);
    catalog.validate();

    routing = 'happ://routing/onadd/Good';
    await catalog.refresh('feed');
    final good = catalog.routes.single['id'];
    expect(catalog.assignments, {'feed': good});
    expect(metadata()['directiveNotice'], isNull);

    // Refused later, the profile the provider sent before stays as it was;
    // one that fails to apply fails the refresh, which changes nothing (N-4).
    routing = 'happ://routing/onadd/Large';
    name = 'b';
    await expectFailure();
    expect(names(), ['a']);
    expect(catalog.routes.single['name'], 'Good');
    expect(catalog.assignments, {'feed': good});
    routing = 'happ://routing/Unreadable';
    name = 'c';
    await catalog.refresh('feed');
    expect(names(), ['c']);
    expect(catalog.source('feed')['status'], 'ready');
    expect(metadata()['directiveNotice'], 'Unsupported provider directives');
    expect(catalog.routes.single['name'], 'Good');
    expect(catalog.assignments, {'feed': good});
    catalog.validate();

    // A local import has no notice to show; its servers are added.
    directives = ['happ://routing/onadd/Large'];
    name = 'local';
    final imported = await catalog.importLocal('local');
    expect(imported.added.single['name'], 'local');
    expect(catalog.routes.single['name'], 'Good');
    catalog.validate();
  });

  // Recovery must keep working when a provider rotates its servers out.
  test('a refresh that drops failover servers keeps recovery valid', () async {
    CatalogMap server(String name) => {
      'format': 'xrayProfile',
      'name': name,
      'config': {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'address': '$name.example', 'port': 443, 'id': name},
          },
        ],
      },
    };
    var feed = [server('a'), server('b'), server('c')];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {'profiles': feed},
        _ => throw StateError(method),
      },
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            'catalogStableIdentity' => {'identity': jsonEncode(payload)},
            _ => throw StateError(operation),
          },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    await catalog.refresh('feed');
    final ids = {
      for (final node in catalogList(catalog.source('feed')['nodes']))
        node['name']: node['id'],
    };
    catalog.data['selectedNodeId'] = ids['a'];
    catalog.data['automation'] = {
      'schemaVersion': 1,
      'enabled': true,
      'policy': 'orderedFallback',
      'subscriptionID': 'feed',
      'nodeIDs': [ids['a'], ids['b'], ids['c']],
      'targets': [
        {
          'id': 'check',
          'url': 'https://check.example/generate_204',
          'expectedStatus': 204,
          'expectedBody': '',
        },
      ],
    };
    List<Object?> automated() =>
        catalogMap(catalog.data['automation'])['nodeIDs'] as List;

    feed = [server('a'), server('c')];
    await catalog.refresh('feed');
    expect(automated(), [ids['a'], ids['c']]);
    DesktopAutomation.validate(catalogMap(catalog.data['automation']), catalog);

    // The selected server went too: the next one recovery checks takes over.
    feed = [server('d'), server('c')];
    await catalog.refresh('feed');
    expect(catalog.selected, ids['c']);
    expect(automated(), [ids['c']]);
    DesktopAutomation.validate(catalogMap(catalog.data['automation']), catalog);

    // None of its servers left: recovery turns off instead of failing.
    feed = [server('d')];
    await catalog.refresh('feed');
    expect(catalogMap(catalog.data['automation'])['enabled'], false);
    DesktopAutomation.validate(catalogMap(catalog.data['automation']), catalog);
  });

  test('deleting the failover subscription turns recovery off', () {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          (throw StateError(operation)),
    );
    CatalogMap source(String id) => {
      'id': id,
      'name': id,
      'format': 'source',
      'status': 'ready',
      'nodes': [
        {'id': '$id-node', 'name': id, 'format': 'xrayProfile', 'config': {}},
      ],
    };
    catalog.putSource(source('primary'));
    catalog.putSource(source('backup'));
    catalog.data['selectedNodeId'] = 'primary-node';
    catalog.data['automation'] = {
      'schemaVersion': 1,
      'enabled': true,
      'policy': 'orderedFallback',
      'subscriptionID': 'primary',
      'nodeIDs': ['primary-node', 'backup-node'],
      'targets': [
        {
          'id': 'check',
          'url': 'https://check.example/generate_204',
          'expectedStatus': 204,
          'expectedBody': '',
        },
      ],
    };
    // Failover spans subscriptions; losing the backup's keeps the rest.
    catalog.data['subscriptions'] = [catalog.source('primary')];
    catalog.reconcileSelection();
    expect(catalogMap(catalog.data['automation'])['nodeIDs'], ['primary-node']);
    DesktopAutomation.validate(catalogMap(catalog.data['automation']), catalog);

    catalog.data['subscriptions'] = [source('other')];
    catalog.reconcileSelection();
    expect(catalogMap(catalog.data['automation'])['enabled'], false);
    DesktopAutomation.validate(catalogMap(catalog.data['automation']), catalog);
  });

  // Only the default format's response names the provider's other formats.
  test('a refresh in another format keeps the format links', () async {
    const source = 'https://feed.example/sub';
    const raw = 'https://feed.example/raw';
    var fetches = 0;
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'share links',
          'headers': {},
          'url': payload['url'],
          // The core followed the provider's account page, which named the
          // raw format; later answers name none.
          if (payload['url'] == source &&
              payload['followAccountPage'] == true &&
              fetches++ == 0)
            'formatLinks': {'raw': raw},
        },
        'importClientProfiles' => {
          'profiles': [
            {
              'format': 'xrayProfile',
              'name': 'Server',
              'config': {
                'outbounds': [
                  {
                    'protocol': 'vless',
                    'settings': {'id': 'server'},
                  },
                ],
              },
            },
          ],
        },
        _ => throw StateError(method),
      },
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            _ => throw StateError(operation),
          },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': source,
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    await catalog.refresh('feed');
    expect(catalog.deviceIdentity('feed')['url'], source);
    await catalog.refresh('feed', format: 'raw');
    await catalog.refresh('feed');
    expect(fetches, 1);
    expect(catalog.source('feed')['format'], 'raw');
    expect(catalogMap(catalog.source('feed')['links'])['raw'], raw);
    // The device ID shown is named from the URL the chosen format fetches.
    expect(catalog.deviceIdentity('feed')['url'], raw);
  });

  test('a provider DNS that asks the system resolver is noted', () async {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'profiles',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {
          'profiles': [
            {
              'format': 'xrayProfile',
              'name': 'Server',
              'config': {
                'dns': {
                  'servers': ['localhost'],
                },
                'outbounds': [
                  {
                    'protocol': 'vless',
                    'settings': {'id': 'server'},
                  },
                ],
              },
            },
          ],
          'provider': {
            'notices': ['system_resolver_dns'],
          },
        },
        _ => throw StateError(method),
      },
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            _ => throw StateError(operation),
          },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    await catalog.refresh('feed');
    expect(
      catalogMap(catalog.source('feed')['metadata'])['dnsNotice'],
      startsWith("The provider's DNS asks this device's resolver"),
    );
  });

  test('servers the import skipped are counted and named', () async {
    var imported = <String, Object?>{};
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {
          'profiles': [
            {
              'format': 'xrayProfile',
              'name': 'Server',
              'config': {
                'outbounds': [
                  {
                    'protocol': 'vless',
                    'settings': {'id': 'server'},
                  },
                ],
              },
            },
          ],
          ...imported,
        },
        _ => throw StateError(method),
      },
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'catalogIdentity' => {'identity': jsonEncode(payload)},
            _ => throw StateError(operation),
          },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    CatalogMap metadata() => catalogMap(catalog.source('feed')['metadata']);
    imported = {
      // The core lists at most 32; the count is of all of them.
      'skippedCount': 40,
      'skipped': [
        for (final kind in ['ssh', 'naive', 'ssh', '', 'mieru', 'juicity'])
          {'name': 'Server $kind', 'kind': kind},
        {'kind': 'anytls'},
        {'kind': 'snell'},
      ],
    };
    await catalog.refresh('feed');
    expect(metadata()['skippedServers'], 40);
    expect(metadata()['skippedKinds'], 'ssh, naive, mieru, juicity, anytls');
    // Nothing skipped on the next refresh: nothing is reported.
    imported = {};
    await catalog.refresh('feed');
    expect(metadata().containsKey('skippedServers'), isFalse);
    expect(metadata().containsKey('skippedKinds'), isFalse);
  });

  // A refused server takes no stored server's place (N-7): the feed is
  // applied again with it left out before pairing.
  test('a provider reserve policy is kept by server, and its selected entry '
      'follows a new one', () async {
    CatalogMap server(String name) => {
      'format': 'xrayProfile',
      'name': name,
      'config': {
        'outbounds': [
          {
            'protocol': 'trojan',
            'settings': {'address': '$name.example', 'port': 443},
          },
        ],
      },
    };
    CatalogMap? policy = {
      'primary': [0, 1],
      'reserve': [2],
    };
    CatalogMap? selection;
    final merges = <CatalogMap>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {
          'profiles': [server('a'), server('b'), server('c')],
          'provider': {'reserve': ?policy},
        },
        _ => throw StateError(method),
      },
      (operation, payload) {
        if (operation == 'subscriptionMerge') merges.add(payload);
        final reply = subscriptionDomain(operation, payload)!;
        // The stand-in keeps every server, so positions stay as they came.
        return {
          ...reply,
          'reserve': ?payload['reserve'],
          'selection': ?selection,
        };
      },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <Object?>[],
    });
    catalog.applyFeed('feed', await catalog.fetchFeed('feed'));
    final ids = [
      for (final node in catalogList(catalog.source('feed')['nodes']))
        node['id'],
    ];
    expect(merges.last['reserve'], policy);
    expect(merges.last.containsKey('previousAnchor'), false);
    expect(catalog.source('feed')['reserve'], {
      'primary': [ids[0], ids[1]],
      'reserve': [ids[2]],
    });
    // The provider names another entry, which the selected one follows.
    catalog.data['selectedNodeId'] = ids[0];
    selection = {
      'action': 'anchor',
      'candidates': [
        {'position': 1},
      ],
    };
    catalog.applyFeed('feed', await catalog.fetchFeed('feed'));
    expect(merges.last['previousAnchor'], ids[0]);
    expect(catalog.selected, ids[1]);
    // A refresh without a policy leaves the subscription without one.
    policy = selection = null;
    catalog.applyFeed('feed', await catalog.fetchFeed('feed'));
    expect(catalog.source('feed').containsKey('reserve'), false);
    expect(catalog.selected, ids[1]);
    // The selected server is the entry again; the user hides its reserve,
    // which ends the group. The next policy's entry does not move the
    // selection, which is the user's own now.
    policy = {
      'primary': [1, 0],
      'reserve': [2],
    };
    catalog.applyFeed('feed', await catalog.fetchFeed('feed'));
    catalog.deleteNode(ids[2]! as String);
    expect(catalog.source('feed')['reserve'], {
      'primary': [ids[1], ids[0]],
      'reserve': [ids[2]],
    });
    policy = {
      'primary': [0, 1],
      'reserve': [2],
    };
    catalog.applyFeed('feed', await catalog.fetchFeed('feed'));
    expect(merges.last.containsKey('previousAnchor'), false);
  });

  test('a refresh leaves out the servers the compiler refuses', () async {
    CatalogMap server(String name, String protocol) => {
      'format': 'xrayProfile',
      'name': name,
      'config': {
        'outbounds': [
          {
            'protocol': protocol,
            'settings': {'address': '$name.example', 'port': 443},
          },
        ],
      },
    };
    final merges = <CatalogMap>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {
          'profiles': [server('a', 'vless'), server('b', 'trojan')],
        },
        _ => throw StateError(method),
      },
      (operation, payload) {
        if (operation == 'subscriptionMerge') merges.add(payload);
        return subscriptionDomain(operation, payload) ??
            (throw StateError(operation));
      },
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': [
        {...server('a', 'vless'), 'id': 'old'},
      ],
    });
    final fetched = await catalog.fetchFeed('feed');
    catalog.applyFeed('feed', fetched, refused: {0});
    expect(
      [
        for (final node in catalogList(merges.last['imported']))
          node['refused'],
      ],
      [true, false],
    );
    final nodes = catalogList(catalog.source('feed')['nodes']);
    expect(nodes.single['name'], 'b');
    expect(nodes.single['id'], isNot('old'));
    expect(nodes.single['feedIndex'], 0);
    final metadata = catalogMap(catalog.source('feed')['metadata']);
    expect(metadata['skippedServers'], 1);
    expect(metadata['skippedKinds'], 'vless');
    // With every server refused the refresh fails as one refused server does.
    expect(
      () => catalog.applyFeed('feed', fetched, refused: {0, 1}),
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'unsupported_profile',
        ),
      ),
    );
  });

  test(
    'a local import leaves out only new servers the compiler refuses',
    () async {
      CatalogMap server(String name, [String protocol = 'vless']) => {
        'format': 'xrayProfile',
        'name': name,
        'config': {
          'outbounds': [
            {
              'protocol': protocol,
              'settings': {'id': name},
            },
          ],
        },
      };
      var imported = <String, Object?>{};
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async => switch (method) {
          'importClientProfiles' => imported,
          _ => throw StateError(method),
        },
        (operation, payload) =>
            subscriptionDomain(operation, payload) ??
            switch (operation) {
              'catalogIdentity' => {'identity': jsonEncode(payload)},
              _ => throw StateError(operation),
            },
      );
      imported = {
        'profiles': [server('old')],
      };
      final first = await catalog.importLocal('old');
      final old = first.added.single['id']! as String;
      CatalogMap metadata() =>
          catalogMap(catalog.source(first.id)['metadata'] ?? const {});
      List<Object?> names() => [
        for (final node in catalogList(catalog.source(first.id)['nodes']))
          node['name'],
      ];

      imported = {
        'profiles': [server('old'), server('good'), server('bad', 'hysteria')],
        'skippedCount': 1,
        'skipped': [
          {'name': 'Server ssh', 'kind': 'ssh'},
        ],
      };
      final second = await catalog.importLocal('old, good and bad');
      expect(second.id, first.id);
      final added = {
        for (final node in second.added) node['name']: node['id']! as String,
      };
      expect(added.keys, ['good', 'bad']);
      // The importer's own report describes the latest import.
      expect(metadata()['skippedServers'], 1);
      expect(metadata()['skippedKinds'], 'ssh');
      // A server that was already there is not this import's to drop.
      expect(
        catalog.dropRefused(second.id, {
          old,
          added['bad']!,
        }, added: added.values.toSet()),
        isTrue,
      );
      expect(names(), ['old', 'good']);
      expect(metadata()['skippedServers'], 2);
      expect(metadata()['skippedKinds'], 'ssh, hysteria');
      // The import alone selects nothing; after its refused servers left,
      // the backend selects the first one it added that is still there, as
      // for any explicit import into an empty selection (D-6).
      expect(catalog.selected, isNull);
      catalog.selectImported([added['bad']!, added['good']!]);
      expect(catalog.selected, added['good']);
      // A selection stays.
      catalog.selectImported([old]);
      expect(catalog.selected, added['good']);

      // Nothing new would be left: nothing is dropped, and the import fails.
      imported = {
        'profiles': [server('good'), server('worse', 'tuic')],
      };
      final third = await catalog.importLocal('good and worse');
      // This import skipped nothing, so the last one's count goes.
      expect(metadata().containsKey('skippedServers'), isFalse);
      expect(metadata().containsKey('skippedKinds'), isFalse);
      final worse = {for (final node in third.added) node['id']! as String};
      expect(worse, hasLength(1));
      expect(catalog.dropRefused(third.id, worse, added: worse), isFalse);
      expect(names(), ['old', 'good', 'worse']);
      expect(metadata().containsKey('skippedServers'), isFalse);
    },
  );

  // A catalog whose feed and provider answer each test sets.
  ({DesktopCatalog catalog, void Function(List<CatalogMap>, CatalogMap) serve})
  providerCatalog() {
    var feed = <CatalogMap>[];
    var provider = <String, Object?>{};
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {},
          'url': payload['url'],
        },
        'importClientProfiles' => {'profiles': feed, 'provider': provider},
        _ => throw StateError(method),
      },
      (operation, payload) => operation == 'catalogBackup'
          ? fakeCatalogBackup(payload)
          : subscriptionDomain(operation, payload) ??
              (throw StateError(operation)),
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': <CatalogMap>[],
    });
    return (
      catalog: catalog,
      serve: (servers, answer) {
        feed = servers;
        provider = answer;
      },
    );
  }

  CatalogMap vless(String name) => {
    'format': 'xrayProfile',
    'name': name,
    'config': {
      'outbounds': [
        {
          'protocol': 'vless',
          'settings': {'address': '$name.example', 'port': 443, 'id': name},
        },
      ],
    },
  };

  // Hide-url is the provider's privacy request: once known, a later answer
  // that omits it (another format, a header the panel left out) keeps it
  // (D-9b).
  test('a known hide-url restriction stays', () async {
    final (:catalog, :serve) = providerCatalog();
    Object? hidden() =>
        catalogMap(catalog.source('feed')['metadata'])['hideURL'];
    serve([vless('a')], {'hideURL': false});
    await catalog.refresh('feed');
    expect(hidden(), false);
    serve([vless('a')], {'hideURL': true});
    await catalog.refresh('feed');
    expect(hidden(), true);
    serve([vless('a')], {'hideURL': false});
    await catalog.refresh('feed');
    expect(hidden(), true);
    // A backup holds nothing of it, so nothing is left to save.
    expect(
      catalog.backup,
      throwsA(
        isA<PlatformException>().having(
          (error) => error.code,
          'code',
          'sharing_disabled',
        ),
      ),
    );
  });

  // D-4: the account page opened in the details names the formats a refresh
  // may use and may ask to hide the URL; those last. Whether the account is
  // on or online, and its usage, change by the minute and are not stored.
  test('what a live account page says that lasts is kept', () async {
    final (:catalog, :serve) = providerCatalog();
    serve([vless('a')], {});
    await catalog.refresh('feed');
    CatalogMap links() => catalogMap(catalog.source('feed')['links']);
    CatalogMap metadata() => catalogMap(catalog.source('feed')['metadata']);
    final info = <String, Object?>{
      'enabled': false,
      'online': true,
      'lastOnline': 1767225600,
      'usage': {'upload': 1, 'download': 2, 'total': 3, 'expire': 4},
      'formatLinks': {
        'json': 'https://feed.example/json',
        'clash': 'https://feed.example/clash',
      },
    };
    // Another subscription's address, or one this one no longer fetches.
    expect(
      catalog.learnAccountInfo('feed', 'https://other.example/sub', info),
      isFalse,
    );
    expect(
      catalog.learnAccountInfo('gone', 'https://feed.example/sub', info),
      isFalse,
    );
    expect(links().containsKey('json'), isFalse);
    final before = metadata();
    expect(
      catalog.learnAccountInfo('feed', 'https://feed.example/sub', info),
      isTrue,
    );
    expect(links(), {
      'source': 'https://feed.example/sub',
      'json': 'https://feed.example/json',
      'clash': 'https://feed.example/clash',
    });
    expect(metadata(), before);
    final stored = jsonEncode(catalog.source('feed'));
    for (final key in ['enabled', 'online', 'lastOnline', 'usage']) {
      expect(stored, isNot(contains('"$key"')), reason: key);
    }
    // The same answer again changes nothing.
    expect(
      catalog.learnAccountInfo('feed', 'https://feed.example/sub', info),
      isFalse,
    );
    // A newer list replaces the one before (N-1); none keeps it.
    expect(
      catalog.learnAccountInfo('feed', 'https://feed.example/sub', {
        'formatLinks': {'raw': 'https://feed.example/raw'},
      }),
      isTrue,
    );
    expect(links(), {
      'source': 'https://feed.example/sub',
      'raw': 'https://feed.example/raw',
    });
    expect(
      catalog.learnAccountInfo('feed', 'https://feed.example/sub', {
        'formatLinks': <String, Object?>{},
        'hideURL': true,
      }),
      isTrue,
    );
    expect(links()['raw'], 'https://feed.example/raw');
    expect(metadata()['hideURL'], true);
    // The next refresh keeps the restriction the page asked for (D-9b) and
    // the format links (N-1).
    serve([vless('a')], {'hideURL': false});
    await catalog.refresh('feed');
    expect(metadata()['hideURL'], true);
    expect(links()['raw'], 'https://feed.example/raw');
  });

  // D-5: when a refresh removes the selected server and leaves none to take
  // its place, the selection is cleared and the backend ends the connection
  // intent.
  test(
    'a refresh that leaves no server to select ends the selection',
    () async {
      final (:catalog, :serve) = providerCatalog();
      serve([vless('a'), vless('b')], {});
      expect(
        catalog.applyFeed('feed', await catalog.fetchFeed('feed')),
        isFalse,
      );
      final nodes = catalogList(catalog.source('feed')['nodes']);
      catalog.data['selectedNodeId'] = nodes.last['id'];
      // The selected server goes; another takes its place.
      serve([vless('a')], {});
      expect(
        catalog.applyFeed('feed', await catalog.fetchFeed('feed')),
        isFalse,
      );
      expect(catalog.selected, nodes.first['id']);
      // The selected server goes and the only one the feed still lists is
      // one the user hid.
      catalog.data['selectedNodeId'] = null;
      serve([vless('a'), vless('c')], {});
      await catalog.refresh('feed');
      final c = catalogList(
        catalog.source('feed')['nodes'],
      ).singleWhere((node) => node['name'] == 'c')['id'];
      catalog.data['selectedNodeId'] = c;
      catalog.deleteNode(nodes.first['id']! as String);
      serve([vless('a')], {});
      expect(
        catalog.applyFeed('feed', await catalog.fetchFeed('feed')),
        isTrue,
      );
      expect(catalog.selected, isNull);
    },
  );

  test('a subscription link with a port the download refuses adds nothing', () {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => throw StateError(operation),
    );
    for (final bad in [
      'https://provider.example:0/feed',
      'https://provider.example:65536/feed',
    ]) {
      expect(
        () => catalog.addSource(bad),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'invalid_url',
          ),
        ),
        reason: bad,
      );
    }
    expect(catalog.sources, isEmpty);
    expect(catalog.addSource('https://provider.example:8443/feed'), isNotEmpty);
  });

  test('New profile adds one more profile under a free name and assigns none', () {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => switch (operation) {
        'decodeRouting' => {
          'import': {
            'action': payload['content'] == 'off' ? 'off' : 'add',
            'activate': payload['content'] == 'onadd',
            'profile': {'Name': 'My routing'},
          },
        },
        'mergeManagedRouting' => {'routeModel': <String, Object?>{}},
        _ => throw StateError(operation),
      },
    );
    final first = catalog.importRouting('new', asNew: true)!;
    final second = catalog.importRouting('new', asNew: true)!;
    expect(first, isNot(second));
    expect([for (final route in catalog.routes) route['name']], [
      'My routing',
      'My routing 2',
    ]);
    expect(catalog.route(second)['profile'], {'Name': 'My routing 2'});
    expect(catalog.data['assignments'] ?? const {}, isEmpty);
    // An import of the same name still replaces the profile it names.
    expect(catalog.importRouting('again'), first);
    expect(catalog.routes, hasLength(2));
    // New profile never turns routing off or assigns a profile.
    for (final content in ['off', 'onadd']) {
      expect(
        () => catalog.importRouting(content, asNew: true),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'invalid_profile',
          ),
        ),
        reason: content,
      );
    }
    expect(catalog.routes, hasLength(2));
  });

  // D-9c: a provider's support, account or banner page may route by
  // fragment; a feed link may not.
  test('display links may have a fragment, feed links may not', () {
    const page = 'https://provider.example/#/support';
    expect(DesktopCatalog.safeURL(page), isNull);
    expect(DesktopCatalog.safeURL(page, display: true), page);
    for (final bad in [
      'ftp://provider.example/',
      'https://user@provider.example/',
      'https://provider.example/a b',
    ]) {
      expect(DesktopCatalog.safeURL(bad, display: true), isNull, reason: bad);
    }
  });

  // Review #18: repeated previous IDs are this app's error, never a refusal
  // of the provider's servers; a hidden server repeating a shown one's ID
  // included.
  test(
    'a merge request with a repeated ID fails as the app\'s error',
    () async {
      final (:catalog, :serve) = providerCatalog();
      serve([vless('a'), vless('b')], {});
      await catalog.refresh('feed');
      final source = catalog.source('feed');
      final nodes = catalogList(source['nodes']);
      catalog.putSource({
        ...source,
        'hiddenNodes': [
          {...vless('c'), 'id': nodes.first['id']},
        ],
      });
      await expectLater(
        catalog.refresh('feed'),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'invalid_profile',
          ),
        ),
      );
    },
  );

  test('a catalog over its limits says so instead of reading as corrupt', () {
    for (final (key, count) in [('subscriptions', 1025), ('profiles', 257)]) {
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          key: [
            for (var i = 0; i < count; i++) {'id': '$i'},
          ],
        },
        (method, payload) async => throw StateError(method),
        (operation, payload) => throw StateError(operation),
      );
      expect(
        catalog.validate,
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'catalog_limit',
          ),
        ),
        reason: key,
      );
    }
  });

  // Active format link must survive when an account page stops advertising it,
  // so subsequent refreshes in that format do not fail with invalid_format.
  test('learnAccountInfo preserves the active format link', () async {
    String? fetchedURL;
    final catalog = DesktopCatalog(
      {
        ...DesktopCatalog.empty(),
        'subscriptions': [
          {
            'id': 'feed',
            'name': 'Feed',
            'url': 'https://provider.example/sub',
            'format': 'json',
            'status': 'ready',
            'nodes': const <Object?>[],
            'links': {
              'source': 'https://provider.example/sub',
              'raw': 'https://provider.example/old-raw',
              'json': 'https://provider.example/old-json',
              'clash': 'https://provider.example/old-clash',
            },
            'metadata': <String, Object?>{},
          },
        ],
      },
      (method, payload) async {
        if (method == 'fetchSubscription') {
          fetchedURL = payload['url'] as String?;
          return {
            'body': 'raw',
            'url': fetchedURL,
            'headers': <String, Object?>{},
            'approvedChain': <Object?>[],
          };
        }
        if (method == 'importClientProfiles') {
          return {'profiles': [vless('a')]};
        }
        throw StateError(method);
      },
      (operation, payload) => throw StateError(operation),
    );

    final changed = catalog.learnAccountInfo(
      'feed',
      'https://provider.example/sub',
      {
        'formatLinks': {'raw': 'https://provider.example/new-raw'},
      },
    );
    expect(changed, isTrue);
    final links = catalogMap(catalog.source('feed')['links']);
    expect(links['raw'], 'https://provider.example/new-raw');
    expect(links['json'], 'https://provider.example/old-json');
    expect(links.containsKey('clash'), isFalse);

    // Subsequent fetch in the active 'json' format still resolves its URL.
    await catalog.fetchFeed('feed');
    expect(fetchedURL, 'https://provider.example/old-json');
  });

  test('updateTunnelSettings rejects includedRoutes completely covered by excludedRoutes', () async {
    Object? stored;
    var revision = 0;
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (method, payload) async {
        if (method == 'loadCatalog') return {'catalog': stored, 'revision': '$revision'};
        if (method == 'saveCatalog') {
          stored = payload['catalog'];
          return {'revision': '${++revision}'};
        }
        return {};
      },
      platformIO: (_, _) async => {},
      domainSync: (op, payload) => op == 'routePlan'
          ? RoutePlanFixture.shared.domain(op, payload)
          : settingsPlanDomain(op, payload),
    );
    addTearDown(proxy.dispose);
    final base = await proxy.control.tunnelSettings();
    for (final (included, excluded) in const [
      (['10.0.0.0/8'], ['10.0.0.0/8']),
      (['10.0.0.0/8'], ['10.0.0.0/9', '10.128.0.0/9']),
      (['0.0.0.0/0', '::/0'], ['0.0.0.0/0', '::/0']),
    ]) {
      await expectLater(
        proxy.control.updateTunnelSettings(
          base.copyWith(includedRoutes: included, excludedRoutes: excluded),
        ),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'invalid_settings'),
        ),
      );
    }
    final partial = await proxy.control.updateTunnelSettings(
      base.copyWith(includedRoutes: const ['10.0.0.0/8'], excludedRoutes: const ['10.0.0.0/9']),
    );
    expect(partial.includedRoutes, const ['10.0.0.0/8']);
    expect(partial.excludedRoutes, const ['10.0.0.0/9']);
  });

  test('updateTunnelSettings enforces platform implicit discovery and hideVPNIcon exclusions in TUN mode', () async {
    final invalid = throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_settings'));
    for (final linux in [false, true]) {
      Object? stored;
      var rev = 0;
      final proxy = DesktopProxy(
        corePath: 'unused-core', domainPath: 'unused-domain', linux: linux,
        catalogIO: (m, p) async {
          if (m == 'loadCatalog') return {'catalog': stored, 'revision': '$rev'};
          if (m == 'saveCatalog') { stored = p['catalog']; return {'revision': '${++rev}'}; }
          return {};
        },
        platformIO: (_, _) async => {},
        domainSync: (op, payload) => op == 'routePlan'
            ? RoutePlanFixture.shared.domain(op, payload)
            : settingsPlanDomain(op, payload),
      );
      addTearDown(proxy.dispose);
      final base = (await proxy.control.tunnelSettings()).copyWith(xrayTunEnabled: true);
      await expectLater(proxy.control.updateTunnelSettings(
        base.copyWith(includedRoutes: const ['10.0.0.0/8', 'ff00::/8'], excludedRoutes: const ['10.0.0.0/8']),
      ), invalid);
      await expectLater(proxy.control.updateTunnelSettings(base.copyWith(includedRoutes: const ['224.0.0.0/4'])), invalid);
      final kept = await proxy.control.updateTunnelSettings(base.copyWith(
        blockWithoutVPN: true, includedRoutes: const ['10.0.0.0/8', 'ff00::/8'], excludedRoutes: const ['10.0.0.0/8'],
      ));
      expect(kept.blockWithoutVPN, isTrue);
      final hideOnly = base.copyWith(hideVPNIcon: true, includedRoutes: const ['::/128']);
      if (!linux) {
        await expectLater(proxy.control.updateTunnelSettings(hideOnly), invalid);
        await expectLater(proxy.control.updateTunnelSettings(base.copyWith(hideVPNIcon: true, includedRoutes: const ['0.0.0.0/8'])), invalid);
        expect((await proxy.control.updateTunnelSettings(base.copyWith(includedRoutes: const ['::/128']))).includedRoutes, const ['::/128']);
      } else {
        expect((await proxy.control.updateTunnelSettings(hideOnly)).includedRoutes, const ['::/128']);
      }
    }
  });

  test('deleteNode and routePerAppTargetsInstead rewrite deleted server targets to routing', () {
    final catalog = DesktopCatalog(
      {
        ...DesktopCatalog.empty(),
        'selectedNodeId': 'keep',
        'settings': const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['a.exe', 'b.exe', 'c.exe'],
          perAppTargets: {'a.exe': 'node:drop', 'b.exe': 'node:keep', 'c.exe': 'direct'},
        ).toMap(),
        'subscriptions': [
          {
            'id': 'local',
            'name': 'Local',
            'nodes': [
              {'id': 'keep', 'name': 'Keep', 'format': 'xrayProfile', 'config': {'protocol': 'vless'}},
              {'id': 'drop', 'name': 'Drop', 'format': 'xrayProfile', 'config': {'protocol': 'vless'}},
            ],
          },
        ],
      },
      (method, payload) async => throw StateError(method),
      (operation, payload) =>
          subscriptionDomain(operation, payload) ??
          switch (operation) {
            'perAppRouting' => _perAppTargetStandIn(payload),
            _ => throw StateError(operation),
          },
    );
    catalog.deleteNode('drop');
    expect(catalog.settings.perAppTargets, {'a.exe': 'routing', 'b.exe': 'node:keep', 'c.exe': 'direct'});
    catalog.routePerAppTargetsInstead(['keep']);
    expect(catalog.settings.perAppTargets['b.exe'], 'routing');
  });
}

/// Replays Rust-pinned verdicts from
/// `native/elarni-domain/tests/fixtures/per_app_target_eligibility.json`
/// without implementing any chain-detection logic in Dart.
final class _PerAppEligibilityFixture {
  _PerAppEligibilityFixture._(this.cases, this._chainedByServerJson);

  final List<CatalogMap> cases;
  final Map<String, bool> _chainedByServerJson;

  factory _PerAppEligibilityFixture.load() {
    final raw = File(
      'native/elarni-domain/tests/fixtures/per_app_target_eligibility.json',
    ).readAsStringSync();
    final decoded = catalogMap(jsonDecode(raw));
    final cases = catalogList(decoded['cases']);
    final byConfig = <String, bool>{};
    for (final entry in cases) {
      final servers = catalogMap(catalogMap(entry['payload'])['servers']);
      final chainedServers = {
        for (final id in catalogMap(entry['response'])['chainedServers']! as List)
          id! as String,
      };
      for (final MapEntry(:key, :value) in servers.entries) {
        final canonical = _canonicalJson(value);
        final isChained = chainedServers.contains(key);
        final previous = byConfig.putIfAbsent(canonical, () => isChained);
        if (previous != isChained) {
          throw StateError('Conflicting fixture verdict for $key');
        }
      }
    }
    return _PerAppEligibilityFixture._(cases, byConfig);
  }

  CatalogMap byName(String name) =>
      cases.singleWhere((entry) => entry['name'] == name);

  CatalogMap replay(String operation, CatalogMap payload) {
    if (operation != 'perAppTargetEligibility') {
      throw StateError('Unexpected operation: $operation');
    }
    final servers = catalogMap(payload['servers']);
    final rules = catalogList(payload['rules']);
    final chainedServers = <String>[];
    final chainedSet = <String>{};
    for (final MapEntry(:key, :value) in servers.entries) {
      final canonical = _canonicalJson(value);
      final isChained = _chainedByServerJson[canonical];
      if (isChained == null) {
        throw StateError('Server config not pinned in fixture: $canonical');
      }
      if (isChained) {
        chainedSet.add(key);
        chainedServers.add(key);
      }
    }
    chainedServers.sort();
    final chained = <String>[];
    final missing = <String>[];
    for (final rule in rules) {
      final id = rule['id']! as String;
      final serverId = rule['serverId']! as String;
      if (!servers.containsKey(serverId)) {
        missing.add(id);
      } else if (chainedSet.contains(serverId)) {
        chained.add(id);
      }
    }
    return {
      'schemaVersion': 1,
      'chained': chained,
      'missing': missing,
      'chainedServers': chainedServers,
    };
  }

  static String _canonicalJson(Object? value) => jsonEncode(_sortKeys(value));

  static Object? _sortKeys(Object? value) => switch (value) {
    final Map map => {
      for (final k in map.keys.map((k) => '$k').toList()..sort())
        k: _sortKeys(map[k]),
    },
    final List list => [for (final item in list) _sortKeys(item)],
    _ => value,
  };
}

CatalogMap _perAppTargetStandIn(CatalogMap payload) {
  final op = payload['op'];
  final targets = Map<String, String>.from(payload['targets']! as Map);
  if (op == 'deleteTargets') {
    final deleted = (payload['deletedNodeIds']! as List).cast<String>().toSet();
    final updated = <String, String>{};
    var changed = false;
    final moved = <String>[];
    for (final MapEntry(:key, :value) in targets.entries) {
      if (value.startsWith('node:') && deleted.contains(value.substring(5))) {
        updated[key] = 'routing';
        changed = true;
        moved.add(key);
      } else {
        updated[key] = value;
      }
    }
    return {
      'schemaVersion': 1,
      'targets': updated,
      'moved': moved,
      'changed': changed,
    };
  }
  if (op == 'remapTargets') {
    final nodeIdMap = Map<String, String>.from(payload['nodeIdMap']! as Map);
    final shown = (payload['shownNodeIds'] as List?)?.cast<String>().toSet();
    final fallback = Map<String, String>.from(
      payload['identityFallback'] as Map? ?? const {},
    );
    final updated = <String, String>{};
    final moved = <String>[];
    for (final MapEntry(:key, :value) in targets.entries) {
      if (value.startsWith('node:')) {
        final id = value.substring(5);
        final direct = nodeIdMap[id];
        final found = (direct != null && (shown == null || shown.contains(direct)))
            ? direct
            : fallback[id];
        if (found != null) {
          updated[key] = 'node:$found';
        } else {
          updated[key] = 'routing';
          moved.add(key);
        }
      } else {
        updated[key] = value;
      }
    }
    return {'schemaVersion': 1, 'targets': updated, 'moved': moved};
  }
  throw StateError('unexpected perAppRouting op: $op');
}
