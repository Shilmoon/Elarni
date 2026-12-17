import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/domain_ffi.dart';
import 'package:elarni/routing_policy.dart';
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

  group('PR 27 Windows and Linux catalog v2', () {
    CatalogMap vlessServer(
      String id, {
      String host = 'one.example',
      String? name,
      bool hideURL = false,
      String? dialerProxy,
      List<CatalogMap>? groups,
    }) => {
      'id': id,
      'name': name ?? id,
      'format': 'xrayProfile',
      if (hideURL) 'hideURL': true,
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
                    {'id': '11111111-1111-1111-1111-111111111111'},
                  ],
                },
              ],
            },
            if (dialerProxy != null)
              'streamSettings': {
                'sockopt': {'dialerProxy': dialerProxy},
              },
          },
        ],
        if (groups != null) 'elarniGroups': groups,
      },
    };

    CatalogMap baseRoute(
      String id, {
      String name = 'Main',
      String? providerSubId,
      List<CatalogMap> managedSources = const [],
      CatalogMap? policy,
    }) {
      final profile = <String, Object?>{
        'Name': name,
        'GlobalProxy': 'true',
        'RouteOrder': 'block-proxy-direct',
        if (managedSources.isNotEmpty) 'ManagedSources': managedSources,
      };
      return {
        'id': id,
        'name': name,
        'source': providerSubId == null ? 'local' : 'provider',
        'providerSubscriptionId': providerSubId,
        'edited': false,
        'enabled': true,
        'profile': profile,
        'original': copyCatalog(profile),
        'lists': <String, Object?>{},
        'routeModel': {
          'rules': const <Object?>[],
          'fallbackAction': 'proxy',
        },
        if (policy != null) 'policy': policy,
      };
    }

    CatalogMap baseCatalogV1({
      bool remoteSub2 = false,
      bool routeFromSub2 = true,
      bool sub2HideUrl = false,
      String sub2Status = 'ready',
      bool sub2Unrefreshed = false,
      List<CatalogMap> managedSources = const [],
    }) => {
      ...DesktopCatalog.empty(),
      'selectedNodeId': 'n1',
      'subscriptions': [
        {
          'id': 's1',
          'name': 'Primary Local',
          'status': 'ready',
          'metadata': {'hideURL': false},
          'nodes': [
            vlessServer('n1', host: 'p1.example'),
            vlessServer('n1b', host: 'p1b.example'),
          ],
        },
        {
          'id': 's2',
          'name': 'Shared Source',
          if (remoteSub2) 'url': 'https://provider.example/sub2',
          'status': sub2Status,
          'metadata': sub2Unrefreshed
              ? <String, Object?>{}
              : {'hideURL': sub2HideUrl},
          'nodes': [
            vlessServer('n2', host: 's2a.example'),
            vlessServer('n3', host: 's2b.example'),
          ],
          'hiddenNodes': <Object?>[],
        },
      ],
      'profiles': [
        baseRoute(
          'r1',
          name: 'Work',
          providerSubId: remoteSub2 && routeFromSub2 ? 's2' : null,
          managedSources: managedSources,
        ),
      ],
      'assignments': {'s1': 'r1'},
    };

    /// Deterministic in-process domain harness implementing Rust FFI policy,
    /// impact, reconciliation, export, and backup v2 contracts for DesktopCatalog
    /// & DesktopProxy acceptance tests.
    DomainRequest policyDomainHarness({
      CatalogMap Function(String op, CatalogMap payload)? override,
    }) {
      return (operation, payload) {
        if (override != null) {
          final custom = override(operation, payload);
          if (custom.isNotEmpty) return custom;
        }
        switch (operation) {
          case 'catalogBackup':
            return fakeCatalogBackup(payload);
          case 'catalogIdentity':
          case 'catalogStableIdentity':
            return {'identity': DesktopCatalog.identity(payload)};
          case 'decodeRouting':
            final raw = (payload['content']! as String).trim();
            if (raw == 'elarni://routing/off') {
              return {
                'import': {
                  'action': 'off',
                  'activate': false,
                },
              };
            }
            final decoded = jsonDecode(raw) as Map;
            return {
              'import': {
                'action': 'apply',
                'activate': false,
                'profile': catalogMap(decoded),
              },
            };
          case 'mergeManagedRouting':
            final prof = catalogMap(payload['profile'] ?? const {});
            final destById = <String, String>{
              for (final src in catalogList(prof['ManagedSources']))
                if (src['id'] case final String sid)
                  sid: (src['destination'] as String?) ?? 'proxy',
            };
            final lists = catalogMap(payload['lists'] ?? const {});
            return {
              'routeModel': {
                'rules': [
                  for (final e in lists.entries)
                    if (destById[e.key] != 'dns')
                      {
                        'action': destById[e.key] ?? 'proxy',
                        'domains': e.value,
                      },
                ],
                'fallbackAction': 'proxy',
              },
            };
          case 'parseManagedDomains':
            final lines = (payload['text']! as String)
                .split('\n')
                .map((l) => l.trim())
                .where((l) => l.isNotEmpty)
                .toList();
            return {'domains': lines};
          case 'routingOverview':
            if (payload['policyVersion'] != 1) {
              throw desktopError('policy_runtime_unsupported');
            }
            return {
              'policyVersion': 1,
              'schemaVersion': 1,
              'warnings': const <Object?>[],
              'overlaps': const <Object?>[],
              'assets': const <String, Object?>{},
              'cacheKey': 'k1',
            };
          case 'routingPolicyImpact':
            final cat = catalogMap(payload['catalog']);
            final mut = catalogMap(payload['mutation']);
            final kind = mut['kind']! as String;
            bool matchServer(CatalogMap srv) {
              if (kind == 'deleteServer' || kind == 'hideServer') {
                final t = catalogMap(mut['server']);
                return srv['subscriptionId'] == t['subscriptionId'] &&
                    srv['nodeId'] == t['nodeId'];
              }
              if (kind == 'removeSubscription') {
                return srv['subscriptionId'] == mut['subscriptionId'];
              }
              return false;
            }
            final affectedProfiles = <CatalogMap>[];
            final affectedGroups = <CatalogMap>[];
            var requiresResolution = false;
            var directGroupInUse = false;
            for (final g in catalogList(cat['policyGroups'])) {
              final members = catalogList(g['members']);
              final hits = members
                  .where((m) => matchServer(catalogMap(m['server'])))
                  .toList();
              if (hits.isNotEmpty) {
                requiresResolution = true;
                affectedGroups.add({'groupId': g['id'], 'members': hits});
              }
            }
            for (final p in catalogList(cat['profiles'])) {
              final pol = p['policy'];
              if (pol is! Map) continue;
              final rules = catalogList(pol['rules']);
              final hits = <CatalogMap>[];
              for (final r in rules) {
                final t = r['target'];
                if (t is! Map) continue;
                if (t['kind'] == 'server' &&
                    matchServer(catalogMap(t['server']))) {
                  requiresResolution = true;
                  hits.add({'rule': r});
                } else if (kind == 'deleteGroup' &&
                    t['kind'] == 'group' &&
                    t['groupId'] == mut['groupId']) {
                  requiresResolution = true;
                  directGroupInUse = true;
                  hits.add({'rule': r});
                }
              }
              if (hits.isNotEmpty) {
                affectedProfiles.add({
                  'profileId': p['id'],
                  'affectedRules': hits,
                });
              }
            }
            return {
              'policyVersion': 1,
              'revision': cat['revision'],
              'hasImpact':
                  affectedProfiles.isNotEmpty || affectedGroups.isNotEmpty,
              'requiresResolution': requiresResolution,
              if (directGroupInUse) 'blockingError': 'policy_group_in_use',
              'affectedProfiles': affectedProfiles,
              'affectedGroups': affectedGroups,
              'affectedPerApp': [
                for (final app in catalogList(cat['perAppTargets']))
                  if (matchServer(catalogMap(app['server'])))
                    {
                      'appId': app['appId'],
                      'server': app['server'],
                      'consequence': 'followRoutingRules',
                    },
              ],
              'affectedAssignments': const <Object?>[],
            };
          case 'reconcileRoutingPolicy':
            final rev = payload['revision']! as int;
            final nodes = {
              for (final n in catalogList(payload['catalogNodes']))
                '${catalogMap(n['server'])['subscriptionId']}:${catalogMap(n['server'])['nodeId']}':
                    n,
            };
            final confirmations = catalogList(
              payload['confirmations'] ?? const [],
            );
            for (final c in confirmations) {
              if (c['expectedRevision'] != rev) {
                throw desktopError('policy_revision_conflict');
              }
            }
            final confByLoc = {
              for (final c in confirmations)
                jsonEncode(c['locator']): c,
            };
            final bindings = catalogList(payload['bindings']);
            final bindingByLoc = {
              for (final b in bindings) jsonEncode(b['locator']): copyCatalog(b),
            };
            final nextProfiles = <CatalogMap>[];
            final nextGroups = <CatalogMap>[];
            final outcomes = <CatalogMap>[];
            var pendingCount = 0;

            ({CatalogMap target, bool pending}) reconcileRef(
              CatalogMap locator,
              CatalogMap currentTarget,
            ) {
              final locKey = jsonEncode(locator);
              final binding = bindingByLoc[locKey];
              final conf = confByLoc[locKey];
              if (conf != null && binding != null) {
                final decision = catalogMap(conf['decision']);
                if (decision['kind'] == 'acceptCandidate') {
                  final srv = catalogMap(conf['candidateServer']);
                  final n = nodes['${srv['subscriptionId']}:${srv['nodeId']}'];
                  binding
                    ..remove('pending')
                    ..['evidence'] = {
                      'server': srv,
                      'identityDigest': n?['identityDigest'] ?? '0' * 64,
                      'stableIdentityDigest':
                          n?['stableIdentityDigest'] ?? '0' * 64,
                    };
                  return (
                    target: {'kind': 'server', 'server': srv},
                    pending: false,
                  );
                }
                if (decision['kind'] == 'block') {
                  binding.remove('pending');
                  return (target: const {'kind': 'block'}, pending: false);
                }
              }
              if (binding == null) return (target: currentTarget, pending: false);
              final ev = catalogMap(binding['evidence']);
              final srv = catalogMap(ev['server']);
              final n = nodes['${srv['subscriptionId']}:${srv['nodeId']}'];
              if (n == null || n['hidden'] == true) {
                return (
                  target: const {'kind': 'unavailable', 'reason': 'missing'},
                  pending: false,
                );
              }
              if (n['eligibility'] == 'chained') {
                return (
                  target: const {
                    'kind': 'unavailable',
                    'reason': 'unsupportedChain',
                  },
                  pending: false,
                );
              }
              final merge = n['mergeEvidence'];
              final weak =
                  merge is Map &&
                  (merge['ambiguous'] == true ||
                      merge['matchQuality'] == 'nameOnly' ||
                      merge['matchQuality'] == 'transportAndName');
              final digestChanged =
                  n['identityDigest'] != ev['identityDigest'] &&
                  n['stableIdentityDigest'] != ev['stableIdentityDigest'];
              if (weak || digestChanged || binding['pending'] is Map) {
                binding['pending'] ??= {
                  'candidateServer': srv,
                  'candidateIdentityDigest': n['identityDigest'],
                  'candidateStableIdentityDigest': n['stableIdentityDigest'],
                  'reason': weak ? 'weakMatchNameOnly' : 'identityMismatch',
                  'detectedRevision': rev,
                };
                pendingCount++;
                return (
                  target: const {
                    'kind': 'unavailable',
                    'reason': 'identityChanged',
                  },
                  pending: true,
                );
              }
              return (
                target: {'kind': 'server', 'server': srv},
                pending: false,
              );
            }

            for (final p in catalogList(payload['profiles'])) {
              final pid = p['id']! as String;
              final pol = copyCatalog(catalogMap(p['policy']));
              final rules = catalogList(pol['rules']);
              for (var i = 0; i < rules.length; i++) {
                final r = rules[i];
                if (r['kind'] != 'custom' && r['kind'] != 'managed') continue;
                final t = catalogMap(r['target']);
                if (t['kind'] != 'server' && t['kind'] != 'unavailable') {
                  continue;
                }
                final loc = r['kind'] == 'custom'
                    ? {'kind': 'customRule', 'profileId': pid, 'ruleId': r['id']}
                    : {
                        'kind': 'managedRule',
                        'profileId': pid,
                        'sourceId': r['sourceId'],
                      };
                final res = reconcileRef(loc, t);
                rules[i] = {...r, 'target': res.target};
              }
              pol['rules'] = rules;
              nextProfiles.add({'id': pid, 'policy': pol});
            }
            for (final g in catalogList(payload['policyGroups'])) {
              final nextG = copyCatalog(g);
              final keptMembers = <CatalogMap>[];
              final seenMemberIds = <String>{};
              String? blockedReason;
              for (final m in catalogList(g['members'])) {
                final mid = m['id']! as String;
                seenMemberIds.add(mid);
                final loc = {
                  'kind': 'groupMember',
                  'groupId': g['id'],
                  'memberId': mid,
                };
                final res = reconcileRef(loc, {
                  'kind': 'server',
                  'server': m['server'],
                });
                if (res.target['kind'] == 'server') {
                  keptMembers.add(m);
                } else {
                  blockedReason ??= res.target['reason'] as String?;
                }
              }
              // Mirror real Rust reconcile_routing_policy: absent groupMember
              // bindings whose server is present and eligible recover into members.
              for (final b in bindings) {
                final loc = catalogMap(b['locator']);
                if (loc['kind'] != 'groupMember' || loc['groupId'] != g['id']) {
                  continue;
                }
                final mid = loc['memberId']! as String;
                if (seenMemberIds.contains(mid)) continue;
                final ev = catalogMap(b['evidence']);
                final res = reconcileRef(loc, {
                  'kind': 'server',
                  'server': ev['server'],
                });
                if (res.target['kind'] == 'server') {
                  keptMembers.add({
                    'id': mid,
                    'server': res.target['server'],
                  });
                }
              }
              nextG['members'] = keptMembers;
              if (blockedReason != null) {
                nextG['blockedReason'] = blockedReason;
                if (!keptMembers.any((m) => m['id'] == nextG['selectedMemberId'])) {
                  nextG.remove('selectedMemberId');
                }
              } else if (keptMembers.isNotEmpty &&
                  (nextG['strategy'] != 'select' ||
                      nextG['selectedMemberId'] != null)) {
                nextG.remove('blockedReason');
              }
              nextGroups.add(nextG);
            }
            return {
              'policyVersion': 1,
              'revision': rev,
              'profiles': nextProfiles,
              'policyGroups': nextGroups,
              'bindings': bindingByLoc.values.toList(),
              'outcomes': outcomes,
              'cacheInvalidated': true,
              'pendingIdentityChanges': pendingCount,
            };
          case 'routingPolicyBudget':
            // Strictly enforce Rust policy_budget.rs:595-908 DTO shapes.
            if (payload['policyVersion'] != 1) {
              throw desktopError('policy_runtime_unsupported');
            }
            void checkBudgetPayload(Object? raw, String field) {
              if (raw is! Map ||
                  raw['kind'] != 'json' ||
                  raw['value'] is! Map ||
                  raw.keys.any((k) => k != 'kind' && k != 'value')) {
                throw desktopError('policy_invalid');
              }
            }
            void checkBudgetInput(Object? raw, String field) {
              if (raw is! Map ||
                  raw.keys.any((k) => k != 'payload' && k != 'sharedStorageId')) {
                throw desktopError('policy_invalid');
              }
              checkBudgetPayload(raw['payload'], '$field.payload');
            }
            void checkServerRef(Object? raw) {
              if (raw is! Map ||
                  raw['subscriptionId'] is! String ||
                  raw['nodeId'] is! String ||
                  raw.keys.any((k) => k != 'subscriptionId' && k != 'nodeId')) {
                throw desktopError('policy_invalid');
              }
            }
            if (payload.containsKey('baseConfig')) {
              checkBudgetPayload(payload['baseConfig'], 'baseConfig');
            }
            if (payload.containsKey('primaryConfig')) {
              checkBudgetInput(payload['primaryConfig'], 'primaryConfig');
            }
            if (payload.containsKey('effectiveRouteModel')) {
              checkBudgetInput(
                payload['effectiveRouteModel'],
                'effectiveRouteModel',
              );
            }
            for (final srv in payload['directPolicyServers'] as List? ?? const []) {
              checkServerRef(srv);
            }
            for (final grp in payload['reachableGroups'] as List? ?? const []) {
              if (grp is! Map ||
                  grp['groupId'] is! String ||
                  grp['members'] is! List ||
                  grp.keys.any((k) => k != 'groupId' && k != 'members')) {
                throw desktopError('policy_invalid');
              }
              for (final m in grp['members'] as List) {
                checkServerRef(m);
              }
            }
            for (final item in payload['policyServers'] as List? ?? const []) {
              if (item is! Map ||
                  item.keys.any(
                    (k) =>
                        k != 'server' &&
                        k != 'config' &&
                        k != 'physicalEndpoints' &&
                        k != 'outbounds' &&
                        k != 'compiledOutbound',
                  )) {
                throw desktopError('policy_invalid');
              }
              checkServerRef(item['server']);
              if (item.containsKey('config')) {
                checkBudgetInput(item['config'], 'policyServers[].config');
              }
            }
            return {
              'policyVersion': 1,
              'admitted': true,
              'counts': {
                'reachablePolicyGroups':
                    (payload['reachableGroups'] as List? ?? const []).length,
                'policyServers':
                    (payload['policyServers'] as List? ?? const []).length,
              },
            };
          case 'exportRoutingProfile':
            // Strictly enforce Rust ExportProfileInput & RawExportManagedListState.
            final profile = copyCatalog(catalogMap(payload['profile']));
            if (profile.values.any((v) => v == null)) {
              throw desktopError('policy_invalid');
            }
            for (final src in catalogList(profile['ManagedSources'])) {
              if (src.values.any((v) => v == null)) {
                throw desktopError('policy_invalid');
              }
            }
            if (profile['DnsLookups'] is Map) {
              final lookups = catalogMap(profile['DnsLookups']);
              if (lookups.values.any((v) => v == null)) {
                throw desktopError('policy_invalid');
              }
              for (final row in catalogList(lookups['Resolvers'])) {
                if (row.values.any((v) => v == null)) {
                  throw desktopError('policy_invalid');
                }
              }
            }
            if (profile['DnsHosts'] is Map &&
                catalogMap(profile['DnsHosts']).values.any((v) => v == null)) {
              throw desktopError('policy_invalid');
            }
            if (payload['managedLists'] is Map) {
              for (final entry
                  in catalogMap(payload['managedLists']).entries) {
                final st = catalogMap(entry.value);
                if (st['state'] == 'ready') {
                  if (st['domains'] is! List ||
                      st.keys.any((k) => k != 'state' && k != 'domains')) {
                    throw desktopError('policy_invalid');
                  }
                } else if (st['state'] == 'missing') {
                  if (st.keys.any((k) => k != 'state')) {
                    throw desktopError('policy_invalid');
                  }
                } else {
                  throw desktopError('policy_invalid');
                }
              }
            }
            if (payload['hideUrl'] == true) {
              if (payload['mode'] == 'export') {
                throw desktopError('routing_export_not_representable');
              }
              return {
                'policyVersion': 1,
                'status': 'refused',
                'representable': false,
                'refusalReason': 'sensitiveUrl',
                'lossSummary': const <String>[],
              };
            }
            final hasPolicy = payload['policy'] is Map;
            final acceptLoss = payload['acceptLoss'] == true;
            if (payload['mode'] == 'export' && hasPolicy && !acceptLoss) {
              throw desktopError('routing_export_not_representable');
            }
            return {
              'policyVersion': 1,
              'status': hasPolicy ? 'lossy' : 'exact',
              'representable': !hasPolicy || acceptLoss,
              'lossSummary': hasPolicy
                  ? ['local_policy_stripped']
                  : const <String>[],
              if (payload['mode'] == 'export')
                'content': jsonEncode({
                  if (profile['Name'] != null) 'Name': profile['Name'],
                  'GlobalProxy': profile['GlobalProxy'],
                  'RouteOrder': profile['RouteOrder'],
                }),
            };
          case 'sanitizeCatalogBackupV2':
            final cat = catalogMap(payload['catalog']);
            final allSubIds = {
              for (final s in catalogList(cat['subscriptions']))
                s['id']! as String,
            };
            final keptSubs = <CatalogMap>[];
            final removedSubIds = <String>{};
            var excludedHideUrl = 0;
            var excludedRefresh = 0;
            var excludedUnconfirmed = 0;
            var excludedRoutes = 0;
            for (final s in catalogList(cat['subscriptions'])) {
              final status = s['sharingStatus'];
              if (s['hideURL'] == true || status == 'sharing_disabled') {
                removedSubIds.add(s['id']! as String);
                excludedHideUrl++;
                continue;
              }
              if (status == 'sharing_refresh_required') {
                removedSubIds.add(s['id']! as String);
                excludedRefresh++;
                continue;
              }
              if (status == 'unconfirmed' ||
                  s['confirmed'] == false ||
                  (s['url'] != null &&
                      s['confirmed'] == null &&
                      (status == null || status == ''))) {
                removedSubIds.add(s['id']! as String);
                excludedUnconfirmed++;
                continue;
              }
              keptSubs.add({
                'id': s['id'],
                'name': s['name'],
                if (s['url'] != null) 'url': s['url'],
                'nodes': [
                  for (final n in catalogList(s['nodes']))
                    copyCatalog(n)..remove('hideURL'),
                ],
                if (catalogList(s['hiddenNodes'] ?? const []).isNotEmpty)
                  'hiddenNodes': [
                    for (final n in catalogList(s['hiddenNodes'] ?? const []))
                      copyCatalog(n)..remove('hideURL'),
                  ],
              });
            }
            final keptRoutes = <CatalogMap>[];
            for (final r in catalogList(cat['routes'])) {
              if (r['derivedFromSubscriptionIds'] case final List deps) {
                for (final dep in deps) {
                  if (!allSubIds.contains(dep)) {
                    throw desktopError('invalid_backup');
                  }
                }
              }
              final derivedExcluded =
                  r['derivedFromSubscriptionIds'] is List &&
                  (r['derivedFromSubscriptionIds'] as List).any(
                    removedSubIds.contains,
                  );
              if (r['hideURL'] == true ||
                  removedSubIds.contains(r['providerSubscriptionId']) ||
                  derivedExcluded) {
                excludedRoutes++;
                continue;
              }
              final nextR = <String, Object?>{
                'id': r['id'],
                'profile': r['profile'],
                'enabled': r['enabled'] == true,
                'edited': r['edited'] == true,
                if (r['providerSubscriptionId'] != null)
                  'providerSubscriptionId': r['providerSubscriptionId'],
                if (r['providerProfile'] != null)
                  'providerProfile': r['providerProfile'],
              };
              if (r['policy'] is Map) {
                final pol = copyCatalog(catalogMap(r['policy']));
                final rules = catalogList(pol['rules']);
                for (var i = 0; i < rules.length; i++) {
                  final t = rules[i]['target'];
                  if (t is Map &&
                      t['kind'] == 'server' &&
                      removedSubIds.contains(
                        catalogMap(t['server'])['subscriptionId'],
                      )) {
                    rules[i] = {
                      ...rules[i],
                      'target': {'kind': 'unavailable', 'reason': 'excluded'},
                    };
                  }
                }
                pol['rules'] = rules;
                nextR['policy'] = pol;
              }
              keptRoutes.add(nextR);
            }
            final keptGroups = <CatalogMap>[];
            for (final g in catalogList(cat['policyGroups'])) {
              final members = [
                for (final m in catalogList(g['members']))
                  if (!removedSubIds.contains(
                    catalogMap(m['server'])['subscriptionId'],
                  ))
                    m,
              ];
              final ng = copyCatalog(g)..['members'] = members;
              if (members.isEmpty) {
                ng['blockedReason'] = 'excluded';
                ng.remove('selectedMemberId');
              }
              keptGroups.add(ng);
            }
            return {
              'version': 2,
              'catalog': {
                'version': 2,
                'subscriptions': keptSubs,
                'routes': keptRoutes,
                'assignments': {
                  for (final e in catalogMap(cat['assignments']).entries)
                    if (!removedSubIds.contains(e.key) &&
                        keptRoutes.any((r) => r['id'] == e.value))
                      e.key: e.value,
                },
                if (cat['selectedNodeId'] != null)
                  'selectedNodeId': cat['selectedNodeId'],
                'policyGroups': keptGroups,
              },
              'excluded': {
                'sharingDisabledSources': excludedHideUrl,
                'sharingRefreshRequiredSources': excludedRefresh,
                'unconfirmedSources': excludedUnconfirmed,
                'totalExcludedSources':
                    excludedHideUrl + excludedRefresh + excludedUnconfirmed,
                'excludedRoutes': excludedRoutes,
              },
            };
          case 'validateCatalogBackupV2':
            final cat = copyCatalog(catalogMap(payload['catalog']));
            if (cat['version'] != 2) throw desktopError('invalid_backup');
            if (payload['remapIds'] != true) {
              return {'version': 2, 'catalog': cat};
            }
            final subRemap = <String, String>{};
            final nodeRemap = <String, String>{};
            final routeRemap = <String, String>{};
            final groupRemap = <String, String>{};
            final remappedSubs = <CatalogMap>[];
            for (final s in catalogList(cat['subscriptions'])) {
              final oldS = s['id']! as String;
              final newS = subRemap[oldS] = 'fresh-$oldS';
              s['id'] = newS;
              for (final listKey in const ['nodes', 'hiddenNodes']) {
                if (s[listKey] is! List) continue;
                final nextNodes = <CatalogMap>[];
                for (final n in catalogList(s[listKey])) {
                  final oldN = n['id']! as String;
                  final newN = nodeRemap[oldN] = 'fresh-$oldN';
                  n['id'] = newN;
                  nextNodes.add(n);
                }
                s[listKey] = nextNodes;
              }
              remappedSubs.add(s);
            }
            cat['subscriptions'] = remappedSubs;
            final remappedGroups = <CatalogMap>[];
            for (final g in catalogList(cat['policyGroups'])) {
              final oldG = g['id']! as String;
              final newG = groupRemap[oldG] = 'fresh-$oldG';
              g['id'] = newG;
              final nextMembers = <CatalogMap>[];
              for (final m in catalogList(g['members'])) {
                final srv = catalogMap(m['server']);
                m['server'] = {
                  'subscriptionId':
                      subRemap[srv['subscriptionId']] ?? srv['subscriptionId'],
                  'nodeId': nodeRemap[srv['nodeId']] ?? srv['nodeId'],
                };
                nextMembers.add(m);
              }
              g['members'] = nextMembers;
              remappedGroups.add(g);
            }
            cat['policyGroups'] = remappedGroups;
            final remappedRoutes = <CatalogMap>[];
            for (final r in catalogList(cat['routes'])) {
              final oldR = r['id']! as String;
              final newR = routeRemap[oldR] = 'fresh-$oldR';
              r['id'] = newR;
              if (r['providerSubscriptionId'] case final String oldSub) {
                r['providerSubscriptionId'] = subRemap[oldSub];
              }
              if (r['policy'] is Map) {
                final pol = catalogMap(r['policy']);
                final nextRules = <CatalogMap>[];
                for (final rule in catalogList(pol['rules'])) {
                  final t = rule['target'];
                  if (t is Map && t['kind'] == 'server') {
                    final srv = catalogMap(t['server']);
                    rule['target'] = {
                      'kind': 'server',
                      'server': {
                        'subscriptionId':
                            subRemap[srv['subscriptionId']] ??
                            srv['subscriptionId'],
                        'nodeId': nodeRemap[srv['nodeId']] ?? srv['nodeId'],
                      },
                    };
                  } else if (t is Map && t['kind'] == 'group') {
                    rule['target'] = {
                      'kind': 'group',
                      'groupId': groupRemap[t['groupId']] ?? t['groupId'],
                    };
                  }
                  nextRules.add(rule);
                }
                pol['rules'] = nextRules;
                r['policy'] = pol;
              }
              remappedRoutes.add(r);
            }
            cat['routes'] = remappedRoutes;
            cat['assignments'] = {
              for (final e in catalogMap(cat['assignments']).entries)
                subRemap[e.key]!: routeRemap[e.value]!,
            };
            if (cat['selectedNodeId'] case final String sel) {
              cat['selectedNodeId'] = nodeRemap[sel];
            }
            return {
              'version': 2,
              'catalog': cat,
              'remap': {
                'subscriptions': subRemap,
                'nodes': nodeRemap,
                'routes': routeRemap,
                'policyGroups': groupRemap,
              },
              'repair': {'unavailableRules': 1, 'blockedGroups': 0},
            };
          case 'subscriptionMerge':
            final usePolicy = payload['policyVersion'] == 1;
            final base = subscriptionDomain(operation, payload)!;
            if (!usePolicy) return base;
            final previous = catalogList(payload['previous']);
            final prevByName = {
              for (final p in previous) p['name'] as String: p,
            };
            final imported = catalogList(payload['imported']);
            final nodes = [
              for (final m in catalogList(base['nodes']))
                () {
                  final pos = m['position']! as int;
                  final imp = imported[pos];
                  final cfg = catalogMap(m['config'] ?? imp['config']);
                  final prevId = m['previousId'] ?? prevByName[imp['name']]?['id'];
                  final unchanged = m['previousId'] != null && m['unchanged'] == true;
                  final digest = sha256
                      .convert(utf8.encode(DesktopCatalog.identity(cfg)))
                      .toString();
                  return {
                    ...m,
                    'previousId': prevId,
                    'unchanged': unchanged,
                    'matchQuality': unchanged
                        ? 'exact'
                        : (prevId != null ? 'nameOnly' : 'new'),
                    'ambiguous': false,
                    'identityDigest': digest,
                    'stableIdentityDigest': digest,
                  };
                }(),
            ];
            return {
              ...base,
              'policyVersion': 1,
              'nodes': nodes,
            };
          default:
            return subscriptionDomain(operation, payload) ?? const {};
        }
      };
    }

    DesktopProxy buildProxy({
      required Object? Function() loadStored,
      required Future<CatalogMap> Function(CatalogMap) saveStored,
      DomainRequest? domainSync,
      Future<CatalogMap> Function(String method, CatalogMap payload)? onCore,
      List<CatalogMap>? coreCalls,
    }) {
      final sync = domainSync ?? policyDomainHarness();
      return DesktopProxy(
        corePath: 'fake-core',
        domainPath: 'fake-domain',
        policyGroupsEnabled: true,
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'catalog': loadStored(), 'revision': 'rev-1'};
          }
          if (method == 'saveCatalog') return saveStored(payload);
          return {};
        },
        platformIO: (_, _) async => {},
        domainSync: sync,
        domainIO: (op, payload) async {
          if (op == 'digests') {
            final cat = catalogMap(payload['catalog']);
            final ids = (payload['nodeIds']! as List).cast<String>();
            final catalog = DesktopCatalog(
              cat,
              (_, _) async => {},
              sync,
            );
            return {
              for (final id in ids)
                id: sha256
                    .convert(
                      utf8.encode(
                        '${DesktopCatalog.identity(catalog.node(id)['config'])}\n${catalog.compiledDependencyKey(id)}',
                      ),
                    )
                    .toString(),
            };
          }
          return sync(op, payload);
        },
        startProcess: (_) async => _PolicyFakeCore((method, payload) async {
          coreCalls?.add({'method': method, 'payload': payload});
          if (onCore != null) return onCore(method, payload);
          return {'ok': true};
        }),
      );
    }

    test('v1 load stays v1, first v2 write lazily migrates, and stale expectedRevision conflicts', () async {
      Object? stored = {'version': 1, 'committed': baseCatalogV1()};
      var saveRev = 1;
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
      );
      addTearDown(proxy.dispose);

      // Load stays v1 without eager migration even across a v1-only mutation.
      await proxy.request('renameNode', {'nodeId': 'n1', 'name': 'Primary'});
      var committed = catalogMap(catalogMap(stored)['committed']);
      expect(committed['version'], 1);
      expect(committed.containsKey('revision'), isFalse);
      expect(committed.containsKey('policyGroups'), isFalse);

      // First v2 write lazily migrates v1 -> v2 with revision 1.
      final created = await proxy.request('createPolicyGroup', {
        'name': 'Work Group',
        'strategy': 'select',
        'members': [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
          },
          {
            'id': 'm2',
            'server': {'subscriptionId': 's2', 'nodeId': 'n3'},
          },
        ],
        'expectedRevision': 0,
      });
      expect(created['revision'], 1);
      final groupId = catalogMap(created['group'])['id']! as String;
      committed = catalogMap(catalogMap(stored)['committed']);
      expect(committed['version'], 2);
      expect(committed['revision'], 1);

      // Subsequent v2 write increments revision monotonically.
      final updated = await proxy.request('updateRoutingPolicy', {
        'id': 'r1',
        'expectedRevision': 1,
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'custom',
              'id': 'rule-1',
              'domains': ['domain:corp.example'],
              'ips': <String>[],
              'target': {'kind': 'group', 'groupId': groupId},
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      });
      expect(updated['revision'], 2);

      // Stale expectedRevision fails with policy_revision_conflict without mutating store.
      await expectLater(
        proxy.request('selectPolicyMember', {
          'id': groupId,
          'memberId': 'm2',
          'expectedRevision': 1,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_revision_conflict',
          ),
        ),
      );
      expect(catalogMap(catalogMap(stored)['committed'])['revision'], 2);

      // Valid revision succeeds and advances revision to 3.
      final selected = await proxy.request('selectPolicyMember', {
        'id': groupId,
        'memberId': 'm2',
        'expectedRevision': 2,
      });
      expect(selected['revision'], 3);
      expect(catalogMap(selected['group'])['selectedMemberId'], 'm2');
    });

    test('provider reset, profile duplication, and same-name local import protect policies', () {
      final catalog = DesktopCatalog(
        baseCatalogV1(
          remoteSub2: true,
          managedSources: const [
            {
              'id': 'm1',
              'url': 'https://lists.example/work.txt',
              'destination': 'proxy',
              'matchMode': 'domain',
            },
          ],
        ),
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final group = catalog.createPolicyGroup(
        name: 'Shared',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
          },
        ],
      );
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'custom',
            'id': 'orig-rule',
            'domains': ['domain:work.example'],
            'ips': <String>[],
            'target': {'kind': 'group', 'groupId': group['id']},
          },
          {
            'kind': 'custom',
            'id': 'orig-srv-rule',
            'domains': ['domain:direct-srv.example'],
            'ips': <String>[],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
            },
          },
          {
            'kind': 'managed',
            'sourceId': 'm1',
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n3'},
            },
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });

      // Duplication mints fresh custom rule IDs, keeps shared groupId, clones bindings.
      final dup = catalog.duplicateRoute('r1');
      final dupPolicy = catalogMap(dup['policy']);
      final dupCustoms = catalogList(dupPolicy['rules'])
          .where((r) => r['kind'] == 'custom')
          .toList();
      final dupGroupRule = dupCustoms
          .firstWhere((r) => catalogMap(r['target'])['kind'] == 'group');
      final dupServerRule = dupCustoms
          .firstWhere((r) => catalogMap(r['target'])['kind'] == 'server');
      expect(dupGroupRule['id'], isNot('orig-rule'));
      expect(dupServerRule['id'], isNot('orig-srv-rule'));
      expect(catalogMap(dupGroupRule['target'])['groupId'], group['id']);
      expect(
        catalog.policyBindings.any(
          (b) =>
              catalogMap(b['locator'])['profileId'] == dup['id'] &&
              catalogMap(b['locator'])['ruleId'] == dupServerRule['id'],
        ),
        isTrue,
      );
      expect(
        catalog.policyBindings.any(
          (b) =>
              catalogMap(b['locator'])['profileId'] == dup['id'] &&
              catalogMap(b['locator'])['sourceId'] == 'm1',
        ),
        isTrue,
      );

      // Provider refresh updates only original and preserves local policy.
      catalog.importRouting(
        jsonEncode({'Name': 'Work Provider Updated', 'GlobalProxy': 'false'}),
        provider: 's2',
      );
      expect(catalogMap(catalog.route('r1')['original'])['Name'], 'Work Provider Updated');
      expect(catalog.route('r1')['policy'], isA<Map>());

      // Same-name local import refuses silent overwrite of policy-bearing local profile.
      expect(
        () => catalog.importRouting(
          jsonEncode({'Name': dup['name'], 'GlobalProxy': 'true'}),
        ),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_revision_conflict',
          ),
        ),
      );

      // Reset preview + reset restores original, removes policy & prunes bindings.
      final preview = catalog.resetRoutePreview('r1');
      expect(preview['hasPolicy'], isTrue);
      expect(preview['removedCustomRuleCount'], 2);
      expect(preview['removedManagedBindingCount'], 1);
      expect(preview['referencedGroupIds'], [group['id']]);
      catalog.resetRoute('r1');
      expect(catalog.route('r1')['policy'], isNull);
      expect(
        catalog.policyBindings.any(
          (b) => catalogMap(b['locator'])['profileId'] == 'r1',
        ),
        isFalse,
      );
    });

    test('delete or hide in another source requires impact resolution and preserves repair state', () {
      final catalog = DesktopCatalog(
        baseCatalogV1(remoteSub2: true, routeFromSub2: false),
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final group = catalog.createPolicyGroup(
        name: 'Edge',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
          },
        ],
      );
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'custom',
            'id': 'direct-ref',
            'domains': ['domain:fixed.example'],
            'ips': <String>[],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
            },
          },
          {
            'kind': 'custom',
            'id': 'group-ref',
            'domains': ['domain:grp.example'],
            'ips': <String>[],
            'target': {'kind': 'group', 'groupId': group['id']},
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });

      // Deleting in-use group fails with policy_group_in_use without resolution.
      expect(
        () => catalog.deletePolicyGroup(group['id']! as String),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_group_in_use',
          ),
        ),
      );

      // Hiding referenced remote server fails without explicit resolution.
      expect(
        () => catalog.deleteNode('n2'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_reference_missing',
          ),
        ),
      );

      // Explicit repair resolution marks target unavailable (never silent Direct/Proxy).
      catalog.deleteNode('n2', policyResolution: {'action': 'repair'});
      final ruleAfterHide = catalogList(catalogMap(catalog.route('r1')['policy'])['rules'])
          .firstWhere((r) => r['id'] == 'direct-ref');
      expect(ruleAfterHide['target'], {'kind': 'unavailable', 'reason': 'missing'});
      expect(catalog.policyGroups.single['blockedReason'], 'missing');

      // Unhiding recovers the server target via reconciliation.
      catalog.showNode('n2');
      final ruleAfterShow = catalogList(catalogMap(catalog.route('r1')['policy'])['rules'])
          .firstWhere((r) => r['id'] == 'direct-ref');
      expect(ruleAfterShow['target'], {
        'kind': 'server',
        'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
      });

      // Removing subscription s2 with explicit block resolution never falls back to Direct/Proxy.
      catalog.deleteSubscription('s2', policyResolution: {'action': 'block'});
      final ruleAfterSubDelete = catalogList(
        catalogMap(catalog.route('r1')['policy'])['rules'],
      ).firstWhere((r) => r['id'] == 'direct-ref');
      expect(ruleAfterSubDelete['target'], {'kind': 'block'});
    });

    test('refresh reconciliation holds identity changes across refreshes until revision-bound confirmation', () {
      final catalog = DesktopCatalog(
        baseCatalogV1(remoteSub2: true),
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'custom',
            'id': 'c1',
            'domains': ['domain:id.example'],
            'ips': <String>[],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
            },
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });

      CatalogMap feedPayload(String host) => {
        'format': 'source',
        'feed': {
          'url': 'https://provider.example/sub2',
          'approvedChain': const <String>[],
        },
        'imported': {
          'profiles': [
            vlessServer('ignored-a', name: 'n2', host: host),
            vlessServer('ignored-b', name: 'n3', host: 's2b.example'),
          ],
          'provider': {'hideURL': false},
        },
      };

      // Weak/identity-changed refresh marks rule unavailable: identityChanged + records pending.
      catalog.applyFeed('s2', feedPayload('rotated-host.example'));
      var rule = catalogList(catalogMap(catalog.route('r1')['policy'])['rules'])
          .firstWhere((r) => r['id'] == 'c1');
      expect(rule['target'], {'kind': 'unavailable', 'reason': 'identityChanged'});
      final repair1 = catalog.policyRepairSummary();
      expect(repair1['pendingConfirmations'], 1);

      // Second refresh MUST NOT auto-approve the pending candidate.
      catalog.applyFeed('s2', feedPayload('rotated-host.example'));
      rule = catalogList(catalogMap(catalog.route('r1')['policy'])['rules'])
          .firstWhere((r) => r['id'] == 'c1');
      expect(rule['target'], {'kind': 'unavailable', 'reason': 'identityChanged'});

      final pending = catalogList(catalog.policyRepairSummary()['pending']).single;
      final currentRev = catalog.revision;
      // Stale confirmation rejected.
      expect(
        () => catalog.confirmRoutingTargets([
          {
            'locator': pending['locator'],
            'expectedRevision': currentRev - 1,
            'candidateServer': catalogMap(pending['pending'])['candidateServer'],
            'candidateIdentityDigest':
                catalogMap(pending['pending'])['candidateIdentityDigest'],
            'decision': {'kind': 'acceptCandidate'},
          },
        ]),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_revision_conflict',
          ),
        ),
      );

      // Valid revision-bound confirmation accepts candidate and clears repair state.
      final confirmed = catalog.confirmRoutingTargets([
        {
          'locator': pending['locator'],
          'expectedRevision': currentRev,
          'candidateServer': catalogMap(pending['pending'])['candidateServer'],
          'candidateIdentityDigest':
              catalogMap(pending['pending'])['candidateIdentityDigest'],
          'decision': {'kind': 'acceptCandidate'},
        },
      ], expectedRevision: currentRev);
      expect(confirmed['revision'], currentRev + 1);
      expect(catalog.policyRepairSummary()['needsRepair'], isFalse);
      rule = catalogList(catalogMap(catalog.route('r1')['policy'])['rules'])
          .firstWhere((r) => r['id'] == 'c1');
      expect(rule['target'], {
        'kind': 'server',
        'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
      });
    });

    test('changed shared config invalidates compiled dependency key and reconciles chained target', () async {
      Object? stored = {'version': 1, 'committed': baseCatalogV1()};
      var saveRev = 1;
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
        onCore: (method, payload) async {
          if (method == 'importClientProfiles') {
            final text = payload['text']! as String;
            return {
              'profiles': [
                vlessServer(
                  'edited',
                  host: text.contains('chained') ? 'chain.example' : 'updated.example',
                  dialerProxy: text.contains('chained') ? 'hop-1' : null,
                ),
              ],
            };
          }
          return {'ok': true};
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('updateRoutingPolicy', {
        'id': 'r1',
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'custom',
              'id': 'shared-rule',
              'domains': ['domain:shared.example'],
              'ips': <String>[],
              'target': {
                'kind': 'server',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      });
      final beforeNode1Rev = catalogList(
        catalogList(catalogMap(catalogMap(stored)['committed'])['subscriptions'])
            .first['nodes'],
      ).first['configurationRevision'];

      // Editing referenced server n2 in subscription s2 changes n1's dependency
      // key and updates n1's configurationRevision even though s1 did not change.
      await proxy.request('updateNodeConfig', {
        'nodeId': 'n2',
        'content': 'vless-updated',
      });
      final afterNode1Rev = catalogList(
        catalogList(catalogMap(catalogMap(stored)['committed'])['subscriptions'])
            .first['nodes'],
      ).first['configurationRevision'];
      expect(afterNode1Rev, isNot(beforeNode1Rev));

      // Turning shared server n2 into a chained server reconciles rule to unsupportedChain.
      await proxy.request('updateNodeConfig', {
        'nodeId': 'n2',
        'content': 'vless-chained',
      });
      final rule = catalogList(
        catalogMap(
          catalogList(catalogMap(catalogMap(stored)['committed'])['profiles'])
              .single['policy'],
        )['rules'],
      ).firstWhere((r) => r['id'] == 'shared-rule');
      expect(rule['target'], {
        'kind': 'unavailable',
        'reason': 'unsupportedChain',
      });
    });

    test('restricted backup v2 excludes Hide-Url/unconfirmed, seals normalized DTO, restores fresh IDs, and keeps v1 compat', () async {
      final initialCatalog = baseCatalogV1(
        remoteSub2: true,
        routeFromSub2: false,
        sub2HideUrl: true,
      );
      // Include an eligible confirmed remote subscription s3 alongside restricted s2
      // to verify Go's ExportCatalogBackupV2 re-sanitization keeps eligible remotes.
      (initialCatalog['subscriptions']! as List).add({
        'id': 's3',
        'name': 'EligibleRemote',
        'url': 'https://eligible.example/sub',
        'status': 'ready',
        'format': 'source',
        'metadata': {'hideURL': false},
        'nodes': [vlessServer('n4', host: 'eligible.example')],
        'hiddenNodes': const <Object?>[],
      });
      Object? stored = {
        'version': 1,
        'committed': initialCatalog,
      };
      var saveRev = 1;
      CatalogMap? sealedV1Catalog;
      CatalogMap? sealedV2Catalog;
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
        onCore: (method, payload) async {
          if (method == 'sealCatalogBackup') {
            sealedV1Catalog = catalogMap(payload['catalog']);
            return {
              'text': jsonEncode({
                'version': 1,
                'payload': sealedV1Catalog,
              }),
            };
          }
          if (method == 'sealCatalogBackupV2') {
            // Mirror real Go ExportCatalogBackupV2: drop remote subs lacking
            // confirmed/sharingStatus, then strip transient markers before sealing.
            final raw = copyCatalog(catalogMap(payload['catalog']));
            final keptSubs = <CatalogMap>[];
            for (final s in catalogList(raw['subscriptions'])) {
              if (s['url'] != null &&
                  s['confirmed'] != true &&
                  s['sharingStatus'] != 'eligible') {
                continue;
              }
              keptSubs.add(
                copyCatalog(s)
                  ..remove('sharingStatus')
                  ..remove('confirmed')
                  ..remove('hideURL'),
              );
            }
            raw['subscriptions'] = keptSubs;
            sealedV2Catalog = raw;
            return {
              'version': 2,
              'text': jsonEncode({
                'version': 2,
                'payload': sealedV2Catalog,
              }),
            };
          }
          if (method == 'openCatalogBackup') {
            final env = catalogMap(jsonDecode(payload['text']! as String));
            return {'catalog': env['payload']};
          }
          if (method == 'validateCatalogBackup') {
            return {'catalog': payload['catalog']};
          }
          if (method == 'openCatalogBackupV2') {
            final env = catalogMap(jsonDecode(payload['text']! as String));
            return {'version': 2, 'catalog': env['payload']};
          }
          return {'ok': true};
        },
      );
      addTearDown(proxy.dispose);

      // 1. v1 catalog exports via v1 sealCatalogBackup.
      final v1Export = await proxy.request('exportCatalogBackup', {
        'password': 'secret',
        'headless': true,
      });
      expect(sealedV1Catalog?['version'], 1);
      expect(catalogList(v1Export['excluded']), hasLength(1));

      // 2. Add v2 policy referencing restricted s2 (Hide-Url) + export v2.
      await proxy.request('updateRoutingPolicy', {
        'id': 'r1',
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'custom',
              'id': 'hide-ref',
              'domains': ['domain:secret.example'],
              'ips': <String>[],
              'target': {
                'kind': 'server',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      });

      final v2Export = await proxy.request('exportCatalogBackup', {
        'password': 'secret',
        'headless': true,
      });
      expect(v2Export['version'], 2);
      expect(sealedV2Catalog?['version'], 2);
      // Restricted Hide-Url s2 is excluded; local s1 AND eligible remote s3 survive.
      expect(
        catalogList(sealedV2Catalog!['subscriptions'])
            .map((s) => s['id'])
            .toList(),
        ['s1', 's3'],
      );
      expect(jsonEncode(sealedV2Catalog).contains('sharingStatus'), isFalse);
      expect(jsonEncode(sealedV2Catalog).contains('confirmed'), isFalse);
      expect(jsonEncode(sealedV2Catalog).contains('hideURL'), isFalse);
      final sealedRule = catalogList(
        catalogMap(catalogList(sealedV2Catalog!['routes']).single['policy'])['rules'],
      ).firstWhere((r) => r['id'] == 'hide-ref');
      expect(sealedRule['target'], {'kind': 'unavailable', 'reason': 'excluded'});
      expect(
        catalogMap(v2Export['exclusionCounts'])['sharingDisabledSources'],
        1,
      );

      // 3. Unknown backup version rejected without mutating catalog.
      await expectLater(
        proxy.request('restoreCatalogBackup', {
          'password': 'secret',
          'headless': true,
          'content': jsonEncode({'version': 99}),
        }),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'invalid_backup'),
        ),
      );

      // 4. Fresh-ID v2 restore succeeds while disconnected, runs budget preview,
      //    and preserves repair state.
      final restored = await proxy.request('restoreCatalogBackup', {
        'password': 'secret',
        'headless': true,
        'content': v2Export['text'],
      });
      expect(restored['backupVersion'], 2);
      expect(
        catalogList(restored['subscriptions']).map((s) => s['id']).toList(),
        ['fresh-s1', 'fresh-s3'],
      );
      expect(restored['selectedNodeId'], 'fresh-n1');
      expect(catalogMap(restored['budget'])['admitted'], isTrue);

      // 5. v1 backup still restores cleanly onto a v2 catalog (reverts to v1).
      await proxy.request('restoreCatalogBackup', {
        'password': 'secret',
        'headless': true,
        'content': v1Export['text'],
      });
      expect(catalogMap(catalogMap(stored)['committed'])['version'], 1);
    });

    test('safe portable export never leaks local references or mutates catalog', () async {
      Object? stored = {'version': 1, 'committed': baseCatalogV1()};
      var saveRev = 1;
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('updateRoutingPolicy', {
        'id': 'r1',
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'custom',
              'id': 'local-only',
              'domains': ['domain:private.example'],
              'ips': <String>[],
              'target': {
                'kind': 'server',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      });
      final snapshotBefore = jsonEncode(stored);

      final preview = await proxy.request('exportRoutingProfile', {
        'id': 'r1',
        'mode': 'preview',
      });
      expect(preview['status'], 'lossy');
      expect(preview['representable'], isFalse);

      // Export without acceptLoss refuses with routing_export_not_representable.
      await expectLater(
        proxy.request('exportRoutingProfile', {
          'id': 'r1',
          'mode': 'export',
          'acceptLoss': false,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'routing_export_not_representable',
          ),
        ),
      );

      // Export with acceptLoss strips local references & leaves catalog unmodified.
      final exported = await proxy.request('exportRoutingProfile', {
        'id': 'r1',
        'mode': 'export',
        'acceptLoss': true,
      });
      final content = exported['content']! as String;
      expect(content, isNot(contains('s2')));
      expect(content, isNot(contains('n2')));
      expect(content, isNot(contains('private.example')));
      expect(jsonEncode(stored), snapshotBefore);
    });

    test('injected failure between writes rolls back and journal recovery restores intact catalog', () async {
      Object? stored = {'version': 1, 'committed': baseCatalogV1()};
      var saveRev = 1;
      var failCommitOnce = true;
      final envelopes = <CatalogMap>[];
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          final env = copyCatalog(catalogMap(payload['catalog']));
          envelopes.add(env);
          if (env['pending'] == null && failCommitOnce) {
            failCommitOnce = false;
            throw desktopError('storage_unavailable');
          }
          stored = env;
          return {'revision': 'rev-${++saveRev}'};
        },
      );
      addTearDown(proxy.dispose);

      // First save writes checkpoint with structured pending journal, commit save
      // fails, rollback restores prior committed v1 catalog cleanly.
      await expectLater(
        proxy.request('createPolicyGroup', {
          'name': 'FailMidWrite',
          'members': [
            {
              'id': 'm1',
              'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
            },
          ],
        }),
        throwsA(isA<PlatformException>()),
      );
      expect(envelopes.first['pending'], isA<Map>());
      expect(catalogMap(envelopes.first['pending'])['kind'], 'createPolicyGroup');
      expect(catalogMap(catalogMap(stored)['committed'])['version'], 1);

      // Now simulate an abrupt crash right after checkpoint (pending journal on disk)
      // and verify a fresh DesktopProxy recovers the intact committed catalog and clears pending.
      final crashedDisk = copyCatalog(envelopes.first);
      Object? recoveredDisk = crashedDisk;
      final recovered = buildProxy(
        loadStored: () => recoveredDisk,
        saveStored: (payload) async {
          recoveredDisk = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-recovered'};
        },
      );
      addTearDown(recovered.dispose);

      final groups = await recovered.request('policyGroups');
      expect(groups['groups'], isEmpty);
      expect(catalogMap(recoveredDisk)['pending'], isNull);
      expect(catalogMap(catalogMap(recoveredDisk)['committed'])['version'], 1);
    });

    test('protected background refresh keeps prior valid state on failure and refuses unsafe downgrade', () async {
      Object? stored = {
        'version': 1,
        'committed': baseCatalogV1(remoteSub2: true),
      };
      var saveRev = 1;
      var failFeed = true;
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
        onCore: (method, payload) async {
          if (method == 'fetchSubscription') {
            if (failFeed) throw desktopError('fetch_failed');
            return {
              'body': 'feed-body',
              'url': payload['url'],
              'headers': <String, Object?>{},
              'approvedChain': const <String>[],
            };
          }
          if (method == 'importClientProfiles') {
            return {
              'profiles': [
                vlessServer('x1', name: 'n2', host: 'changed-bg.example'),
                vlessServer('x2', name: 'n3', host: 's2b.example'),
              ],
              'provider': {'hideURL': false},
            };
          }
          return {'ok': true};
        },
      );
      addTearDown(proxy.dispose);

      await proxy.request('updateRoutingPolicy', {
        'id': 'r1',
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'custom',
              'id': 'bg-rule',
              'domains': ['domain:bg.example'],
              'ips': <String>[],
              'target': {
                'kind': 'server',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      });
      final revBefore = catalogMap(catalogMap(stored)['committed'])['revision'];

      // Failed background refresh keeps prior valid nodes & policy intact.
      await expectLater(
        proxy.requestAutomatic('refreshSubscription', {'id': 's2'}),
        throwsA(
          isA<PlatformException>().having((e) => e.code, 'code', 'fetch_failed'),
        ),
      );
      final committedAfterFail = catalogMap(catalogMap(stored)['committed']);
      expect(committedAfterFail['version'], 2);
      final ruleAfterFail = catalogList(
        catalogMap(catalogList(committedAfterFail['profiles']).single['policy'])['rules'],
      ).firstWhere((r) => r['id'] == 'bg-rule');
      expect(ruleAfterFail['target'], {
        'kind': 'server',
        'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
      });

      // Succeeding background refresh with identity change preserves policy and
      // enters repair state instead of silently switching to Direct or Proxy.
      failFeed = false;
      final notices = <String?>[];
      proxy.control.setImportListener(notices.add);
      await proxy.requestAutomatic('refreshSubscription', {'id': 's2'});
      final repair = await proxy.request('policyRepairState');
      expect(repair['pendingConfirmations'], 1);
      expect(repair['revision'], greaterThan(revBefore! as int));
      expect(notices.whereType<String>().join('\n'), contains('policy_identity_changed'));
    });

    test('F7 rejects automatic Clash groups across direct import, edit, and feed while disabled with zero catalog writes', () async {
      Object? stored = {
        'version': 1,
        'committed': baseCatalogV1(remoteSub2: true),
      };
      var saveRev = 1;
      var saveCount = 0;
      var nativeRejectsClashFeed = false;
      final coreCalls = <CatalogMap>[];
      final autoGroupNode = vlessServer(
        'bad-auto',
        host: 'auto.example',
        groups: [
          {
            'name': 'Auto',
            'type': 'url-test',
            'options': ['proxy'],
          },
        ],
      );
      final fallbackGroupNode = vlessServer(
        'bad-fallback',
        host: 'fb.example',
        groups: [
          {
            'name': 'Fallback',
            'type': 'fallback',
            'options': ['proxy'],
          },
        ],
      );
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          saveCount++;
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
        coreCalls: coreCalls,
        onCore: (method, payload) async {
          if (method == 'normalizeClientInput') {
            final text = payload['text']! as String;
            if (text.startsWith('https://')) {
              return {'kind': 'subscription', 'text': text};
            }
            return {'kind': 'profiles', 'text': text};
          }
          if (method == 'fetchSubscription') {
            return {
              'body':
                  'proxy-groups:\n  - name: Auto\n    type: url-test\n    proxies: [a]\n',
              'url': payload['url'],
              'headers': {'X-Elarni-Policy-Group-Import-Version': '1'},
              'approvedChain': const <String>[],
            };
          }
          if (method == 'importClientProfiles') {
            if (nativeRejectsClashFeed) {
              throw desktopError('unsupported_profile');
            }
            // Even if a malicious/unpatched core returns automatic groups or a
            // forged capability key, host-side F7 defense-in-depth rejects it.
            final text = payload['text']! as String;
            if (text.contains('fallback')) {
              return {'profiles': [fallbackGroupNode]};
            }
            return {'profiles': [autoGroupNode]};
          }
          return {'ok': true};
        },
      );
      addTearDown(proxy.dispose);
      final beforeSnapshot = jsonEncode(stored);

      // 1. Direct import with forged CLI capability flags -> passes 0, rejects, ZERO writes.
      await expectLater(
        proxy.request('importClientProfiles', {
          'source': 'text',
          'content': 'clash-url-test',
          'policyGroupImportVersion': 1,
          'allowBuiltinProbeSubstitution': true,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      expect(saveCount, 0);
      expect(jsonEncode(stored), beforeSnapshot);

      // 2. Manual edit (updateNodeConfig) -> passes 0, rejects fallback group, ZERO writes.
      await expectLater(
        proxy.request('updateNodeConfig', {
          'nodeId': 'n1',
          'content': 'clash-fallback-edit',
          'policyGroupImportVersion': 1,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      expect(saveCount, 0);
      expect(jsonEncode(stored), beforeSnapshot);

      // 3. Feed refresh on existing subscription (defense-in-depth refusal) -> ZERO writes.
      await expectLater(
        proxy.request('refreshSubscription', {
          'id': 's2',
          'policyGroupImportVersion': 1,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      expect(saveCount, 0);
      expect(jsonEncode(stored), beforeSnapshot);

      // 4. Feed refresh on existing subscription when native helper refuses Clash YAML -> ZERO writes.
      nativeRejectsClashFeed = true;
      await expectLater(
        proxy.request('refreshSubscription', {
          'id': 's2',
          'policyGroupImportVersion': 1,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      expect(saveCount, 0);
      expect(jsonEncode(stored), beforeSnapshot);

      // 5. New subscription via addSubscription & importClientProfiles URL -> ZERO writes.
      await expectLater(
        proxy.request('addSubscription', {
          'url': 'https://new-clash.example/sub',
          'policyGroupImportVersion': 1,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      expect(saveCount, 0);
      expect(jsonEncode(stored), beforeSnapshot);

      await expectLater(
        proxy.request('importClientProfiles', {
          'source': 'text',
          'content': 'https://new-clash2.example/sub',
          'policyGroupImportVersion': 1,
        }),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      expect(saveCount, 0);
      expect(jsonEncode(stored), beforeSnapshot);

      // Every single importClientProfiles decoder call received trusted policyGroupImportVersion: 0.
      final importCalls = coreCalls
          .where((c) => c['method'] == 'importClientProfiles')
          .toList();
      expect(importCalls, hasLength(6));
      for (final call in importCalls) {
        expect(catalogMap(call['payload'])['policyGroupImportVersion'], 0);
        expect(
          catalogMap(call['payload']).containsKey('allowBuiltinProbeSubstitution'),
          isFalse,
        );
      }
    });

    test('restricted provider duplicates and chained duplicates keep provenance across backup and export', () async {
      final raw = baseCatalogV1(
        remoteSub2: true,
        routeFromSub2: true,
        sub2HideUrl: true,
      );
      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final dup1 = catalog.duplicateRoute('r1');
      expect(dup1['providerSubscriptionId'], isNull);
      expect(dup1['derivedFromSubscriptionIds'], ['s2']);
      expect(dup1['hideURL'], isTrue);

      final dup2 = catalog.duplicateRoute(dup1['id']! as String);
      expect(dup2['providerSubscriptionId'], isNull);
      expect(dup2['derivedFromSubscriptionIds'], ['s2']);
      expect(dup2['hideURL'], isTrue);

      // v1 backup excludes restricted provider route and both duplicates.
      final v1 = catalog.backup();
      expect(catalogList(v1.document['routes']), isEmpty);

      // Portable export refuses restricted duplicates via hideUrl: true.
      final preview = catalog.exportRoutingProfile(dup2['id']! as String);
      expect(preview['status'], 'refused');
      expect(preview['refusalReason'], 'sensitiveUrl');
      expect(
        () => catalog.exportRoutingProfile(
          dup2['id']! as String,
          mode: 'export',
          acceptLoss: true,
        ),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'routing_export_not_representable',
          ),
        ),
      );

      // Backup v2 input passes provenance and excludes restricted duplicates cleanly.
      final v2Input = catalog.backupV2Input();
      final dup2In = catalogList(
        v2Input['routes'],
      ).firstWhere((r) => r['id'] == dup2['id']);
      expect(dup2In['derivedFromSubscriptionIds'], ['s2']);
      expect(dup2In['hideURL'], isTrue);
      catalog.createPolicyGroup(
        name: 'G',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's1', 'nodeId': 'n1'},
          },
        ],
      );
      final v2 = catalog.backupAuto();
      expect(catalogList(v2.document['routes']), isEmpty);
      expect(catalogMap(v2.exclusionCounts)['excludedRoutes'], 3);

      // Duplicating from an unrefreshed remote sub, then deleting that sub,
      // strips the dangling subscription ID AND permanently latches hideURL: true.
      final rawUnrefreshed = baseCatalogV1(
        remoteSub2: true,
        routeFromSub2: true,
        sub2HideUrl: false,
      );
      ((rawUnrefreshed['subscriptions']! as List)[1] as Map)['metadata'] =
          <String, Object?>{};
      final cat2 = DesktopCatalog(
        rawUnrefreshed,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final unrefDup = cat2.duplicateRoute('r1');
      expect(unrefDup['derivedFromSubscriptionIds'], ['s2']);
      cat2.deleteSubscription('s2');
      final survivingDup = cat2.route(unrefDup['id']! as String);
      expect(survivingDup.containsKey('derivedFromSubscriptionIds'), isFalse);
      expect(survivingDup['hideURL'], isTrue);
      expect(catalogList(cat2.backup().document['routes']), isEmpty);
      cat2.createPolicyGroup(
        name: 'G2',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's1', 'nodeId': 'n1'},
          },
        ],
      );
      // Must NOT fail with dangling derivedFromSubscriptionIds and must exclude survivingDup.
      final v2AfterDelete = cat2.backupAuto();
      expect(catalogList(v2AfterDelete.document['routes']), isEmpty);
      expect(
        cat2.exportRoutingProfile(unrefDup['id']! as String)['status'],
        'refused',
      );
    });

    test('background provider directives (elarni://routing/off) cannot clear active policy protection', () async {
      final initial = baseCatalogV1(remoteSub2: true, routeFromSub2: true);
      initial['assignments'] = {'s2': 'r1'};
      ((initial['subscriptions']! as List)[1] as Map)['manualRouting'] = false;
      Object? stored = {'version': 1, 'committed': initial};
      var saveRev = 1;
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
        onCore: (method, payload) async {
          if (method == 'fetchSubscription') {
            return {
              'body': 'feed-with-routing-off',
              'url': payload['url'],
              'headers': <String, Object?>{},
              'approvedChain': const <String>[],
            };
          }
          if (method == 'importClientProfiles') {
            return {
              'profiles': [
                vlessServer('x1', name: 'n2', host: 's2a.example'),
                vlessServer('x2', name: 'n3', host: 's2b.example'),
              ],
              'provider': {
                'hideURL': false,
                'routing': ['elarni://routing/off'],
              },
            };
          }
          return {'ok': true};
        },
      );
      addTearDown(proxy.dispose);

      // Attach a local policy to provider route r1 while s2 initially had manualRouting: false.
      await proxy.request('updateRoutingPolicy', {
        'id': 'r1',
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'custom',
              'id': 'prot',
              'domains': ['domain:protected.example'],
              'ips': <String>[],
              'target': {
                'kind': 'server',
                'server': {'subscriptionId': 's1', 'nodeId': 'n1'},
              },
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      });
      expect(
        catalogList(
          catalogMap(catalogMap(stored)['committed'])['subscriptions'],
        ).firstWhere((s) => s['id'] == 's2')['manualRouting'],
        isTrue,
      );

      // Even if a persisted catalog had manualRouting: false alongside a policy,
      // assignRouting(byUser: false) refuses to clear the policy-protected assignment.
      final committed = copyCatalog(catalogMap(catalogMap(stored)['committed']));
      final subs = catalogList(committed['subscriptions']);
      subs[1] = {...subs[1], 'manualRouting': false};
      committed['subscriptions'] = subs;
      stored = {'version': 1, 'committed': committed};

      final proxyReloaded = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-${++saveRev}'};
        },
        onCore: (method, payload) async {
          if (method == 'fetchSubscription') {
            return {
              'body': 'feed-with-routing-off',
              'url': payload['url'],
              'headers': <String, Object?>{},
              'approvedChain': const <String>[],
            };
          }
          if (method == 'importClientProfiles') {
            return {
              'profiles': [
                vlessServer('x1', name: 'n2', host: 's2a.example'),
                vlessServer('x2', name: 'n3', host: 's2b.example'),
              ],
              'provider': {
                'hideURL': false,
                'routing': ['elarni://routing/off'],
              },
            };
          }
          return {'ok': true};
        },
      );
      addTearDown(proxyReloaded.dispose);

      await proxyReloaded.requestAutomatic('refreshSubscription', {'id': 's2'});
      final after = catalogMap(catalogMap(stored)['committed']);
      expect(catalogMap(after['assignments'])['s2'], 'r1');

      // Manual user elarni://routing/off (byUser: true) still succeeds.
      final directCat = DesktopCatalog(
        copyCatalog(after),
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      directCat.data['selectedNodeId'] = 'n2';
      directCat.importRouting('elarni://routing/off');
      expect(directCat.assignments.containsKey('s2'), isFalse);
    });

    test('explicitly removed group members do not return during reconciliation, while repair state recovers', () async {
      final catalog = DesktopCatalog(
        baseCatalogV1(remoteSub2: true),
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final group = catalog.createPolicyGroup(
        name: 'Pool',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
          },
          {
            'id': 'm2',
            'server': {'subscriptionId': 's2', 'nodeId': 'n3'},
          },
        ],
      );
      final gid = group['id']! as String;

      // User explicitly edits members [m1, m2] -> [m2].
      catalog.updatePolicyGroup(
        gid,
        members: [
          {
            'id': 'm2',
            'server': {'subscriptionId': 's2', 'nodeId': 'n3'},
          },
        ],
      );
      // m1's binding must be pruned so reconciliation never resurrects it.
      expect(
        catalog.policyBindings.any(
          (b) =>
              catalogMap(b['locator'])['kind'] == 'groupMember' &&
              catalogMap(b['locator'])['memberId'] == 'm1',
        ),
        isFalse,
      );
      catalog.reconcilePolicies();
      final afterReconcile = catalog.policyGroups.single;
      expect(
        catalogList(afterReconcile['members']).map((m) => m['id']).toList(),
        ['m2'],
      );

      // Contrast: hiding n3 via deleteNode with action: 'repair' keeps repair
      // binding, and showNode recovers m2!
      catalog.deleteNode(
        'n3',
        policyResolution: const {'action': 'repair'},
      );
      expect(catalogList(catalog.policyGroups.single['members']), isEmpty);
      expect(catalog.policyGroups.single['blockedReason'], 'missing');
      catalog.showNode('n3');
      expect(
        catalogList(catalog.policyGroups.single['members'])
            .map((m) => m['id'])
            .toList(),
        ['m2'],
      );

      // Selecting action: 'block' on deleteNode prunes the binding so unhiding does NOT resurrect.
      catalog.deleteNode(
        'n3',
        policyResolution: const {'action': 'block'},
      );
      catalog.showNode('n3');
      expect(catalogList(catalog.policyGroups.single['members']), isEmpty);
    });

    test('portable export accepts decoded profiles with null fields and refreshed managed lists', () {
      final raw = baseCatalogV1(
        managedSources: [
          {
            'id': 'm1',
            'url': 'https://lists.example/a.txt',
            'destination': 'proxy',
            'matchMode': 'domain',
          },
        ],
      );
      final route = (raw['profiles']! as List).single as Map<String, Object?>;
      final prof = catalogMap(route['profile']);
      prof['Name'] = null;
      prof['LastUpdated'] = null;
      prof['DnsLookups'] = null;
      route['profile'] = prof;
      route['lists'] = {
        'm1': ['domain:a.example'],
      };
      route['managedRevisions'] = {
        'm1': managedListRevision(const ['domain:a.example']),
      };

      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final preview = catalog.exportRoutingProfile('r1', mode: 'preview');
      expect(preview['status'], 'exact');
      expect(preview['representable'], isTrue);
      final exported = catalog.exportRoutingProfile('r1', mode: 'export');
      expect(exported['content'], isA<String>());
    });

    test('managed URL edit drops stale cached list and stale managedRevisions and invalidates compiledDependencyKey', () {
      final raw = baseCatalogV1(
        managedSources: [
          {
            'id': 'm1',
            'url': 'https://lists.example/v1.txt',
            'destination': 'block',
            'matchMode': 'domain',
          },
        ],
      );
      final r = (raw['profiles']! as List).single as Map<String, Object?>;
      r['lists'] = {
        'm1': ['domain:old.example'],
      };
      r['managedRevisions'] = {
        'm1': managedListRevision(const ['domain:old.example']),
      };
      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'managed',
            'sourceId': 'm1',
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
            },
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });
      final keyBefore = catalog.compiledDependencyKey('n1');

      // Change ONLY the managed source URL (id, destination, matchMode unchanged).
      final editedProfile = copyCatalog(catalogMap(catalog.route('r1')['profile']));
      editedProfile['ManagedSources'] = [
        {
          'id': 'm1',
          'url': 'https://lists.example/v2.txt',
          'destination': 'block',
          'matchMode': 'domain',
        },
      ];
      catalog.importRouting(jsonEncode(editedProfile), update: 'r1');
      final after = catalog.route('r1');
      expect(catalogMap(after['lists']), isEmpty);
      expect(after.containsKey('managedRevisions'), isFalse);
      expect(catalog.compiledDependencyKey('n1'), isNot(keyBefore));
    });

    test('locally bound managed destinations sync ManagedSources[].destination to block and rebuild routeModel', () {
      final raw = baseCatalogV1(
        managedSources: [
          {
            'id': 'm1',
            'url': 'https://lists.example/corp.txt',
            'destination': 'direct',
            'matchMode': 'domain',
          },
          {
            'id': 'd1',
            'url': 'https://lists.example/dns.txt',
            'destination': 'dns',
            'matchMode': 'domain',
          },
        ],
      );
      final r = (raw['profiles']! as List).single as Map<String, Object?>;
      r['lists'] = {
        'm1': ['domain:corp.example'],
        'd1': ['domain:dns.example'],
      };
      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );

      // Bind m1 (previously direct) to fixed server (s2, n2).
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'managed',
            'sourceId': 'm1',
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
            },
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });
      final afterServer = catalog.route('r1');
      final managedAfter = catalogList(
        catalogMap(afterServer['profile'])['ManagedSources'],
      );
      expect(
        managedAfter.firstWhere((s) => s['id'] == 'm1')['destination'],
        'block',
      );
      expect(
        managedAfter.firstWhere((s) => s['id'] == 'd1')['destination'],
        'dns',
      );
      final legacyRules = catalogList(
        catalogMap(afterServer['routeModel'])['rules'],
      );
      expect(legacyRules.single['action'], 'block');

      // Re-binding m1 to built-in direct restores destination & routeModel to direct.
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'managed',
            'sourceId': 'm1',
            'target': {'kind': 'direct'},
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });
      final afterDirect = catalog.route('r1');
      expect(
        catalogList(catalogMap(afterDirect['profile'])['ManagedSources'])
            .firstWhere((s) => s['id'] == 'm1')['destination'],
        'direct',
      );
      expect(
        catalogList(catalogMap(afterDirect['routeModel'])['rules']).single['action'],
        'direct',
      );
    });

    test('policyBudget uses strict Rust DTOs and restoreBackupV2 reports unactivatable routes', () {
      var rejectBudget = false;
      final catalog = DesktopCatalog(
        baseCatalogV1(),
        (_, _) async => {},
        policyDomainHarness(
          override: (op, payload) {
            if (op == 'routingPolicyBudget' && rejectBudget) {
              return {
                'policyVersion': 1,
                'admitted': false,
                'code': 'policy_budget_exceeded',
                'rejected': {
                  'dimension': 'additionalUniquePolicyServers',
                  'actual': 65,
                  'allowed': 64,
                },
                'counts': {'additionalUniquePolicyServers': 65},
              };
            }
            return const {};
          },
        ),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final grp = catalog.createPolicyGroup(
        name: 'Team',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
          },
        ],
      );
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'custom',
            'id': 'c1',
            'domains': ['domain:team.example'],
            'ips': <String>[],
            'target': {'kind': 'group', 'groupId': grp['id']},
          },
          {
            'kind': 'custom',
            'id': 'c2',
            'domains': ['domain:direct-srv.example'],
            'ips': <String>[],
            'target': {
              'kind': 'server',
              'server': {'subscriptionId': 's2', 'nodeId': 'n3'},
            },
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });

      // Strict harness asserts BudgetPayload, ReachablePolicyGroupInput, PolicyServerBudgetItem.
      final budget = catalog.policyBudget();
      expect(budget['admitted'], isTrue);
      expect(catalogMap(budget['counts'])['reachablePolicyGroups'], 1);
      expect(catalogMap(budget['counts'])['policyServers'], 2);

      // Restore with unactivatable budget still restores inactive catalog and explains why.
      final exported = catalog.backupAuto();
      rejectBudget = true;
      final restoreResult = catalog.restoreBackupV2(exported.document);
      final restoreBudget = catalogMap(restoreResult['budget']);
      expect(restoreBudget['admitted'], isFalse);
      final unactivatable = catalogList(restoreBudget['unactivatableRoutes']);
      expect(unactivatable, hasLength(1));
      expect(unactivatable.single['code'], 'policy_budget_exceeded');
      expect(
        catalogMap(unactivatable.single['rejected'])['dimension'],
        'additionalUniquePolicyServers',
      );
    });

    test('v1 backup excludes needsApproval sources and their duplicates matching portable export', () {
      final raw = baseCatalogV1(remoteSub2: true);
      ((raw['subscriptions']! as List)[1] as Map)['status'] = 'needsApproval';
      ((raw['subscriptions']! as List)[1] as Map)['metadata'] = {
        'hideURL': false,
      };
      (raw['profiles']! as List).add({
        'id': 'r-prov',
        'name': 'Prov',
        'source': 'provider',
        'providerSubscriptionId': 's2',
        'enabled': true,
        'edited': false,
        'profile': {'Name': 'Prov', 'RouteOrder': 'block-proxy-direct'},
        'original': {'Name': 'Prov', 'RouteOrder': 'block-proxy-direct'},
        'lists': <String, Object?>{},
        'routeModel': {'rules': <Object?>[]},
      });
      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final dup = catalog.duplicateRoute('r-prov');
      final v1 = catalog.backup();
      final subIds = catalogList(v1.document['subscriptions'])
          .map((s) => s['id'])
          .toSet();
      final routeIds = catalogList(v1.document['routes'])
          .map((r) => r['id'])
          .toSet();
      expect(subIds, isNot(contains('s2')));
      expect(routeIds, isNot(contains('r-prov')));
      expect(routeIds, isNot(contains(dup['id'])));
      expect(
        v1.excluded.any((e) => e['reason'] == 'unconfirmed'),
        isTrue,
      );
    });

    test('automatic refresh refuses moving selection from one active policy to a different policy with zero writes', () async {
      final raw = baseCatalogV1(remoteSub2: true);
      (raw['profiles']! as List).add({
        'id': 'r2',
        'name': 'Strict',
        'source': 'local',
        'enabled': true,
        'edited': true,
        'profile': {'Name': 'Strict', 'RouteOrder': 'block-proxy-direct'},
        'original': {'Name': 'Strict', 'RouteOrder': 'block-proxy-direct'},
        'lists': <String, Object?>{},
        'routeModel': {'rules': <Object?>[]},
      });
      raw['assignments'] = {'s1': 'r1', 's2': 'r2'};
      raw['selectedNodeId'] = 'n2';
      final seed = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      seed.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });
      seed.updateRoutingPolicy('r2', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'custom',
            'id': 'blk-1',
            'domains': ['domain:blocked.example'],
            'ips': <String>[],
            'target': {'kind': 'block'},
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });
      var catalogWrites = 0;
      CatalogMap stored = {'version': 1, 'committed': copyCatalog(seed.data)};
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          catalogWrites++;
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-$catalogWrites'};
        },
        domainSync: policyDomainHarness(
          override: (op, payload) {
            if (op == 'subscriptionMerge') {
              return {
                'policyVersion': 1,
                'nodes': <Object?>[],
                'skipped': {'count': 0, 'kinds': <String>[]},
                'selection': {
                  'action': 'replace',
                  'candidates': [
                    {'id': 'n1'},
                  ],
                },
              };
            }
            return const {};
          },
        ),
        onCore: (method, payload) async {
          if (method == 'fetchSubscription') {
            return {
              'url': payload['url'],
              'body': 'notices-only',
              'headers': <String, Object?>{},
              'approvedChain': const <String>[],
            };
          }
          if (method == 'importClientProfiles') {
            return {
              'profiles': <Object?>[],
              'notices': ['maintenance'],
              'provider': {
                'title': 'Sub2',
                'hideURL': false,
              },
            };
          }
          return {'ok': true};
        },
      );
      addTearDown(proxy.dispose);
      await expectLater(
        proxy.requestAutomatic('refreshSubscription', {'id': 's2'}),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_revision_conflict',
          ),
        ),
      );
      expect(catalogWrites, 0);
    });

    test('pure group rename on missing selected member and adding member preserve unrelated absent repair bindings', () {
      final catalog = DesktopCatalog(
        baseCatalogV1(),
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final grp = catalog.createPolicyGroup(
        name: 'Team',
        members: [
          {'id': 'm1', 'server': {'subscriptionId': 's1', 'nodeId': 'n1'}},
          {'id': 'm2', 'server': {'subscriptionId': 's2', 'nodeId': 'n2'}},
        ],
        selectedMemberId: 'm1',
      );
      final gid = grp['id']! as String;
      // Simulate temporary disappearance of selected member m1 (group blocked, m1 repair binding kept).
      final allBindings = catalog.policyBindings.map(copyCatalog).toList();
      catalog.data['policyGroups'] = [
        {
          'id': gid,
          'name': 'Team',
          'strategy': 'select',
          'members': [
            {'id': 'm2', 'server': {'subscriptionId': 's2', 'nodeId': 'n2'}},
          ],
          'blockedReason': 'missing',
        },
      ];
      catalog.data['policyBindings'] = allBindings;

      // 1) Pure rename succeeds, keeps blockedReason='missing', and preserves m1 repair binding.
      final renamed = catalog.updatePolicyGroup(gid, name: 'Team Renamed');
      expect(renamed['name'], 'Team Renamed');
      expect(renamed['blockedReason'], 'missing');
      expect(
        catalog.policyBindings
            .map((b) => catalogMap(b['locator'])['memberId'])
            .toSet(),
        {'m1', 'm2'},
      );

      // 2) Adding m3 preserves unrelated absent repair binding m1!
      catalog.updatePolicyGroup(
        gid,
        members: [
          {'id': 'm2', 'server': {'subscriptionId': 's2', 'nodeId': 'n2'}},
          {'id': 'm3', 'server': {'subscriptionId': 's2', 'nodeId': 'n3'}},
        ],
      );
      expect(
        catalog.policyBindings
            .map((b) => catalogMap(b['locator'])['memberId'])
            .toSet(),
        {'m1', 'm2', 'm3'},
      );

      // 3) Explicitly removing m2 prunes ONLY m2 while keeping m1 intact!
      catalog.updatePolicyGroup(
        gid,
        members: [
          {'id': 'm3', 'server': {'subscriptionId': 's2', 'nodeId': 'n3'}},
        ],
        selectedMemberId: 'm3',
      );
      expect(
        catalog.policyBindings
            .map((b) => catalogMap(b['locator'])['memberId'])
            .toSet(),
        {'m1', 'm3'},
      );

      // 4) Replacing a deleted server with an existing group member deduplicates and prunes the collapsed member binding!
      catalog.updatePolicyGroup(
        gid,
        members: [
          {'id': 'm2', 'server': {'subscriptionId': 's2', 'nodeId': 'n2'}},
          {'id': 'm3', 'server': {'subscriptionId': 's2', 'nodeId': 'n3'}},
        ],
        selectedMemberId: 'm2',
      );
      catalog.deleteNode(
        'n2',
        policyResolution: {
          'action': 'replaceWith',
          'target': {
            'kind': 'server',
            'server': {'subscriptionId': 's2', 'nodeId': 'n3'},
          },
        },
      );
      final afterReplaceMembers = catalogList(
        catalog.policyGroups.single['members'],
      );
      // m3 (duplicate n3) was collapsed & pruned; m1 (absent repair binding) recovered cleanly!
      expect(
        afterReplaceMembers.map((m) => m['id']).toSet(),
        {'m1', 'm2'},
      );
      expect(
        catalog.policyBindings
            .map((b) => catalogMap(b['locator'])['memberId'])
            .toSet(),
        {'m1', 'm2'},
      );
    });

    test('duplicateRoute synchronizes stale managed destination and rebuilds routeModel', () {
      final raw = baseCatalogV1();
      (raw['profiles']! as List)[0] = {
        'id': 'r1',
        'name': 'R1',
        'source': 'local',
        'enabled': true,
        'edited': true,
        'profile': {
          'Name': 'R1',
          'RouteOrder': 'block-proxy-direct',
          'ManagedSources': [
            {
              'id': 'm1',
              'url': 'https://lists.example/a.txt',
              'destination': 'direct',
              'matchMode': 'exact',
            },
          ],
        },
        'original': {
          'Name': 'R1',
          'RouteOrder': 'block-proxy-direct',
          'ManagedSources': [
            {
              'id': 'm1',
              'url': 'https://lists.example/a.txt',
              'destination': 'direct',
              'matchMode': 'exact',
            },
          ],
        },
        'lists': {
          'm1': ['full:a.example'],
        },
        'routeModel': {
          'rules': [
            {'action': 'direct', 'domains': ['full:a.example']},
          ],
        },
        'policy': {
          'version': 1,
          'rules': [
            {'kind': 'builtin', 'action': 'block'},
            {
              'kind': 'managed',
              'sourceId': 'm1',
              'target': {
                'kind': 'server',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
          ],
        },
      };
      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final dup = catalog.duplicateRoute('r1');
      expect(
        catalogList(catalogMap(dup['profile'])['ManagedSources'])
            .single['destination'],
        'block',
      );
      expect(
        catalogList(catalogMap(dup['routeModel'])['rules']).single['action'],
        'block',
      );

      // Duplicating 124-byte and 128-byte (ASCII & multibyte UTF-8) policy route names
      // bounds the copy Name to <= 128 UTF-8 bytes so Rust mergeManagedRouting accepts it.
      for (final longName in ['a' * 124, 'b' * 128, '😀' * 32]) {
        final boundedRaw = copyCatalog(raw);
        final firstRoute = catalogMap((boundedRaw['profiles']! as List)[0]);
        firstRoute['name'] = longName;
        firstRoute['profile'] = {
          ...catalogMap(firstRoute['profile']),
          'Name': longName,
        };
        (boundedRaw['profiles']! as List)[0] = firstRoute;
        final boundedCatalog = DesktopCatalog(
          boundedRaw,
          (_, _) async => {},
          policyDomainHarness(
            override: (op, payload) {
              if (op == 'mergeManagedRouting') {
                final name = catalogMap(payload['profile'])['Name']! as String;
                if (name.isEmpty || utf8.encode(name).length > 128) {
                  throw desktopError('invalid_managed_routing');
                }
              }
              return const {};
            },
          ),
        );
        final longDup = boundedCatalog.duplicateRoute('r1');
        final dupName = longDup['name']! as String;
        expect(dupName, endsWith(' copy'));
        expect(utf8.encode(dupName).length, inInclusiveRange(1, 128));
        expect(catalogMap(longDup['profile'])['Name'], dupName);
      }
    });

    test('policyBudget excludes targets behind verified empty managed lists while counting missing ones', () {
      final raw = baseCatalogV1();
      (raw['profiles']! as List)[0] = {
        'id': 'r1',
        'name': 'R1',
        'source': 'local',
        'enabled': true,
        'edited': true,
        'profile': {
          'Name': 'R1',
          'RouteOrder': 'block-proxy-direct',
          'ManagedSources': [
            {
              'id': 'm-empty',
              'url': 'https://lists.example/empty.txt',
              'destination': 'block',
              'matchMode': 'exact',
            },
          ],
        },
        'original': {'Name': 'R1', 'RouteOrder': 'block-proxy-direct'},
        'lists': {'m-empty': <String>[]},
        'routeModel': {'rules': <Object?>[]},
      };
      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final grp = catalog.createPolicyGroup(
        name: 'BehindEmpty',
        members: [
          {'id': 'm1', 'server': {'subscriptionId': 's2', 'nodeId': 'n2'}},
        ],
      );
      catalog.updateRoutingPolicy('r1', {
        'version': 1,
        'rules': [
          {'kind': 'builtin', 'action': 'block'},
          {
            'kind': 'managed',
            'sourceId': 'm-empty',
            'target': {'kind': 'group', 'groupId': grp['id']},
          },
          {'kind': 'builtin', 'action': 'proxy'},
          {'kind': 'builtin', 'action': 'direct'},
        ],
      });
      final emptyBudget = catalog.policyBudget(routeId: 'r1');
      expect(catalogMap(emptyBudget['counts'])['reachablePolicyGroups'], 0);
      expect(catalogMap(emptyBudget['counts'])['policyServers'], 0);

      // Removing the list makes it missing (unfetched) -> conservatively counted.
      catalog.putRoute({...catalog.route('r1'), 'lists': <String, Object?>{}});
      final missingBudget = catalog.policyBudget(routeId: 'r1');
      expect(catalogMap(missingBudget['counts'])['reachablePolicyGroups'], 1);
      expect(catalogMap(missingBudget['counts'])['policyServers'], 1);
    });

    test('JSON unicode-escaped disabled group type (fall\\u0062ack) refuses feed with zero catalog writes', () async {
      final escapedFeed =
          r'{"outbounds":[{"protocol":"vless"}],"elarniGroups":[{"name":"Auto","type":"fall\u0062ack","options":["p1"]}]}';
      expect(looksLikeDisabledClashPolicyGroupInput(escapedFeed), isTrue);
      expect(
        looksLikeDisabledClashPolicyGroupInput(
          r'{"\u0065larniGroups":[{"name":"Auto","type":"url-\u0074est","options":["p1"]}]}',
        ),
        isTrue,
      );
      expect(
        isDisabledClashPolicyGroupErrorMessage(
          'invalid or unsupported elarniGroups: unsupported Clash group type',
        ),
        isTrue,
      );

      var writes = 0;
      CatalogMap stored = {
        'version': 1,
        'committed': baseCatalogV1(remoteSub2: true),
      };
      final proxy = buildProxy(
        loadStored: () => stored,
        saveStored: (payload) async {
          writes++;
          stored = copyCatalog(catalogMap(payload['catalog']));
          return {'revision': 'rev-$writes'};
        },
        onCore: (method, payload) async {
          if (method == 'fetchSubscription') {
            return {
              'url': payload['url'],
              'body': escapedFeed,
              'headers': <String, Object?>{},
              'approvedChain': const <String>[],
            };
          }
          if (method == 'importClientProfiles') {
            throw desktopError('unsupported_profile');
          }
          return {'ok': true};
        },
      );
      addTearDown(proxy.dispose);
      await expectLater(
        proxy.request('refreshSubscription', {'id': 's2'}),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'unsupported_profile',
          ),
        ),
      );
      expect(writes, 0);
    });

    test('selectPolicyMember repairs a blocked manual group by clearing blockedReason', () {
      final catalog = DesktopCatalog(
        baseCatalogV1(),
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      final grp = catalog.createPolicyGroup(
        name: 'Manual',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
          },
          {
            'id': 'm2',
            'server': {'subscriptionId': 's2', 'nodeId': 'n3'},
          },
        ],
        selectedMemberId: 'm1',
      );
      final gid = grp['id']! as String;

      // Deleting the selected member with action: 'repair' leaves the group blocked.
      catalog.deleteNode(
        'n2',
        policyResolution: const {'action': 'repair'},
      );
      expect(catalog.policyGroups.single['blockedReason'], 'missing');
      expect(catalog.policyGroups.single['selectedMemberId'], isNull);

      // Selecting the remaining valid member clears blockedReason and passes validate().
      final repaired = catalog.selectPolicyMember(gid, 'm2');
      expect(repaired['selectedMemberId'], 'm2');
      expect(repaired.containsKey('blockedReason'), isFalse);
      expect(() => catalog.validate(), returnsNormally);
    });

    test('v2 restore restricts Per-App remap strictly to visible nodes and never maps onto hidden nodes', () {
      final raw = baseCatalogV1(remoteSub2: true);
      raw['settings'] = {
        ...catalogMap(raw['settings']),
        'perAppMode': 'include',
        'perAppTargets': {
          'visible.exe': 'node:n1',
          'hidden.exe': 'node:n-hidden',
        },
      };
      ((raw['subscriptions']! as List)[1] as Map)['hiddenNodes'] = [
        vlessServer('n-hidden', host: 'hidden.example'),
      ];
      final catalog = DesktopCatalog(
        raw,
        (_, _) async => {},
        policyDomainHarness(),
        releaseCheckpoint: PolicyReleaseCheckpoint.groups,
      );
      catalog.createPolicyGroup(
        name: 'G',
        members: [
          {
            'id': 'm1',
            'server': {'subscriptionId': 's1', 'nodeId': 'n1'},
          },
        ],
      );
      final exported = catalog.backupAuto();
      final res = catalog.restoreBackupV2(exported.document);
      // Confirm validateCatalogBackupV2 remap included the hidden node ID too.
      expect(
        catalogMap(catalogMap(res['remap'])['nodes'])['n-hidden'],
        'fresh-n-hidden',
      );
      // Visible target remaps to fresh visible ID; hidden target MUST become 'routing'.
      final targets = catalog.settings.perAppTargets;
      expect(targets['visible.exe'], 'node:fresh-n1');
      expect(targets['hidden.exe'], 'routing');
    });
  });

  test('DesktopCatalog.only retains minimal cross-source policy dependencies and strips for probes', () {
    final full = DesktopCatalog(
      {
        ...DesktopCatalog.empty(),
        'version': 2,
        'revision': 3,
        'selectedNodeId': 'n1',
        'subscriptions': [
          {
            'id': 'sub1',
            'name': 'Sub 1',
            'nodes': [
              {'id': 'n1', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'p1'}]}},
              {'id': 'n1-unused', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'u1'}]}},
            ],
            'hiddenNodes': [
              {'id': 'n1-hidden', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'h1'}]}},
            ],
          },
          {
            'id': 'sub2',
            'name': 'Sub 2',
            'nodes': [
              {'id': 'n2', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'p2'}]}},
              {'id': 'n2-unused', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'u2'}]}},
            ],
            'hiddenNodes': [
              {'id': 'n2-hidden', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'h2'}]}},
            ],
          },
          {
            'id': 'sub3-unrelated',
            'name': 'Sub 3',
            'nodes': [
              {'id': 'n3', 'format': 'xrayProfile', 'config': {'outbounds': [{'tag': 'p3'}]}},
            ],
          },
        ],
        'profiles': [
          {
            'id': 'route1',
            'name': 'Policy Route',
            'enabled': true,
            'profile': {'Name': 'Policy Route'},
            'routeModel': {'rules': const []},
            'policy': {
              'version': 1,
              'rules': [
                {
                  'kind': 'custom',
                  'id': 'r1',
                  'domains': ['full:example.com'],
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
            'name': 'Group 1',
            'strategy': 'select',
            'selectedMemberId': 'm1',
            'members': [
              {'id': 'm1', 'server': {'subscriptionId': 'sub2', 'nodeId': 'n2'}},
            ],
          },
          {
            'id': 'g2-unused',
            'name': 'Unused',
            'strategy': 'select',
            'selectedMemberId': 'm2',
            'members': [
              {'id': 'm2', 'server': {'subscriptionId': 'sub3-unrelated', 'nodeId': 'n3'}},
            ],
          },
        ],
      },
      (_, _) async => {},
      (_, _) => {},
    );

    // Default (includePolicyDependencies: true): keeps only n1 + referenced n2 and g1; zero hidden/unused nodes.
    final withDeps = full.only('n1', const {});
    final depSubs = catalogList(withDeps.data['subscriptions']);
    expect(depSubs.map((s) => s['id']).toList(), ['sub1', 'sub2']);
    expect(catalogList(depSubs[0]['nodes']).map((n) => n['id']).toList(), ['n1']);
    expect(depSubs[0]['hiddenNodes'], isEmpty);
    expect(catalogList(depSubs[1]['nodes']).map((n) => n['id']).toList(), ['n2']);
    expect(depSubs[1]['hiddenNodes'], isEmpty);
    expect(catalogList(withDeps.data['policyGroups']).map((g) => g['id']).toList(), ['g1']);

    // Standalone probe core (includePolicyDependencies: false): strips policy and cross-source groups.
    final probeOnly = full.only('n1', const {}, includePolicyDependencies: false);
    expect(probeOnly.data['version'], 1);
    expect(probeOnly.data.containsKey('policyGroups'), isFalse);
    final probeSubs = catalogList(probeOnly.data['subscriptions']);
    expect(probeSubs.map((s) => s['id']).toList(), ['sub1']);
    final probeProfile = catalogList(probeOnly.data['profiles']).single;
    expect(probeProfile.containsKey('policy'), isFalse);

    // Post-TUN-DNS budget helpers model Windows (dns=2) and Linux (dns=2 + platform dokodemo-door).
    final winHelpers = DesktopCatalog.desktopTunBudgetHelpers(
      {'outbounds': const [], 'elarniRuleSets': {'sets': [const {}]}},
      linux: false,
    );
    expect(winHelpers, hasLength(1));
    expect(winHelpers.single['kind'], 'dns');
    expect(winHelpers.single['outbounds'], 2);
    final linuxHelpers = DesktopCatalog.desktopTunBudgetHelpers(
      {'outbounds': const [], 'elarniRuleSets': {'sets': [const {}]}},
      linux: true,
    );
    expect(linuxHelpers.map((h) => h['kind']).toList(), ['dns', 'platform']);
    expect(linuxHelpers[0]['outbounds'], 2);
    expect(linuxHelpers[1]['outbounds'], 0);
  });

  group(
    'Round 1 review regressions with real Rust FFI and DesktopCatalog',
    () {
      late ElarniDomainFfi ffi;

      String resolveDomainLibPath() {
        final env = Platform.environment['ELARNI_TEST_DOMAIN'];
        if (env != null && env.isNotEmpty && File(env).existsSync()) {
          return env;
        }
        final libName = Platform.isWindows
            ? 'elarni_domain.dll'
            : (Platform.isMacOS
                  ? 'libelarni_domain.dylib'
                  : 'libelarni_domain.so');
        final path = '.build/domain-ffi/debug/$libName';
        if (!File(path).existsSync()) {
          final build = Process.runSync('cargo', [
            'build',
            '-p',
            'elarni-domain',
            '--locked',
            '--target-dir',
            '.build/domain-ffi',
          ]);
          if (build.exitCode != 0) {
            fail(
              'Failed to build elarni-domain for FFI tests: ${build.stderr}',
            );
          }
        }
        return path;
      }

      setUpAll(() {
        ffi = ElarniDomainFfi.openLibrary(resolveDomainLibPath());
      });

      tearDownAll(() {
        ffi.dispose();
      });

      CatalogMap realDomain(String operation, CatalogMap payload) {
        try {
          return ffi.request({
            'schemaVersion': 1,
            'operation': operation,
            'payload': payload,
          });
        } on Object catch (error) {
          throw desktopError(domainFailureCode(operation, error));
        }
      }

      CatalogMap makeNode(
        String id,
        String name, {
        String address = '198.51.100.10',
        int port = 443,
        CatalogMap? configOverride,
      }) => {
        'id': id,
        'name': name,
        'format': 'xrayProfile',
        'protocol': 'VLESS',
        'transport': 'tcp',
        'security': 'tls',
        'config':
            configOverride ??
            {
              'outbounds': [
                {
                  'tag': 'proxy',
                  'protocol': 'vless',
                  'settings': {
                    'vnext': [
                      {
                        'address': address,
                        'port': port,
                        'users': [
                          {'id': '11111111-1111-4111-8111-111111111111'},
                        ],
                      },
                    ],
                  },
                },
              ],
            },
      };

      CatalogMap makeBaseCatalog({
        List<CatalogMap>? managedSources,
        CatalogMap? lists,
        CatalogMap? managedRevisions,
      }) => {
        'version': 2,
        'revision': 4,
        'installationID': 'a' * 64,
        'selected': 'n1',
        'settings': const <String, Object?>{},
        'sessionLimitsMigrated': true,
        'subscriptions': [
          {
            'id': 's1',
            'name': 'Sub One',
            'isLocal': true,
            'nodes': [
              makeNode('n1', 'Node 1', address: '198.51.100.1'),
              makeNode('nA', 'Server A', address: '198.51.100.2'),
              makeNode('nB', 'Server B', address: '198.51.100.3'),
              makeNode('nC', 'Server C', address: '198.51.100.4'),
            ],
          },
          {
            'id': 's2',
            'name': 'Sub Two',
            'isLocal': false,
            'nodes': [
              makeNode('n2', 'Node 2', address: '198.51.100.5'),
              makeNode('n2-keep', 'Node 2 Keep', address: '198.51.100.6'),
            ],
          },
        ],
        'profiles': [
          {
            'id': 'r1',
            'name': 'Work Routing',
            'source': 'custom',
            'edited': false,
            'enabled': true,
            'profile': {
              'Name': 'Work Routing',
              'GlobalProxy': 'true',
              'RouteOrder': 'block-direct-proxy',
              'DomainStrategy': 'AsIs',
              'RemoteDNSType': 'DoU',
              'RemoteDNSIP': '1.1.1.1',
              'DomesticDNSType': 'DoU',
              'DomesticDNSIP': '8.8.8.8',
              if (managedSources != null) 'ManagedSources': managedSources,
            },
            'routeModel': {
              'rules': const <Object?>[],
              'fallbackAction': 'proxy',
            },
            if (lists != null) 'lists': lists,
            if (managedRevisions != null) 'managedRevisions': managedRevisions,
          },
        ],
        'assignments': {'s1': 'r1'},
      };

      DesktopProxy buildRealProxy({
        required Object? Function() loadStored,
        required Future<CatalogMap> Function(CatalogMap) saveStored,
      }) => DesktopProxy(
        corePath: 'fake-core',
        domainPath: 'fake-domain',
        policyGroupsEnabled: true,
        catalogIO: (method, payload) async {
          if (method == 'loadCatalog') {
            return {'catalog': loadStored(), 'revision': 'rev-1'};
          }
          if (method == 'saveCatalog') return saveStored(payload);
          return const <String, Object?>{};
        },
        platformIO: (_, _) async => const <String, Object?>{},
        domainSync: realDomain,
        domainIO: (op, payload) async {
          if (op == 'digests') {
            final cat = catalogMap(payload['catalog']);
            final ids = (payload['nodeIds']! as List).cast<String>();
            final catalog = DesktopCatalog(
              cat,
              (_, _) async => {},
              realDomain,
            );
            return {
              for (final id in ids)
                id: sha256
                    .convert(
                      utf8.encode(
                        '${DesktopCatalog.identity(catalog.node(id)['config'])}\n${catalog.compiledDependencyKey(id)}',
                      ),
                    )
                    .toString(),
            };
          }
          return realDomain(op, payload);
        },
        startProcess: (_) async => _PolicyFakeCore((_, _) async => const {}),
      );

      test(
        'Finding 1: mixed profile+policy save and new-profile-with-policy creation are atomic and retain prior policy on failure',
        timeout: const Timeout(Duration(minutes: 2)),
        () async {
          final managedRev = managedListRevision(const ['domain:corp.example']);
          final catalog = DesktopCatalog(
            makeBaseCatalog(
              managedSources: [
                {
                  'id': 'm1',
                  'url': 'https://lists.example/corp.txt',
                  'destination': 'block',
                  'matchMode': 'subdomains',
                },
              ],
              lists: {
                'm1': ['domain:corp.example'],
              },
              managedRevisions: {'m1': managedRev},
            ),
            (_, _) async => {},
            realDomain,
            releaseCheckpoint: PolicyReleaseCheckpoint.groups,
          );

          final initialPolicy = <String, Object?>{
            'version': 1,
            'rules': [
              {
                'kind': 'custom',
                'id': 'rule-keep',
                'domains': ['domain:protected.example'],
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
                },
              },
              {'kind': 'builtin', 'action': 'block'},
              {
                'kind': 'managed',
                'sourceId': 'm1',
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
                },
              },
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          };
          catalog.updateRoutingPolicy('r1', initialPolicy);
          final beforeData = jsonEncode(catalog.data);
          final beforeRevision = catalog.revision;

          // Mixed save with invalid policy (newly constructed unavailable target)
          // MUST fail atomically without stripping or mutating prior policy/bindings.
          final editedPortable = jsonEncode({
            'Name': 'Work Routing Renamed',
            'GlobalProxy': 'true',
            'RouteOrder': 'direct-block-proxy',
            'DomainStrategy': 'AsIs',
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
            'ManagedSources': [
              {
                'id': 'm1',
                'url': 'https://lists.example/corp.txt',
                'destination': 'block',
                'matchMode': 'subdomains',
              },
            ],
          });
          final invalidPolicy = <String, Object?>{
            'version': 1,
            'rules': [
              {
                'kind': 'custom',
                'id': 'rule-bad',
                'domains': ['domain:bad.example'],
                'target': {'kind': 'unavailable', 'reason': 'missing'},
              },
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'block'},
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          };

          expect(
            () => catalog.saveRoutingProfileWithPolicy(
              editedPortable,
              updateId: 'r1',
              policy: invalidPolicy,
              expectedRevision: beforeRevision,
            ),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'policy_invalid',
              ),
            ),
          );
          expect(catalog.revision, beforeRevision);
          expect(jsonEncode(catalog.data), beforeData);

          // Valid atomic mixed update commits both portable profile & policy in
          // one revision bump and preserves verified managed list content/digest.
          final validPolicy = <String, Object?>{
            'version': 1,
            'rules': [
              {
                'kind': 'custom',
                'id': 'rule-keep',
                'domains': ['domain:protected.example'],
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
                },
              },
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'block'},
              {
                'kind': 'managed',
                'sourceId': 'm1',
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
                },
              },
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          };
          catalog.saveRoutingProfileWithPolicy(
            editedPortable,
            updateId: 'r1',
            policy: validPolicy,
            expectedRevision: beforeRevision,
          );
          expect(catalog.revision, beforeRevision + 1);
          final updatedRoute = catalog.routes.single;
          expect(updatedRoute['name'], 'Work Routing Renamed');
          expect(catalogMap(updatedRoute['lists'])['m1'], ['domain:corp.example']);
          expect(catalogMap(updatedRoute['managedRevisions'])['m1'], managedRev);

          // DesktopProxy path: mixed update & new-profile-with-policy creation.
          Object? stored = {'version': 1, 'committed': copyCatalog(catalog.data)};
          var saveRev = 1;
          final proxy = buildRealProxy(
            loadStored: () => stored,
            saveStored: (payload) async {
              stored = copyCatalog(catalogMap(payload['catalog']));
              return {'revision': 'rev-${++saveRev}'};
            },
          );
          addTearDown(proxy.dispose);

          final storedBeforeProxyFail = jsonEncode(stored);
          await expectLater(
            proxy.request('updateRoutingProfile', {
              'id': 'r1',
              'content': editedPortable,
              'policy': invalidPolicy,
              'expectedRevision': catalog.revision,
            }),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'policy_invalid',
              ),
            ),
          );
          expect(jsonEncode(stored), storedBeforeProxyFail);

          await expectLater(
            proxy.request('createRoutingProfile', {
              'content': editedPortable,
              'policy': invalidPolicy,
              'expectedRevision': catalog.revision,
            }),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'policy_invalid',
              ),
            ),
          );
          expect(jsonEncode(stored), storedBeforeProxyFail);

          final created = await proxy.request('createRoutingProfile', {
            'content': jsonEncode({
              'Name': 'Brand New Policy Route',
              'GlobalProxy': 'true',
              'RouteOrder': 'block-direct-proxy',
              'DomainStrategy': 'AsIs',
              'RemoteDNSType': 'DoU',
              'RemoteDNSIP': '1.1.1.1',
              'DomesticDNSType': 'DoU',
              'DomesticDNSIP': '8.8.8.8',
            }),
            'policy': {
              'version': 1,
              'rules': [
                {
                  'kind': 'custom',
                  'id': 'r-new',
                  'domains': ['domain:new.example'],
                  'target': {
                    'kind': 'server',
                    'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
                  },
                },
                {'kind': 'builtin', 'action': 'block'},
                {'kind': 'builtin', 'action': 'direct'},
                {'kind': 'builtin', 'action': 'proxy'},
              ],
            },
            'expectedRevision': catalog.revision,
          });
          expect(created['createdId'], isA<String>());
          final createdProfiles = catalogList(created['profiles']);
          expect(createdProfiles.length, 2);
          final createdRoute = createdProfiles.firstWhere(
            (p) => p['id'] == created['createdId'],
          );
          expect(createdRoute['policy'], isA<Map>());
        },
      );

      test(
        'Finding 4: batch deletion evaluates cumulative impact via real Rust FFI without mutating catalog',
        () async {
          final catalog = DesktopCatalog(
            makeBaseCatalog(),
            (_, _) async => {},
            realDomain,
            releaseCheckpoint: PolicyReleaseCheckpoint.groups,
          );
          final fbGroup = catalog.createPolicyGroup(
            name: 'Fallback Pair',
            strategy: 'fallback',
            members: const [
              {
                'id': 'mA',
                'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
              },
              {
                'id': 'mB',
                'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
              },
            ],
          );
          final selGroup = catalog.createPolicyGroup(
            name: 'Select Trio',
            strategy: 'select',
            selectedMemberId: 'sA',
            members: const [
              {
                'id': 'sA',
                'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
              },
              {
                'id': 'sB',
                'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
              },
              {
                'id': 'sC',
                'server': {'subscriptionId': 's1', 'nodeId': 'nC'},
              },
            ],
          );
          catalog.updateRoutingPolicy('r1', {
            'version': 1,
            'rules': [
              {
                'kind': 'custom',
                'id': 'rule-fb',
                'domains': ['domain:fb.example'],
                'target': {'kind': 'group', 'groupId': fbGroup['id']},
              },
              {'kind': 'builtin', 'action': 'block'},
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          });
          final catalogBefore = jsonEncode(catalog.data);

          // Deleting only A leaves B in the 2-member fallback group (continues).
          final singleA = catalog.policyImpact(const {
            'kind': 'deleteServer',
            'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
          });
          final singleFb = catalogList(singleA['affectedGroups']).singleWhere(
            (g) => g['groupId'] == fbGroup['id'],
          );
          expect(singleFb['consequence'], 'continuesWithRemainingMembers');
          expect(singleFb['remainingMemberCount'], 1);

          // Batch deleting BOTH A and B empties and blocks the fallback group,
          // and blocks the select group with 1 remaining member (C).
          final batch = catalog.policyBatchImpact(const [
            {
              'kind': 'deleteServer',
              'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
            },
            {
              'kind': 'deleteServer',
              'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
            },
          ]);
          expect(batch['requiresResolution'], isTrue);
          expect(batch['hasImpact'], isTrue);
          expect(batch['revision'], catalog.revision);

          final affectedGroups = catalogList(batch['affectedGroups']);
          final batchFb = affectedGroups.singleWhere(
            (g) => g['groupId'] == fbGroup['id'],
          );
          expect(batchFb['consequence'], 'becomesEmptyBlocked');
          expect(batchFb['remainingMemberCount'], 0);
          expect(batchFb['wouldEmptyGroup'], isTrue);
          expect(batchFb['wouldBlockGroup'], isTrue);
          expect(batchFb['affectedMemberIds'], containsAll(['mA', 'mB']));

          final batchSel = affectedGroups.singleWhere(
            (g) => g['groupId'] == selGroup['id'],
          );
          expect(batchSel['consequence'], 'selectedMemberLostBlocked');
          expect(batchSel['selectedMemberAffected'], isTrue);
          expect(batchSel['remainingMemberCount'], 1);
          expect(batchSel['wouldBlockGroup'], isTrue);
          expect(batchSel['affectedMemberIds'], containsAll(['sA', 'sB']));

          final affectedProfile = catalogList(batch['affectedProfiles']).single;
          expect(affectedProfile['profileId'], 'r1');
          final affectedRule = catalogList(
            affectedProfile['affectedRules'],
          ).single;
          expect(affectedRule['ruleId'], 'rule-fb');
          expect(affectedRule['consequence'], 'groupBecomesBlocked');
          expect(affectedRule['requiresDecision'], isTrue);

          // Source catalog MUST remain completely untouched.
          expect(jsonEncode(catalog.data), catalogBefore);

          // Also verify DesktopProxy routingPolicyImpact with mutations list.
          Object? stored = {'version': 1, 'committed': copyCatalog(catalog.data)};
          final proxy = buildRealProxy(
            loadStored: () => stored,
            saveStored: (_) async => {'revision': 'rev-1'},
          );
          addTearDown(proxy.dispose);
          final proxyBatch = await proxy.request('routingPolicyImpact', const {
            'mutations': [
              {
                'kind': 'deleteServer',
                'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
              },
              {
                'kind': 'deleteServer',
                'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
              },
            ],
          });
          expect(proxyBatch['requiresResolution'], isTrue);
          final proxyFb = catalogList(proxyBatch['affectedGroups']).singleWhere(
            (g) => g['groupId'] == fbGroup['id'],
          );
          expect(proxyFb['consequence'], 'becomesEmptyBlocked');
          expect(proxyFb['remainingMemberCount'], 0);
        },
      );

      test(
        'Finding 6: individual rule and group repair succeed when siblings also need repair while rejecting newly introduced broken states',
        () {
          final catalog = DesktopCatalog(
            makeBaseCatalog(),
            (_, _) async => {},
            realDomain,
            releaseCheckpoint: PolicyReleaseCheckpoint.groups,
          );

          // 1. Sibling unavailable rules: create r-a and r-b referencing nA & nB,
          // then delete both with action: 'repair' so both become unavailable/missing.
          catalog.updateRoutingPolicy('r1', {
            'version': 1,
            'rules': [
              {
                'kind': 'custom',
                'id': 'r-a',
                'domains': ['domain:a.example'],
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
                },
              },
              {
                'kind': 'custom',
                'id': 'r-b',
                'domains': ['domain:b.example'],
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
                },
              },
              {'kind': 'builtin', 'action': 'block'},
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          });
          catalog.deleteNode('nA', policyResolution: const {'action': 'repair'});
          catalog.deleteNode('nB', policyResolution: const {'action': 'repair'});
          final brokenPolicy = RoutingPolicy.fromMap(
            catalogMap(catalog.routes.single['policy']),
          );
          expect(brokenPolicy.rules[0].target?.kind, 'unavailable');
          expect(brokenPolicy.rules[1].target?.kind, 'unavailable');

          // Repair ONLY r-a to s1:nC while leaving sibling r-b untouched as unavailable.
          catalog.updateRoutingPolicy('r1', {
            'version': 1,
            'rules': [
              {
                'kind': 'custom',
                'id': 'r-a',
                'domains': ['domain:a.example'],
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nC'},
                },
              },
              {
                'kind': 'custom',
                'id': 'r-b',
                'domains': ['domain:b.example'],
                'target': {'kind': 'unavailable', 'reason': 'missing'},
              },
              {'kind': 'builtin', 'action': 'block'},
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          });
          final afterRuleRepair = RoutingPolicy.fromMap(
            catalogMap(catalog.routes.single['policy']),
          );
          expect(afterRuleRepair.rules[0].target?.kind, 'server');
          expect(afterRuleRepair.rules[0].target?.server?.nodeId, 'nC');
          expect(afterRuleRepair.rules[1].target?.kind, 'unavailable');

          // Newly introducing an unavailable rule r-new MUST still be rejected.
          expect(
            () => catalog.updateRoutingPolicy('r1', {
              'version': 1,
              'rules': [
                {
                  'kind': 'custom',
                  'id': 'r-a',
                  'domains': ['domain:a.example'],
                  'target': {
                    'kind': 'server',
                    'server': {'subscriptionId': 's1', 'nodeId': 'nC'},
                  },
                },
                {
                  'kind': 'custom',
                  'id': 'r-b',
                  'domains': ['domain:b.example'],
                  'target': {'kind': 'unavailable', 'reason': 'missing'},
                },
                {
                  'kind': 'custom',
                  'id': 'r-new-bad',
                  'domains': ['domain:newbad.example'],
                  'target': {'kind': 'unavailable', 'reason': 'missing'},
                },
                {'kind': 'builtin', 'action': 'block'},
                {'kind': 'builtin', 'action': 'direct'},
                {'kind': 'builtin', 'action': 'proxy'},
              ],
            }),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'policy_invalid',
              ),
            ),
          );

          // 2. Sibling empty groups: create g1 and g2 referencing s2:n2, hide n2
          // with action: 'repair' so BOTH g1 and g2 become empty repair-blocked.
          final g1 = catalog.createPolicyGroup(
            name: 'Group One',
            strategy: 'fallback',
            members: const [
              {
                'id': 'm1',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            ],
          );
          final g2 = catalog.createPolicyGroup(
            name: 'Group Two',
            strategy: 'fallback',
            members: const [
              {
                'id': 'm2',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            ],
          );
          catalog.deleteNode('n2', policyResolution: const {'action': 'repair'});
          expect(
            catalogList(
              catalog.policyGroups.singleWhere((g) => g['id'] == g1['id'])['members'],
            ),
            isEmpty,
          );
          expect(
            catalogList(
              catalog.policyGroups.singleWhere((g) => g['id'] == g2['id'])['members'],
            ),
            isEmpty,
          );

          // Repair ONLY g1 by adding eligible member s1:nC while g2 stays empty.
          final repairedG1 = catalog.updatePolicyGroup(
            g1['id']! as String,
            members: const [
              {
                'id': 'm1-new',
                'server': {'subscriptionId': 's1', 'nodeId': 'nC'},
              },
            ],
          );
          expect(catalogList(repairedG1['members']), hasLength(1));
          expect(repairedG1['blockedReason'], isNull);
          final untouchedG2 = catalog.policyGroups.singleWhere(
            (g) => g['id'] == g2['id'],
          );
          expect(catalogList(untouchedG2['members']), isEmpty);
          expect(untouchedG2['blockedReason'], 'missing');

          // Creating a new empty group or emptying g1 MUST still be rejected.
          expect(
            () => catalog.createPolicyGroup(
              name: 'Illegal Empty',
              strategy: 'fallback',
              members: const [],
            ),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'policy_group_empty',
              ),
            ),
          );
          expect(
            () => catalog.updatePolicyGroup(
              g1['id']! as String,
              members: const [],
            ),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'policy_group_empty',
              ),
            ),
          );
        },
      );

      test(
        'Finding 8: real Rust exportRoutingProfile counts downgradedManagedRules as subset of downgradedServerRules without leaking private data',
        () {
          final managedRev = managedListRevision(const ['domain:list.example']);
          final catalog = DesktopCatalog(
            makeBaseCatalog(
              managedSources: [
                {
                  'id': 'm1',
                  'url': 'https://lists.example/public.txt',
                  'destination': 'block',
                  'matchMode': 'subdomains',
                },
              ],
              lists: {
                'm1': ['domain:list.example'],
              },
              managedRevisions: {'m1': managedRev},
            ),
            (_, _) async => {},
            realDomain,
            releaseCheckpoint: PolicyReleaseCheckpoint.groups,
          );
          catalog.updateRoutingPolicy('r1', {
            'version': 1,
            'rules': [
              {'kind': 'builtin', 'action': 'block'},
              {
                'kind': 'managed',
                'sourceId': 'm1',
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
                },
              },
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          });

          final preview = catalog.exportRoutingProfile('r1', mode: 'preview');
          expect(preview['status'], 'preview');
          expect(preview['representable'], isTrue);
          final loss = catalogMap(preview['loss']);
          // Real Rust counts the single managed server rule in BOTH
          // downgradedServerRules (1) and its subset downgradedManagedRules (1).
          expect(loss['requiresLossConsent'], isTrue);
          expect(loss['downgradedServerRules'], 1);
          expect(loss['downgradedGroupRules'], 0);
          expect(loss['downgradedUnavailableRules'], 0);
          expect(loss['downgradedManagedRules'], 1);

          // Export without acceptLoss asks for consent (status == 'consentRequired').
          final unconsented = catalog.exportRoutingProfile(
            'r1',
            mode: 'export',
            acceptLoss: false,
          );
          expect(unconsented['status'], 'consentRequired');

          final exported = catalog.exportRoutingProfile(
            'r1',
            mode: 'export',
            acceptLoss: true,
            allowManagedSnapshot: true,
          );
          expect(exported['status'], 'exported');
          final content = exported['content'] as String? ??
              catalogMap(exported['exported'])['content']! as String;
          expect(content, isNot(contains('Server A')));
          expect(content, isNot(contains('nA')));
          expect(content, isNot(contains('s1')));
        },
      );

      test(
        'R2 #1: successful mixed save preserves repair bindings for unchanged unavailable rule locators',
        () {
          final catalog = DesktopCatalog(
            makeBaseCatalog(),
            (_, _) async => {},
            realDomain,
            releaseCheckpoint: PolicyReleaseCheckpoint.groups,
          );
          catalog.updateRoutingPolicy('r1', {
            'version': 1,
            'rules': [
              {
                'kind': 'custom',
                'id': 'r-keep-evidence',
                'domains': ['domain:keep.example'],
                'target': {
                  'kind': 'server',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
                },
              },
              {'kind': 'builtin', 'action': 'block'},
              {'kind': 'builtin', 'action': 'direct'},
              {'kind': 'builtin', 'action': 'proxy'},
            ],
          });
          // Delete nA with action: 'repair' so r-keep-evidence becomes unavailable
          // while retaining its tracked repair binding evidence.
          catalog.deleteNode('nA', policyResolution: const {'action': 'repair'});
          final bindingsBefore = catalog.policyBindings
              .where(
                (b) =>
                    catalogMap(b['locator'])['kind'] == 'customRule' &&
                    catalogMap(b['locator'])['profileId'] == 'r1' &&
                    catalogMap(b['locator'])['ruleId'] == 'r-keep-evidence',
              )
              .toList();
          expect(bindingsBefore, hasLength(1));
          final priorEvidence = canonicalJsonEncode(bindingsBefore.single);
          final revBefore = catalog.revision;

          // Mixed save: rename the portable profile while keeping the unchanged
          // unavailable rule in policy.
          final renamedJson = jsonEncode({
            'Name': 'Renamed Office Profile',
            'RemoteDNSType': 'DoU',
            'RemoteDNSIP': '1.1.1.1',
            'DomesticDNSType': 'DoU',
            'DomesticDNSIP': '8.8.8.8',
            'RouteOrder': 'block-direct-proxy',
          });
          final unchangedPolicy = catalogMap(catalog.route('r1')['policy']);
          catalog.saveRoutingProfileWithPolicy(
            renamedJson,
            updateId: 'r1',
            policy: unchangedPolicy,
            expectedRevision: revBefore,
          );

          expect(catalog.revision, greaterThan(revBefore));
          expect(catalogMap(catalog.route('r1')['profile'])['Name'], 'Renamed Office Profile');
          final bindingsAfter = catalog.policyBindings
              .where(
                (b) =>
                    catalogMap(b['locator'])['kind'] == 'customRule' &&
                    catalogMap(b['locator'])['profileId'] == 'r1' &&
                    catalogMap(b['locator'])['ruleId'] == 'r-keep-evidence',
              )
              .toList();
          expect(bindingsAfter, hasLength(1));
          expect(canonicalJsonEncode(bindingsAfter.single), priorEvidence);
        },
      );

      test(
        'R2 #4: editing a blocked select group still validates replacement members against catalog nodes while exempting unchanged siblings',
        () {
          final catalog = DesktopCatalog(
            makeBaseCatalog(),
            (_, _) async => {},
            realDomain,
            releaseCheckpoint: PolicyReleaseCheckpoint.groups,
          );
          final gSelect = catalog.createPolicyGroup(
            name: 'Blocked Select',
            strategy: 'select',
            members: const [
              {
                'id': 'mA',
                'server': {'subscriptionId': 's1', 'nodeId': 'nA'},
              },
              {
                'id': 'mB',
                'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
              },
            ],
            selectedMemberId: 'mA',
          );
          final gSibling = catalog.createPolicyGroup(
            name: 'Empty Sibling',
            strategy: 'fallback',
            members: const [
              {
                'id': 'm2',
                'server': {'subscriptionId': 's2', 'nodeId': 'n2'},
              },
            ],
          );
          // Delete selected member nA -> gSelect stays non-empty with blockedReason: missing.
          catalog.deleteNode('nA', policyResolution: const {'action': 'repair'});
          // Delete n2 -> gSibling becomes empty repair-blocked sibling.
          catalog.deleteNode('n2', policyResolution: const {'action': 'repair'});
          final selectBefore = catalog.policyGroups.singleWhere(
            (g) => g['id'] == gSelect['id'],
          );
          expect(selectBefore['blockedReason'], 'missing');
          expect(selectBefore['selectedMemberId'], isNull);
          final revBefore = catalog.revision;

          // Editing blocked gSelect with a nonexistent member MUST be rejected.
          expect(
            () => catalog.updatePolicyGroup(
              gSelect['id']! as String,
              members: const [
                {
                  'id': 'mB',
                  'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
                },
                {
                  'id': 'mGhost',
                  'server': {'subscriptionId': 's1', 'nodeId': 'does-not-exist'},
                },
              ],
            ),
            throwsA(
              isA<PlatformException>().having(
                (e) => e.code,
                'code',
                'policy_reference_missing',
              ),
            ),
          );
          expect(catalog.revision, revBefore);

          // Valid replacement member succeeds even while untouched sibling gSibling is still empty.
          final updated = catalog.updatePolicyGroup(
            gSelect['id']! as String,
            members: const [
              {
                'id': 'mB',
                'server': {'subscriptionId': 's1', 'nodeId': 'nB'},
              },
              {
                'id': 'mC',
                'server': {'subscriptionId': 's1', 'nodeId': 'nC'},
              },
            ],
          );
          expect(catalogList(updated['members']), hasLength(2));
          expect(catalog.revision, revBefore + 1);
          final untouchedSibling = catalog.policyGroups.singleWhere(
            (g) => g['id'] == gSibling['id'],
          );
          expect(catalogList(untouchedSibling['members']), isEmpty);
          expect(untouchedSibling['blockedReason'], 'missing');
        },
      );
    },
  );
}

final class _PolicyFakeCore implements Process {
  _PolicyFakeCore(this._handler);
  final Future<CatalogMap> Function(String method, CatalogMap payload) _handler;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();

  @override
  late final IOSink stdin = _PolicyCoreSink((line) async {
    final req = catalogMap(jsonDecode(line));
    try {
      final res = await _handler(
        req['method']! as String,
        catalogMap(req['payload'] ?? const {}),
      );
      _output.add(
        utf8.encode('${jsonEncode({'success': true, 'data': res})}\n'),
      );
    } on PlatformException catch (error) {
      _output.add(
        utf8.encode(
          '${jsonEncode({'success': false, 'error': error.code})}\n',
        ),
      );
    } finally {
      kill();
    }
  });

  @override
  Stream<List<int>> get stdout => _output.stream;
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  Future<int> get exitCode => _exit.future;
  @override
  int get pid => 42;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exit.isCompleted) {
      _exit.complete(0);
      unawaited(_output.close());
    }
    return true;
  }
}

final class _PolicyCoreSink implements IOSink {
  _PolicyCoreSink(this._onLine);
  final Future<void> Function(String) _onLine;
  @override
  void writeln([Object? object = '']) {
    unawaited(_onLine('$object'));
  }
  @override
  Future<void> flush() async {}
  @override
  Future<void> close() async {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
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
