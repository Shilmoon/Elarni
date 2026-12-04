import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_automation.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/tunnel_channel.dart';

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
      (operation, payload) => switch (operation) {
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
        restored.routes
            .singleWhere((route) => route['name'] == 'route-provider')['id'],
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
        (operation, payload) => switch (operation) {
          'catalogIdentity' => {'identity': jsonEncode(payload)},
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
    CatalogMap server(Object? sockopt, {bool wrapped = true}) {
      final outbound = {
        'protocol': 'vless',
        'streamSettings': {'sockopt': sockopt},
      };
      return wrapped
          ? {
              'outbounds': [
                outbound,
                {'tag': 'hop', 'protocol': 'freedom'},
              ],
            }
          : outbound;
    }

    expect(
      DesktopCatalog.chainedPerAppTargets([
        {'process': 'plain.exe', 'target': 'server', 'server': server({})},
        {
          'process': 'telegram.exe',
          'target': 'server',
          'server': server({'dialerProxy': 'hop'}),
        },
        {'process': 'game.exe', 'target': 'block'},
        {
          'process': 'null.exe',
          'target': 'server',
          'server': server({'dialerProxy': null}),
        },
        // A bare outbound, as the compiler also takes it.
        {
          'process': 'steam.exe',
          'target': 'server',
          'server': server({'dialerProxy': 'hop'}, wrapped: false),
        },
        {
          'process': 'empty.exe',
          'target': 'server',
          'server': {'outbounds': []},
        },
      ]),
      ['telegram.exe', 'steam.exe'],
    );
    expect(DesktopCatalog.chainedPerAppTargets([]), isEmpty);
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
      (operation, payload) => switch (operation) {
        'catalogIdentity' => () {
          identities++;
          // As the core refuses a configuration it cannot read.
          if (jsonEncode(payload).contains('broken.example'))
            throw desktopError('invalid_routing');
          return {'identity': jsonEncode(payload)};
        }(),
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

    test('of the device itself follows the backup\'s IDs as before, '
        'comparing no configurations', () {
      final catalog = catalogOf(
        [
          source(
            'mine',
            [node('device-a', 'a.example')],
            [node('device-h', 'h.example')],
          ),
        ],
        {
          'telegram.exe': 'node:device-a',
          'game.exe': 'node:device-h',
          'mail.exe': 'direct',
        },
      );
      final backup = catalog.backup().document;
      identities = 0;
      catalog.restoreBackup(backup);
      expect(catalog.settings.perAppTargets, {
        'telegram.exe': 'node:${restoredID(catalog, 'device-a')}',
        'game.exe': 'node:${restoredID(catalog, 'device-h')}',
        'mail.exe': 'direct',
      });
      expect(identities, 0);
    });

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
      (operation, payload) => throw StateError(operation),
    );
    final nodes = catalogList(
      catalogList(catalog.snapshot()['subscriptions']).single['nodes'],
    );
    expect(nodes.map((node) => node['probeKey']), [
      'shared.example',
      'shared.example',
      'address.example',
      null,
      'shared.example',
    ]);
  });

  test('a provider rotating 1,024 server keys keeps their IDs quickly', () {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => switch (operation) {
        'catalogIdentity' => {'identity': jsonEncode(payload)},
        'catalogStableIdentity' => {'identity': jsonEncode(payload)},
        'keepShortIds' => {'config': payload['config']},
        _ => throw StateError(operation),
      },
    );
    CatalogMap server(int i, String key) => {
      'format': 'xrayProfile',
      'name': 'Server $i',
      'config': {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'id': key},
            'streamSettings': {'network': 'tcp', 'security': 'reality'},
          },
        ],
      },
    };
    final previous = catalog.parseNodes({
      'profiles': [for (var i = 0; i < 1024; i++) server(i, 'old-$i')],
    }, []);
    final watch = Stopwatch()..start();
    final rotated = catalog.parseNodes({
      'profiles': [for (var i = 0; i < 1024; i++) server(i, 'new-$i')],
    }, previous);
    // Matching rebuilt every server's display key per server: seconds.
    expect(watch.elapsed, lessThan(const Duration(seconds: 1)));
    expect(
      rotated.map((node) => node['id']),
      previous.map((node) => node['id']),
    );
  });

  // 3x-ui picks a REALITY server's sid and sni per fetch and writes the
  // traffic left into the remark, so neither the exact identity nor the name
  // finds the server again (N10-06).
  group('a refresh matched by the stable identity', () {
    // As the domain library: the identity without the rotated REALITY values.
    Object? withoutRotated(Object? value) => switch (value) {
      final Map map => {
        for (final MapEntry(:key, value: item) in map.entries)
          key: withoutRotated(
            key == 'realitySettings' && item is Map
                ? ({...item}..removeWhere(
                    (field, _) =>
                        {'shortId', 'serverName', 'spiderX'}.contains(field),
                  ))
                : item,
          ),
      },
      final List list => [for (final item in list) withoutRotated(item)],
      _ => value,
    };
    late List<CatalogMap> keptShortIds;
    DesktopCatalog catalog() {
      keptShortIds = [];
      return DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async => throw StateError(method),
        (operation, payload) => switch (operation) {
          'catalogIdentity' => {'identity': jsonEncode(payload)},
          'catalogStableIdentity' => {
            'identity': jsonEncode(withoutRotated(payload)),
          },
          // The stored values stay, as for a server that connected lately.
          'keepShortIds' => {
            'config': (keptShortIds..add(payload)).last['previous'],
          },
          _ => throw StateError(operation),
        },
      );
    }

    CatalogMap server(
      String name, {
      String host = '192.0.2.11',
      String sid = 'a1b2',
      String sni = 'www.example.com',
      String format = 'xrayProfile',
    }) => {
      'format': format,
      'name': name,
      'config': {
        'outbounds': [
          {
            'protocol': 'vless',
            'settings': {'address': host, 'port': 443, 'id': 'user'},
            'streamSettings': {
              'network': 'tcp',
              'security': 'reality',
              'realitySettings': {
                'publicKey': 'key',
                'shortId': sid,
                'serverName': sni,
              },
            },
          },
        ],
      },
    };
    List<Object?> ids(List<CatalogMap> nodes) => [
      for (final node in nodes) node['id'],
    ];

    test('keeps each server with its user state when the remark changed with '
        'the sid, the sni or both', () {
      for (final (sid, sni) in [
        ('e5f6', 'www.example.com'),
        ('a1b2', 'cdn.example.org'),
        ('e5f6', 'cdn.example.org'),
      ]) {
        final subject = catalog();
        final before = subject.parseNodes({
          'profiles': [
            server('DE-1-9.52GB', host: '192.0.2.11'),
            server('DE-2-9.52GB', host: '192.0.2.12'),
            server('NL-1-9.52GB', host: '192.0.2.13'),
          ],
        }, []);
        before[0]
          ..['favorite'] = true
          ..['manualName'] = 'My Frankfurt'
          ..['ipPreference'] = 'ipv4';
        before[2]
          ..['lastSuccessAt'] = subject.now - 60
          ..['lastSuccessRevision'] = before[2]['configurationRevision'];
        final after = subject.parseNodes({
          'profiles': [
            server('DE-1-9.47GB', host: '192.0.2.11', sid: sid, sni: sni),
            server('DE-2-9.47GB', host: '192.0.2.12', sid: sid, sni: sni),
            server('NL-1-9.47GB', host: '192.0.2.13', sid: sid, sni: sni),
          ],
        }, before);
        expect(ids(after), ids(before), reason: '$sid $sni');
        expect(after[0]['favorite'], isTrue);
        expect(after[0]['manualName'], 'My Frankfurt');
        expect(after[0]['ipPreference'], 'ipv4');
        expect(after[0]['name'], 'DE-1-9.47GB');
        // The one that connected lately went through keepShortIds and keeps
        // its stored values and revision, so the running core stays.
        expect(keptShortIds, hasLength(1));
        expect(after[2]['config'], before[2]['config']);
        expect(
          after[2]['configurationRevision'],
          before[2]['configurationRevision'],
        );
        expect(after[2]['lastSuccessAt'], before[2]['lastSuccessAt']);
        // The others take the fetched values as a new revision.
        expect(
          after[1]['configurationRevision'],
          isNot(before[1]['configurationRevision']),
        );
      }
    });

    test('pairs one host listed N times in feed order', () {
      final subject = catalog();
      final before = subject.parseNodes({
        'profiles': [
          server('Host 1 · 9.52GB', sid: '01'),
          server('Host 2 · 9.52GB', sid: '02'),
          server('Host 3 · 9.52GB', sid: '03'),
        ],
      }, []);
      // The selected one is matched first by the exact identity, not here.
      subject.data['selectedNodeId'] = before[2]['id'];
      final after = subject.parseNodes({
        'profiles': [
          server('Host 1 · 9.47GB', sid: '11'),
          server('Host 2 · 9.47GB', sid: '12'),
          server('Host 3 · 9.47GB', sid: '13'),
        ],
      }, before);
      expect(ids(after), ids(before));
      // An exact match still comes first: the entry that now has the second
      // server's sid is the second server, and the rest pair in order.
      final exact = subject.parseNodes({
        'profiles': [
          server('Host 1 · 9.40GB', sid: '22'),
          server('Host 2 · 9.40GB', sid: '12'),
          server('Host 3 · 9.40GB', sid: '23'),
        ],
      }, after);
      expect(ids(exact), ids(before));
      final swapped = subject.parseNodes({
        'profiles': [
          server('Host 1 · 9.30GB', sid: '12'),
          server('Host 2 · 9.30GB', sid: '31'),
          server('Host 3 · 9.30GB', sid: '32'),
        ],
      }, exact);
      expect(ids(swapped), [before[1]['id'], before[0]['id'], before[2]['id']]);
    });

    test('leaves unequal counts and other formats to the name stages', () {
      final subject = catalog();
      final before = subject.parseNodes({
        'profiles': [
          server('Host 1 · 9.52GB', sid: '01'),
          server('Host 2 · 9.52GB', sid: '02'),
        ],
      }, []);
      // Two listed, one fetched: the one fetched is not guessed.
      final fewer = subject.parseNodes({
        'profiles': [server('Host 1 · 9.47GB', sid: '11')],
      }, before);
      expect(ids(fewer).single, isNot(anyOf(ids(before))));
      // A name the stages after this one know still decides.
      final named = subject.parseNodes({
        'profiles': [server('Host 2 · 9.52GB', sid: '11')],
      }, before);
      expect(ids(named), [before[1]['id']]);
      final more = subject.parseNodes({
        'profiles': [
          server('Host 1 · 9.47GB', sid: '11'),
          server('Host 2 · 9.47GB', sid: '12'),
          server('Host 3 · 9.47GB', sid: '13'),
        ],
      }, before);
      expect(ids(more).where(ids(before).contains), isEmpty);
      // The same server under another format is another server.
      final telegram = subject.parseNodes({
        'profiles': [
          {...server('Proxy · 9.52GB'), 'format': 'telegram'},
        ],
      }, []);
      final profile = subject.parseNodes({
        'profiles': [server('Proxy · 9.47GB', sid: '11')],
      }, telegram);
      expect(ids(profile).single, isNot(ids(telegram).single));
    });

    // A provider lists one inbound twice with two SNIs, names the copies
    // apart and swaps them while it rotates the sid (156.2): each keeps its
    // user state by name, not by position.
    test('pairs a name once on each side before position', () {
      final subject = catalog();
      final before = subject.parseNodes({
        'profiles': [
          server('DE-1 YouTube', sid: '01', sni: 'a.example'),
          server('DE-1 WhatsApp', sid: '02', sni: 'b.example'),
        ],
      }, []);
      before[0]['favorite'] = true;
      final after = subject.parseNodes({
        'profiles': [
          server('DE-1 WhatsApp', sid: '12', sni: 'b.example'),
          server('DE-1 YouTube', sid: '11', sni: 'a.example'),
        ],
      }, before);
      expect(ids(after), [before[1]['id'], before[0]['id']]);
      expect(after[1]['favorite'], isTrue);
    });

    // The user hid the first DE-1 (its SNI is blocked) and favorited the
    // second; stored, they are [id1, NL, id0]. A refresh that rotates the sid
    // pairs them in the feed's order, not the stored lists' (156.1).
    test('pairs stored servers in the order of their feed', () {
      final subject = catalog();
      final before = subject.parseNodes({
        'profiles': [
          server('DE-1', sid: '01', sni: 'blocked.example'),
          server('DE-1', sid: '01', sni: 'open.example'),
          server('NL-1', host: '192.0.2.13'),
        ],
      }, []);
      expect([for (final node in before) node['feedIndex']], [0, 1, 2]);
      final stored = [before[1], before[2], before[0]];
      final after = subject.parseNodes({
        'profiles': [
          server('DE-1', sid: '11', sni: 'blocked.example'),
          server('DE-1', sid: '11', sni: 'open.example'),
          server('NL-1', host: '192.0.2.13'),
        ],
      }, stored);
      expect(ids(after), ids(before));
      // A server stored before feedIndex keeps its place in the list.
      final legacy = [
        for (final node in stored)
          {
            for (final MapEntry(:key, :value) in node.entries)
              if (key != 'feedIndex') key: value,
          },
      ];
      final unordered = subject.parseNodes({
        'profiles': [
          server('DE-1', sid: '21', sni: 'blocked.example'),
          server('DE-1', sid: '21', sni: 'open.example'),
          server('NL-1', host: '192.0.2.13'),
        ],
      }, legacy);
      expect(ids(unordered), [
        before[1]['id'],
        before[0]['id'],
        before[2]['id'],
      ]);
    });
  });

  // The equal-count pairing of the stable identity stage (156.9), as
  // Catalog.pairByStableIdentity on Android and pairedByStableIdentity on
  // Apple platforms.
  group('pairByStableIdentity', () {
    Map<int, String> pair(
      List<(int, String, String)> fresh,
      List<(String, String, String, int)> stale,
    ) => DesktopCatalog.pairByStableIdentity(
      [
        for (final (position, key, name) in fresh)
          (position: position, key: key, name: name),
      ],
      [
        for (final (value, key, name, order) in stale)
          (value: value, key: key, name: name, order: order),
      ],
    );

    test('pairs a key that occurs as often on both sides', () {
      expect(
        pair(
          [(0, 'A', 'a'), (2, 'C', 'c')],
          [('a', 'A', 'a', 0), ('c', 'C', 'c', 1)],
        ),
        {0: 'a', 2: 'c'},
      );
      expect(
        pair(
          [(1, 'X', 'X 9GB'), (3, 'X', 'X 9GB'), (4, 'X', 'X 9GB')],
          [
            ('x1', 'X', 'X 8GB', 0),
            ('x2', 'X', 'X 8GB', 1),
            ('x3', 'X', 'X 8GB', 2),
          ],
        ),
        {1: 'x1', 3: 'x2', 4: 'x3'},
        reason: 'one host listed three times pairs in order',
      );
      expect(
        pair([(0, 'X', 'X')], [('x1', 'X', 'X', 0), ('x2', 'X', 'X', 1)]),
        isEmpty,
        reason: 'fewer in the refresh is left to the name stages',
      );
      expect(
        pair(
          [(0, 'X', 'X'), (1, 'X', 'X'), (2, 'X', 'X'), (3, 'B', 'B')],
          [('x1', 'X', 'X', 0), ('x2', 'X', 'X', 1), ('b', 'B', 'B', 2)],
        ),
        {3: 'b'},
        reason: 'more in the refresh too; other identities still pair',
      );
      expect(
        pair([(0, 'xrayProfile\nX', 'X')], [('t', 'telegram\nX', 'X', 0)]),
        isEmpty,
        reason: 'a key on one side only',
      );
      expect(pair([], [('a', 'A', 'A', 0)]), isEmpty);
    });

    test('pairs a name once on each side first, the rest in feed order', () {
      expect(
        pair(
          [(0, 'X', 'WhatsApp'), (1, 'X', 'YouTube')],
          [('yt', 'X', 'YouTube', 0), ('wa', 'X', 'WhatsApp', 1)],
        ),
        {0: 'wa', 1: 'yt'},
      );
      // A repeated name is no name to pair by; the rest keep their order.
      expect(
        pair(
          [(0, 'X', 'DE'), (1, 'X', 'DE'), (2, 'X', 'Solo')],
          [
            ('solo', 'X', 'Solo', 0),
            ('d1', 'X', 'DE', 1),
            ('d2', 'X', 'DE', 2),
          ],
        ),
        {0: 'd1', 1: 'd2', 2: 'solo'},
      );
    });

    test('takes the stored servers in their feed order', () {
      expect(
        pair(
          [(0, 'X', 'DE-1'), (1, 'X', 'DE-1'), (2, 'N', 'NL-1')],
          [
            ('id1', 'X', 'DE-1', 1),
            ('nl', 'N', 'NL-1', 2),
            ('id0', 'X', 'DE-1', 0),
          ],
        ),
        {0: 'id0', 1: 'id1', 2: 'nl'},
      );
      expect(
        pair(
          [(0, 'X', 'A'), (1, 'X', 'A')],
          [('second', 'X', 'A', 5), ('first', 'X', 'A', 5)],
        ),
        {0: 'second', 1: 'first'},
        reason: 'the same place keeps the list order',
      );
    });
  });

  // As on Android, a running tunnel moves to the provider's next server
  // instead of stopping silently when a refresh drops the selected one.
  // Providers write "📊 10GB left" or "Device limit reached" into the remark of
  // a line no server answers (N10-07); the importer marks such lines.
  // The core decides which lines are messages and returns them as notices
  // (Go's TestFeedNotices*); desktop shows what it returns.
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
          (operation, payload) => switch (operation) {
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
      expect(subscriptions.selected, group.nodes.first.id);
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
      expect(subscriptions.selected, shown(subscriptions).nodes.single.id);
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
      (operation, payload) => switch (operation) {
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

  // 3x-ui sends its Happ routing header to every client (3x-ui #5999).
  test(
    'routing addressed to Elarni wins over other clients\' routing',
    () async {
      var headers = <String, Object?>{};
      var directives = <String>[];
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async => switch (method) {
          'fetchSubscription' => {
            'body': 'feed',
            'headers': headers,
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
            'directives': directives,
          },
          _ => throw StateError(method),
        },
        (operation, payload) => switch (operation) {
          'catalogIdentity' => {'identity': jsonEncode(payload)},
          'decodeRouting' => {
            'import': {
              'action': 'add',
              'profile': {
                'Name': (payload['content']! as String).split('/').last,
              },
            },
          },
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
      headers = {'routing': 'elarni://routing/onadd/Elarni'};
      directives = ['happ://routing/onadd/Happ'];
      await catalog.refresh('feed');
      expect(provided(), 'Elarni');
      headers = {'routing': 'happ://routing/onadd/Happ'};
      directives = ['elarni://routing/onadd/Body'];
      await catalog.refresh('feed');
      expect(provided(), 'Body');
      // With nothing addressed to Elarni, Happ's routing still applies.
      directives = [];
      await catalog.refresh('feed');
      expect(provided(), 'Happ');
    },
  );

  // A provider's routing that Elarni refuses costs only that routing: the
  // servers still update, the subscription says so, and nothing of the
  // refused profile (such as an assignment to it) is left behind.
  test('a refused provider routing directive keeps the refresh', () async {
    var routing = '';
    var name = 'a';
    var directives = <String>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': 'feed',
          'headers': {'routing': routing},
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
        },
        _ => throw StateError(method),
      },
      (operation, payload) => switch (operation) {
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

    // A first download whose routing does not merge.
    routing = 'happ://routing/onadd/Large';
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

    // Refused later, the profile the provider sent before stays as it was.
    for (final (refused, server) in [
      ('happ://routing/onadd/Large', 'b'),
      ('happ://routing/Unreadable', 'c'),
    ]) {
      routing = refused;
      name = server;
      await catalog.refresh('feed');
      expect(names(), [server], reason: refused);
      expect(catalog.source('feed')['status'], 'ready');
      expect(
        metadata()['directiveNotice'],
        'Unsupported provider directives',
        reason: refused,
      );
      expect(catalog.routes.single['name'], 'Good');
      expect(catalog.assignments, {'feed': good});
      catalog.validate();
    }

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
      (operation, payload) => switch (operation) {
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
      (operation, payload) => throw StateError(operation),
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
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => switch (method) {
        'fetchSubscription' => {
          'body': payload['url'] == source
              ? jsonEncode({
                  'info': {'subUrl': raw},
                })
              : 'share links',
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
        },
        _ => throw StateError(method),
      },
      (operation, payload) => switch (operation) {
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
          'systemResolverDNS': true,
        },
        _ => throw StateError(method),
      },
      (operation, payload) => switch (operation) {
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
      (operation, payload) => switch (operation) {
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

  test('a refresh leaves out any server the compiler refuses but the last', () {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (method, payload) async => throw StateError(method),
      (operation, payload) => throw StateError(operation),
    );
    catalog.putSource({
      'id': 'feed',
      'name': 'Feed',
      'url': 'https://feed.example/sub',
      'format': 'source',
      'status': 'ready',
      'nodes': [
        for (final (id, protocol) in [('a', 'vless'), ('b', 'trojan')])
          {
            'id': id,
            'name': id,
            'format': 'xrayProfile',
            'config': {
              'outbounds': [
                {'protocol': protocol},
              ],
            },
          },
      ],
    });
    expect(catalog.dropRefused('feed', {'other'}), isFalse);
    expect(catalog.dropRefused('feed', {'a', 'b'}), isFalse);
    expect(catalog.dropRefused('feed', {'a'}), isTrue);
    expect(catalogList(catalog.source('feed')['nodes']).single['id'], 'b');
    final metadata = catalogMap(catalog.source('feed')['metadata']);
    expect(metadata['skippedServers'], 1);
    expect(metadata['skippedKinds'], 'vless');
    // A refresh moves to the provider's first server left.
    expect(catalog.selected, 'b');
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
        (operation, payload) => switch (operation) {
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
      // Unlike a refresh, an import selects nothing.
      expect(catalog.selected, isNull);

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
}
