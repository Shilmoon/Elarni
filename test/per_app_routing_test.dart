import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/per_app_presets.dart';
import 'package:elarni/per_app_routing.dart';
import 'package:elarni/strings.dart' show lookupAppLocalizations;
import 'package:elarni/tunnel_channel.dart';
import 'support/field_finder.dart';
import 'support/subscription_domain.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
    'routing-only profile round trip validates version, platform and rules',
    () {
      for (final platform in ['macos', 'windows', 'linux', 'android']) {
        final processes = platform == 'android'
            ? ['com.example.browser', 'org.example.app_2']
            : platform == 'linux'
            ? ['/usr/bin/Example', '/opt/example/']
            : platform == 'macos'
            ? ['/Applications/Example.app/', '/usr/bin/curl']
            : [r'C:\Program Files\Example\Example.exe', 'curl.exe'];
        final profile = PerAppProfile(platform, 'bypass', processes);
        final json = profile.encode();
        final imported = PerAppProfile.decode(json, platform: platform);
        expect(imported.mode, 'bypass');
        expect(imported.processes, processes);
        expect((jsonDecode(json) as Map).keys.toSet(), {
          'format',
          'version',
          'platform',
          'mode',
          'processes',
        });
        expect(
          () => PerAppProfile.decode(
            json,
            platform: platform == 'macos' ? 'windows' : 'macos',
          ),
          throwsFormatException,
        );
        for (final patch in [
          {'version': 2},
          {'format': 'other'},
          {'platform': 'unsupported'},
          {'mode': 'block'},
          {'processes': []},
          {
            'processes': [false],
          },
          {
            'processes': ['bad\nname'],
          },
          {
            'processes': [' padded'],
          },
          {
            'processes': ['é' * 513],
          },
          {'processes': List.filled(257, 'curl')},
          {'unexpected': 'value'},
        ]) {
          expect(
            () => PerAppProfile.decode(
              jsonEncode({...jsonDecode(json) as Map, ...patch}),
              platform: platform,
            ),
            throwsFormatException,
          );
        }
      }
      expect(
        () => PerAppProfile.decode(
          'x' * (2 * 1024 * 1024 + 1),
          platform: 'macos',
        ),
        throwsFormatException,
      );
      // The JSON parser's English would reach the interface as is.
      for (final text in ['', 'curl.exe', '{"format":']) {
        expect(
          () => PerAppProfile.decode(text, platform: 'windows'),
          throwsA(
            isA<FormatException>().having(
              (error) => error.message,
              'message',
              'Unsupported per-app routing profile.',
            ),
          ),
          reason: text,
        );
      }
    },
  );

  test(
    'a routing profile carries app targets but not servers, which stay on this device',
    () {
      final profile = PerAppProfile(
        'windows',
        'bypass',
        ['steam.exe', 'game.exe', 'telegram.exe'],
        {
          'game.exe': 'block',
          'telegram.exe': 'node:abc',
          'steam.exe': 'proxy:socks5://127.0.0.1:1080',
        },
      );
      final json = jsonDecode(profile.encode()) as Map;
      expect(json['version'], 2);
      expect(json['targets'], {
        'game.exe': 'block',
        'steam.exe': 'proxy:socks5://127.0.0.1:1080',
      });
      expect(
        PerAppProfile.decode(profile.encode(), platform: 'windows').targets,
        json['targets'],
      );
      // A profile without targets keeps the format older versions read.
      expect(
        (jsonDecode(PerAppProfile('windows', 'bypass', ['steam.exe']).encode())
            as Map)['version'],
        1,
      );
      for (final targets in [
        {'other.exe': 'block'},
        {'game.exe': 'node:abc'},
        {'game.exe': 'tor'},
        ['block'],
      ]) {
        expect(
          () => PerAppProfile.decode(
            jsonEncode({...json, 'targets': targets}),
            platform: 'windows',
          ),
          throwsFormatException,
          reason: '$targets',
        );
      }
    },
  );

  testWidgets('each app picks its own target and other apps keep the mode', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [
                  'steam.exe',
                  'telegram.exe',
                  'game.exe',
                  'browser.exe',
                ],
                perAppTargets: {'telegram.exe': 'node:gone'},
              ),
              windows: true,
              servers: const [('nl-4', 'NL-4', 'Daily', 'vless')],
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    Finder row(String process) => find.byKey(Key('per-app-target:$process'));
    String shown(String process) =>
        (tester
                    .widget<ElarniSelect<String>>(row(process))
                    .items
                    .firstWhere(
                      (item) =>
                          item.value ==
                          tester
                              .widget<ElarniSelect<String>>(row(process))
                              .value,
                    )
                    .child
                as Text)
            .data!;
    Future<void> choose(String process, String label) async {
      await tester.tap(row(process));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, label).last);
      await tester.pumpAndSettle();
    }

    // Untouched apps follow the mode; a deleted server says so.
    expect(shown('steam.exe'), 'Direct');
    expect(shown('telegram.exe'), 'Missing server');
    expect(find.text('Other apps'), findsOneWidget);
    expect(find.text('Follow routing rules'), findsOneWidget);
    await choose('game.exe', 'Block');
    await choose('telegram.exe', 'NL-4');
    await choose('browser.exe', 'Local proxy…');
    final address = fieldLabeled('Proxy address');
    await tester.enterText(address, 'socks5://192.0.2.1:1080');
    await tester.tap(find.text('Use proxy'));
    await tester.pumpAndSettle();
    expect(find.textContaining('this device'), findsOneWidget);
    await tester.enterText(address, 'socks5://127.0.0.1:1080');
    await tester.tap(find.text('Use proxy'));
    await tester.pumpAndSettle();
    expect(shown('browser.exe'), 'Local proxy · 127.0.0.1:1080');
    // A removed app takes its target with it.
    await tester.tap(find.byTooltip('Remove game.exe'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-routing-mode')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Only selected').last);
    await tester.pumpAndSettle();
    expect(shown('steam.exe'), 'Follow routing rules');
    expect(
      find.descendant(
        of: find.byKey(const Key('per-app-other-apps')),
        matching: find.text('Direct'),
      ),
      findsOneWidget,
    );
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [
      'steam.exe',
      'telegram.exe',
      'browser.exe',
    ]);
    expect(saved!.perAppTargets, {
      'telegram.exe': 'node:nl-4',
      'browser.exe': 'proxy:socks5://127.0.0.1:1080',
    });
  });

  // The connections view of a Linux editor whose saved rules choose targets.
  Future<void> pumpTargets(
    WidgetTester tester, {
    required TunnelSettings settings,
    required List<(String, String, String, String)> servers,
    List<Map<String, Object?>> connections = const [],
    PerAppRoutingDraft? draft,
  }) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: settings,
              draft: draft,
              windows: false,
              linux: true,
              servers: servers,
              readConnections: ({int epoch = 0, int after = 0}) async =>
                  RecentConnections.fromMap({
                    'epoch': 1,
                    'seq': connections.length,
                    'connections': connections,
                  }),
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
  }

  Map<String, Object?> sentThrough(int key, String path, String outbound) => {
    'key': key,
    'seq': key,
    'time': DateTime(2026, 11, 30, 12, 0, key).millisecondsSinceEpoch,
    'network': 'tcp',
    'host': '192.0.2.10',
    'port': 443,
    'inbound': 'elarni-tun',
    'outbound': outbound,
    'kind': 'proxy',
    'rules': ['elarni-per-app-listed-0'],
    'owner': 'found',
    'path': path,
  };

  // The list shows a few rows at a time, newest first; check them downwards.
  Future<Finder> shownRow(WidgetTester tester, Object? key) async {
    final row = find.byKey(Key('per-app-connection-$key'));
    await tester.scrollUntilVisible(
      row,
      100,
      scrollable: find
          .descendant(
            of: find.byType(ListView),
            matching: find.byType(Scrollable),
          )
          .first,
    );
    return row;
  }

  Future<void> expectRoute(WidgetTester tester, int key, String text) async {
    final row = await shownRow(tester, key);
    expect(
      find.descendant(of: row, matching: find.text(text)),
      findsOneWidget,
      reason: 'connection $key',
    );
  }

  List<String> targetLabels(WidgetTester tester, String process) => [
    for (final item
        in tester
            .widget<ElarniSelect<String>>(
              find.byKey(Key('per-app-target:$process')),
            )
            .items)
      (item.child as Text).data!,
  ];

  String chosenLabel(WidgetTester tester, String process) {
    final select = tester.widget<ElarniSelect<String>>(
      find.byKey(Key('per-app-target:$process')),
    );
    return (select.items.firstWhere((item) => item.value == select.value).child
            as Text)
        .data!;
  }

  // Two servers of one name from two subscriptions were the same choice twice.
  testWidgets('servers named alike are told apart by their subscription', (
    tester,
  ) async {
    await pumpTargets(
      tester,
      settings: const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['/usr/bin/curl'],
        perAppTargets: {'/usr/bin/curl': 'node:nl-b'},
      ),
      servers: const [
        ('nl-a', 'NL-1', 'Daily', 'vless'),
        ('nl-b', 'NL-1', 'Backup', 'vless'),
        ('de-1', 'DE-Vision', 'Daily', 'vless'),
        ('nl-c', 'NL-1', 'Daily', 'trojan'),
        ('nl-d', 'NL-1', 'Daily', 'trojan'),
      ],
      connections: [sentThrough(1, '/usr/bin/curl', 'elarni-app-0')],
    );
    expect(
      targetLabels(tester, '/usr/bin/curl').skip(4),
      [
        'NL-1 (Daily, vless)',
        'NL-1 (Backup)',
        'DE-Vision',
        'NL-1 (Daily, trojan, #1)',
        'NL-1 (Daily, trojan, #2)',
      ],
    );
    expect(chosenLabel(tester, '/usr/bin/curl'), 'NL-1 (Backup)');
    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
    await expectRoute(tester, 1, 'Through NL-1 (Backup) · Per-app rule');
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
  });

  // A provider that repeats a name per protocol, or two subscriptions of one
  // name, still gave two identical choices.
  test('server labels add the protocol, then the place, while they repeat', () {
    expect(
      serverLabels(const [
        ('a', 'NL-1', 'Daily', 'vless'),
        ('b', 'NL-1', 'Daily', 'hysteria2'),
        ('c', 'NL-1', 'Daily', 'vless'),
        ('d', 'NL-1', 'Backup', 'vless'),
        ('e', 'DE-1', '', 'vless'),
        ('f', 'SE-1', '', 'vless'),
        ('g', 'SE-1', '', 'vless'),
        ('h', 'SE-1', 'Daily', 'vless'),
      ]),
      {
        'a': 'NL-1 (Daily, vless, #1)',
        'b': 'NL-1 (Daily, hysteria2)',
        'c': 'NL-1 (Daily, vless, #2)',
        'd': 'NL-1 (Backup)',
        'e': 'DE-1',
        'f': 'SE-1 (vless, #1)',
        'g': 'SE-1 (vless, #2)',
        'h': 'SE-1 (Daily)',
      },
    );
  });

  // The labels are made once for each list of servers; a new list, as a
  // rename or a refresh gives, names them anew.
  testWidgets('a renamed server is named anew in the target menu', (
    tester,
  ) async {
    const settings = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: ['/usr/bin/curl'],
      perAppTargets: {'/usr/bin/curl': 'node:nl-a'},
    );
    await pumpTargets(
      tester,
      settings: settings,
      servers: const [('nl-a', 'NL-1', 'Daily', 'vless')],
    );
    expect(chosenLabel(tester, '/usr/bin/curl'), 'NL-1');
    await pumpTargets(
      tester,
      settings: settings,
      servers: const [
        ('nl-a', 'NL-1', 'Daily', 'vless'),
        ('nl-b', 'NL-1', 'Backup', 'vless'),
      ],
    );
    expect(chosenLabel(tester, '/usr/bin/curl'), 'NL-1 (Daily)');
    await pumpTargets(
      tester,
      settings: settings,
      servers: const [('nl-a', 'Amsterdam', 'Daily', 'vless')],
    );
    expect(chosenLabel(tester, '/usr/bin/curl'), 'Amsterdam');
  });

  // Block, server and local proxy targets act only on what enters the VPN.
  // The editor reads the routes it edits as the route builder
  // (Vendor/libXray/share/windows_routes.go) does.
  const narrowedText =
      'Your included or excluded routes keep some addresses outside the VPN. '
      'Block, server and local proxy targets act only on traffic that goes '
      'through the VPN. When the routing profile uses Fake DNS, connections '
      'by name go through it too.';
  const both = ['0.0.0.0/0', '::/0'], none = <String>[];
  for (final (name, included, excluded, killSwitch, allNetworks, vpn, said) in [
    ('the default routes', both, none, false, false, true, false),
    (
      'the default routes in another order',
      const ['::/0', '0.0.0.0/0'],
      none,
      false,
      false,
      true,
      false,
    ),
    ('one network', const ['10.0.0.0/8'], none, false, false, true, true),
    ('IPv4 alone', const ['0.0.0.0/0'], none, false, false, true, true),
    ('IPv6 alone', const ['::/0'], none, false, false, true, true),
    (
      'halves of both families',
      const ['0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1'],
      none,
      false,
      false,
      true,
      false,
    ),
    (
      'halves of IPv4 and the IPv6 default',
      const ['128.0.0.0/1', '0.0.0.0/1', '::/0'],
      none,
      false,
      false,
      true,
      false,
    ),
    (
      'one half of IPv4',
      const ['0.0.0.0/1', '::/0'],
      none,
      false,
      false,
      true,
      true,
    ),
    (
      'a gap between IPv4 networks',
      const ['0.0.0.0/2', '128.0.0.0/1', '::/0'],
      none,
      false,
      false,
      true,
      true,
    ),
    (
      'one network with the kill switch',
      const ['10.0.0.0/8'],
      none,
      true,
      false,
      true,
      false,
    ),
    (
      'one network with Include all networks',
      const ['10.0.0.0/8'],
      none,
      false,
      true,
      true,
      false,
    ),
    (
      'an excluded network',
      both,
      const ['192.0.2.0/24'],
      false,
      false,
      true,
      true,
    ),
    (
      'an excluded IPv6 network',
      both,
      const ['2001:db8::/32'],
      false,
      false,
      true,
      true,
    ),
    (
      'an excluded network with the kill switch',
      both,
      const ['192.0.2.0/24'],
      true,
      false,
      true,
      true,
    ),
    (
      'one network outside VPN mode',
      const ['10.0.0.0/8'],
      none,
      false,
      false,
      false,
      false,
    ),
    (
      'an excluded network outside VPN mode',
      both,
      const ['192.0.2.0/24'],
      false,
      false,
      false,
      false,
    ),
  ])
    testWidgets('the targets say whether the VPN leaves addresses out: $name', (
      tester,
    ) async {
      final saved = TunnelSettings(
        xrayTunEnabled: vpn,
        blockWithoutVPN: killSwitch,
        perAppMode: 'bypass',
        perAppProcesses: const ['/usr/bin/curl'],
      );
      await pumpTargets(
        tester,
        settings: saved,
        servers: const [],
        draft: PerAppRoutingDraft(saved)
          ..settings = saved.copyWith(
            includedRoutes: included,
            excludedRoutes: excluded,
            includeAllNetworks: allNetworks,
          ),
      );
      expect(find.text(narrowedText), said ? findsOneWidget : findsNothing);
    });

  test('profile OS validation rejects foreign paths even with a local tag', () {
    for (final (platform, paths) in [
      (
        'macos',
        [
          r'C:\Apps\Browser.exe',
          'c:/Apps/Browser.exe',
          r'\\server\Apps\Browser.exe',
          'flatpak:org.mozilla.firefox',
          'appimage:/Apps/Cursor.AppImage',
          'exact:appimage:/Apps/Cursor-1.2.0.AppImage',
          'service:BITS',
        ],
      ),
      (
        'windows',
        [
          '/Applications/Browser.app/',
          '/usr/bin/curl',
          'flatpak:org.mozilla.firefox',
          'appimage:/Apps/Cursor.AppImage',
          'exact:appimage:/Apps/Cursor-1.2.0.AppImage',
          'children:exact:appimage:/Apps/Cursor-1.2.0.AppImage',
        ],
      ),
      (
        'linux',
        [
          r'C:\Apps\Browser.exe',
          r'\\server\Apps\Browser.exe',
          '/Applications/Browser.app/',
          'service:BITS',
        ],
      ),
      (
        'android',
        [
          '/Applications/Browser.app/',
          '/usr/bin/curl',
          r'C:\Apps\Browser.exe',
          'Browser',
          'com.example/app',
          'com..example',
          'com.example.*',
        ],
      ),
    ]) {
      for (final path in paths) {
        final profile = PerAppProfile(platform, 'bypass', [path]);
        expect(profile.validationError, isNotNull);
        expect(profile.encode, throwsFormatException);
        expect(
          () => PerAppProfile.decode(
            jsonEncode({
              'format': 'elarni-per-app',
              'version': 1,
              'platform': platform,
              'mode': 'bypass',
              'processes': [path],
            }),
            platform: platform,
          ),
          throwsFormatException,
        );
      }
    }
    for (final platform in ['macos', 'windows', 'linux']) {
      expect(PerAppProfile(platform, 'off', []).validationError, isNull);
      expect(
        PerAppProfile(platform, 'bypass', [
          'curl',
          'browser.exe',
          'self/',
          'xray/',
        ]).validationError,
        isNull,
      );
    }
    expect(
      PerAppProfile('windows', 'bypass', [
        'C:/Apps/Browser.exe',
        r'\\server\Apps\Browser.exe',
        '//server/Apps/',
        'service:BITS',
      ]).validationError,
      isNull,
    );
    // "children:" wraps one rule of a program, which is checked as that rule.
    expect(
      PerAppProfile('linux', 'bypass', [
        'children:/opt/claude/claude',
      ]).validationError,
      isNull,
    );
    for (final rule in [
      'children:',
      'children:-1',
      'children:children:/opt/x',
      r'children:C:\Apps\x.exe',
      'children:service:BITS',
    ]) {
      expect(
        PerAppProfile('linux', 'bypass', [rule]).validationError,
        isNotNull,
        reason: rule,
      );
    }
    expect(
      PerAppProfile('android', 'bypass', [
        'children:com.example.app',
      ]).validationError,
      isNotNull,
    );
    // Flatpak and AppImage rules belong to Linux, service rules to Windows.
    expect(
      PerAppProfile('linux', 'bypass', [
        'flatpak:org.mozilla.firefox',
        'appimage:/home/u/Applications/Cursor.AppImage',
        'appimage:/home/u/Applications/',
        'exact:appimage:/home/u/Applications/Cursor-1.2.0.AppImage',
        'children:exact:appimage:/home/u/Applications/Cursor-1.2.0.AppImage',
      ]).validationError,
      isNull,
    );
    expect(
      PerAppProfile('linux', 'bypass', ['service:BITS']).validationError,
      'Service rules name Windows services and cannot be used in a Linux profile.',
    );
    expect(
      PerAppProfile('macos', 'bypass', [
        'flatpak:org.mozilla.firefox',
      ]).validationError,
      'Flatpak and AppImage rules name Linux apps and cannot be used in a macOS profile.',
    );
    expect(PerAppProfile('android', 'off', []).validationError, isNull);
    expect(PerAppProfile.platformLabel('android'), 'Android');
    final android = PerAppProfile('android', 'proxyOnly', ['com.example.app']);
    for (final desktop in ['macos', 'windows', 'linux']) {
      expect(
        () => PerAppProfile.decode(android.encode(), platform: desktop),
        throwsA(
          isA<FormatException>().having(
            (error) => error.message,
            'platform-specific guidance',
            contains('Android profile'),
          ),
        ),
      );
    }
  });

  for (final platform in ['macos', 'windows', 'linux']) {
    final windows = platform == 'windows';
    final linux = platform == 'linux';
    testWidgets(
      'select, browse, share and preview import on ${PerAppProfile.platformLabel(platform)}',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1000, 1100));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        final otherPlatform = windows ? 'macos' : 'windows';
        final otherPlatformName = windows ? 'macOS' : 'Windows';
        final browser = linux
            ? '/usr/bin/Browser'
            : windows
            ? r'C:\Apps\Browser.exe'
            : '/Applications/Browser.app/';
        final helper = linux
            ? '/opt/helper/bin/Helper'
            : windows
            ? r'C:\Apps\Helper.exe'
            : '/Applications/Helper.app/';
        messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
          call,
        ) async {
          if (call.method == 'routingApplications')
            return [
              {'name': 'Browser', 'process': browser},
              {'name': 'Other', 'process': 'other'},
            ];
          if (call.method == 'pickRoutingApplications')
            return [
              {'name': 'Helper', 'process': helper},
            ];
          throw MissingPluginException();
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );
        String? clipboard;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          if (call.method == 'Clipboard.setData')
            clipboard = (call.arguments as Map)['text'] as String;
          if (call.method == 'Clipboard.getData') return {'text': clipboard};
          return null;
        });
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        TunnelSettings? saved;
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SingleChildScrollView(
                child: PerAppRoutingEditor(
                  settings: const TunnelSettings(
                    perAppMode: 'bypass',
                    perAppProcesses: ['existing'],
                    xrayTunEnabled: true,
                  ),
                  windows: windows,
                  linux: linux,
                  onSave: (value) async => saved = value,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        expect(find.text('Selected apps · 1'), findsOneWidget);
        expect(find.text('existing'), findsOneWidget);
        expect(find.byType(TextField), findsNothing);
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.widgetWithText(TextField, 'Search apps'),
          'browser',
        );
        await tester.pumpAndSettle();
        expect(find.text('Other'), findsNothing);
        await tester.tap(find.text('Browser'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Choose app file'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Profile & executable tools'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Copy routing profile'));
        await tester.pumpAndSettle();
        expect(PerAppProfile.decode(clipboard!, platform: platform).processes, [
          'existing',
          browser,
          helper,
        ]);
        Future<void> paste(String text) async {
          clipboard = text;
          await tester.ensureVisible(find.text('Paste routing profile'));
          await tester.tap(find.text('Paste routing profile'));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Load profile'));
          await tester.pumpAndSettle();
        }

        await paste(PerAppProfile(platform, 'proxyOnly', [helper]).encode());
        expect(saved, isNull);
        expect(find.textContaining('Review the apps'), findsOneWidget);
        await paste(
          PerAppProfile(otherPlatform, 'bypass', ['foreign-app']).encode(),
        );
        expect(
          find.textContaining('This is a $otherPlatformName profile.'),
          findsOneWidget,
        );
        expect(saved, isNull);
        await tester.tap(find.text('Back to Add apps'));
        await tester.pumpAndSettle();
        await paste('{"version":999}');
        expect(saved, isNull);
        await tester.tap(find.text('Back to Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit executable rules'));
        await tester.pumpAndSettle();
        final input = fieldLabeled('Executable names or full paths');
        expect(tester.widget<TextField>(input).controller!.text, helper);
        final foreignPath = windows
            ? '/Applications/Other.app/'
            : r'C:\Apps\Other.exe';
        await tester.enterText(input, foreignPath);
        await tester.tap(find.text('Update draft'));
        await tester.pumpAndSettle();
        expect(saved, isNull);
        expect(find.byKey(const Key('per-app-notice')), findsOneWidget);
        expect(tester.widget<TextField>(input).controller!.text, foreignPath);
        await tester.enterText(input, helper);
        await tester.tap(find.text('Update draft'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Back to apps'));
        await tester.pumpAndSettle();
        expect(find.text('Helper'), findsOneWidget);
        await tester.tap(find.text('Save changes'));
        await tester.pumpAndSettle();
        expect(saved!.perAppMode, 'proxyOnly');
        expect(saved!.perAppProcesses, [helper]);
        expect(saved!.xrayTunEnabled, isTrue);
      },
    );
  }

  // Per-app routing works only in VPN mode. A draft saved in a proxy mode
  // switched the whole connection to VPN mode without a word.
  test('a per-app draft keeps the connection mode', () {
    for (final vpn in [false, true]) {
      final saved = TunnelSettings(xrayTunEnabled: vpn);
      final draft = PerAppRoutingDraft(saved)
        ..settings = saved.copyWith(
          perAppMode: 'bypass',
          perAppProcesses: ['curl'],
        );
      final applied = draft.applyTo(saved);
      expect(applied.xrayTunEnabled, vpn, reason: 'VPN mode: $vpn');
      expect(applied.perAppMode, 'bypass', reason: 'VPN mode: $vpn');
      expect(applied.perAppProcesses, ['curl'], reason: 'VPN mode: $vpn');
    }
  });

  // Explorer's "Copy as path" wraps the path in double quotes; a rule with
  // them never matches the app.
  testWidgets('a pasted quoted Windows path is saved without its quotes', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1100));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                perAppMode: 'bypass',
                perAppProcesses: ['existing.exe'],
                xrayTunEnabled: true,
              ),
              windows: true,
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Profile & executable tools'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Edit executable rules'));
    await tester.pumpAndSettle();
    await tester.enterText(
      fieldLabeled('Executable names or full paths'),
      ' "C:\\Program Files\\Example App\\app.exe" \n'
      '"existing.exe"\n'
      '  "tool.exe"  ',
    );
    await tester.tap(find.text('Update draft'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-notice')), findsNothing);
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [
      r'C:\Program Files\Example App\app.exe',
      'existing.exe',
      'tool.exe',
    ]);
  });

  // Windows rules compare without letter case, so the editor keeps one
  // spelling of a program. In Bypass mode a program without a target goes
  // direct: a Block written under the spelling that went became Direct.
  testWidgets('a Windows profile that spells an app twice keeps its target', (
    tester,
  ) async {
    final profile = PerAppProfile(
      'windows',
      'bypass',
      [
        'Browser.exe',
        'browser.exe',
        'Mail.exe',
        'MAIL.EXE',
        'mail.exe',
        'Notes.exe',
        'notes.exe',
        'Game.exe',
        'Game.exe',
      ],
      {
        'browser.exe': 'block',
        // The list's order decides, not the map's.
        'mail.exe': 'block',
        'MAIL.EXE': 'routing',
        'Notes.exe': 'routing',
        'notes.exe': 'block',
        'Game.exe': 'block',
      },
    );
    final saved = await _showEditor(
      tester,
      'windows',
      const TunnelSettings(),
      clipboard: profile.encode(),
    );
    await _tapAll(tester, [
      'Add apps',
      'Paste routing profile',
      'Load profile',
      'Back to apps',
      'Save changes',
    ]);
    expect(saved()!.perAppMode, 'bypass');
    expect(saved()!.perAppProcesses, [
      'Browser.exe',
      'Mail.exe',
      'Notes.exe',
      'Game.exe',
    ]);
    expect(saved()!.perAppTargets, {
      'Browser.exe': 'block',
      'Mail.exe': 'routing',
      'Notes.exe': 'routing',
      'Game.exe': 'block',
    });
  });

  testWidgets('Windows rule edits keep the target of a merged spelling', (
    tester,
  ) async {
    final saved = await _showEditor(
      tester,
      'windows',
      const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['Browser.exe', 'browser.exe', 'Mail.exe', 'mail.exe'],
        perAppTargets: {
          'Browser.exe': 'routing',
          'browser.exe': 'block',
          'mail.exe': 'block',
        },
      ),
    );
    // The first spelling keeps its own target; one without takes the other's.
    await _tapAll(tester, [
      'Add apps',
      'Edit executable rules',
      'Update draft',
      'Back to apps',
      'Save changes',
    ]);
    expect(saved()!.perAppProcesses, ['Browser.exe', 'Mail.exe']);
    expect(saved()!.perAppTargets, {
      'Browser.exe': 'routing',
      'Mail.exe': 'block',
    });
    // A rule written again in other letter case is the same rule.
    await _tapAll(tester, ['Add apps', 'Edit executable rules']);
    await tester.enterText(
      fieldLabeled('Executable names or full paths'),
      'BROWSER.EXE\nmail.exe',
    );
    await _tapAll(tester, ['Update draft', 'Back to apps', 'Save changes']);
    expect(saved()!.perAppProcesses, ['BROWSER.EXE', 'mail.exe']);
    expect(saved()!.perAppTargets, {
      'BROWSER.EXE': 'routing',
      'mail.exe': 'block',
    });
  });

  testWidgets('a Windows app file chosen again keeps the listed target', (
    tester,
  ) async {
    final saved = await _showEditor(
      tester,
      'windows',
      const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['Browser.exe', 'browser.exe'],
        perAppTargets: {'browser.exe': 'block'},
      ),
      picked: ['BROWSER.EXE', 'Helper.exe'],
    );
    await _tapAll(tester, [
      'Add apps',
      'Choose app file',
      'Back to apps',
      'Save changes',
    ]);
    expect(saved()!.perAppProcesses, ['Browser.exe', 'Helper.exe']);
    expect(saved()!.perAppTargets, {'Browser.exe': 'block'});
  });

  testWidgets('a suggested Windows rule already listed takes the target', (
    tester,
  ) async {
    final saved = await _showEditor(
      tester,
      'windows',
      const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: [r'C:\Tools', r'c:\tools\'],
        perAppTargets: {r'C:\Tools': 'block'},
      ),
      checkRules: (rules, {apps = const []}) async => ProcessRuleChecks({
        r'C:\Tools': const ProcessRuleCheck(r'C:\Tools', 0, [
          ('folder', r'C:\Tools\'),
        ]),
        r'c:\tools\': const ProcessRuleCheck(r'c:\tools\', 2, []),
      }),
    );
    await tester.tap(find.byKey(const Key(r'per-app-use:C:\Tools:folder')));
    await tester.pumpAndSettle();
    await _tapAll(tester, ['Save changes']);
    expect(saved()!.perAppProcesses, [r'c:\tools\']);
    expect(saved()!.perAppTargets, {r'c:\tools\': 'block'});
  });

  for (final platform in ['linux', 'macos']) {
    testWidgets(
      'letter case makes two rules on ${PerAppProfile.platformLabel(platform)}',
      (tester) async {
        final profile = PerAppProfile(
          platform,
          'bypass',
          ['Browser', 'browser', 'Browser'],
          {'Browser': 'routing', 'browser': 'block'},
        );
        final saved = await _showEditor(
          tester,
          platform,
          const TunnelSettings(),
          clipboard: profile.encode(),
        );
        await _tapAll(tester, [
          'Add apps',
          'Paste routing profile',
          'Load profile',
          'Edit executable rules',
          'Update draft',
          'Back to apps',
          'Save changes',
        ]);
        expect(saved()!.perAppProcesses, ['Browser', 'browser']);
        expect(saved()!.perAppTargets, {
          'Browser': 'routing',
          'browser': 'block',
        });
      },
    );
  }

  // 256 rules of 1024 bytes, each also a target's key, escaped and indented,
  // are more than 512 KB: such a copied profile could not be pasted back.
  test('a profile of the longest rules loads back on its platform', () {
    final linux = [
      for (var i = 0; i < 256; i++)
        '/${'${'a' * 240}/' * 4}${'x' * 55}${'$i'.padLeft(3, '0')}',
    ];
    // JSON doubles each backslash.
    final windows = [
      for (var i = 0; i < 256; i++) 'C:${r'\' * 1018}${'$i'.padLeft(4, '0')}',
    ];
    const kinds = ['block', 'routing', 'proxy:socks5://127.0.0.1:1080'];
    for (final (platform, processes, size) in [
      ('linux', linux, 1023),
      ('windows', windows, 1024),
    ]) {
      expect(processes.map((rule) => utf8.encode(rule).length).toSet(), {size});
      final targets = {
        for (final (i, rule) in processes.indexed)
          rule: platform == 'linux' ? 'block' : kinds[i % 3],
      };
      final text = PerAppProfile(
        platform,
        'bypass',
        processes,
        targets,
      ).encode();
      expect(utf8.encode(text).length, greaterThan(512 * 1024));
      final imported = PerAppProfile.decode(text, platform: platform);
      expect(imported.mode, 'bypass');
      expect(imported.processes, processes);
      expect(imported.targets, targets);
    }
    // The limit, 2 MiB, covers them all; JSON may end in spaces.
    const limit = 2 * 1024 * 1024;
    final text = PerAppProfile('linux', 'bypass', linux).encode();
    final full = text + ' ' * (limit - utf8.encode(text).length);
    expect(PerAppProfile.decode(full, platform: 'linux').processes, linux);
    expect(
      () => PerAppProfile.decode('$full ', platform: 'linux'),
      throwsA(
        isA<FormatException>().having(
          (error) => error.message,
          'message',
          'The profile exceeds 2 MB.',
        ),
      ),
    );
  });

  testWidgets('a profile of the longest rules pastes into the field', (
    tester,
  ) async {
    final rules = [
      for (var i = 0; i < 256; i++)
        '/${'${'a' * 240}/' * 4}${'x' * 55}${'$i'.padLeft(3, '0')}',
    ];
    final targets = {for (final rule in rules) rule: 'block'};
    final saved = await _showEditor(tester, 'linux', const TunnelSettings());
    await _tapAll(tester, ['Add apps', 'Paste routing profile']);
    // Typed or pasted into the field, the text is cut at its limit.
    await tester.enterText(
      fieldLabeled('Routing profile JSON'),
      PerAppProfile('linux', 'proxyOnly', rules, targets).encode(),
    );
    await _tapAll(tester, ['Load profile', 'Back to apps', 'Save changes']);
    expect(saved()!.perAppMode, 'proxyOnly');
    expect(saved()!.perAppProcesses, rules);
    expect(saved()!.perAppTargets, targets);
  });

  testWidgets(
    'discovery and invalid icons preserve rules; cancel discards draft',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      bool unavailable = false;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (_) async {
        if (unavailable) throw PlatformException(code: 'unavailable');
        return [
          {
            'name': 'Browser',
            'process': '/Applications/Browser.app/',
            'iconPng': Uint8List.fromList([1, 2, 3]),
          },
        ];
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      TunnelSettings? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  perAppMode: 'bypass',
                  perAppProcesses: ['missing'],
                ),
                windows: false,
                onSave: (value) async => saved = value,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      await tester.tap(find.text('Browser'));
      unavailable = true;
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pumpAndSettle();
      expect(find.textContaining('app list is unavailable'), findsOneWidget);
      await tester.tap(find.text('Back to apps'));
      await tester.pumpAndSettle();
      expect(find.text('Browser'), findsOneWidget);
      expect(find.text('missing'), findsOneWidget);
      // The Other apps row and the target note push the save bar below the
      // fold.
      await tester.ensureVisible(find.text('Discard all'));
      await tester.tap(find.text('Discard all'));
      await tester.pumpAndSettle();
      expect(find.text('Browser'), findsNothing);
      expect(find.text('missing'), findsOneWidget);
      expect(saved, isNull);
      await tester.pumpWidget(const SizedBox());
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('Windows chooser matches saved paths without case duplicates', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (_) async => [
        {'name': 'Browser', 'process': r'C:\Apps\Browser.exe'},
      ],
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                perAppMode: 'bypass',
                perAppProcesses: [r'c:\apps\browser.exe'],
              ),
              windows: true,
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<CheckboxListTile>(
            find.widgetWithText(CheckboxListTile, 'Browser'),
          )
          .value,
      isTrue,
    );
    await tester.tap(find.text('Browser'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Browser'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [r'C:\Apps\Browser.exe']);
  });

  // WSL, virtual machines and closed connections have no app. "Only listed" keeps such
  // traffic in the tunnel; listing it with a target sends it elsewhere.
  testWidgets('unidentified traffic leads the app list and takes a target', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications'
          ? [
              {'name': 'Aardvark', 'process': '/usr/bin/aardvark'},
              // A host lists a saved "-1" as a rule of its own.
              {'name': '-1', 'process': '-1'},
            ]
          : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'proxyOnly',
                perAppProcesses: ['/usr/bin/curl'],
              ),
              windows: false,
              linux: true,
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    final tiles = tester
        .widgetList<CheckboxListTile>(find.byType(CheckboxListTile))
        .toList();
    expect(
      tiles
          .map(
            (tile) => find
                .descendant(
                  of: find.byWidget(tile),
                  matching: find.textContaining(
                    RegExp('Unidentified|Aardvark'),
                  ),
                )
                .evaluate()
                .map((element) => (element.widget as Text).data)
                .first,
          )
          .take(2),
      ['Unidentified traffic', 'Aardvark'],
    );
    expect(find.text('-1'), findsNothing);
    await tester.tap(find.text('Unidentified traffic'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    expect(find.text('Unidentified traffic'), findsOneWidget);
    await tester.tap(find.byKey(const Key('per-app-target:-1')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Direct').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, ['/usr/bin/curl', '-1']);
    expect(saved!.perAppTargets, {'-1': 'direct'});
  });

  // A rule that matches nothing used to look like any other. Each rule shows how many
  // running programs it matches and why it may match none, with a fix where one exists.
  testWidgets('rules show running programs, warnings and suggested fixes', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    const versions = '/home/u/.local/share/claude/versions/';
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications'
          ? [
              {
                'name': '2.1.300',
                'process': '${versions}2.1.300',
                'suggested': versions,
              },
            ]
          : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    final asked = <List<String>>[];
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [
                  '/usr/bin/curl',
                  '/opt/tools',
                  '${versions}2.1.300',
                  '/opt/app/a1b2/tool',
                  '-1',
                ],
                perAppTargets: {'/opt/tools': 'block'},
              ),
              windows: false,
              linux: true,
              checkRules: (rules, {apps = const []}) async {
                asked.add(rules);
                return ProcessRuleChecks({
                  '/usr/bin/curl': const ProcessRuleCheck(
                    '/usr/bin/curl',
                    2,
                    [],
                  ),
                  '/opt/tools': const ProcessRuleCheck('/opt/tools', 0, [
                    ('folder', '/opt/tools/'),
                  ]),
                  '/opt/tools/': const ProcessRuleCheck('/opt/tools/', 3, []),
                  '/opt/app/a1b2/tool': const ProcessRuleCheck(
                    '/opt/app/a1b2/tool',
                    0,
                    [('moved', '/opt/app/c3d4/tool')],
                  ),
                });
              },
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    // "-1" is no program to look for.
    expect(asked.first, [
      '/usr/bin/curl',
      '/opt/tools',
      '${versions}2.1.300',
      '/opt/app/a1b2/tool',
    ]);
    expect(find.textContaining('2 programs running'), findsOneWidget);
    expect(find.textContaining('Not running now'), findsNWidgets(2));
    final folderWarning = find.byKey(
      const Key('per-app-warning:/opt/tools:folder'),
    );
    expect(folderWarning, findsOneWidget);
    // Every warning shares one amber.
    expect(
      tester.widget<Text>(folderWarning).style?.color,
      statusToneColors(
        tester.element(folderWarning),
        StatusTone.warning,
      ).$1,
    );
    // A rule for one version matches the next one too, so it is no problem:
    // the host's rule for it is only what "Add to list" saves.
    expect(
      find.byWidgetPredicate(
        (widget) =>
            widget.key is ValueKey<String> &&
            (widget.key! as ValueKey<String>).value.startsWith(
              'per-app-warning:${versions}2.1.300',
            ),
      ),
      findsNothing,
    );
    expect(find.text('Suggested rule: /opt/tools/'), findsOneWidget);
    await tester.tap(find.byKey(const Key('per-app-use:/opt/tools:folder')));
    await tester.pumpAndSettle();
    // The fixed rule keeps its place and target, and is checked again.
    expect(asked.last, [
      '/usr/bin/curl',
      '/opt/tools/',
      '${versions}2.1.300',
      '/opt/app/a1b2/tool',
    ]);
    expect(find.textContaining('3 programs running'), findsOneWidget);
    // A program that now runs from another folder is offered that path.
    expect(
      find.text(
        'Not found here. The same program now runs from another folder.',
      ),
      findsOneWidget,
    );
    await tester.tap(
      find.byKey(const Key('per-app-use:/opt/app/a1b2/tool:moved')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [
      '/usr/bin/curl',
      '/opt/tools/',
      '${versions}2.1.300',
      '/opt/app/c3d4/tool',
      '-1',
    ]);
    expect(saved!.perAppTargets, {'/opt/tools/': 'block'});
  });

  testWidgets('recent connections name the app and add its program', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1600));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    const versions = '/home/u/.local/share/claude/versions/';
    final messenger = tester.binding.defaultBinaryMessenger;
    final hosted = <Object?>[];
    final ruleAsks = <Object?>[];
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplicationRule') {
        final path = (call.arguments as Map)['path'];
        ruleAsks.add(path);
        return path == '${versions}2.1.300' ? versions : null;
      }
      if (call.method != 'routingApplications') return null;
      hosted.add((call.arguments as Map)['processes']);
      return [
        {
          'name': '2.1.300',
          'process': '${versions}2.1.300',
          'suggested': versions,
        },
      ];
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    Map<String, Object?> entry(
      int key,
      int seq, {
      String owner = 'found',
      String path = '',
      String kind = 'proxy',
      List<String> rules = const [],
      String host = '192.0.2.10',
    }) => {
      'key': key,
      'seq': seq,
      'time': DateTime(2026, 11, 9, 12, 0, key).millisecondsSinceEpoch,
      'network': 'tcp',
      'host': host,
      'port': 443,
      'inbound': 'elarni-tun',
      'outbound': 'elarni-proxy',
      'kind': kind,
      'rules': rules,
      'owner': owner,
      'path': path,
    };
    var list = [
      entry(
        1,
        1,
        path: '${versions}2.1.300',
        rules: ['elarni-per-app-other'],
        host: 'api.example.com',
      ),
      entry(
        2,
        2,
        path: '/usr/bin/curl',
        kind: 'direct',
        rules: ['elarni-per-app-listed-0'],
      ),
      entry(3, 3, owner: 'unknown', rules: ['elarni-per-app-listed-1']),
      entry(4, 4, owner: ''),
    ];
    final reads = <(int, int)>[];
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: ['/usr/bin/curl'],
              ),
              windows: false,
              linux: true,
              readConnections: ({int epoch = 0, int after = 0}) async {
                reads.add((epoch, after));
                final since = epoch == 7 ? after : 0;
                return RecentConnections.fromMap({
                  'epoch': 7,
                  'seq': list.last['seq'],
                  'connections': [
                    for (final item in list)
                      if ((item['seq']! as int) > since) item,
                  ],
                });
              },
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
    expect(reads.first, (0, 0));
    // Newest first; each names its app, address and where it went.
    final rows = [4, 3, 2, 1]
        .map(
          (key) =>
              tester.getTopLeft(find.byKey(Key('per-app-connection-$key'))).dy,
        )
        .toList();
    expect(rows, [...rows]..sort());
    expect(find.text('claude'), findsOneWidget);
    expect(find.text('Unidentified traffic'), findsOneWidget);
    expect(find.text('App not looked up'), findsOneWidget);
    expect(find.text('api.example.com:443 · TCP'), findsOneWidget);
    expect(find.text('Direct · Per-app rule'), findsOneWidget);
    expect(find.text('Through a server · Not listed'), findsOneWidget);
    // Only a found program outside the list can be added.
    expect(find.byKey(const Key('per-app-add-connection-1')), findsOneWidget);
    for (final key in [2, 3, 4]) {
      expect(find.byKey(Key('per-app-add-connection-$key')), findsNothing);
    }
    // A later decision updates its entry in place.
    list = [...list.take(3), entry(4, 5, owner: '', kind: 'block')];
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(reads.last, (7, 4));
    expect(find.text('Blocked'), findsOneWidget);
    expect(find.byKey(const Key('per-app-connection-4')), findsOneWidget);

    await tester.enterText(
      find.byKey(const Key('per-app-connections-search')),
      'example.com',
    );
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-connection-2')), findsNothing);
    await tester.tap(find.byKey(const Key('per-app-add-connection-1')));
    await tester.pumpAndSettle();
    // The host gives a version's program the folder of versions, asked for
    // that one program: the app list is not read again.
    expect(ruleAsks, ['${versions}2.1.300']);
    expect(hosted, hasLength(1));
    expect(find.text('claude added. Save changes to apply.'), findsOneWidget);
    expect(find.byKey(const Key('per-app-add-connection-1')), findsNothing);
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, ['/usr/bin/curl', versions]);
  });

  testWidgets('Flatpak, AppImage and service rules name their apps', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 2000));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method != 'routingApplications') return null;
      return [
        {'name': 'Firefox', 'process': 'flatpak:org.mozilla.firefox'},
        {'name': 'Cursor', 'process': 'appimage:/home/u/Apps/Cursor.AppImage'},
      ];
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    Map<String, Object?> entry(
      int key,
      String path,
      String app, {
      bool listed = false,
    }) => {
      'key': key,
      'seq': key,
      'time': DateTime(2026, 11, 9, 12, 0, key).millisecondsSinceEpoch,
      'network': 'tcp',
      'host': '192.0.2.10',
      'port': 443,
      'outbound': 'elarni-direct',
      'kind': 'direct',
      'rules': [listed ? 'elarni-per-app-listed-0' : 'elarni-per-app-other'],
      'owner': 'found',
      'pid': 40 + key,
      'name': path.split('/').last,
      'path': path,
      'app': app,
    };
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [
                  'flatpak:org.mozilla.firefox',
                  'appimage:/home/u/Apps/Old-1.0.AppImage',
                ],
              ),
              windows: false,
              linux: true,
              readConnections: ({int epoch = 0, int after = 0}) async =>
                  RecentConnections.fromMap({
                    'epoch': 3,
                    'seq': 2,
                    'connections': [
                      entry(
                        1,
                        '/app/lib/firefox/firefox',
                        'flatpak:org.mozilla.firefox',
                        listed: true,
                      ),
                      entry(
                        2,
                        '/app/bin/telegram-desktop',
                        'flatpak:org.telegram.desktop',
                      ),
                    ],
                  }),
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    // The host names listed apps; a saved image it does not offer is named after its file.
    expect(find.text('Firefox'), findsWidgets);
    expect(find.text('Old-1.0'), findsWidgets);
    expect(
      find.textContaining(
        'Flatpak app: also its other programs in the sandbox',
      ),
      findsOneWidget,
    );
    expect(
      find.textContaining('AppImage: the programs in that image file'),
      findsOneWidget,
    );
    // The app list marks what kind of app a rule names.
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(find.text('Flatpak'), findsOneWidget);
    expect(find.text('AppImage'), findsNWidgets(2));
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
    // The sandbox's paths name no app; its app ID does, and Add saves that.
    expect(find.text('org.telegram.desktop'), findsOneWidget);
    expect(find.byKey(const Key('per-app-add-connection-1')), findsNothing);
    await tester.tap(find.byKey(const Key('per-app-add-connection-2')));
    await tester.pumpAndSettle();
    expect(
      find.text('org.telegram.desktop added. Save changes to apply.'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('per-app-add-connection-2')), findsNothing);
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [
      'flatpak:org.mozilla.firefox',
      'appimage:/home/u/Apps/Old-1.0.AppImage',
      'flatpak:org.telegram.desktop',
    ]);
  });

  testWidgets('a listed app can include the programs it starts', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    final hosted = <Object?>[];
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method != 'routingApplications') return null;
      hosted.add((call.arguments as Map)['processes']);
      return [
        {'name': 'Claude', 'process': '/opt/claude/claude'},
      ];
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: ['/opt/claude/claude'],
                perAppTargets: {'/opt/claude/claude': 'routing'},
              ),
              windows: false,
              linux: true,
              readConnections: ({int epoch = 0, int after = 0}) async =>
                  RecentConnections.fromMap({
                    'epoch': 1,
                    'seq': 1,
                    'connections': [
                      {
                        'key': 1,
                        'seq': 1,
                        'time': DateTime(2026, 11, 9).millisecondsSinceEpoch,
                        'network': 'tcp',
                        'host': 'api.example.com',
                        'port': 443,
                        'outbound': 'elarni-proxy',
                        'kind': 'proxy',
                        'rules': ['elarni-per-app-listed-0'],
                        'owner': 'found',
                        'pid': 31,
                        'path': '/home/u/.local/bin/claude-code',
                        'via': '/opt/claude/claude',
                      },
                    ],
                  }),
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Details'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-include-children')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();
    // The app keeps its name, icon and target; its rule says what it takes.
    expect(find.text('Claude'), findsOneWidget);
    expect(
      find.text('Executable rule · with the programs it starts'),
      findsOneWidget,
    );
    // Hosts are asked about the app's own rule.
    expect(hosted.last, ['/opt/claude/claude']);

    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
    expect(find.text('Started by Claude'), findsOneWidget);
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, ['children:/opt/claude/claude']);
    expect(saved!.perAppTargets, {'children:/opt/claude/claude': 'routing'});
  });

  testWidgets('a Windows service rule is labelled and needs no file', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1600));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method != 'routingApplications') return null;
      return [
        {'name': 'Delivery Optimization', 'process': 'service:DoSvc'},
      ];
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: ['service:DoSvc', 'service:wuauserv'],
              ),
              windows: true,
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Delivery Optimization'), findsWidgets);
    // A service that is not running is named by its service name.
    expect(find.text('wuauserv'), findsWidgets);
    expect(
      find.textContaining(
        'Windows service: also the services that share its process',
      ),
      findsNWidgets(2),
    );
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    // Services have a group of their own in the app list.
    await tester.tap(find.byKey(const Key('per-app-group:services')));
    await tester.pumpAndSettle();
    expect(find.text('Windows service'), findsNWidgets(2));
  });

  // Linux programs in WSL send their traffic as no Windows program: a rule for
  // wsl.exe matched none of it, without a word.
  testWidgets(
    'a rule for a program that runs WSL leads to unidentified traffic',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'routingApplications' ? [] : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: ['wsl.exe'],
                ),
                windows: true,
                linux: false,
                checkRules: (rules, {apps = const []}) async =>
                    const ProcessRuleChecks({
                      'wsl.exe': ProcessRuleCheck('wsl.exe', 1, [
                        ('wsl', null),
                      ]),
                    }),
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<Text>(find.byKey(const Key('per-app-warning:wsl.exe:wsl')))
            .data,
        'Linux programs in WSL do not send their traffic as this program, so '
        'this rule does not catch them. The Unidentified traffic row does.',
      );
    },
  );

  // The app list put installed apps, programs that only run and every Windows
  // service into one list from A to Z. It shows one group at a time, and a
  // search looks in every group.
  group('the app list shows one group at a time', () {
    const notes = r'C:\Apps\Notes.exe', helper = r'C:\Tools\helper.exe';
    const hosted = <Map<String, Object?>>[
      {'name': 'Notes', 'process': notes},
      {'name': 'helper.exe', 'process': helper, 'running': true},
      {'name': 'Delivery Optimization', 'process': 'service:DoSvc'},
    ];
    const settings = TunnelSettings(xrayTunEnabled: true, perAppMode: 'bypass');
    const names = {
      'apps': 'Apps',
      'running': 'Running',
      'services': 'Services',
    };
    Finder chip(String group) => find.byKey(Key('per-app-group:$group'));
    final search = find.widgetWithText(TextField, 'Search apps');
    // The names of the rows the list shows, in order.
    List<String> rows(WidgetTester tester) => [
      for (final tile in tester.widgetList<CheckboxListTile>(
        find.byType(CheckboxListTile),
      ))
        (tile.title! as Text).data!,
    ];
    void expectChip(
      WidgetTester tester,
      String group,
      int count, {
      required bool selected,
      bool enabled = true,
    }) {
      expect(
        find.descendant(
          of: chip(group),
          matching: find.text('${names[group]!} $count'),
        ),
        findsOneWidget,
        reason: group,
      );
      final semantics = tester.widget<Semantics>(
        find.ancestor(of: chip(group), matching: find.byType(Semantics)).first,
      );
      expect(semantics.properties.selected, selected, reason: group);
      expect(semantics.properties.enabled, enabled, reason: group);
      expect(
        tester.widget<InkWell>(chip(group)).onTap != null,
        enabled,
        reason: group,
      );
    }

    Future<void> tap(WidgetTester tester, Finder target) async {
      await tester.tap(target);
      await tester.pumpAndSettle();
    }

    Future<void> enter(WidgetTester tester, String query) async {
      await tester.enterText(search, query);
      await tester.pumpAndSettle();
    }

    testWidgets('it opens on installed apps and counts each group', (
      tester,
    ) async {
      await _showEditor(tester, 'windows', settings, apps: hosted);
      await _tapAll(tester, ['Add apps']);
      // Unidentified traffic is no program that runs: it is with the apps.
      expect(rows(tester), ['Unidentified traffic', 'Notes']);
      expectChip(tester, 'apps', 2, selected: true);
      expectChip(tester, 'running', 1, selected: false);
      expectChip(tester, 'services', 1, selected: false);
      // The chips name what the list holds.
      expect(find.text('Installed and running apps'), findsNothing);
    });

    testWidgets('a chip lists its group only', (tester) async {
      await _showEditor(tester, 'windows', settings, apps: hosted);
      await _tapAll(tester, ['Add apps']);
      await tap(tester, chip('running'));
      expect(rows(tester), ['helper.exe']);
      expectChip(tester, 'running', 1, selected: true);
      expectChip(tester, 'apps', 2, selected: false);
      await tap(tester, chip('services'));
      expect(rows(tester), ['Delivery Optimization']);
      expect(find.text('Windows service'), findsOneWidget);
      expectChip(tester, 'services', 1, selected: true);
      expectChip(tester, 'running', 1, selected: false);
    });

    testWidgets('a search that only another group matches shows that group', (
      tester,
    ) async {
      await _showEditor(tester, 'windows', settings, apps: hosted);
      await _tapAll(tester, ['Add apps']);
      await enter(tester, 'delivery');
      expect(rows(tester), ['Delivery Optimization']);
      expectChip(tester, 'services', 1, selected: true);
      expectChip(tester, 'apps', 0, selected: false, enabled: false);
      expectChip(tester, 'running', 0, selected: false, enabled: false);
      // The chosen group is back once the search is cleared.
      await enter(tester, '');
      expect(rows(tester), ['Unidentified traffic', 'Notes']);
      expectChip(tester, 'apps', 2, selected: true);
      expectChip(tester, 'services', 1, selected: false);
    });

    testWidgets(
      'tapping the group a search fell back to keeps it when the search clears',
      (tester) async {
        await _showEditor(tester, 'windows', settings, apps: hosted);
        await _tapAll(tester, ['Add apps']);
        await enter(tester, 'delivery');
        expect(rows(tester), ['Delivery Optimization']);
        expectChip(tester, 'services', 1, selected: true);
        await tap(tester, chip('services'));
        await enter(tester, '');
        expect(rows(tester), ['Delivery Optimization']);
        expectChip(tester, 'services', 1, selected: true);
        expectChip(tester, 'apps', 2, selected: false);
      },
    );

    testWidgets('a search that the chosen group matches stays on it', (
      tester,
    ) async {
      await _showEditor(tester, 'windows', settings, apps: hosted);
      await _tapAll(tester, ['Add apps']);
      await tap(tester, chip('running'));
      // Notes and the helper are both .exe files.
      await enter(tester, '.exe');
      expect(rows(tester), ['helper.exe']);
      expectChip(tester, 'running', 1, selected: true);
      expectChip(tester, 'apps', 1, selected: false);
      expectChip(tester, 'services', 0, selected: false, enabled: false);
    });

    testWidgets('a list of one group has no chips', (tester) async {
      await _showEditor(
        tester,
        'windows',
        settings,
        apps: [
          hosted.first,
          {'name': 'Mail', 'process': r'C:\Apps\Mail.exe'},
        ],
      );
      await _tapAll(tester, ['Add apps']);
      expect(find.byType(ChoiceChip), findsNothing);
      expect(
        find.byWidgetPredicate(
          (w) => w is SegmentSwitch && w.keyPrefix == 'per-app-group',
        ),
        findsNothing,
      );
      for (final group in names.keys) {
        expect(chip(group), findsNothing);
      }
      expect(find.text('Installed and running apps'), findsOneWidget);
      expect(rows(tester), ['Unidentified traffic', 'Mail', 'Notes']);
    });

    testWidgets('Add apps opens on installed apps again', (tester) async {
      await _showEditor(tester, 'windows', settings, apps: hosted);
      await _tapAll(tester, ['Add apps']);
      await tap(tester, chip('services'));
      expect(rows(tester), ['Delivery Optimization']);
      await _tapAll(tester, ['Back to apps', 'Add apps']);
      expect(rows(tester), ['Unidentified traffic', 'Notes']);
      expectChip(tester, 'apps', 2, selected: true);
    });

    testWidgets('a row ticked on one chip stays ticked and is saved', (
      tester,
    ) async {
      final saved = await _showEditor(
        tester,
        'windows',
        settings,
        apps: hosted,
      );
      await _tapAll(tester, ['Add apps']);
      bool? ticked(String name) => tester
          .widget<CheckboxListTile>(find.widgetWithText(CheckboxListTile, name))
          .value;
      await tap(tester, chip('running'));
      await tap(tester, find.widgetWithText(CheckboxListTile, 'helper.exe'));
      await tap(tester, chip('services'));
      expect(ticked('Delivery Optimization'), isFalse);
      await tap(
        tester,
        find.widgetWithText(CheckboxListTile, 'Delivery Optimization'),
      );
      await tap(tester, chip('apps'));
      expect(ticked('Notes'), isFalse);
      await tap(tester, chip('running'));
      expect(ticked('helper.exe'), isTrue);
      await tap(tester, chip('services'));
      expect(ticked('Delivery Optimization'), isTrue);
      await _tapAll(tester, ['Back to apps', 'Save changes']);
      expect(saved()!.perAppProcesses, [helper, 'service:DoSvc']);
    });
  });

  // A shared service host runs many services and is named after one only when
  // it runs just that one; its program's rule would take every service.
  const serviceHostText =
      'A shared Windows service host. Add the service itself from Add apps.';
  Future<void> showConnections(
    WidgetTester tester, {
    required bool windows,
    required List<String> listed,
    required List<Map<String, Object?>> connections,
    required void Function(TunnelSettings) onSave,
  }) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1600));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: listed,
              ),
              windows: windows,
              linux: !windows,
              readConnections: ({int epoch = 0, int after = 0}) async =>
                  RecentConnections.fromMap({
                    'epoch': 1,
                    'seq': connections.length,
                    'connections': connections,
                  }),
              onSave: (value) async => onSave(value),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
  }

  Map<String, Object?> hostEntry(
    int key, {
    String path = '',
    String name = '',
    String app = '',
  }) => {
    'key': key,
    'seq': key,
    'time': DateTime(2026, 11, 30, 12, 0, key).millisecondsSinceEpoch,
    'network': 'tcp',
    'host': '192.0.2.10',
    'port': 443,
    'inbound': 'elarni-tun',
    'outbound': 'elarni-proxy',
    'kind': 'proxy',
    'rules': ['elarni-per-app-other'],
    'owner': 'found',
    'pid': 900 + key,
    'name': name,
    'path': path,
    'app': app,
  };

  testWidgets('a shared Windows service host is never added by its path', (
    tester,
  ) async {
    TunnelSettings? saved;
    await showConnections(
      tester,
      windows: true,
      listed: ['service:DoSvc'],
      connections: [
        hostEntry(1, path: r'C:/Windows/System32/svchost.exe'),
        hostEntry(2, path: r'C:\WINDOWS\system32\SVCHOST.EXE'),
        hostEntry(3, name: 'svchost.exe'),
        hostEntry(
          4,
          path: r'C:/Windows/System32/svchost.exe',
          name: 'svchost.exe',
          app: 'service:Dnscache',
        ),
      ],
      onSave: (value) => saved = value,
    );
    for (final key in [1, 2, 3]) {
      expect(
        find.byKey(Key('per-app-add-connection-$key')),
        findsNothing,
        reason: 'row $key',
      );
    }
    expect(find.text(serviceHostText), findsNWidgets(3));
    // A host that runs one service is named after it, and adds it.
    await tester.tap(find.byKey(const Key('per-app-add-connection-4')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-add-connection-4')), findsNothing);
    expect(find.text(serviceHostText), findsNWidgets(3));
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, ['service:DoSvc', 'service:Dnscache']);
  });

  // A per-app server or proxy outbound is named after what the saved rule
  // chose; the main server's outbound and anything not known keep the plain
  // wording, and an unsaved target changes nothing.
  testWidgets('recent connections name the server a saved rule chose', (
    tester,
  ) async {
    const curl = '/usr/bin/curl', wget = '/usr/bin/wget';
    const git = '/usr/bin/git', ssh = '/usr/bin/ssh';
    await pumpTargets(
      tester,
      settings: const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: [curl, wget, git, ssh],
        perAppTargets: {
          curl: 'node:de-1',
          wget: 'proxy:socks5://127.0.0.1:1080',
          git: 'routing',
          ssh: 'node:gone',
        },
      ),
      servers: const [('de-1', 'DE-Vision', 'Daily', 'vless')],
      connections: [
        sentThrough(1, curl, 'elarni-app-0'),
        sentThrough(2, curl, 'elarni-app-9f86d081884c7d65'),
        sentThrough(3, curl, 'elarni2-app-0'),
        sentThrough(4, wget, 'elarni-app-1'),
        sentThrough(5, curl, 'elarni-proxy'),
        sentThrough(6, git, 'elarni-app-2'),
        sentThrough(7, ssh, 'elarni-app-3'),
      ],
    );
    Future<void> openConnections() async {
      await tester.tap(find.byKey(const Key('per-app-connections')));
      await tester.pumpAndSettle();
    }

    await openConnections();
    for (final key in [7, 6, 5]) {
      await expectRoute(tester, key, 'Through a server · Per-app rule');
    }
    await expectRoute(
      tester,
      4,
      'Through the proxy 127.0.0.1:1080 · Per-app rule',
    );
    for (final key in [3, 2, 1]) {
      await expectRoute(tester, key, 'Through DE-Vision · Per-app rule');
    }
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-target:$curl')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Block').last);
    await tester.pumpAndSettle();
    await openConnections();
    await expectRoute(tester, 1, 'Through DE-Vision · Per-app rule');
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
  });

  // A save applies to the running tunnel at once; a connection it routed
  // before went where the rules saved then sent it, which the list does not
  // know. The page keeps that while the editor is closed and opened again.
  testWidgets('a connection from before its target changed names no server', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    const curl = '/usr/bin/curl';
    var settings = const TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: [curl],
      perAppTargets: {curl: 'node:de-1'},
    );
    // The page's draft, as the settings screen keeps it.
    final draft = PerAppRoutingDraft(settings);
    Map<String, Object?> routed(int key, DateTime time, String outbound) => {
      ...sentThrough(key, curl, outbound),
      'time': time.millisecondsSinceEpoch,
    };
    final connections = [
      routed(
        1,
        DateTime.now().subtract(const Duration(minutes: 5)),
        'elarni-app-1111111111111111',
      ),
    ];
    var open = true;
    late StateSetter page;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: StatefulBuilder(
            builder: (context, setState) {
              page = setState;
              return SingleChildScrollView(
                child: open
                    ? PerAppRoutingEditor(
                        settings: settings,
                        draft: draft,
                        windows: false,
                        linux: true,
                        servers: const [
                          ('de-1', 'DE-Vision', 'Daily', 'vless'),
                          ('nl-1', 'NL-1', 'Daily', 'vless'),
                        ],
                        readConnections:
                            ({int epoch = 0, int after = 0}) async =>
                                RecentConnections.fromMap({
                                  'epoch': 1,
                                  'seq': connections.length,
                                  'connections': connections,
                                }),
                        // As the settings screen saves: the draft follows.
                        onSave: (value) async => page(() {
                          settings = value;
                          draft.reset(value);
                        }),
                      )
                    : const SizedBox(),
              );
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    Future<void> openConnections() async {
      await tester.tap(find.byKey(const Key('per-app-connections')));
      await tester.pumpAndSettle();
    }

    await openConnections();
    await expectRoute(tester, 1, 'Through DE-Vision · Per-app rule');
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-target:$curl')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'NL-1').last);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(settings.perAppTargets, {curl: 'node:nl-1'});
    page(() => open = false);
    await tester.pumpAndSettle();
    page(() => open = true);
    await tester.pumpAndSettle();
    connections.add(
      routed(
        2,
        DateTime.now().add(const Duration(minutes: 5)),
        'elarni-app-2222222222222222',
      ),
    );
    await openConnections();
    await expectRoute(tester, 2, 'Through NL-1 · Per-app rule');
    await expectRoute(tester, 1, 'Through a server · Per-app rule');
    for (final name in ['DE-Vision', 'NL-1']) {
      expect(
        find.descendant(
          of: find.byKey(const Key('per-app-connection-1')),
          matching: find.textContaining(name),
        ),
        findsNothing,
      );
    }
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
  });

  testWidgets('a program named svchost.exe on Linux is added as any other', (
    tester,
  ) async {
    TunnelSettings? saved;
    await showConnections(
      tester,
      windows: false,
      listed: ['/usr/bin/curl'],
      connections: [hostEntry(1, path: '/home/u/bin/svchost.exe')],
      onSave: (value) => saved = value,
    );
    expect(find.text(serviceHostText), findsNothing);
    await tester.tap(find.byKey(const Key('per-app-add-connection-1')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [
      '/usr/bin/curl',
      '/home/u/bin/svchost.exe',
    ]);
  });

  // Only Windows's own host runs its services: a program called svchost.exe
  // in another folder, such as a disguised one to block, is added by its
  // path. The core may name the host without ".exe".
  testWidgets('only the svchost.exe in Windows\'s folder is the service host', (
    tester,
  ) async {
    const elsewhere = r'C:\Users\u\AppData\Local\svchost.exe';
    TunnelSettings? saved;
    await showConnections(
      tester,
      windows: true,
      listed: ['service:DoSvc'],
      connections: [
        hostEntry(1, path: elsewhere, name: 'svchost.exe'),
        hostEntry(2, path: r'D:\Windows\System32\svchost.exe'),
        hostEntry(3, name: 'svchost'),
        hostEntry(4, name: 'SVCHOST.EXE'),
        hostEntry(5, path: r'C:/windows/SysWOW64/svchost.exe'),
      ],
      onSave: (value) => saved = value,
    );
    // The newest row leads the list.
    for (final (key, host) in [
      (5, true),
      (4, true),
      (3, true),
      (2, false),
      (1, false),
    ]) {
      final row = await shownRow(tester, key);
      expect(
        find.descendant(of: row, matching: find.text(serviceHostText)),
        host ? findsOneWidget : findsNothing,
        reason: 'row $key',
      );
      expect(
        find.byKey(Key('per-app-add-connection-$key')),
        host ? findsNothing : findsOneWidget,
        reason: 'row $key',
      );
    }
    await tester.tap(find.byKey(const Key('per-app-add-connection-1')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, ['service:DoSvc', elsewhere]);
  });

  // A rule for the host's program, saved before Recent connections stopped
  // adding it or written by hand, takes every Windows service: the rows it
  // takes say so.
  for (final (rule, rows) in [
    (
      r'C:\Windows\System32\svchost.exe',
      [
        (hostEntry(1, path: r'C:\Windows\System32\svchost.exe'), true),
        (
          hostEntry(
            2,
            path: r'C:\Windows\System32\svchost.exe',
            name: 'svchost.exe',
            app: 'service:Dnscache',
          ),
          true,
        ),
        (hostEntry(3, path: r'C:\Users\u\svchost.exe'), false),
      ],
    ),
    (
      'svchost',
      [
        (hostEntry(1, path: r'c:\windows\system32\svchost.exe'), true),
        (hostEntry(2, path: r'C:\Users\u\svchost.exe'), false),
      ],
    ),
    (
      'children:svchost.exe',
      [(hostEntry(1, path: r'C:\Windows\SysWOW64\svchost.exe'), true)],
    ),
  ])
    testWidgets('a listed service host rule is said to take every service, '
        'rule: $rule', (tester) async {
      await showConnections(
        tester,
        windows: true,
        listed: [rule],
        connections: [for (final (row, _) in rows) row],
        onSave: (_) {},
      );
      // The newest row leads the list.
      for (final (row, host) in rows.reversed) {
        final key = row['key'];
        expect(
          find.descendant(
            of: await shownRow(tester, key),
            matching: find.text(serviceHostText),
          ),
          host ? findsOneWidget : findsNothing,
          reason: 'row $key',
        );
      }
    });

  // A program that a listed app started is named after that app's server,
  // as its "children:" rule chose.
  testWidgets('recent connections name the server of the app that started '
      'a program', (tester) async {
    const claude = '/usr/bin/claude', node = '/usr/bin/node';
    await pumpTargets(
      tester,
      settings: const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['children:$claude'],
        perAppTargets: {'children:$claude': 'node:de-1'},
      ),
      servers: const [('de-1', 'DE-Vision', 'Daily', 'vless')],
      connections: [
        {...sentThrough(1, node, 'elarni-app-0'), 'via': claude},
      ],
    );
    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
    await expectRoute(tester, 1, 'Through DE-Vision · Per-app rule');
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
  });

  // A listed app that was running before the tunnel keeps connections that
  // skip per-app routing; the core closes them where the system lets it.
  testWidgets('connections opened before connecting ask for a restart', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    Map<String, Object?> opened(int key, String path, String before) => {
      'key': key,
      'seq': key,
      'time': DateTime(2026, 11, 9, 12, 0, key).millisecondsSinceEpoch,
      'network': 'tcp',
      'host': '203.0.113.$key',
      'port': 443,
      'outbound': '',
      'kind': '',
      'owner': 'found',
      'pid': 100 + key,
      'path': path,
      'before': before,
    };
    final list = [
      opened(
        1,
        r'C:/Users/u/AppData/Local/Discord/app-1.0.9/Discord.exe',
        'kept',
      ),
      opened(2, r'C:/Program Files/Telegram/Telegram.exe', 'reset'),
    ];
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'proxyOnly',
                perAppProcesses: [
                  r'C:\Users\u\AppData\Local\Discord\',
                  r'C:\Program Files\Telegram\Telegram.exe',
                ],
              ),
              windows: true,
              readConnections: ({int epoch = 0, int after = 0}) async =>
                  RecentConnections.fromMap({
                    'epoch': 3,
                    'seq': list.length,
                    'connections': list,
                  }),
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Open before Elarni connected · Skips per-app routing until the app '
        'reconnects',
      ),
      findsOneWidget,
    );
    expect(
      find.text(
        'Open before Elarni connected · Closed, so the app reconnects through '
        'per-app routing',
      ),
      findsOneWidget,
    );
    // Only the app whose connection stayed open is asked to restart.
    final restart = tester.widget<Text>(
      find.byKey(const Key('per-app-connections-restart')),
    );
    expect(restart.data, startsWith('Restart Discord: '));
    for (final key in [1, 2]) {
      expect(find.byKey(Key('per-app-add-connection-$key')), findsNothing);
    }
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
  });

  testWidgets('recent connections ask for a tunnel when none answers', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(xrayTunEnabled: true),
              windows: false,
              readConnections: ({int epoch = 0, int after = 0}) async =>
                  throw PlatformException(code: 'not_running'),
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-connections')));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Connect to see which apps open connections and where they go.',
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('per-app-connections-off')), findsOneWidget);
    await tester.tap(find.text('Done'));
    await tester.pumpAndSettle();
  });

  // Outside VPN mode per-app routing does not apply whatever its mode, and
  // turning it on and saving names no app there; in VPN mode only Off says so.
  // Settings not read yet are defaults, which say neither.
  for (final (vpn, mode, loaded, note) in [
    (true, 'off', true, 'per-app-connections-off'),
    (false, 'off', true, 'per-app-connections-not-applied'),
    (false, 'bypass', true, 'per-app-connections-not-applied'),
    (true, 'bypass', true, null),
    (false, 'off', false, null),
    (true, 'off', false, null),
  ])
    testWidgets(
      'recent connections say why apps are not named, VPN mode: $vpn, '
      'mode: $mode, settings loaded: $loaded',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1000, 1400));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          (call) async => call.method == 'routingApplications' ? [] : null,
        );
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SingleChildScrollView(
                child: PerAppRoutingEditor(
                  settings: TunnelSettings(
                    xrayTunEnabled: vpn,
                    perAppMode: mode,
                    perAppProcesses: [if (mode != 'off') 'curl'],
                  ),
                  windows: true,
                  settingsLoaded: loaded,
                  readConnections: ({int epoch = 0, int after = 0}) async =>
                      throw PlatformException(code: 'not_running'),
                  onSave: (_) async {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('per-app-connections')));
        await tester.pumpAndSettle();
        for (final key in [
          'per-app-connections-off',
          'per-app-connections-not-applied',
        ]) {
          expect(
            find.byKey(Key(key)),
            key == note ? findsOneWidget : findsNothing,
            reason: key,
          );
        }
        expect(
          find.text(
            'Per-app routing does not apply now, so apps are not named.',
          ),
          note == 'per-app-connections-not-applied'
              ? findsOneWidget
              : findsNothing,
        );
        await tester.tap(find.text('Done'));
        await tester.pumpAndSettle();
      },
    );

  // A Snap or script launcher's rule would name /usr/bin/snap or /bin/sh.
  testWidgets('a launcher chosen on Linux explains why it is refused', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') return [];
      if (call.method == 'pickRoutingApplications')
        throw PlatformException(code: 'launcher_application');
      throw MissingPluginException();
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                perAppMode: 'bypass',
                xrayTunEnabled: true,
              ),
              windows: false,
              linux: true,
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Choose app file'));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('Snap, Flatpak and script launchers'),
      findsOneWidget,
    );
  });

  // The hosts refuse more than 256 files at a time, a path over 1024 bytes
  // and a file that is no program; trying the same files again cannot help.
  for (final code in ['invalid_applications', 'picker_failed']) {
    testWidgets('a refused file choice says which files can be added ($code)', (
      tester,
    ) async {
      await _showEditor(
        tester,
        'linux',
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['/usr/bin/curl'],
        ),
        pickError: PlatformException(code: code),
      );
      await _tapAll(tester, ['Add apps', 'Choose app file']);
      expect(
        find.text(
          'Those files could not be added. Choose up to 256 program files at '
          'a time, each with a path of at most 1024 bytes.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('The operation failed'), findsNothing);
    });
  }

  // Routing takes up to 256 rules, and so does the core's rule check: the
  // 257th is said when it is added, and the last checks stay.
  testWidgets('a rule over the limit is said at once and the checks stay', (
    tester,
  ) async {
    final rules = [
      for (var i = 0; i < 256; i++) '/opt/app${'$i'.padLeft(3, '0')}',
    ];
    final asked = <int>[];
    final saved = await _showEditor(
      tester,
      'linux',
      TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: rules,
      ),
      picked: ['/opt/extra'],
      checkRules: (rules, {apps = const []}) async {
        asked.add(rules.length);
        // The core refuses more rules than routing takes.
        if (rules.length > 256) {
          throw PlatformException(code: 'invalid_request');
        }
        return const ProcessRuleChecks({
          '/opt/app000': ProcessRuleCheck('/opt/app000', 0, [
            ('missing', null),
          ]),
        });
      },
    );
    const warning = Key('per-app-warning:/opt/app000:missing');
    const over =
        'This list has 257 names or paths; the limit is 256. Remove some to '
        'save.';
    expect(find.byKey(warning), findsOneWidget);
    expect(asked, isNotEmpty);
    await _tapAll(tester, ['Add apps', 'Choose app file']);
    expect(find.text(over), findsOneWidget);
    // It stays while the list is over the limit: through a refresh, the
    // tools and Back to apps, which clear other notices.
    await tester.tap(find.byTooltip('Refresh app list'));
    await tester.pumpAndSettle();
    expect(find.text(over), findsOneWidget);
    await _tapAll(tester, [
      'Edit executable rules',
      'Back to Add apps',
      'Back to apps',
    ]);
    expect(find.text(over), findsOneWidget);
    expect(find.byKey(warning), findsOneWidget);
    await _tapAll(tester, ['Save changes']);
    expect(find.text(over), findsOneWidget);
    expect(saved(), isNull);
    expect(asked, everyElement(256));
    // Within the limit again, it goes and the list is checked.
    final checked = asked.length;
    // An added app leads the list.
    await tester.ensureVisible(find.byTooltip('Remove extra'));
    await tester.tap(find.byTooltip('Remove extra'));
    await tester.pumpAndSettle();
    expect(find.text(over), findsNothing);
    expect(asked.length, greaterThan(checked));
    expect(asked, everyElement(256));
  });

  test('the limit is said in each form the count takes', () {
    final en = lookupAppLocalizations(const Locale('en'));
    expect(
      en.perAppTooManyRules(257),
      'This list has 257 names or paths; the limit is 256. Remove some to '
      'save.',
    );
    final ru = lookupAppLocalizations(const Locale('ru'));
    String says(int count) => ru
        .perAppTooManyRules(count)
        .replaceFirst(', а предел — 256. Удалите часть, чтобы сохранить.', '');
    expect(says(261), 'В списке 261 имя или путь');
    expect(says(262), 'В списке 262 имени или пути');
    expect(says(265), 'В списке 265 имён или путей');
    expect(says(311), 'В списке 311 имён или путей');
  });

  // A profile is data: whether its proxy port is Elarni's own depends on the
  // settings it is saved into, which the editor checks.
  test(
    'a profile with a target on the default proxy port copies and loads',
    () {
      const profile = PerAppProfile(
        'windows',
        'bypass',
        ['game.exe'],
        {'game.exe': 'proxy:socks5://127.0.0.1:10890'},
      );
      final loaded = PerAppProfile.decode(
        profile.encode(),
        platform: 'windows',
      );
      expect(loaded.targets, profile.targets);
      // Every other check stays.
      expect(
        () => const PerAppProfile(
          'windows',
          'bypass',
          ['game.exe'],
          {'game.exe': 'proxy:socks5://192.0.2.1:1080'},
        ).encode(),
        throwsFormatException,
      );
    },
  );

  // With SOCKS on 1080, port 10890 is another app's; the proxy dialog takes
  // it, and so must Save.
  testWidgets('a proxy target is checked against the ports Elarni uses', (
    tester,
  ) async {
    final saved = await _showEditor(
      tester,
      'windows',
      const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        socksPort: 1080,
        perAppProcesses: ['game.exe'],
      ),
    );
    await _chooseProxy(tester, 'game.exe', 'socks5://127.0.0.1:10890');
    await _tapAll(tester, ['Save changes']);
    expect(saved()?.perAppTargets, {
      'game.exe': 'proxy:socks5://127.0.0.1:10890',
    });
  });

  const ownPort =
      "Game: the proxy address is Elarni's own proxy port. Use the other app's "
      'port.';

  // The target was another app's port until SOCKS moved to it in Settings;
  // the app's draft takes the new port, and Save says why it refuses.
  testWidgets('Save refuses a target on Elarni\'s own port and names the app', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1100));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications'
          ? [
              {'name': 'Game', 'process': 'game.exe'},
            ]
          : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    const before = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      socksPort: 1080,
      perAppProcesses: ['game.exe'],
    );
    final moved = before.copyWith(socksPort: 2080);
    final draft = PerAppRoutingDraft(before);
    var saves = 0;
    Widget editor(TunnelSettings settings) => MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: PerAppRoutingEditor(
            settings: settings,
            windows: true,
            draft: draft,
            onSave: (_) async => saves++,
          ),
        ),
      ),
    );
    await tester.pumpWidget(editor(before));
    await tester.pumpAndSettle();
    await _chooseProxy(tester, 'game.exe', 'socks5://127.0.0.1:2080');
    expect(draft.settings.perAppTargets, {
      'game.exe': 'proxy:socks5://127.0.0.1:2080',
    });
    draft.rebase(moved);
    await tester.pumpWidget(editor(moved));
    await tester.pumpAndSettle();
    await _tapAll(tester, ['Save changes']);
    expect(find.text(ownPort), findsOneWidget);
    expect(saves, 0);
  });

  testWidgets('a pasted target on Elarni\'s own port is refused by name', (
    tester,
  ) async {
    final saved = await _showEditor(
      tester,
      'windows',
      const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        socksPort: 2080,
        perAppProcesses: ['game.exe'],
      ),
      apps: [
        {'name': 'Game', 'process': 'game.exe'},
      ],
      clipboard: const PerAppProfile(
        'windows',
        'proxyOnly',
        ['game.exe'],
        {'game.exe': 'proxy:socks5://127.0.0.1:2080'},
      ).encode(),
    );
    await _tapAll(tester, [
      'Add apps',
      'Paste routing profile',
      'Load profile',
    ]);
    expect(find.text(ownPort), findsOneWidget);
    // The list was not replaced: the draft is clean, so there is no save bar.
    await _tapAll(tester, ['Back to Add apps', 'Back to apps']);
    expect(find.byKey(const Key('per-app-save-bar')), findsNothing);
    expect(find.text('Save changes'), findsNothing);
    expect(saved(), isNull);
  });

  // Xray's HTTP client refuses UDP, so calls and QUIC of that app are dropped.
  testWidgets('the proxy dialog says an HTTP proxy carries no UDP', (
    tester,
  ) async {
    await _showEditor(
      tester,
      'windows',
      const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['browser.exe'],
      ),
    );
    await tester.tap(find.byKey(const Key('per-app-target:browser.exe')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Local proxy…').last);
    await tester.pumpAndSettle();
    const hint =
        "An HTTP proxy carries no UDP: this app's UDP traffic (calls, QUIC) is "
        'dropped.';
    final address = fieldLabeled('Proxy address');
    expect(
      tester.widget<TextField>(address).controller!.text,
      startsWith('socks5:'),
    );
    expect(find.text(hint), findsNothing);
    await tester.enterText(address, 'http://127.0.0.1:8080');
    await tester.pump();
    expect(find.text(hint), findsOneWidget);
    await tester.enterText(address, 'socks5://127.0.0.1:1080');
    await tester.pump();
    expect(find.text(hint), findsNothing);
    // What to fix comes first.
    await tester.enterText(address, 'http://192.0.2.1:8080');
    await tester.tap(find.text('Use proxy'));
    await tester.pumpAndSettle();
    expect(find.textContaining('this device'), findsOneWidget);
    expect(find.text(hint), findsNothing);
    // Fixed, the address no longer shows that refusal, and the hint is back.
    await tester.enterText(address, 'http://127.0.0.1:8080');
    // The refusal fades out.
    await tester.pumpAndSettle();
    expect(find.textContaining('this device'), findsNothing);
    expect(find.text(hint), findsOneWidget);
  });

  test('presets find their apps by name or rule and take the host rules', () {
    AppPreset preset(String id) => appPresets.firstWhere((p) => p.id == id);
    Map<String, List<String>> found(
      String id,
      List<({String name, String process})> hosted,
    ) => {
      for (final (:app, :rules) in preset(id).find(hosted)) app.name: rules,
    };
    // Names compare without case, spaces or punctuation; the rule is the host's.
    expect(
      found('discord', [
        (name: 'DISCORD', process: r'C:\Users\u\AppData\Local\Discord\'),
        (name: 'Discord Helper', process: '/opt/helper'),
      ]),
      {
        'Discord': [r'C:\Users\u\AppData\Local\Discord\'],
      },
    );
    expect(
      found('browsers', [
        (name: 'Firefox Web Browser', process: '/usr/lib/firefox/firefox'),
        (name: 'Brave', process: 'flatpak:com.brave.Browser'),
        (name: 'Chromium', process: '/usr/bin/chromium'),
      ]),
      containsPair('Firefox', ['/usr/lib/firefox/firefox']),
    );
    expect(
      found('browsers', [
        (name: 'com.brave.Browser', process: 'flatpak:com.brave.Browser'),
      ])['Brave'],
      ['flatpak:com.brave.Browser'],
      reason: 'a Flatpak app is found by its ID',
    );
    // Claude takes the programs it starts; Claude Code, named after its
    // folder "claude", is Claude Code and not the Claude app.
    expect(
      found('claude', [
        (name: 'Claude', process: '/Applications/Claude.app/'),
        (name: 'claude', process: '/home/u/.local/share/claude/versions/'),
        (
          name: 'claude-code',
          process: r'C:\Users\u\AppData\Roaming\Claude\claude-code\',
        ),
      ]),
      {
        'Claude': ['children:/Applications/Claude.app/'],
        'Claude Code': [
          '/home/u/.local/share/claude/versions/',
          r'C:\Users\u\AppData\Roaming\Claude\claude-code\',
        ],
      },
    );
    expect(
      found('steam', [
        (name: 'Steam', process: r'C:\Program Files (x86)\Steam\steam.exe'),
      ]),
      {
        'Steam': [r'children:C:\Program Files (x86)\Steam\steam.exe'],
      },
    );
    expect(found('telegram', []), {'Telegram': <String>[]});
  });

  testWidgets('a preset adds the apps the list has, once, after the listed', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 2400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method != 'routingApplications') return null;
      return [
        {'name': 'Google Chrome', 'process': '/opt/google/chrome/chrome'},
        {'name': 'Firefox', 'process': '/usr/lib/firefox/firefox'},
        {'name': 'Vivaldi', 'process': '/opt/vivaldi/vivaldi-bin'},
        {'name': 'Claude', 'process': '/opt/claude/claude'},
      ];
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: ['/usr/bin/curl', '/usr/lib/firefox/firefox'],
              ),
              windows: false,
              linux: true,
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-preset:browsers')));
    await tester.pumpAndSettle();
    // A listed app shows as added; one the list lacks, as not found.
    final firefox = find.byKey(
      const Key('per-app-preset-app:/usr/lib/firefox/firefox'),
    );
    expect(
      find.descendant(of: firefox, matching: find.text('Added')),
      findsOneWidget,
    );
    expect(tester.widget<CheckboxListTile>(firefox).onChanged, isNull);
    expect(
      tester
          .widget<ListTile>(
            find.byKey(const Key('per-app-preset-missing:Microsoft Edge')),
          )
          .enabled,
      isFalse,
    );
    expect(find.text('Add 2 apps'), findsOneWidget);
    await tester.tap(
      find.byKey(const Key('per-app-preset-app:/opt/vivaldi/vivaldi-bin')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add 1 app'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-preset-add')), findsNothing);

    // Claude takes the programs it starts.
    await tester.tap(find.byKey(const Key('per-app-preset:claude')));
    await tester.pumpAndSettle();
    expect(find.text('With the programs it starts'), findsOneWidget);
    expect(
      find.byKey(const Key('per-app-preset-missing:Claude Code')),
      findsOneWidget,
    );
    await tester.tap(find.text('Add 1 app'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [
      '/usr/bin/curl',
      '/usr/lib/firefox/firefox',
      '/opt/google/chrome/chrome',
      'children:/opt/claude/claude',
    ]);
  });

  testWidgets('presets use single-choice SegmentSwitch and fit at 800 px', (
    tester,
  ) async {
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.binding.setSurfaceSize(const Size(800, 900));
    await _showEditor(
      tester,
      'linux',
      const TunnelSettings(xrayTunEnabled: true, perAppMode: 'bypass'),
      apps: const [
        {'name': 'Firefox', 'process': '/usr/lib/firefox/firefox'},
        {'name': 'Claude', 'process': '/opt/claude/claude'},
      ],
    );
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();

    expect(find.byType(FilterChip), findsNothing);
    final presets = find.byKey(const Key('per-app-presets'));
    expect(presets, findsOneWidget);
    expect(tester.widget<SegmentSwitch<String?>>(presets).selected, isNull);

    // All preset segments fit on one line at 800 px width without scrolling.
    final scroll = tester.widget<SingleChildScrollView>(
      find.descendant(
        of: presets,
        matching: find.byType(SingleChildScrollView),
      ),
    );
    expect(scroll.scrollDirection, Axis.horizontal);
    final firstRect = tester.getRect(
      find.byKey(const Key('per-app-preset:discord')),
    );
    final lastRect = tester.getRect(
      find.byKey(const Key('per-app-preset:browsers')),
    );
    expect(firstRect.top, lastRect.top);
    expect(lastRect.right, lessThanOrEqualTo(tester.getRect(presets).right));

    // Selecting one preset selects only it; choosing another replaces it.
    await tester.tap(find.byKey(const Key('per-app-preset:browsers')));
    await tester.pumpAndSettle();
    expect(tester.widget<SegmentSwitch<String?>>(presets).selected, 'browsers');
    expect(
      find.byKey(const Key('per-app-preset-app:/usr/lib/firefox/firefox')),
      findsOneWidget,
    );

    await tester.tap(find.byKey(const Key('per-app-preset:claude')));
    await tester.pumpAndSettle();
    expect(tester.widget<SegmentSwitch<String?>>(presets).selected, 'claude');
    expect(
      find.byKey(const Key('per-app-preset-app:/usr/lib/firefox/firefox')),
      findsNothing,
    );
    expect(
      find.byKey(const Key('per-app-preset-app:children:/opt/claude/claude')),
      findsOneWidget,
    );

    // Tapping the selected preset again clears the selection.
    await tester.tap(find.byKey(const Key('per-app-preset:claude')));
    await tester.pumpAndSettle();
    expect(tester.widget<SegmentSwitch<String?>>(presets).selected, isNull);
    expect(find.byKey(const Key('per-app-preset-add')), findsNothing);
  });

  testWidgets('a selected app keeps its name on one line in a narrow window', (
    tester,
  ) async {
    addTearDown(() => tester.binding.setSurfaceSize(null));
    Future<void> pump(double width) async {
      await tester.binding.setSurfaceSize(Size(width, 900));
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              padding: const EdgeInsets.all(16),
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'proxyOnly',
                  perAppProcesses: ['RiotClientServices.exe'],
                ),
                windows: true,
                servers: const [('de-1', 'DE-Vision', 'Daily', 'vless')],
                onSave: (_) async {},
                readConnections: ({int epoch = 0, int after = 0}) async =>
                    throw StateError('not opened'),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    final name = find.text('RiotClientServices.exe');
    final target = find.byKey(
      const Key('per-app-target:RiotClientServices.exe'),
    );
    for (final width in [360.0, 420.0]) {
      await pump(width);
      // One line of 15 px text, not one letter per line.
      expect(tester.getSize(name).height, lessThan(30), reason: '$width');
      expect(tester.getSize(name).width, greaterThan(80), reason: '$width');
      expect(tester.getSize(find.text('Selected apps · 1')).height, lessThan(30));
      // The target takes the row's width under the name.
      expect(tester.getSize(target).width, greaterThan(width - 100));
      expect(
        tester.getTopLeft(target).dy,
        greaterThan(tester.getBottomLeft(name).dy),
      );
      expect(find.text('Details'), findsOneWidget);
      expect(find.byTooltip('Remove RiotClientServices.exe'), findsOneWidget);
      expect(find.text('Recent connections'), findsOneWidget);
      expect(find.text('Add apps'), findsOneWidget);
    }

    // A wide window keeps the single-line row.
    await pump(1100);
    expect(tester.getSize(target).width, 240);
    expect(
      tester.getCenter(target).dy,
      closeTo(tester.getCenter(find.text('Details')).dy, 1),
    );
    expect(
      tester.getTopLeft(target).dx,
      greaterThan(tester.getTopRight(name).dx),
    );
  });

  // An update moves an app to a new path, and the core matches the saved rule
  // to it. The editor compared the rules' text: the app showed as not listed,
  // ticking it added a second rule, and the saved row lost its name and icon.
  // The core now tells which saved rule an app in the list is.
  testWidgets('an app listed by another version\'s rule shows as listed, once', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    const saved = r'C:\Users\me\AppData\Local\Discord\app-1.0.9265\Discord.exe';
    const current =
        r'C:\Users\me\AppData\Local\Discord\app-1.0.9270\Discord.exe';
    final icon = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
    );
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications'
          ? [
              // Hosts list a saved rule too, by its file's name.
              {'name': 'Discord.exe', 'process': saved},
              {'name': 'Discord', 'process': current, 'iconPng': icon},
              {'name': 'Notes', 'process': r'C:\Apps\Notes.exe'},
            ]
          : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    final askedApps = <List<String>>[];
    TunnelSettings? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [saved],
                perAppTargets: {saved: 'block'},
              ),
              windows: true,
              checkRules: (rules, {apps = const []}) async {
                askedApps.add(apps);
                return ProcessRuleChecks(
                  {
                    for (final rule in rules)
                      rule: ProcessRuleCheck(rule, rule == saved ? 3 : 0, []),
                  },
                  // The core's answer, for the rules that are still saved.
                  same: {
                    for (final app in [saved, current])
                      if (rules.contains(saved)) app: saved,
                  },
                );
              },
              onSave: (value) async => result = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    // The core is asked about the list's apps.
    expect(askedApps.last, containsAll([saved, current, r'C:\Apps\Notes.exe']));
    // The saved rule's row is the app, with the list's name for it.
    expect(find.text('Discord'), findsOneWidget);
    expect(find.text('Discord.exe'), findsNothing);
    expect(find.textContaining('3 programs running'), findsOneWidget);

    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    // One row for the app, and it is listed.
    expect(find.widgetWithText(CheckboxListTile, 'Discord'), findsOneWidget);
    expect(find.widgetWithText(CheckboxListTile, 'Discord.exe'), findsNothing);
    expect(
      tester
          .widget<CheckboxListTile>(
            find.widgetWithText(CheckboxListTile, 'Discord'),
          )
          .value,
      isTrue,
    );
    expect(
      tester
          .widget<CheckboxListTile>(
            find.widgetWithText(CheckboxListTile, 'Notes'),
          )
          .value,
      isFalse,
    );
    // Unticking removes the saved rule; ticking adds the app's rule of today.
    await tester.tap(find.widgetWithText(CheckboxListTile, 'Discord'));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<CheckboxListTile>(
            find.widgetWithText(CheckboxListTile, 'Discord'),
          )
          .value,
      isFalse,
    );
    await tester.tap(find.widgetWithText(CheckboxListTile, 'Discord'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(result!.perAppProcesses, [current]);
  });

  // Windows read every app's icon before it sent the app list: on a PC with
  // 184 programs the list waited about 2.8 s for its icons. The list now comes
  // without them, and each row's icon follows by the id the list gave it, the
  // rows on screen first.
  testWidgets('Windows icons follow the list, rows on screen first', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final icon = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
    );
    String name(int index) => 'App ${index.toString().padLeft(3, '0')}';
    final calls = <String>[];
    final asked = <List<int>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      calls.add(call.method);
      if (call.method == 'routingApplications') {
        return [
          for (var index = 0; index < 200; index++)
            {
              'name': name(index),
              'process': 'C:\\Apps\\app$index.exe',
              'iconId': 1000 + index,
            },
        ];
      }
      if (call.method == 'routingApplicationIcons') {
        final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
        asked.add(ids);
        return {for (final id in ids) id: icon};
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
              ),
              windows: true,
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(calls, ['routingApplications']);
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    // The list was read once; icons were asked for the built rows only, in
    // small batches.
    expect(calls.where((call) => call == 'routingApplications'), hasLength(1));
    expect(asked, isNotEmpty);
    final first = asked.expand((ids) => ids).toSet();
    expect(asked.every((ids) => ids.length <= 24), isTrue);
    expect(first.every((id) => id < 1000 + 30), isTrue);
    expect(first, contains(1000));
    expect(first, isNot(contains(1199)));
    Finder rowIcon(String app) => find.descendant(
      of: find.widgetWithText(CheckboxListTile, app),
      matching: find.byType(Image),
    );
    expect(rowIcon(name(0)), findsOneWidget);
    // A row scrolled to gets its icon then.
    await tester.scrollUntilVisible(
      find.text(name(199)),
      400,
      scrollable: find.descendant(
        of: find.byType(ListView),
        matching: find.byType(Scrollable),
      ),
    );
    await tester.pumpAndSettle();
    expect(asked.expand((ids) => ids), contains(1199));
    expect(rowIcon(name(199)), findsOneWidget);
    // Each icon was asked for once.
    final all = asked.expand((ids) => ids).toList();
    expect(all.toSet(), hasLength(all.length));
  });

  // The editor took the row with icon bytes as the app a saved rule names.
  // With icons coming later, a saved rule the host lists by its file's name,
  // sorted first, became the row: it showed "Code.exe" and saved the old rule.
  testWidgets('a row stays its app while its icon loads, and without it', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    // Two versions of one program, which the core matches to one rule.
    const saved = r'C:\Users\me\AppData\Local\Code\app-1.95.0\Code.exe';
    const current = r'C:\Users\me\AppData\Local\Code\app-1.96.0\Code.exe';
    final reply = Completer<Object?>();
    var iconAsks = 0;
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') {
        return [
          // Hosts list a saved rule too, by its file's name.
          {'name': 'Code.exe', 'process': saved},
          {'name': 'Visual Studio Code', 'process': current, 'iconId': 7},
        ];
      }
      if (call.method == 'routingApplicationIcons') {
        iconAsks++;
        return reply.future;
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [saved],
              ),
              windows: true,
              checkRules: (rules, {apps = const []}) async => ProcessRuleChecks(
                {for (final rule in rules) rule: ProcessRuleCheck(rule, 1, [])},
                same: {
                  for (final app in [saved, current])
                    if (rules.contains(saved)) app: saved,
                },
              ),
              onSave: (value) async => result = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    // The icon is still on its way: the saved rule's row is the app.
    expect(iconAsks, 1);
    expect(find.text('Visual Studio Code'), findsOneWidget);
    expect(find.text('Code.exe'), findsNothing);
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    Finder row() => find.widgetWithText(CheckboxListTile, 'Visual Studio Code');
    expect(row(), findsOneWidget);
    expect(find.widgetWithText(CheckboxListTile, 'Code.exe'), findsNothing);
    expect(tester.widget<CheckboxListTile>(row()).value, isTrue);
    expect(
      find.descendant(of: row(), matching: find.byType(Image)),
      findsNothing,
    );
    // The host has no icon for it: the same row, without one. It is asked for
    // once more, in case the host ran out of time for it, and not again.
    reply.complete(<Object?, Object?>{});
    await tester.pumpAndSettle();
    expect(iconAsks, 2);
    expect(row(), findsOneWidget);
    expect(find.widgetWithText(CheckboxListTile, 'Code.exe'), findsNothing);
    expect(
      find.descendant(of: row(), matching: find.byType(Image)),
      findsNothing,
    );
    // Unticking removes the saved rule; ticking adds the app's rule of today.
    await tester.tap(row());
    await tester.pumpAndSettle();
    expect(tester.widget<CheckboxListTile>(row()).value, isFalse);
    await tester.tap(row());
    await tester.pumpAndSettle();
    expect(tester.widget<CheckboxListTile>(row()).value, isTrue);
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(result!.perAppProcesses, [current]);
    expect(iconAsks, 2);
  });

  // Rows asked for their icons as they were built and the newest asks went
  // first: the Selected list builds every row at once, so the rows at its
  // bottom, off screen, got their icons before the rows at its top.
  testWidgets('selected apps get their icons from the top of the screen', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final icon = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
    );
    String process(int index) => 'C:\\Apps\\app$index.exe';
    final asked = <List<int>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') {
        return [
          for (var index = 0; index < 100; index++)
            {
              'name': 'App ${index.toString().padLeft(3, '0')}',
              'process': process(index),
              'iconId': 1000 + index,
            },
        ];
      }
      if (call.method == 'routingApplicationIcons') {
        final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
        asked.add(ids);
        return {for (final id in ids) id: icon};
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [
                  for (var index = 99; index >= 0; index--) process(index),
                ],
              ),
              windows: true,
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('App 000'), findsOneWidget);
    expect(find.text('App 099'), findsOneWidget);
    // Every row is built; the first batch is the rows at the top, in order.
    expect(asked.first, [for (var id = 1000; id < 1024; id++) id]);
    expect(asked.every((ids) => ids.length <= 24), isTrue);
    final all = asked.expand((ids) => ids).toList();
    expect(all.toSet(), {for (var id = 1000; id < 1100; id++) id});
    expect(all, hasLength(100));
  });

  // A refresh gives the apps new icon ids; an answer for the list before it
  // must not paint the new rows.
  testWidgets('icons asked for before a refresh do not reach the new list', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final old = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
    );
    final fresh = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg==',
    );
    var lists = 0;
    final held = Completer<Object?>();
    final asked = <List<int>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') {
        lists++;
        return [
          {
            'name': 'Browser',
            'process': r'C:\Apps\browser.exe',
            'iconId': lists * 100 + 1,
          },
        ];
      }
      if (call.method == 'routingApplicationIcons') {
        final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
        asked.add(ids);
        // The first list's answer is held until after the refresh.
        if (asked.length == 1) return held.future;
        return {for (final id in ids) id: fresh};
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
              ),
              windows: true,
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(asked, [
      [101],
    ]);
    await tester.tap(find.byTooltip('Refresh app list'));
    await tester.pumpAndSettle();
    expect(lists, 2);
    // The old answer, with the new id in it too, comes after the refresh.
    held.complete({101: old, 201: old});
    await tester.pumpAndSettle();
    expect(asked, [
      [101],
      [201],
    ]);
    final image = tester.widget<Image>(
      find.descendant(
        of: find.widgetWithText(CheckboxListTile, 'Browser'),
        matching: find.byType(Image),
      ),
    );
    // Image.memory with a cache size wraps its bytes in a ResizeImage.
    final provider = (image.image as ResizeImage).imageProvider as MemoryImage;
    expect(provider.bytes, fresh);
  });

  // The old list's answer could come after the new list but before its rows
  // were built again: the rows still had the old ids, and the next request
  // asked for those, holding back the new rows' icons.
  testWidgets('an old answer before the new rows are built asks no old ids', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final icon = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
    );
    var lists = 0;
    final held = Completer<Object?>();
    final asked = <List<int>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') {
        lists++;
        // The old answer comes right after the new list, before a frame.
        if (lists == 2) Timer.run(() => held.complete(<Object?, Object?>{}));
        return [
          {
            'name': 'Browser',
            'process': r'C:\Apps\browser.exe',
            'iconId': lists * 100 + 1,
          },
        ];
      }
      if (call.method == 'routingApplicationIcons') {
        final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
        asked.add(ids);
        if (asked.length == 1) return held.future;
        return {for (final id in ids) id: icon};
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
              ),
              windows: true,
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Refresh app list'));
    await tester.pumpAndSettle();
    expect(lists, 2);
    expect(asked, [
      [101],
      [201],
    ]);
    expect(
      find.descendant(
        of: find.widgetWithText(CheckboxListTile, 'Browser'),
        matching: find.byType(Image),
      ),
      findsOneWidget,
    );
  });

  // A request that ran out of time behind a stalled icon came back without
  // the icons the host had not begun, and a second such answer left them
  // without icons for good.
  testWidgets('icons the host did not reach in time are asked for again', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final icon = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
    );
    final asked = <List<int>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') {
        return [
          {'name': 'Browser', 'process': r'C:\Apps\browser.exe', 'iconId': 7},
          {'name': 'Mail', 'process': r'C:\Apps\mail.exe', 'iconId': 8},
        ];
      }
      if (call.method == 'routingApplicationIcons') {
        final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
        asked.add(ids);
        // Twice the host runs out of time: Browser's file was begun, Mail's
        // was not. Then both come.
        if (asked.length <= 2) {
          return {
            'unread': [8],
          };
        }
        return {for (final id in ids) id: icon};
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
              ),
              windows: true,
              onSave: (_) async {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    // Browser, begun and not finished, is asked for once more; Mail, never
    // begun, until it comes.
    expect(asked, [
      [7, 8],
      [7, 8],
      [8],
    ]);
    Finder rowIcon(String app) => find.descendant(
      of: find.widgetWithText(CheckboxListTile, app),
      matching: find.byType(Image),
    );
    expect(rowIcon('Mail'), findsOneWidget);
    expect(rowIcon('Browser'), findsNothing);
  });

  testWidgets(
    'permanently unread icons stop retrying after the cap instead of looping forever',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final asked = <List<int>>[];
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        if (call.method == 'routingApplications') {
          return [
            {'name': 'Browser', 'process': r'C:\Apps\browser.exe', 'iconId': 7},
            {'name': 'Mail', 'process': r'C:\Apps\mail.exe', 'iconId': 8},
          ];
        }
        if (call.method == 'routingApplicationIcons') {
          final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
          asked.add(ids);
          // Host stays stuck: every request comes back with all ids unread.
          return {'unread': ids};
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                ),
                windows: true,
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      // Initial attempt plus 3 unread retries, then Dart stops asking.
      expect(asked, hasLength(4));
    },
  );

  testWidgets(
    'transient host icon failures retry after a delay without counting as misses',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final icon = base64Decode(
        'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
      );
      final asked = <List<int>>[];
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        if (call.method == 'routingApplications') {
          return [
            {'name': 'Browser', 'process': r'C:\Apps\browser.exe', 'iconId': 7},
          ];
        }
        if (call.method == 'routingApplicationIcons') {
          final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
          asked.add(ids);
          if (asked.length <= 2) {
            throw PlatformException(
              code: 'icons_unavailable',
              message: 'Icons could not be read.',
            );
          }
          return {for (final id in ids) id: icon};
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                ),
                windows: true,
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add apps'));
      await tester.pump();
      await tester.pump();
      // First host error does not retry immediately.
      expect(asked, [
        [7],
      ]);
      // After 1s delay, second error schedules 2s delay.
      await tester.pump(const Duration(seconds: 1));
      expect(asked, [
        [7],
        [7],
      ]);
      // After 2s delay, third attempt succeeds and renders the icon.
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(asked, [
        [7],
        [7],
        [7],
      ]);
      expect(
        find.descendant(
          of: find.widgetWithText(CheckboxListTile, 'Browser'),
          matching: find.byType(Image),
        ),
        findsOneWidget,
      );
    },
  );

  // The app list scrolls inside the routing page, which scrolls below a bar.
  // A row was measured against its own list only: a row hidden under the bar
  // still counted as in view and came before the rows that were.
  testWidgets('icons go to the rows in view when the page scrolls the list', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final icon = base64Decode(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==',
    );
    String name(int index) => 'App ${index.toString().padLeft(3, '0')}';
    final held = Completer<Object?>();
    final asked = <List<int>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') {
        return [
          for (var index = 0; index < 40; index++)
            {
              'name': name(index),
              'process': 'C:\\Apps\\app$index.exe',
              'iconId': 1000 + index,
            },
        ];
      }
      if (call.method == 'routingApplicationIcons') {
        final ids = [...((call.arguments as Map)['ids'] as List).cast<int>()];
        asked.add(ids);
        if (asked.length == 1) return held.future;
        return {for (final id in ids) id: icon};
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          appBar: AppBar(title: const Text('Routing')),
          body: SingleChildScrollView(
            child: Column(
              children: [
                PerAppRoutingEditor(
                  settings: const TunnelSettings(
                    xrayTunEnabled: true,
                    perAppMode: 'bypass',
                  ),
                  windows: true,
                  onSave: (_) async {},
                ),
                const SizedBox(height: 1200),
              ],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(asked, hasLength(1));
    Rect row(int id) =>
        tester.getRect(find.widgetWithText(CheckboxListTile, name(id - 1000)));
    final viewTop = tester
        .getRect(find.byType(SingleChildScrollView).first)
        .top;
    // The page scrolls until the list's first row is just under the bar, on
    // the screen but out of view.
    final page = tester.state<ScrollableState>(find.byType(Scrollable).first);
    final first = row(1000);
    page.position.jumpTo(
      page.position.pixels + first.top - (viewTop - first.height - 4),
    );
    await tester.pump();
    expect(row(1000).bottom, lessThan(viewTop));
    expect(row(1000).bottom, greaterThan(0));
    // The host did not reach any of them in time: they are asked for again,
    // the rows in view first.
    held.complete({'unread': asked.first});
    await tester.pumpAndSettle();
    expect(asked, hasLength(2));
    expect(row(asked[1].first).bottom, greaterThan(viewTop));
    expect(asked[1].indexOf(1000), greaterThan(asked[1].indexOf(1001)));
  });

  // A rule with the programs its app starts is that app's rule too: the app
  // list showed the app as not listed beside it.
  testWidgets('an app listed with the programs it starts shows as listed', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications'
          ? [
              {'name': 'Claude', 'process': '/opt/Claude/claude'},
            ]
          : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    TunnelSettings? result;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [
                  'children:/opt/Claude/claude',
                  '/usr/bin/curl',
                ],
              ),
              windows: false,
              linux: true,
              onSave: (value) async => result = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(find.widgetWithText(CheckboxListTile, 'Claude'), findsOneWidget);
    expect(
      tester
          .widget<CheckboxListTile>(
            find.widgetWithText(CheckboxListTile, 'Claude'),
          )
          .value,
      isTrue,
    );
    await tester.tap(find.widgetWithText(CheckboxListTile, 'Claude'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Back to apps'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(result!.perAppProcesses, ['/usr/bin/curl']);
  });

  test('a rule check carries which saved rule each app is', () {
    final checks = ProcessRuleChecks.fromMap({
      'listed': true,
      'rules': [
        {'rule': '/opt/a-1.0/a', 'running': 1, 'warnings': <Object?>[]},
      ],
      'same': {'/opt/a-1.1/a': '/opt/a-1.0/a', '/opt/b': 7, 3: '/opt/c'},
    });
    expect(checks.same, {'/opt/a-1.1/a': '/opt/a-1.0/a'});
    expect(ProcessRuleChecks.fromMap({'rules': <Object?>[]}).same, isEmpty);
  });

  // "exact:<path>" names a path as written, for an app that must not share its
  // rule with the version beside it.
  test('exact rules are path rules of their platform', () {
    for (final (platform, rule) in [
      ('windows', r'exact:C:\Python\3.12\python.exe'),
      ('windows', r'children:exact:C:\Python\3.12\'),
      ('linux', 'exact:/opt/python/3.12/bin/python'),
      ('macos', 'exact:/Applications/Xcode-15.app/'),
    ]) {
      expect(
        PerAppProfile(platform, 'bypass', [rule]).validationError,
        isNull,
        reason: '$platform $rule',
      );
    }
    for (final (platform, rule) in [
      ('macos', r'exact:C:\Apps\Browser.exe'),
      ('linux', r'children:exact:C:\Apps\Browser.exe'),
      ('windows', 'exact:/usr/bin/curl'),
      ('linux', 'exact:/Applications/Browser.app/'),
      ('linux', 'exact:'),
      ('linux', 'children:exact:'),
      ('android', 'exact:com.example.app'),
    ]) {
      expect(
        PerAppProfile(platform, 'bypass', [rule]).validationError,
        isNotNull,
        reason: '$platform $rule',
      );
    }
  });

  // A rule for one version of an app takes the others. The row says so when
  // programs run from two of them at once, and offers the rule for its own
  // path only; a build that an updater left on the disk is no second app.
  testWidgets(
    'a rule that takes two running versions says so and can keep to its own',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1600));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'routingApplications' ? [] : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      const own = r'C:\Python\3.12\python.exe';
      const quiet = r'C:\Tools\app-1.0.2\tool.exe';
      const gone = r'C:\Java\jdk-21.0.1\bin\java.exe';
      TunnelSettings? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: [own, quiet, gone],
                  perAppTargets: {own: 'direct'},
                ),
                windows: true,
                linux: false,
                checkRules: (rules, {apps = const []}) async =>
                    const ProcessRuleChecks({
                      own: ProcessRuleCheck(
                        own,
                        2,
                        [],
                        versions: [
                          ProcessRuleVersion(own, 1, own: true),
                          ProcessRuleVersion(r'C:\Python\3.13\python.exe', 1),
                        ],
                        follows: true,
                      ),
                      // The earlier build is still on the disk; nothing runs
                      // from it.
                      quiet: ProcessRuleCheck(
                        quiet,
                        1,
                        [],
                        versions: [
                          ProcessRuleVersion(quiet, 1, own: true),
                          ProcessRuleVersion(r'C:\Tools\app-1.0.1\tool.exe', 0),
                        ],
                        follows: true,
                      ),
                      // The rule's own build is gone; three others run.
                      gone: ProcessRuleCheck(
                        gone,
                        3,
                        [],
                        versions: [
                          ProcessRuleVersion(
                            r'C:\Java\jdk-21.0.2\bin\java.exe',
                            1,
                          ),
                          ProcessRuleVersion(
                            r'C:\Java\jdk-22.0.1\bin\java.exe',
                            1,
                          ),
                          ProcessRuleVersion(
                            r'C:\Java\jdk-23.0.1\bin\java.exe',
                            1,
                          ),
                        ],
                        follows: true,
                      ),
                      'exact:$own': ProcessRuleCheck(
                        'exact:$own',
                        1,
                        [],
                        follows: true,
                      ),
                    }),
                onSave: (value) async => saved = value,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.byKey(const Key('per-app-also:$own'))).data,
        r'Also matches Python\3.13\python.exe',
      );
      expect(find.byKey(const Key('per-app-also:$quiet')), findsNothing);
      // Without the rule's own path there is no "this version" to keep.
      expect(
        tester.widget<Text>(find.byKey(const Key('per-app-also:$gone'))).data,
        r'Also matches Java\jdk-22.0.1\bin\java.exe and 1 more',
      );
      expect(find.byKey(const Key('per-app-only-this:$gone')), findsNothing);
      expect(find.byKey(const Key('per-app-only-this:$quiet')), findsNothing);

      await tester.tap(find.byKey(const Key('per-app-only-this:$own')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('per-app-also:$own')), findsNothing);
      expect(find.byKey(const Key('per-app-also:exact:$own')), findsNothing);
      await tester.tap(find.text('Save changes'));
      await tester.pumpAndSettle();
      expect(saved!.perAppProcesses, ['exact:$own', quiet, gone]);
      expect(saved!.perAppTargets, {'exact:$own': 'direct'});
    },
  );

  // Details has the same choice as a switch, for a rule that names a build:
  // off, the rule is the one path that is there now.
  testWidgets('a rule that names a build can stop following updates', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 1600));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    const python = '/opt/Python/3.12/bin/python';
    const updated = '/opt/java/jdk-21/bin/java';
    const plain = '/usr/bin/curl';
    TunnelSettings? saved;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: const TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: [python, updated, plain],
                perAppTargets: {python: 'block'},
              ),
              windows: false,
              linux: true,
              checkRules: (rules, {apps = const []}) async => ProcessRuleChecks(
                const {
                  python: ProcessRuleCheck(
                    python,
                    0,
                    [],
                    versions: [
                      ProcessRuleVersion(python, 0, own: true),
                      ProcessRuleVersion('/opt/Python/3.13/bin/python', 0),
                    ],
                    follows: true,
                  ),
                  // An update replaced the rule's folder, whose name tells
                  // no build: the rule follows it since.
                  updated: ProcessRuleCheck(
                    updated,
                    3,
                    [],
                    versions: [
                      ProcessRuleVersion('/opt/java/jdk-22/bin/java', 3),
                    ],
                  ),
                  plain: ProcessRuleCheck(plain, 1, []),
                },
                // As the core answers: the app list's path is the app of
                // the rule for that one path.
                same: {
                  for (final rule in rules)
                    if (innerRule(rule) == 'exact:$python')
                      python: innerRule(rule),
                },
              ),
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    // Nothing runs from two versions: the rows say nothing.
    expect(find.byKey(const Key('per-app-also:$python')), findsNothing);
    const follow = Key('per-app-follow-updates');
    bool on() => tester.widget<ElarniSwitchTile>(find.byKey(follow)).value;

    // The rows are in their names' order: curl, java, python.
    await tester.tap(find.text('Details').first);
    await tester.pumpAndSettle();
    expect(find.byKey(follow), findsNothing);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Details').at(2));
    await tester.pumpAndSettle();
    const childrenHelp =
        'Also routes the programs this app starts, and theirs, such as helpers, '
        'updaters and command-line tools. A program listed on its own keeps its '
        'own target. A browser the app starts is included too, but not one that '
        'was already running.';
    const followHelp =
        "Also match this app's other versions. Off: only this exact path.";
    expect(find.text(childrenHelp), findsNothing);
    expect(find.byTooltip(childrenHelp), findsOneWidget);
    expect(find.text('Helpers, updaters, command-line tools'), findsOneWidget);
    expect(find.text(followHelp), findsNothing);
    expect(find.byTooltip(followHelp), findsOneWidget);
    expect(on(), isTrue);
    expect(
      find.text('Matches now: Python/3.12/bin/python, Python/3.13/bin/python'),
      findsOneWidget,
    );
    await tester.tap(find.text('Follow updates'));
    await tester.pumpAndSettle();
    expect(on(), isFalse);
    expect(find.text('exact:$python'), findsOneWidget);
    // With the programs it starts, it is still that one path.
    await tester.tap(find.byKey(const Key('per-app-include-children')));
    await tester.pumpAndSettle();
    expect(on(), isFalse);
    expect(find.text('children:exact:$python'), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();

    // The path that is there now, not the one the update removed.
    await tester.tap(find.text('Details').at(1));
    await tester.pumpAndSettle();
    expect(on(), isTrue);
    expect(find.text('Matches now: java/jdk-22/bin/java'), findsOneWidget);
    await tester.tap(find.text('Follow updates'));
    await tester.pumpAndSettle();
    expect(find.text('exact:/opt/java/jdk-22/bin/java'), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();

    // And back.
    await tester.tap(find.text('Details').at(2));
    await tester.pumpAndSettle();
    expect(on(), isFalse);
    await tester.tap(find.text('Follow updates'));
    await tester.pumpAndSettle();
    expect(on(), isTrue);
    expect(find.text('children:$python'), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();

    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved!.perAppProcesses, [
      'children:$python',
      'exact:/opt/java/jdk-22/bin/java',
      plain,
    ]);
    expect(saved!.perAppTargets, {'children:$python': 'block'});
  });

  // Windows answers "busy" while another scan of its apps runs, such as the
  // one of the page opened a moment ago: that list is still coming. A first
  // scan that draws every icon took longer than ten asks.
  testWidgets(
    'an app list the host is still scanning is asked for again, and is unavailable only once the wait has passed',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      var busy = 3, asks = 0;
      String? error;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        if (call.method != 'routingApplications') return null;
        asks++;
        if (busy > 0) {
          busy--;
          throw PlatformException(code: 'busy');
        }
        if (error case final code?) throw PlatformException(code: code);
        return [
          {'name': 'Browser', 'process': '/usr/bin/browser'},
        ];
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: ['/usr/bin/curl'],
                ),
                windows: false,
                linux: true,
                appListRetryDelay: const Duration(milliseconds: 10),
                appListWait: const Duration(milliseconds: 500),
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      const unavailable =
          'The app list is unavailable. Choose an app file or edit '
          'executable rules.';
      await tester.pump();
      await tester.pump();
      expect(asks, 1);
      expect(find.text(unavailable), findsNothing);
      await tester.pumpAndSettle();
      expect(asks, 4);
      expect(find.text(unavailable), findsNothing);
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      expect(find.text('Browser'), findsOneWidget);
      // Still busy, the list is asked for until the wait has passed, however
      // many asks that takes, and only then is unavailable.
      busy = 1000;
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pump();
      final refreshed = asks;
      for (var i = 0; i < 40; i++) {
        await tester.pump(const Duration(milliseconds: 10));
      }
      expect(asks - refreshed, greaterThan(11));
      expect(find.text(unavailable), findsNothing);
      await tester.pumpAndSettle();
      expect(find.text(unavailable), findsOneWidget);
      final waited = asks;
      await tester.pump(const Duration(seconds: 1));
      expect(asks, waited);
      // Another error says so at once.
      busy = 0;
      error = 'applications_unavailable';
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pumpAndSettle();
      expect(asks, waited + 1);
      expect(find.text(unavailable), findsOneWidget);
      // A page that goes stops asking.
      error = null;
      busy = 1000;
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pump();
      expect(asks, waited + 2);
      await tester.pumpWidget(const SizedBox());
      await tester.pump(const Duration(seconds: 1));
      expect(asks, waited + 2);
    },
  );

  testWidgets(
    'a rule check that failed is asked again after a while, once, and by Refresh',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'routingApplications' ? [] : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      var fail = true;
      final asked = <List<String>>[];
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: ['/usr/bin/curl', '/usr/bin/wget'],
                ),
                windows: false,
                linux: true,
                checkRetryDelay: const Duration(milliseconds: 50),
                checkRules: (rules, {apps = const []}) async {
                  asked.add(List.of(rules));
                  // The core did not answer, as while it restarts.
                  if (fail) throw PlatformException(code: 'core_unavailable');
                  return ProcessRuleChecks({
                    for (final rule in rules)
                      rule: ProcessRuleCheck(rule, 2, []),
                  });
                },
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 10));
      final running = find.textContaining('2 programs running');
      expect(asked, isNotEmpty);
      expect(running, findsNothing);
      // The core answers again before the retry.
      fail = false;
      await tester.pumpAndSettle();
      expect(running, findsNWidgets(2));
      // Failing again, a list is asked once more, then left to a refresh; a
      // list changed meanwhile is checked at once, without the last one's
      // retry.
      fail = true;
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 10));
      final changed = asked.length;
      expect(asked.last, ['/usr/bin/curl', '/usr/bin/wget']);
      await tester.tap(find.text('wget'));
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 5));
      expect(asked.skip(changed), [
        ['/usr/bin/curl'],
        ['/usr/bin/curl'],
      ]);
      fail = false;
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Back to apps'));
      await tester.pumpAndSettle();
      expect(running, findsOneWidget);
    },
  );

  testWidgets(
    'a removed app takes its target at once, so added again it follows the mode',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'routingApplications'
            ? [
                {'name': 'Curl', 'process': '/usr/bin/curl'},
                {'name': 'Wget', 'process': '/usr/bin/wget'},
              ]
            : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      TunnelSettings? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: ['/usr/bin/curl', '/usr/bin/wget'],
                  perAppTargets: {
                    '/usr/bin/curl': 'block',
                    '/usr/bin/wget': 'block',
                  },
                ),
                windows: false,
                linux: true,
                onSave: (value) async => saved = value,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      String? target(String process) => tester
          .widget<ElarniSelect<String>>(
            find.byKey(Key('per-app-target:$process')),
          )
          .value;
      expect(target('/usr/bin/curl'), 'block');
      // Removed with its X, then added again from the app list.
      await tester.tap(find.byTooltip('Remove Curl'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      // Unticked in the app list and ticked again.
      await tester.tap(find.text('Wget'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Wget'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Curl'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Back to apps'));
      await tester.pumpAndSettle();
      expect(target('/usr/bin/curl'), 'direct');
      expect(target('/usr/bin/wget'), 'direct');
      await tester.tap(find.text('Save changes'));
      await tester.pumpAndSettle();
      expect(saved!.perAppProcesses, ['/usr/bin/wget', '/usr/bin/curl']);
      expect(saved!.perAppTargets, isEmpty);
    },
  );

  testWidgets(
    'a rule taken off in the rules editor takes its target too, so added again it follows the mode',
    (tester) async {
      final saved = await _showEditor(
        tester,
        'linux',
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['/usr/bin/curl', '/usr/bin/wget'],
          perAppTargets: {'/usr/bin/curl': 'block', '/usr/bin/wget': 'block'},
        ),
        apps: [
          {'name': 'Curl', 'process': '/usr/bin/curl'},
          {'name': 'Wget', 'process': '/usr/bin/wget'},
        ],
      );
      String? target(String process) => tester
          .widget<ElarniSelect<String>>(
            find.byKey(Key('per-app-target:$process')),
          )
          .value;
      expect(target('/usr/bin/curl'), 'block');
      await _tapAll(tester, ['Add apps', 'Edit executable rules']);
      await tester.enterText(
        fieldLabeled('Executable names or full paths'),
        '/usr/bin/wget',
      );
      await _tapAll(tester, ['Update draft', 'Curl', 'Back to apps']);
      expect(target('/usr/bin/curl'), 'direct');
      expect(target('/usr/bin/wget'), 'block');
      await _tapAll(tester, ['Save changes']);
      expect(saved()!.perAppProcesses, ['/usr/bin/wget', '/usr/bin/curl']);
      expect(saved()!.perAppTargets, {'/usr/bin/wget': 'block'});
    },
  );

  // Update draft checks the list as Save does, the targets it keeps too.
  testWidgets('Update draft refuses a kept target on an own proxy port', (
    tester,
  ) async {
    final saved = await _showEditor(
      tester,
      'windows',
      const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['game.exe'],
        perAppTargets: {'game.exe': 'proxy:socks5://127.0.0.1:10890'},
      ),
    );
    const own = "the proxy address is Elarni's own proxy port";
    await _tapAll(tester, ['Add apps', 'Edit executable rules']);
    await tester.enterText(
      fieldLabeled('Executable names or full paths'),
      'game.exe\ntool.exe',
    );
    await _tapAll(tester, ['Update draft']);
    expect(find.textContaining(own), findsOneWidget);
    // The rules editor stays open with the text, and the list is unchanged.
    expect(find.text('Update draft'), findsOneWidget);
    expect(saved(), isNull);
  });

  testWidgets(
    'removing the last app says at once that an active mode needs one, as Save and Update draft do',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'routingApplications'
            ? [
                {'name': 'Curl', 'process': '/usr/bin/curl'},
              ]
            : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      TunnelSettings? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: ['/usr/bin/curl'],
                ),
                windows: false,
                linux: true,
                onSave: (value) async => saved = value,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      const needed = 'Add at least one app, or set the mode to Off.';
      await tester.tap(find.byTooltip('Remove Curl'));
      await tester.pump();
      expect(find.text(needed), findsOneWidget);
      await tester.tap(find.text('Save changes'));
      await tester.pumpAndSettle();
      expect(find.text(needed), findsOneWidget);
      expect(saved, isNull);
      // Off needs no app, so the line goes; an active mode again needs one.
      Future<void> chooseMode(String label) async {
        await tester.tap(find.byKey(const Key('per-app-routing-mode')));
        await tester.pumpAndSettle();
        await tester.tap(find.text(label).last);
        await tester.pumpAndSettle();
      }

      await chooseMode('Off');
      expect(find.text(needed), findsNothing);
      await chooseMode('Bypass selected');
      expect(find.text(needed), findsOneWidget);
      // It stays through the app list, a refresh, Done and the rules editor.
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      expect(find.text(needed), findsOneWidget);
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pumpAndSettle();
      expect(find.text(needed), findsOneWidget);
      await tester.tap(find.text('Back to apps'));
      await tester.pumpAndSettle();
      expect(find.text(needed), findsOneWidget);
      // Ticked in the app list it goes; unticked and with an empty list in
      // the rules editor it is back.
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Curl'));
      await tester.pumpAndSettle();
      expect(find.text(needed), findsNothing);
      await tester.tap(find.text('Curl'));
      await tester.pump();
      expect(find.text(needed), findsOneWidget);
      await _tapAll(tester, ['Edit executable rules', 'Update draft']);
      expect(find.text(needed), findsOneWidget);
      expect(saved, isNull);
    },
  );

  // Only the editor's own draft has a mode the editor set; a profile that
  // brings an active mode without an app is not one to load.
  test(
    'only the editor draft is asked for an app; an empty profile is invalid',
    () {
      const empty = PerAppProfile('linux', 'bypass', []);
      expect(
        empty.validationErrorFor(const TunnelSettings(), edited: true),
        'Add at least one app, or set the mode to Off.',
      );
      final invalid = lookupAppLocalizations(
        const Locale('en'),
      ).perAppInvalidProfile;
      expect(empty.validationErrorFor(const TunnelSettings()), invalid);
      expect(empty.validationError, invalid);
      expect(
        () => PerAppProfile.decode(
          '{"format":"elarni-per-app","version":1,"platform":"linux",'
          '"mode":"bypass","processes":[]}',
          platform: 'linux',
        ),
        throwsA(
          isA<FormatException>().having((e) => e.message, 'message', invalid),
        ),
      );
    },
  );

  testWidgets(
    'Details of unidentified traffic says nothing of letter case or started programs',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'routingApplications' ? [] : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'proxyOnly',
                  perAppProcesses: ['-1', '/usr/bin/curl'],
                ),
                windows: false,
                linux: true,
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      const caseText =
          'Names and paths are case-sensitive. Select any helper executables '
          'separately.';
      const children = Key('per-app-include-children');
      Future<void> details(String name) async {
        await tester.tap(
          find.descendant(
            of: find.widgetWithText(ListTile, name),
            matching: find.text('Details'),
          ),
        );
        await tester.pumpAndSettle();
      }

      await details('Unidentified traffic');
      expect(find.text(caseText), findsNothing);
      expect(find.byTooltip(caseText), findsNothing);
      expect(find.byKey(children), findsNothing);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      // A program's rule keeps both.
      await details('curl');
      expect(find.text(caseText), findsNothing);
      expect(find.byTooltip(caseText), findsOneWidget);
      expect(find.byKey(children), findsOneWidget);
    },
  );

  testWidgets(
    'Details follows the editor: a check that ends shows, and a save holds its switches',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'routingApplications' ? [] : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      const python = '/opt/Python/3.12/bin/python';
      const settings = TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: [python],
      );
      final checked = Completer<ProcessRuleChecks>();
      final saving = Completer<void>();
      final draft = PerAppRoutingDraft(settings);
      Widget page({bool enabled = true}) => MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: PerAppRoutingEditor(
              settings: settings,
              windows: false,
              linux: true,
              enabled: enabled,
              draft: draft,
              checkRules: (rules, {apps = const []}) => checked.future,
              onSave: (_) => saving.future,
            ),
          ),
        ),
      );
      await tester.pumpWidget(page());
      await tester.pumpAndSettle();
      await tester.tap(find.text('Details'));
      await tester.pumpAndSettle();
      const follow = Key('per-app-follow-updates');
      const children = Key('per-app-include-children');
      expect(find.byKey(follow), findsNothing);
      // The rule's check ends while Details is open.
      checked.complete(
        const ProcessRuleChecks({
          python: ProcessRuleCheck(
            python,
            0,
            [],
            versions: [
              ProcessRuleVersion(python, 0, own: true),
              ProcessRuleVersion('/opt/Python/3.13/bin/python', 0),
            ],
            follows: true,
          ),
        }),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(follow), findsOneWidget);
      // A save, such as the one a quit asks for, holds the switches until
      // it ends; Close, which changes nothing, still closes the dialog.
      final saved = draft.save!();
      await tester.pump();
      await tester.pump();
      ElarniSwitchTile tile(Key key) =>
          tester.widget<ElarniSwitchTile>(find.byKey(key));
      TextButton close() =>
          tester.widget<TextButton>(find.widgetWithText(TextButton, 'Close'));
      expect(tile(children).onChanged, isNull);
      expect(tile(follow).onChanged, isNull);
      expect(close().onPressed, isNotNull);
      saving.complete();
      await tester.pumpAndSettle();
      expect(await saved, isTrue);
      expect(tile(children).onChanged, isNotNull);
      expect(tile(follow).onChanged, isNotNull);
      expect(close().onPressed, isNotNull);
      // A page busy with another change holds them as well, until it is not.
      await tester.pumpWidget(page(enabled: false));
      await tester.pump();
      expect(tile(children).onChanged, isNull);
      expect(close().onPressed, isNotNull);
      await tester.pumpWidget(page());
      await tester.pump();
      expect(tile(children).onChanged, isNotNull);
    },
  );

  testWidgets(
    'apps added from a file or a connection while the list loads keep their names, once',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1000, 1600));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      final loading = Completer<List<Object?>>();
      var hosted = <Object?>[
        {'name': 'Browser', 'process': '/usr/bin/browser'},
      ];
      var loads = 0;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        switch (call.method) {
          // The page's first scan is slow; later ones, and the one a
          // connection's program asks for, are not.
          case 'routingApplications':
            return loads++ == 0 ? loading.future : hosted;
          case 'pickRoutingApplications':
            return [
              {'name': 'Example Editor', 'process': '/opt/editor/bin/editor'},
            ];
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      TunnelSettings? saved;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: ['/usr/bin/curl'],
                ),
                windows: false,
                linux: true,
                readConnections: ({int epoch = 0, int after = 0}) async =>
                    RecentConnections.fromMap({
                      'epoch': 7,
                      'seq': 1,
                      'connections': [
                        {
                          'key': 1,
                          'seq': 1,
                          'time': DateTime(
                            2026,
                            11,
                            30,
                            12,
                          ).millisecondsSinceEpoch,
                          'network': 'tcp',
                          'host': '192.0.2.10',
                          'port': 443,
                          'inbound': 'elarni-tun',
                          'outbound': 'elarni-proxy',
                          'kind': 'proxy',
                          'rules': <String>[],
                          'owner': 'found',
                          'path': '/opt/tool/bin/tool',
                        },
                      ],
                    }),
                onSave: (value) async => saved = value,
              ),
            ),
          ),
        ),
      );
      await tester.pump();
      // While the list loads: a file, then a connection's program.
      await tester.tap(find.text('Add apps'));
      await tester.pump();
      await tester.tap(find.text('Choose app file'));
      await tester.pump();
      await tester.pump();
      expect(find.text('Example Editor'), findsOneWidget);
      await tester.tap(find.text('Back to apps'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('per-app-connections')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('per-app-add-connection-1')));
      await tester.pumpAndSettle();
      expect(find.text('tool added. Save changes to apply.'), findsOneWidget);
      await tester.tap(find.text('Back to apps'));
      await tester.pumpAndSettle();
      loading.complete(hosted);
      await tester.pumpAndSettle();
      expect(find.text('Example Editor'), findsOneWidget);
      // Taken off the list, the connection's program stays in the app list.
      await tester.tap(find.byTooltip('Remove tool'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      expect(find.text('Browser'), findsOneWidget);
      expect(find.text('Example Editor'), findsOneWidget);
      expect(find.text('tool'), findsOneWidget);
      // The host lists both now: one row each, as the host names them.
      hosted = [
        {'name': 'Browser', 'process': '/usr/bin/browser'},
        {'name': 'Editor', 'process': '/opt/editor/bin/editor'},
        {'name': 'Tool', 'process': '/opt/tool/bin/tool'},
      ];
      await tester.tap(find.byTooltip('Refresh app list'));
      await tester.pumpAndSettle();
      expect(find.text('Editor'), findsOneWidget);
      expect(find.text('Example Editor'), findsNothing);
      expect(find.text('Tool'), findsOneWidget);
      expect(find.text('tool'), findsNothing);
      await tester.tap(find.text('Back to apps'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Save changes'));
      await tester.pumpAndSettle();
      expect(saved!.perAppProcesses, [
        '/usr/bin/curl',
        '/opt/editor/bin/editor',
      ]);
    },
  );

  test('a rule check carries the versions a rule takes', () {
    final checks = ProcessRuleChecks.fromMap({
      'listed': true,
      'rules': [
        {
          'rule': '/opt/a-1.0/a',
          'running': 3,
          'warnings': <Object?>[],
          'follows': true,
          'versions': [
            {'path': '/opt/a-1.0/a', 'running': 1, 'own': true},
            {'path': '/opt/a-1.1/a', 'running': 2},
            {'path': 7, 'running': 1},
            'x',
          ],
        },
        {'rule': '/opt/b', 'running': 0, 'warnings': <Object?>[]},
      ],
    });
    final check = checks.rules['/opt/a-1.0/a']!;
    expect(check.follows, isTrue);
    expect(
      [for (final v in check.versions) (v.path, v.running, v.own)],
      [('/opt/a-1.0/a', 1, true), ('/opt/a-1.1/a', 2, false)],
    );
    expect(checks.rules['/opt/b']!.follows, isFalse);
    expect(checks.rules['/opt/b']!.versions, isEmpty);
  });

  group('save bar', () {
    final bar = find.byKey(const Key('per-app-save-bar'));
    final savedMark = find.byKey(const Key('per-app-saved'));
    String summary(WidgetTester tester) => tester
        .widget<Text>(find.byKey(const Key('per-app-unsaved-summary')))
        .textSpan!
        .toPlainText();
    Finder tagOf(String app, String tag) => find.descendant(
      of: find.widgetWithText(CheckboxListTile, app),
      matching: find.text(tag),
    );
    ElarniSelect<String> select(WidgetTester tester, String key) =>
        tester.widget<ElarniSelect<String>>(find.byKey(Key(key)));
    Future<void> pick(WidgetTester tester, String key, String item) async {
      await tester.tap(find.byKey(Key(key)));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, item).last);
      await tester.pumpAndSettle();
    }

    testWidgets('it names the apps checked in Add apps and saves from there', (
      tester,
    ) async {
      final saving = Completer<void>();
      final saves = await _showPageEditor(
        tester,
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['kettle.exe'],
        ),
        apps: [
          {'name': 'Kettle', 'process': 'kettle.exe'},
          {'name': 'Lantern', 'process': 'lantern.exe'},
        ],
        saving: () => saving.future,
      );
      expect(bar, findsNothing);
      await _tapAll(tester, ['Add apps']);
      // The bar saves from here; no Done leads back first.
      expect(find.text('Done'), findsNothing);
      expect(tagOf('Kettle', 'In list'), findsOneWidget);
      await _tapAll(tester, ['Lantern']);
      expect(tagOf('Lantern', 'Not saved'), findsOneWidget);
      expect(summary(tester), 'Not saved: + Lantern');
      // Unchecked, a saved app is said to go.
      await _tapAll(tester, ['Kettle']);
      expect(tagOf('Kettle', 'Will be removed on save'), findsOneWidget);
      expect(summary(tester), 'Not saved: + Lantern · − Kettle');
      await _tapAll(tester, ['Kettle']);
      expect(tagOf('Kettle', 'In list'), findsOneWidget);
      expect(summary(tester), 'Not saved: + Lantern');
      // Neither button acts while the save runs.
      await tester.tap(find.byKey(const Key('per-app-save')));
      await tester.pump();
      expect(
        tester
            .widget<FilledButton>(find.byKey(const Key('per-app-save')))
            .onPressed,
        isNull,
      );
      expect(
        tester
            .widget<TextButton>(find.byKey(const Key('per-app-revert')))
            .onPressed,
        isNull,
      );
      saving.complete();
      await tester.pumpAndSettle();
      expect(saves.single.perAppProcesses, ['lantern.exe', 'kettle.exe']);
      // Saved from Add apps, the list is shown, and says it was saved.
      expect(bar, findsNothing);
      expect(find.byKey(const Key('per-app-back')), findsNothing);
      expect(find.text('Selected apps · 2'), findsOneWidget);
      expect(
        find.descendant(of: savedMark, matching: find.text('✓ Saved')),
        findsOneWidget,
      );
      // The next edit takes the mark away; Discard all brings back the saved.
      await tester.tap(find.byTooltip('Remove Lantern'));
      await tester.pumpAndSettle();
      expect(savedMark, findsNothing);
      expect(summary(tester), 'Not saved: − Lantern');
      await tester.tap(find.byKey(const Key('per-app-revert')));
      await tester.pumpAndSettle();
      expect(bar, findsNothing);
      expect(savedMark, findsNothing);
      expect(find.byTooltip('Remove Lantern'), findsOneWidget);
      expect(saves, hasLength(1));
    });

    testWidgets('an app taken off stays until a save, and Restore brings it '
        'back with its target', (tester) async {
      await _showPageEditor(
        tester,
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['steam.exe', 'game.exe'],
          perAppTargets: {'game.exe': 'block'},
        ),
        apps: [
          {'name': 'Steam', 'process': 'steam.exe'},
          {'name': 'Game', 'process': 'game.exe'},
          {'name': 'Zed', 'process': 'zed.exe'},
        ],
      );
      await _tapAll(tester, ['Add apps', 'Zed', 'Back to apps']);
      await tester.tap(find.byTooltip('Remove Game'));
      await tester.pumpAndSettle();
      expect(summary(tester), 'Not saved: + Zed · − Game');
      final removed = find.byKey(const Key('per-app-removed:game.exe'));
      expect(
        find.descendant(
          of: removed,
          matching: find.text('Will be removed on save'),
        ),
        findsOneWidget,
      );
      expect(find.byKey(const Key('per-app-target:game.exe')), findsNothing);
      // The added app first, then the rest by name, the one taken off among
      // them.
      double top(String text) => tester.getTopLeft(find.text(text)).dy;
      expect(top('Zed'), lessThan(top('Game')));
      expect(top('Game'), lessThan(top('Steam')));
      expect(find.text('Selected apps · 2'), findsOneWidget);
      await tester.tap(find.byKey(const Key('per-app-restore:game.exe')));
      await tester.pumpAndSettle();
      expect(removed, findsNothing);
      expect(summary(tester), 'Not saved: + Zed');
      expect(select(tester, 'per-app-target:game.exe').value, 'block');
      expect(select(tester, 'per-app-target:game.exe').borderColor, isNull);
      // An app the draft added just goes.
      await tester.tap(find.byTooltip('Remove Zed'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('per-app-removed:zed.exe')), findsNothing);
      expect(find.text('Zed'), findsNothing);
      expect(bar, findsNothing);
    });

    testWidgets('a changed target or mode is marked until it is put back', (
      tester,
    ) async {
      await _showPageEditor(
        tester,
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['steam.exe'],
        ),
      );
      const target = 'per-app-target:steam.exe';
      await pick(tester, target, 'Block');
      expect(select(tester, target).borderColor, isNotNull);
      expect(summary(tester), 'Not saved: target of steam.exe');
      final semantics = tester.ensureSemantics();
      expect(
        tester
            .getSemantics(
              find.descendant(
                of: find.byKey(const Key(target)),
                matching: find.byType(OutlinedButton),
              ),
            )
            .label,
        contains('Not saved'),
      );
      semantics.dispose();
      // The saved target again is no change.
      await pick(tester, target, 'Direct');
      expect(select(tester, target).borderColor, isNull);
      expect(bar, findsNothing);
      await pick(tester, 'per-app-routing-mode', 'Only selected');
      expect(select(tester, 'per-app-routing-mode').borderColor, isNotNull);
      expect(summary(tester), 'Not saved: mode: Only selected');
      await pick(tester, 'per-app-routing-mode', 'Bypass selected');
      expect(select(tester, 'per-app-routing-mode').borderColor, isNull);
      expect(bar, findsNothing);
    });

    testWidgets('a rule replaced in Details or by a suggestion is a rule '
        'change, not an app added and one taken off', (tester) async {
      await _showPageEditor(
        tester,
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['/usr/bin/curl', '/opt/tools'],
          perAppTargets: {'/opt/tools': 'block'},
        ),
        platform: 'linux',
        checkRules: (rules, {apps = const []}) async => ProcessRuleChecks({
          '/opt/tools': const ProcessRuleCheck('/opt/tools', 0, [
            ('folder', '/opt/tools/'),
          ]),
        }),
      );
      await tester.tap(find.byKey(const Key('per-app-use:/opt/tools:folder')));
      await tester.pumpAndSettle();
      expect(summary(tester), 'Not saved: rule of tools');
      await tester.tap(
        find.descendant(
          of: find.widgetWithText(ListTile, 'curl'),
          matching: find.text('Details'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('per-app-include-children')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      expect(summary(tester), 'Not saved: rule of curl, tools');
      expect(find.text('Not saved'), findsNWidgets(2));
    });

    testWidgets('a rule made the same as another saved rule pairs with that '
        'rule, and Restore never lists a rule twice', (tester) async {
      await _showPageEditor(
        tester,
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['curl', 'children:curl'],
          perAppTargets: {'curl': 'block', 'children:curl': 'routing'},
        ),
        platform: 'linux',
      );
      Finder rowOf(String rule) => find.ancestor(
        of: find.byKey(Key('per-app-target:$rule')),
        matching: find.byType(ListTile),
      );
      await tester.tap(
        find.descendant(
          of: rowOf('children:curl'),
          matching: find.byTooltip('Remove curl'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(of: rowOf('curl'), matching: find.text('Details')),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('per-app-include-children')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      // The draft holds "children:curl": the saved "curl" goes, and the saved
      // "children:curl" took the target "curl" had.
      expect(
        find.byKey(const Key('per-app-removed:children:curl')),
        findsNothing,
      );
      expect(find.byKey(const Key('per-app-removed:curl')), findsOneWidget);
      expect(summary(tester), 'Not saved: − curl · target of curl');
      await tester.tap(find.byKey(const Key('per-app-restore:curl')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('per-app-restore:curl')), findsNothing);
      expect(find.text('Selected apps · 2'), findsOneWidget);
      expect(summary(tester), 'Not saved: target of curl');
      await pick(tester, 'per-app-target:children:curl', 'Follow routing rules');
      expect(bar, findsNothing);
    });

    testWidgets('a saved app the host does not list stays in Add apps when '
        'unchecked', (tester) async {
      await _showPageEditor(
        tester,
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['ghost.exe'],
        ),
        apps: [
          {'name': 'Kettle', 'process': 'kettle.exe'},
        ],
      );
      await _tapAll(tester, ['Add apps']);
      expect(tagOf('ghost.exe', 'In list'), findsOneWidget);
      await _tapAll(tester, ['ghost.exe']);
      expect(tagOf('ghost.exe', 'Will be removed on save'), findsOneWidget);
      expect(summary(tester), 'Not saved: − ghost.exe');
      await _tapAll(tester, ['ghost.exe']);
      expect(tagOf('ghost.exe', 'In list'), findsOneWidget);
      expect(bar, findsNothing);
    });

    testWidgets('a saved target that names the mode\'s own reads as saved '
        'again when chosen back', (tester) async {
      await _showPageEditor(
        tester,
        const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['steam.exe'],
          perAppTargets: {'steam.exe': 'direct'},
        ),
      );
      const target = 'per-app-target:steam.exe';
      await pick(tester, target, 'Block');
      expect(select(tester, target).borderColor, isNotNull);
      await pick(tester, target, 'Direct');
      expect(select(tester, target).borderColor, isNull);
      expect(bar, findsNothing);
    });

    const reconnects =
        'Saving reconnects the apps whose route changes. Other apps keep '
        'their connections.';
    const restarts =
        'Saving restarts the connection for a few seconds; open connections '
        'drop.';
    for (final (platform, vpnMode, connected, cost) in [
      ('windows', true, false, null),
      ('windows', true, true, reconnects),
      ('linux', true, true, reconnects),
      ('macos', true, true, restarts),
      ('windows', false, true, restarts),
    ]) {
      testWidgets('it says what saving costs: $platform, VPN mode $vpnMode, '
          'connected $connected', (tester) async {
        await _showPageEditor(
          tester,
          TunnelSettings(
            xrayTunEnabled: vpnMode,
            perAppMode: 'bypass',
            perAppProcesses: const ['curl'],
          ),
          platform: platform,
          connected: connected,
        );
        await pick(tester, 'per-app-routing-mode', 'Only selected');
        expect(bar, findsOneWidget);
        final line = find.byKey(const Key('per-app-save-cost'));
        if (cost == null) {
          expect(line, findsNothing);
        } else {
          expect(tester.widget<Text>(line).data, cost);
        }
      });
    }
  });

  group('shared perAppRouting golden fixture parity', () {
    final fixture =
        jsonDecode(
              File(
                'native/elarni-domain/tests/fixtures/per_app_routing.json',
              ).readAsStringSync(),
            )
            as Map<String, Object?>;
    final cases = (fixture['cases']! as List)
        .map((item) => Map<String, Object?>.from(item! as Map))
        .toList();

    test('fixture covers all six perAppRouting operations', () {
      final ops = {
        for (final entry in cases) (entry['payload']! as Map)['op'],
      };
      expect(ops, {
        'validateProxy',
        'validateSettings',
        'encodeProfile',
        'decodeProfile',
        'deleteTargets',
        'remapTargets',
      });
    });

    test('replays validateProxy cases across sync and domain-backed helpers', () {
      final proxyCases = cases
          .where((entry) => (entry['payload']! as Map)['op'] == 'validateProxy')
          .toList();
      expect(proxyCases, isNotEmpty);
      for (final entry in proxyCases) {
        final name = entry['name']! as String;
        final payload = Map<String, Object?>.from(entry['payload']! as Map);
        final response = Map<String, Object?>.from(entry['response']! as Map);
        final settings = TunnelSettings(
          socksPort: payload['socksPort']! as int,
          httpPort: payload['httpPort']! as int,
          httpInboundEnabled: payload['httpInboundEnabled'] as bool? ?? false,
        );
        final text = payload['text']! as String;
        final expected = response['ok'] == true
            ? null
            : response['problem']! as String;
        expect(
          TunnelSettings.perAppProxyError(text, settings),
          expected,
          reason: '$name (sync)',
        );
        CatalogMap? sent;
        final actual = PerAppProfile.validateProxy(
          text,
          settings,
          domain: (op, req) {
            expect(op, 'perAppRouting', reason: name);
            sent = req;
            return response;
          },
        );
        expect(actual, expected, reason: '$name (domain)');
        expect(sent?['op'], 'validateProxy', reason: name);
        expect(sent?['text'], text, reason: name);
      }
    });

    test('replays validateSettings cases through PerAppProfile and DesktopProxy', () async {
      final settingsCases = cases
          .where(
            (entry) => (entry['payload']! as Map)['op'] == 'validateSettings',
          )
          .toList();
      expect(settingsCases, isNotEmpty);
      for (final entry in settingsCases) {
        final name = entry['name']! as String;
        final payload = Map<String, Object?>.from(entry['payload']! as Map);
        final response = Map<String, Object?>.from(entry['response']! as Map);
        final platform = payload['platform']! as String;
        final mode = payload['mode']! as String;
        final processes = (payload['processes']! as List).cast<String>();
        final targets = Map<String, String>.from(payload['targets']! as Map);
        final edited = payload['edited'] as bool? ?? false;
        final xrayTun = payload['xrayTunEnabled'] as bool? ?? true;
        final hasPorts = payload.containsKey('socksPort');
        final settings = hasPorts
            ? TunnelSettings(
                xrayTunEnabled: xrayTun,
                socksPort: payload['socksPort']! as int,
                httpPort: payload['httpPort']! as int,
                httpInboundEnabled:
                    payload['httpInboundEnabled'] as bool? ?? false,
              )
            : null;
        final profile = PerAppProfile(platform, mode, processes, targets);

        // Domain-backed validation matches the fixture response.
        final domainError = profile.validationErrorFor(
          settings,
          edited: edited,
          domain: (op, req) {
            expect(op, 'perAppRouting', reason: name);
            expect(req['op'], 'validateSettings', reason: name);
            return response;
          },
        );
        if (response['ok'] == true) {
          expect(domainError, isNull, reason: name);
        } else {
          expect(domainError, isNotNull, reason: name);
        }

        // Sync parity for non-Android-cleaning active-TUN cases.
        if (xrayTun &&
            payload['clean'] != true &&
            payload['selfPackage'] == null) {
          final syncError = profile.validationErrorFor(
            settings,
            edited: edited,
          );
          expect(
            syncError == null,
            response['ok'] == true,
            reason: '$name (sync parity)',
          );
          expect(syncError, domainError, reason: '$name (sync message)');
        }

        // DesktopProxy._validateSettings routes through Rust validateSettings.
        if (platform == 'windows' || platform == 'linux') {
          var revision = 1;
          var committed = DesktopCatalog.empty();
          final proxy = DesktopProxy(
            corePath: 'unused-core',
            domainPath: 'unused-domain',
            linux: platform == 'linux',
            catalogIO: (method, body) async {
              if (method == 'loadCatalog') {
                return {
                  'revision': '$revision',
                  'catalog': {'version': 1, 'committed': copyCatalog(committed)},
                };
              }
              if (method == 'saveCatalog') {
                committed = copyCatalog(
                  catalogMap(catalogMap(body['catalog'])['committed']),
                );
                return {'revision': '${++revision}'};
              }
              return {'revision': '$revision'};
            },
            platformIO: (_, _) async => {},
            domainSync: (op, req) {
              if (op == 'settingsPlan') return settingsPlanDomain(op, req);
              if (op == 'routePlan') return routePlanTestDomain(req);
              if (op == 'perAppRouting') {
                expect(req['op'], 'validateSettings', reason: name);
                expect(req['platform'], platform, reason: name);
                expect(req.containsKey('checkPlatformRules'), isFalse, reason: name);
                expect(req['mode'], mode, reason: name);
                expect(req['processes'], processes, reason: name);
                expect(req['targets'], targets, reason: name);
                return response;
              }
              throw StateError(op);
            },
          );
          addTearDown(proxy.dispose);
          final candidate = TunnelSettings(
            xrayTunEnabled: xrayTun,
            socksPort: payload['socksPort'] as int? ?? 10890,
            httpPort: payload['httpPort'] as int? ?? 10891,
            httpInboundEnabled: payload['httpInboundEnabled'] as bool? ?? false,
            perAppMode: mode,
            perAppProcesses: processes,
            perAppTargets: targets,
          );
          if (response['ok'] == true) {
            await proxy.control.updateTunnelSettings(candidate);
          } else if (response['cause'] == 'ownPort') {
            await expectLater(
              proxy.control.updateTunnelSettings(candidate),
              throwsA(
                isA<PlatformException>()
                    .having(
                      (error) => error.code,
                      'code',
                      'per_app_proxy_own_port',
                    )
                    .having(
                      (error) => error.details,
                      'details',
                      response['ownPortRules'],
                    ),
              ),
              reason: '$name (proxy ownPort)',
            );
          } else {
            await expectLater(
              proxy.control.updateTunnelSettings(candidate),
              throwsA(
                isA<PlatformException>().having(
                  (error) => error.code,
                  'code',
                  'invalid_settings',
                ),
              ),
              reason: '$name (proxy reject)',
            );
          }
        }
      }
    });

    test('replays encodeProfile and decodeProfile cases across sync and domain', () {
      for (final entry in cases) {
        final name = entry['name']! as String;
        final payload = Map<String, Object?>.from(entry['payload']! as Map);
        final response = Map<String, Object?>.from(entry['response']! as Map);
        if (payload['op'] == 'encodeProfile') {
          final profile = PerAppProfile(
            payload['platform']! as String,
            payload['mode']! as String,
            (payload['processes']! as List).cast<String>(),
            Map<String, String>.from(payload['targets']! as Map),
          );
          if (response['ok'] == true) {
            final viaDomain = profile.encode(
              domain: (op, req) {
                expect(op, 'perAppRouting', reason: name);
                expect(req['op'], 'encodeProfile', reason: name);
                return response;
              },
            );
            expect(viaDomain, response['text'], reason: name);
            expect(
              jsonDecode(profile.encode()),
              jsonDecode(viaDomain),
              reason: '$name (sync parity)',
            );
          } else {
            expect(
              () => profile.encode(domain: (_, _) => response),
              throwsFormatException,
              reason: '$name (domain)',
            );
            expect(
              profile.encode,
              throwsFormatException,
              reason: '$name (sync)',
            );
          }
        } else if (payload['op'] == 'decodeProfile') {
          final text = payload['text']! as String;
          final platform = payload['platform']! as String;
          final settings = payload.containsKey('socksPort')
              ? TunnelSettings(
                  socksPort: payload['socksPort']! as int,
                  httpPort: payload['httpPort']! as int,
                  httpInboundEnabled:
                      payload['httpInboundEnabled'] as bool? ?? false,
                )
              : null;
          if (response['ok'] == true) {
            final viaDomain = PerAppProfile.decode(
              text,
              platform: platform,
              settings: settings,
              domain: (op, req) {
                expect(op, 'perAppRouting', reason: name);
                expect(req['op'], 'decodeProfile', reason: name);
                return response;
              },
            );
            expect(viaDomain.platform, response['platform'], reason: name);
            expect(viaDomain.mode, response['mode'], reason: name);
            expect(viaDomain.processes, response['processes'], reason: name);
            expect(viaDomain.targets, response['targets'], reason: name);
            if (payload['clean'] != true) {
              final viaSync = PerAppProfile.decode(
                text,
                platform: platform,
                settings: settings,
              );
              expect(viaSync.processes, viaDomain.processes, reason: name);
              expect(viaSync.targets, viaDomain.targets, reason: name);
            }
          } else {
            expect(
              () => PerAppProfile.decode(
                text,
                platform: platform,
                settings: settings,
                domain: (_, _) => response,
              ),
              throwsFormatException,
              reason: '$name (domain)',
            );
            if (payload['clean'] != true) {
              expect(
                () => PerAppProfile.decode(
                  text,
                  platform: platform,
                  settings: settings,
                ),
                throwsFormatException,
                reason: '$name (sync)',
              );
            }
          }
        }
      }
    });

    test('replays deleteTargets and remapTargets through DesktopCatalog without dropping keys', () {
      for (final entry in cases) {
        final name = entry['name']! as String;
        final payload = Map<String, Object?>.from(entry['payload']! as Map);
        final response = Map<String, Object?>.from(entry['response']! as Map);
        if (payload['op'] == 'deleteTargets') {
          final targets = Map<String, String>.from(payload['targets']! as Map);
          final processes = (payload['processes'] as List?)?.cast<String>() ??
              targets.keys.toList();
          final deleted = (payload['deletedNodeIds']! as List).cast<String>();
          CatalogMap? sent;
          final catalog = DesktopCatalog(
            {
              ...DesktopCatalog.empty(),
              'settings': TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: processes,
                perAppTargets: targets,
              ).toMap(),
            },
            (method, _) async => throw StateError(method),
            (op, req) {
              expect(op, 'catalogMutation', reason: name);
              sent = req;
              return {
                'schemaVersion': 1,
                'selectedNodeId': null,
                'assignments': const <String, String>{},
                'perAppTargets': response['targets'],
                'automation': const <String, Object?>{
                  'enabled': false,
                  'nodeIds': <String>[],
                  'russianEntryNodeIds': <String>[],
                },
              };
            },
          );
          catalog.routePerAppTargetsInstead(deleted);
          expect(sent?['op'], 'reconcileCatalog', reason: name);
          expect(
            catalog.settings.perAppTargets,
            response['targets'],
            reason: name,
          );
          expect(
            catalog.settings.perAppTargets.keys.toSet(),
            targets.keys.toSet(),
            reason: '$name (never drops target key)',
          );
        } else if (payload['op'] == 'remapTargets') {
          final targets = Map<String, String>.from(payload['targets']! as Map);
          final processes = (payload['processes'] as List?)?.cast<String>() ??
              targets.keys.toList();
          CatalogMap? sent;
          final catalog = DesktopCatalog(
            {
              ...DesktopCatalog.empty(),
              'settings': TunnelSettings(
                xrayTunEnabled: true,
                perAppMode: 'bypass',
                perAppProcesses: processes,
                perAppTargets: targets,
              ).toMap(),
            },
            (method, _) async => throw StateError(method),
            (op, req) {
              if (op == 'catalogBackup') {
                sent = req;
                return {
                  'schemaVersion': 1,
                  'ok': true,
                  'error': null,
                  'sourceIdMap': const <String, String>{},
                  'shownNodeIdMap': const <String, String>{},
                  'allNodeIdMap': const <String, String>{},
                  'routeIdMap': const <String, String>{},
                  'routeProviderMap': const <String, String>{},
                  'assignments': const <String, String>{},
                  'manualRoutingSourceIds': const <String>[],
                  'selectedNodeId': null,
                  'restoredTargetNodeIds': const <String, String>{},
                  'remappedPerAppTargets': response['targets'],
                  'movedApps': response['moved'] ?? const <String>[],
                };
              }
              throw StateError(op);
            },
          );
          catalog.restoreBackup({
            'version': 1,
            'subscriptions': const <Object?>[],
            'routes': const <Object?>[],
            'assignments': const <String, Object?>{},
          });
          expect(sent?['op'], 'restorePlan', reason: name);
          expect(
            catalog.settings.perAppTargets,
            response['targets'],
            reason: name,
          );
          expect(
            catalog.settings.perAppTargets.keys.toSet(),
            targets.keys.toSet(),
            reason: '$name (never drops target key)',
          );
        }
      }
    });

    test('rejects invalid schemaVersion on every perAppRouting reply', () async {
      const profile = PerAppProfile('windows', 'bypass', ['steam.exe']);
      const settings = TunnelSettings(xrayTunEnabled: true);
      for (final badVersion in [null, 0, 2, '1', true, 1.5]) {
        CatalogMap badDomain(String op, CatalogMap req) => {
          'schemaVersion': badVersion,
          'ok': true,
          'changed': true,
          'targets': {'steam.exe': 'routing'},
          'text': '{}',
          'platform': 'windows',
          'mode': 'bypass',
          'processes': ['steam.exe'],
        };
        expect(
          () => PerAppProfile.validateProxy(
            'socks5://127.0.0.1:1080',
            settings,
            domain: badDomain,
          ),
          throwsFormatException,
          reason: 'validateProxy schemaVersion=$badVersion',
        );
        expect(
          () => profile.validationErrorFor(settings, domain: badDomain),
          throwsFormatException,
          reason: 'validationErrorFor schemaVersion=$badVersion',
        );
        expect(
          () => profile.encode(domain: badDomain),
          throwsFormatException,
          reason: 'encode schemaVersion=$badVersion',
        );
        expect(
          () => PerAppProfile.decode(
            profile.encode(),
            platform: 'windows',
            domain: badDomain,
          ),
          throwsFormatException,
          reason: 'decode schemaVersion=$badVersion',
        );

        final catalog = DesktopCatalog(
          {
            ...DesktopCatalog.empty(),
            'settings': const TunnelSettings(
              xrayTunEnabled: true,
              perAppMode: 'bypass',
              perAppProcesses: ['steam.exe'],
              perAppTargets: {'steam.exe': 'node:s1'},
            ).toMap(),
          },
          (method, _) async => throw StateError(method),
          badDomain,
        );
        expect(
          () => catalog.routePerAppTargetsInstead(['s1']),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'invalid_profile',
            ),
          ),
          reason: 'reconcileCatalog schemaVersion=$badVersion',
        );
        expect(
          () => catalog.restoreBackup({
            'version': 1,
            'subscriptions': const <Object?>[],
            'routes': const <Object?>[],
            'assignments': const <String, Object?>{},
          }),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'invalid_backup',
            ),
          ),
          reason: 'restorePlan schemaVersion=$badVersion',
        );

        var revision = 1;
        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          catalogIO: (method, _) async => {
            'revision': '$revision',
            'catalog': {'version': 1, 'committed': DesktopCatalog.empty()},
          },
          platformIO: (_, _) async => {},
          domainSync: (op, req) => switch (op) {
            'settingsPlan' => settingsPlanDomain(op, req),
            'routePlan' => routePlanTestDomain(req),
            _ => badDomain(op, req),
          },
        );
        addTearDown(proxy.dispose);
        await expectLater(
          proxy.control.updateTunnelSettings(
            const TunnelSettings(
              xrayTunEnabled: true,
              perAppMode: 'bypass',
              perAppProcesses: ['steam.exe'],
            ),
          ),
          throwsA(
            isA<PlatformException>().having(
              (error) => error.code,
              'code',
              'invalid_settings',
            ),
          ),
          reason: 'DesktopProxy._validateSettings schemaVersion=$badVersion',
        );
      }
    });
  });
}

/// Shows the editor of [platform] over [settings], with [clipboard] to paste,
/// [apps] in the app list, and [picked] for "Choose app file", or its
/// [pickError]; the result reads what Save saved.
Future<TunnelSettings? Function()> _showEditor(
  WidgetTester tester,
  String platform,
  TunnelSettings settings, {
  String? clipboard,
  List<Map<String, Object?>> apps = const [],
  List<String> picked = const [],
  PlatformException? pickError,
  Future<ProcessRuleChecks> Function(List<String> rules, {List<String> apps})?
  checkRules,
}) async {
  await tester.binding.setSurfaceSize(const Size(1000, 1100));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(
    DesktopIntegration.channel,
    (call) async => switch (call.method) {
      'routingApplications' => apps,
      'pickRoutingApplications' => switch (pickError) {
        final error? => throw error,
        null => [
          for (final process in picked) {'process': process},
        ],
      },
      _ => null,
    },
  );
  messenger.setMockMethodCallHandler(
    SystemChannels.platform,
    (call) async => call.method == 'Clipboard.getData' && clipboard != null
        ? {'text': clipboard}
        : null,
  );
  addTearDown(() {
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, null);
    messenger.setMockMethodCallHandler(SystemChannels.platform, null);
  });
  TunnelSettings? saved;
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: PerAppRoutingEditor(
            settings: settings,
            windows: platform == 'windows',
            linux: platform == 'linux',
            checkRules: checkRules,
            onSave: (value) async => saved = value,
          ),
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  return () => saved;
}

/// Shows the editor as the Routing page does: the page keeps the draft, a
/// save makes what it saved the saved settings, and [connected] says whether
/// the tunnel is up. [saving] holds a save until it completes. Returns what
/// was saved, in order.
Future<List<TunnelSettings>> _showPageEditor(
  WidgetTester tester,
  TunnelSettings settings, {
  String platform = 'windows',
  bool connected = false,
  List<Map<String, Object?>> apps = const [],
  Future<ProcessRuleChecks> Function(List<String> rules, {List<String> apps})?
  checkRules,
  Future<void> Function()? saving,
}) async {
  await tester.binding.setSurfaceSize(const Size(1000, 1400));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(
    DesktopIntegration.channel,
    (call) async => call.method == 'routingApplications' ? apps : null,
  );
  addTearDown(
    () => messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
  );
  final saves = <TunnelSettings>[];
  final draft = PerAppRoutingDraft(settings);
  var current = settings;
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: StatefulBuilder(
          builder: (context, setState) {
            draft.rebase(current);
            return SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: current,
                windows: platform == 'windows',
                linux: platform == 'linux',
                connected: connected,
                draft: draft,
                checkRules: checkRules,
                onSave: (value) async {
                  await saving?.call();
                  saves.add(value);
                  setState(() => draft.reset(current = value));
                },
              ),
            );
          },
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
  return saves;
}

/// Gives [process] the local proxy at [address] in the proxy dialog.
Future<void> _chooseProxy(
  WidgetTester tester,
  String process,
  String address,
) async {
  await tester.tap(find.byKey(Key('per-app-target:$process')));
  await tester.pumpAndSettle();
  await tester.tap(find.widgetWithText(MenuItemButton, 'Local proxy…').last);
  await tester.pumpAndSettle();
  await tester.enterText(
    fieldLabeled('Proxy address'),
    address,
  );
  await tester.tap(find.text('Use proxy'));
  await tester.pumpAndSettle();
}

/// Taps each button in turn; the tools open when one of theirs is next.
Future<void> _tapAll(WidgetTester tester, List<String> labels) async {
  for (final label in labels) {
    if (find.text(label).evaluate().isEmpty &&
        find.text('Profile & executable tools').evaluate().isNotEmpty) {
      await tester.ensureVisible(find.text('Profile & executable tools'));
      await tester.tap(find.text('Profile & executable tools'));
      await tester.pumpAndSettle();
    }
    await tester.ensureVisible(find.text(label));
    await tester.tap(find.text(label));
    await tester.pumpAndSettle();
  }
}
