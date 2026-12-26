import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/main.dart' show relaunchTarget;
import 'package:elarni/update_check.dart';
import 'elarni_app_test.dart' show openPerAppRouting, selectCategory, reveal;
import 'support/fake_tunnel_control.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const channel = DesktopIntegration.channel;

  test('readUpdateReply validates version, https URLs and asset bounds', () {
    final parsed = readUpdateReply({
      'version': '0.7.0',
      'url': 'https://mirror.example/elarni/0.7.0',
      'newer': true,
      'newerThanHeld': true,
      'assets': [
        {'name': 'Elarni.msi', 'url': 'https://mirror.example/a.msi'},
        {'name': 'http', 'url': 'http://mirror.example/b.msi'},
        {'name': '', 'url': 'https://mirror.example/c.msi'},
        'bad',
      ],
    });
    expect(parsed, isNotNull);
    expect(parsed!.version, '0.7.0');
    expect(parsed.url, 'https://mirror.example/elarni/0.7.0');
    expect(parsed.newer, isTrue);
    expect(parsed.newerThanHeld, isTrue);
    expect(parsed.assets, [
      (name: 'Elarni.msi', url: 'https://mirror.example/a.msi'),
    ]);
    final capped = readUpdateReply({
      'version': '0.7.0',
      'url': 'https://mirror.example/',
      'newer': true,
      'assets': [
        for (var i = 0; i < 250; i++)
          {'name': 'file$i', 'url': 'https://mirror.example/$i'},
      ],
    });
    expect(capped?.assets, hasLength(200));
    for (final bad in [
      <String, Object?>{},
      {'version': '', 'url': 'https://mirror.example/', 'newer': true},
      {'version': '0.7.0', 'url': 'http://mirror.example/', 'newer': true},
      {'version': '0.7.0', 'url': 'https://mirror.example/'},
    ]) {
      expect(readUpdateReply(bad), isNull, reason: '$bad');
    }
  });

  test('Windows and Linux open only an https release page', () async {
    final opened = <Object?>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (_, _) async => throw PlatformException(code: 'storage_busy'),
      platformIO: (method, payload) async {
        opened.add([method, payload['url']]);
        return {};
      },
    );
    addTearDown(proxy.dispose);
    await expectLater(
      proxy.control.openUpdateLink('http://mirror.example/elarni/'),
      throwsA(isA<PlatformException>()),
    );
    // The page needs no catalog, so a locked one does not stop it.
    await proxy.control.openUpdateLink('https://mirror.example/elarni/');
    expect(opened, [
      ['openURL', 'https://mirror.example/elarni/'],
    ]);
  });

  test(
    'the update commands reach the core without a catalog and keep its codes',
    () async {
      final requests = <List<Object?>>[];
      final replies = [
        '{"success":true,"data":{"kind":"msi","silent":true}}',
        '{"success":true,"data":{"version":"0.8.0","url":"https://mirror.example/0.8.0","newer":true,"newerThanHeld":true}}',
        '{"success":true,"data":{}}',
        '{"success":true,"data":{"refused":"update_signature_invalid"}}',
        '{"success":false,"error":"fetch_failed"}',
        '{"success":false,"error":"elevation_denied"}',
        '{"success":true,"data":{"exit":true}}',
      ];
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        startProcess: (_) async => _OneShotCore(
          requests,
          replies.isEmpty
              ? '{"success":false,"error":"unexpected"}'
              : replies.removeAt(0),
        ),
        catalogIO: (_, _) async =>
            throw PlatformException(code: 'storage_busy'),
        platformIO: (_, _) async => {},
      );
      addTearDown(proxy.dispose);
      expect(await proxy.control.updateStatus(), {
        'kind': 'msi',
        'silent': true,
      });
      await expectLater(
        proxy.control.checkUpdate('http://mirror.example/feed.json'),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'invalid_url',
          ),
        ),
      );
      await expectLater(
        proxy.request('checkUpdate', {
          'url': 'https://mirror.example/feed.json',
          'held': 7,
        }),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'invalid_request',
          ),
        ),
      );
      expect(
        await proxy.control.checkUpdate(
          'https://mirror.example/feed.json',
          held: '0.7.0',
        ),
        {
          'version': '0.8.0',
          'url': 'https://mirror.example/0.8.0',
          'newer': true,
          'newerThanHeld': true,
        },
      );
      await proxy.control.discardUpdate();
      const asset = (name: 'Elarni.msi', url: 'https://mirror.example/a.msi');
      expect(await proxy.control.downloadUpdate([asset]), {
        'refused': 'update_signature_invalid',
      });
      await expectLater(
        proxy.control.downloadUpdate([asset]),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'fetch_failed',
          ),
        ),
      );
      await expectLater(
        proxy.control.installUpdate(relaunch: true),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'elevation_denied',
          ),
        ),
      );
      expect(await proxy.control.installUpdate(relaunch: false), {
        'exit': true,
      });
      await expectLater(
        proxy.request('downloadUpdate', {'assets': 'https://mirror.example/'}),
        throwsA(isA<PlatformException>()),
      );
      expect(requests, [
        ['updateStatus', {}],
        [
          'checkUpdate',
          {'url': 'https://mirror.example/feed.json', 'held': '0.7.0'},
        ],
        ['discardUpdate', {}],
        [
          'downloadUpdate',
          {
            'assets': [
              {'name': 'Elarni.msi', 'url': 'https://mirror.example/a.msi'},
            ],
          },
        ],
        [
          'downloadUpdate',
          {
            'assets': [
              {'name': 'Elarni.msi', 'url': 'https://mirror.example/a.msi'},
            ],
          },
        ],
        [
          'installUpdate',
          {'relaunch': true},
        ],
        [
          'installUpdate',
          {'relaunch': false},
        ],
      ]);
    },
  );

  test(
    'a Linux restart starts the AppImage it runs from, otherwise its executable',
    () {
      // Linux paths whatever system runs the test: the file is asked for, not read.
      const image = '/home/user/Elarni.AppImage';
      const mount = '/tmp/.mount_ElarniX', executable = '$mount/elarni';
      String target(Map<String, String> environment, String executable) =>
          relaunchTarget(
            environment,
            executable,
            isFile: (path) => path == image,
          );
      expect(target({'APPIMAGE': image, 'APPDIR': mount}, executable), image);
      expect(
        target({'APPIMAGE': image, 'APPDIR': '$mount/'}, executable),
        image,
      );
      expect(target({}, '/opt/elarni/elarni'), '/opt/elarni/elarni');
      for (final environment in [
        // The image is gone, or this build does not run from it.
        {'APPIMAGE': '/home/user/missing', 'APPDIR': mount},
        {'APPIMAGE': image, 'APPDIR': '/tmp/.mount_Other'},
        {'APPIMAGE': image, 'APPDIR': '/tmp/.mount_Elarni'},
        {'APPIMAGE': image},
        {'APPIMAGE': 'Elarni.AppImage', 'APPDIR': mount},
      ])
        expect(
          target(environment, executable),
          executable,
          reason: '$environment',
        );
    },
  );

  group('the update notice', () {
    late List<String> stored;
    late FakeTunnelControl control;

    setUp(() {
      stored = ['{}'];
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'getPreferences') return stored.last;
        if (call.method == 'setPreferences')
          stored.add((call.arguments as Map)['json'] as String);
        return null;
      });
      control = FakeTunnelControl()
        ..systemInfoValue = {'appVersion': '0.3.6+9'}
        ..checkUpdateValue = const {
          'version': '0.4.0',
          'url': 'https://mirror.example/elarni/',
          'newer': true,
          'newerThanHeld': false,
        };
    });
    tearDown(() {
      messenger.setMockMethodCallHandler(channel, null);
    });

    testWidgets('stays off and silent until a feed is set', (tester) async {
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(control.checkedFeeds, isEmpty);
      expect(find.textContaining('is available'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('opens the release page, and Not now hides that version', (
      tester,
    ) async {
      stored = [
        jsonEncode({'updateFeedURL': 'https://mirror.example/feed.json'}),
      ];
      await HttpOverrides.runZoned(() async {
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: true),
        );
        await tester.pumpAndSettle();
      }, createHttpClient: (_) => throw StateError('direct Dart HTTP forbidden'));
      expect(control.checkedFeeds, [
        (url: 'https://mirror.example/feed.json', held: null),
      ]);
      const notice = 'Elarni 0.4.0 is available';
      expect(find.text(notice), findsOneWidget);
      expect(find.textContaining('You have 0.3.6+9'), findsOneWidget);
      await tester.tap(find.text('Download'));
      await tester.pumpAndSettle();
      expect(control.openedUpdateLinks, ['https://mirror.example/elarni/']);
      expect(find.text(notice), findsOneWidget);
      // The open local proxy's warning has its own Not now.
      final banner = find
          .ancestor(of: find.text(notice), matching: find.byType(DecoratedBox))
          .first;
      await tester.tap(
        find.descendant(of: banner, matching: find.text('Not now')),
      );
      await tester.pumpAndSettle();
      expect(find.text(notice), findsNothing);
      expect(
        find.text('Your local proxy accepts apps without a login'),
        findsOneWidget,
      );
      expect(jsonDecode(stored.last)['dismissedUpdate'], '0.4.0');
      // A restart keeps that version hidden; a newer one shows again.
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(find.text(notice), findsNothing);
      control.checkUpdateValue = const {
        'version': '0.4.1',
        'url': 'https://mirror.example/elarni/',
        'newer': true,
        'newerThanHeld': false,
      };
      await tester.pumpWidget(const SizedBox());
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(find.text('Elarni 0.4.1 is available'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('shows nothing for the running version or an unreadable feed', (
      tester,
    ) async {
      stored = [
        jsonEncode({'updateFeedURL': 'https://mirror.example/feed.json'}),
      ];
      control.checkUpdateValue = const {
        'version': '0.3.6',
        'url': 'https://mirror.example/elarni/',
        'newer': false,
        'newerThanHeld': false,
      };
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(control.checkedFeeds, hasLength(1));
      expect(find.textContaining('is available'), findsNothing);
      await tester.pumpWidget(const SizedBox());
      control.checkUpdateError = PlatformException(code: 'fetch_failed');
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(find.textContaining('is available'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('the feed is set in Settings, https only, and checked at once', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(const Size(1200, 2800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await selectCategory(tester, SettingsCategory.general);
      await reveal(tester, find.text('Update feed'));
      expect(find.text('Off'), findsOneWidget);
      final editFeed = find.descendant(
        of: find.widgetWithText(ElarniSelectTile, 'Update feed'),
        matching: find.widgetWithText(OutlinedButton, 'Edit'),
      );
      await tester.tap(editFeed);
      await tester.pumpAndSettle();
      final field = find.byKey(const Key('update-feed-url'));
      await tester.enterText(field, 'http://mirror.example/feed.json');
      await tester.tap(find.widgetWithText(FilledButton, 'Save'));
      await tester.pumpAndSettle();
      expect(
        find.text(
          'Enter an https:// address, or leave it empty to turn the check off.',
        ),
        findsOneWidget,
      );
      expect(stored, ['{}']);
      await tester.enterText(field, ' https://mirror.example/feed.json ');
      await tester.tap(find.widgetWithText(FilledButton, 'Save'));
      await tester.pumpAndSettle();
      expect(
        jsonDecode(stored.last)['updateFeedURL'],
        'https://mirror.example/feed.json',
      );
      expect(control.checkedFeeds, [
        (url: 'https://mirror.example/feed.json', held: null),
      ]);
      expect(find.text('https://mirror.example/feed.json'), findsOneWidget);
      expect(find.text('Elarni 0.4.0 is available'), findsOneWidget);
      // Clearing the address turns the check and its notice off.
      await tester.tap(editFeed);
      await tester.pumpAndSettle();
      await tester.enterText(field, '');
      await tester.tap(find.widgetWithText(FilledButton, 'Save'));
      await tester.pumpAndSettle();
      expect(jsonDecode(stored.last)['updateFeedURL'], '');
      expect(find.text('Elarni 0.4.0 is available'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });
  });

  group('installing an update', () {
    const feedURL = 'https://mirror.example/feed.json';
    const page = 'https://mirror.example/elarni/0.7.0';
    const assets = [
      (
        name: 'Elarni-0.7.0-x64.msi',
        url: 'https://mirror.example/elarni/Elarni-0.7.0-x64.msi',
      ),
      (name: 'SHA256SUMS', url: 'https://mirror.example/elarni/SHA256SUMS'),
    ];
    Map<String, Object?> releaseReply(
      String version, {
      bool newer = true,
      bool newerThanHeld = false,
    }) => {
      'version': version,
      'url': page.replaceAll('0.7.0', version),
      'newer': newer,
      'newerThanHeld': newerThanHeld,
      'assets': [
        for (final asset in assets)
          {
            'name': asset.name.replaceAll('0.7.0', version),
            'url': asset.url.replaceAll('0.7.0', version),
          },
      ],
    };
    const downloaded = {
      'version': '0.7.0',
      'name': 'Elarni-0.7.0-x64.msi',
      'silent': true,
    };
    late List<String> stored;
    late FakeTunnelControl control;
    late List<bool> quits;
    Map<String, Object?> saved() =>
        Map<String, Object?>.from(jsonDecode(stored.last) as Map);
    Future<void> quit({required bool restart}) async => quits.add(restart);

    setUp(() {
      stored = [
        jsonEncode({'updateFeedURL': feedURL}),
      ];
      quits = [];
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'getPreferences') return stored.last;
        if (call.method == 'setPreferences')
          stored.add((call.arguments as Map)['json'] as String);
        return null;
      });
      control = FakeTunnelControl()
        ..systemInfoValue = {'appVersion': '0.6.1'}
        ..checkUpdateValue = releaseReply('0.7.0')
        ..downloadUpdateValue = downloaded;
    });
    tearDown(() {
      messenger.setMockMethodCallHandler(channel, null);
    });

    // The desktop integration alone, as the app starts it on Windows and Linux.
    Future<DesktopIntegration> start({
      Future<bool> Function()? beforeQuit,
    }) async {
      final desktop = DesktopIntegration()
        ..updateControl = control
        ..onQuit = quit
        ..beforeQuit = beforeQuit;
      addTearDown(desktop.dispose);
      await desktop.load();
      desktop.appVersion = '0.6.1';
      await pumpEventQueue();
      return desktop;
    }

    // An install shows a moving progress bar, so these pump instead of settling.
    Future<void> settle(WidgetTester tester) async {
      for (var i = 0; i < 10; i++)
        await tester.pump(const Duration(milliseconds: 50));
    }

    test(
      'a newer release downloads by itself and waits for the next start',
      () async {
        control.updateStatusValue = {'kind': 'msi', 'silent': true};
        final desktop = await start();
        expect(control.updateStatusCalls, 1);
        expect(control.downloadedAssets, [assets]);
        expect(desktop.updateStage, UpdateStage.ready);
        expect(desktop.updateVersion, '0.7.0');
        expect(desktop.updateSupport, (kind: 'msi', silent: true));
        // A new check neither asks the core again nor downloads twice.
        desktop.appVersion = '0.6.1+1';
        await pumpEventQueue();
        expect(control.updateStatusCalls, 1);
        expect(control.downloadedAssets, hasLength(1));
        expect(control.installRelaunches, isEmpty);
        expect(quits, isEmpty);
      },
    );

    test(
      'with automatic installs off, Install downloads and installs',
      () async {
        stored = [
          jsonEncode({'updateFeedURL': feedURL, 'autoUpdate': false}),
        ];
        control.updateStatusValue = {'kind': 'msi', 'silent': false};
        Object? reconnect;
        control.onInstallUpdate = () async =>
            reconnect = saved()['reconnectAfterUpdate'];
        final desktop = await start();
        expect(desktop.autoUpdate, isFalse);
        expect(control.downloadedAssets, isEmpty);
        expect(desktop.updateStage, UpdateStage.none);
        expect(desktop.updateInstallable, isTrue);
        await desktop.installUpdate(reconnect: true);
        expect(control.downloadedAssets, [assets]);
        expect(control.installRelaunches, [true]);
        // Saved before the installer ran, for the build it starts.
        expect(reconnect, isTrue);
        expect(quits, [false]);
        expect(desktop.updateStage, UpdateStage.installing);
      },
    );

    test(
      'a silent package waiting at start installs once, saved before it runs',
      () async {
        control.updateStatusValue = {
          'kind': 'msi',
          'silent': true,
          'ready': '0.7.0',
        };
        Object? attempted;
        control.onInstallUpdate = () async =>
            attempted = saved()['updateAttempted'];
        await start();
        expect(control.installRelaunches, [true]);
        expect(attempted, '0.7.0');
        expect(quits, [false]);
        expect(control.downloadedAssets, isEmpty);
      },
    );

    test(
      'silent startup install runs when prepared and skips when tunnel is active or connecting',
      () async {
        // Prepared (selected idle server) still installs silently at startup.
        control.phase = 'prepared';
        control.updateStatusValue = {
          'kind': 'msi',
          'silent': true,
          'ready': '0.7.0',
        };
        await start();
        expect(control.installRelaunches, [true]);
        expect(quits, [false]);

        // Active/connecting states must never be cut by a silent startup install.
        for (final busyPhase in [
          'connecting',
          'connected',
          'reconnecting',
          'reasserting',
        ]) {
          stored = [jsonEncode({'updateFeedURL': feedURL})];
          quits.clear();
          control = FakeTunnelControl()
            ..phase = busyPhase
            ..updateStatusValue = {
              'kind': 'msi',
              'silent': true,
              'ready': '0.7.0',
            };
          final desktop = await start();
          expect(
            control.installRelaunches,
            isEmpty,
            reason: 'must not cut $busyPhase tunnel',
          );
          expect(quits, isEmpty, reason: 'must not quit during $busyPhase');
          expect(desktop.updateStage, UpdateStage.ready);
          expect(saved()['updateAttempted'], isNot('0.7.0'));
        }

        // Becoming busy during beforeQuit aborts the silent install on recheck.
        stored = [jsonEncode({'updateFeedURL': feedURL})];
        quits.clear();
        control = FakeTunnelControl()
          ..phase = 'prepared'
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          };
        final desktop = await start(
          beforeQuit: () async {
            control.phase = 'connecting';
            return true;
          },
        );
        expect(control.installRelaunches, isEmpty);
        expect(quits, isEmpty);
        expect(desktop.updateStage, UpdateStage.ready);
        expect(saved()['updateAttempted'], isNot('0.7.0'));
      },
    );

    test(
      'a package that needs approval, or a tried one, waits for Install',
      () async {
        for (final (status, attempted) in [
          ({'kind': 'msi', 'silent': false, 'ready': '0.7.0'}, ''),
          ({'kind': 'deb', 'silent': false, 'ready': '0.7.0'}, ''),
          ({'kind': 'msi', 'silent': true, 'ready': '0.7.0'}, '0.7.0'),
        ]) {
          stored = [
            jsonEncode({
              'updateFeedURL': feedURL,
              'updateAttempted': attempted,
            }),
          ];
          control = FakeTunnelControl()..updateStatusValue = status;
          final desktop = await start();
          expect(control.installRelaunches, isEmpty, reason: '$status');
          expect(desktop.updateStage, UpdateStage.ready, reason: '$status');
          expect(control.downloadedAssets, isEmpty, reason: '$status');
        }
      },
    );

    // The Windows helper cannot tell the app it ended for the install that another installer was
    // running. The app it starts again finds the package still there.
    test('an Install that did not go through is not repeated by itself', () async {
      control
        ..phase = 'connected'
        ..updateStatusValue = {'kind': 'msi', 'silent': true, 'ready': '0.7.0'}
        ..installUpdateValue = const {'exit': true};
      final before = await start();
      control.phase = 'disconnected';
      await before.installUpdate(reconnect: false);
      expect(control.installRelaunches, [true]);
      expect(quits, [false]);

      final after = await start();
      expect(control.installRelaunches, [true]);
      expect(quits, [false]);
      expect(after.updateStage, UpdateStage.ready);
      await after.installUpdate(reconnect: false);
      expect(control.installRelaunches, [true, true]);
    });

    // N3-69: Not now hid the notice, and the next start installed the release.
    test(
      'Not now keeps a downloaded release from installing by itself',
      () async {
        for (final kind in ['msi', 'appimage']) {
          stored = [
            jsonEncode({'updateFeedURL': feedURL, 'dismissedUpdate': '0.7.0'}),
          ];
          quits = [];
          control = FakeTunnelControl()
            ..updateStatusValue = {
              'kind': kind,
              'silent': true,
              'ready': '0.7.0',
            }
            ..installUpdateValue = kind == 'msi'
                ? const {'exit': true}
                : const {'restart': true};
          final desktop = await start();
          expect(control.installRelaunches, isEmpty, reason: kind);
          expect(quits, isEmpty, reason: kind);
          expect(saved()['updateAttempted'], isNot('0.7.0'), reason: kind);
          expect(desktop.updateStage, UpdateStage.ready, reason: kind);
          expect(desktop.updateVersion, '0.7.0', reason: kind);
          // The feed still names it: nothing installs on a later check either.
          desktop.appVersion = '0.6.1+1';
          await pumpEventQueue();
          expect(control.installRelaunches, isEmpty, reason: kind);
          // Update, from the window, still installs it.
          await desktop.installUpdate(reconnect: false);
          expect(control.installRelaunches, [true], reason: kind);
        }
      },
    );

    test(
      'Not now stops the download of that release; the next one downloads',
      () async {
        for (final (kind, dismissed) in [
          ('msi', '0.7.0'),
          ('appimage', '0.7.0+1'),
        ]) {
          stored = [
            jsonEncode({
              'updateFeedURL': feedURL,
              'dismissedUpdate': dismissed,
            }),
          ];
          control = FakeTunnelControl()
            ..systemInfoValue = {'appVersion': '0.6.1'}
            ..checkUpdateValue = releaseReply('0.7.0')
            ..updateStatusValue = {'kind': kind, 'silent': true}
            ..downloadUpdateValue = downloaded
            ..installUpdateValue = kind == 'msi'
                ? const {'exit': true}
                : const {'restart': true};
          final desktop = await start();
          expect(desktop.dismissedUpdate, '0.7.0', reason: kind);
          expect(desktop.availableUpdate?.version, '0.7.0', reason: kind);
          expect(control.downloadedAssets, isEmpty, reason: kind);
          expect(control.installRelaunches, isEmpty, reason: kind);
          expect(desktop.updateStage, UpdateStage.none, reason: kind);
          control.checkUpdateValue = releaseReply('0.7.1');
          control.downloadUpdateValue = {...downloaded, 'version': '0.7.1'};
          desktop.appVersion = '0.6.1+1';
          await pumpEventQueue();
          expect(control.downloadedAssets, hasLength(1), reason: kind);
          expect(
            control.installRelaunches,
            kind == 'appimage' ? [true] : isEmpty,
            reason: kind,
          );
          expect(
            desktop.updateStage,
            kind == 'appimage' ? UpdateStage.installed : UpdateStage.ready,
            reason: kind,
          );
          expect(desktop.updateVersion, '0.7.1', reason: kind);
        }
        // A legacy dismissed version with +build also stops an already-staged
        // AppImage from installing at start.
        stored = [
          jsonEncode({'updateFeedURL': feedURL, 'dismissedUpdate': '0.7.0+1'}),
        ];
        control = FakeTunnelControl()
          ..systemInfoValue = {'appVersion': '0.6.1'}
          ..checkUpdateValue = releaseReply('0.7.0')
          ..updateStatusValue = {
            'kind': 'appimage',
            'silent': true,
            'ready': '0.7.0',
          }
          ..installUpdateValue = const {'restart': true};
        final staged = await start();
        expect(staged.dismissedUpdate, '0.7.0');
        expect(staged.updateStage, UpdateStage.ready);
        expect(control.downloadedAssets, isEmpty);
        expect(control.installRelaunches, isEmpty);
      },
    );

    test(
      'legacy persisted feed URLs (userinfo, port 65536, multibyte >2048 bytes) clear cleanly without disabling preferences',
      () async {
        final multibyteFeed = 'https://mirror.example/${'\u044f' * 1020}';
        expect(multibyteFeed.length, lessThanOrEqualTo(2048));
        expect(utf8.encode(multibyteFeed).length, greaterThan(2048));
        for (final legacyFeed in [
          'https://user@mirror.example/feed.json',
          'https://mirror.example:65536/feed.json',
          multibyteFeed,
        ]) {
          stored = [
            jsonEncode({
              'language': 'ru',
              'updateFeedURL': legacyFeed,
            }),
          ];
          control.checkedFeeds.clear();
          final desktop = await start();
          expect(desktop.available, isTrue, reason: legacyFeed);
          expect(desktop.error, isNull, reason: legacyFeed);
          expect(desktop.language, 'ru', reason: legacyFeed);
          expect(desktop.updateFeedURL, '', reason: legacyFeed);
          expect(control.checkedFeeds, isEmpty, reason: legacyFeed);
          await expectLater(
            desktop.update(updateFeedURL: legacyFeed),
            throwsArgumentError,
            reason: legacyFeed,
          );
          await desktop.update(updateFeedURL: feedURL);
          await pumpEventQueue();
          expect(desktop.updateFeedURL, feedURL, reason: legacyFeed);
          expect(saved()['updateFeedURL'], feedURL, reason: legacyFeed);
          expect(
            control.checkedFeeds,
            [(url: feedURL, held: null)],
            reason: legacyFeed,
          );
        }
      },
    );

    test(
      'Not now during an AppImage download holds back only that version',
      () async {
        final downloading = Completer<void>();
        control
          ..updateStatusValue = {'kind': 'appimage', 'silent': true}
          ..installUpdateValue = {'restart': true}
          ..onDownloadUpdate = () => downloading.future;
        final desktop = await start();
        expect(desktop.updateStage, UpdateStage.downloading);
        await desktop.update(dismissedUpdate: '0.7.0');
        downloading.complete();
        await pumpEventQueue();
        expect(desktop.updateStage, UpdateStage.ready);
        expect(control.installRelaunches, isEmpty);
        // The downloaded release does not hide the next one, which swaps by itself.
        control.checkUpdateValue = releaseReply('0.7.1', newerThanHeld: true);
        control.downloadUpdateValue = {...downloaded, 'version': '0.7.1'};
        desktop.appVersion = '0.6.1+1';
        await pumpEventQueue();
        expect(control.checkedFeeds.last.held, '0.7.0');
        expect(control.downloadedAssets, hasLength(2));
        expect(control.installRelaunches, [true]);
        expect(desktop.updateStage, UpdateStage.installed);
        expect(desktop.updateVersion, '0.7.1');
        expect(quits, isEmpty);
      },
    );

    // PR #145 review: a feed that named an older release (mirror lag, a
    // rollback) dropped the put-off one and downloaded the older over it.
    test(
      'Not now on a downloaded release gives way to a newer one, not an older',
      () async {
        for (final kind in ['msi', 'appimage']) {
          stored = [
            jsonEncode({'updateFeedURL': feedURL, 'dismissedUpdate': '0.7.1'}),
          ];
          quits = [];
          control = FakeTunnelControl()
            ..checkUpdateValue = releaseReply('0.7.0', newerThanHeld: false)
            ..updateStatusValue = {
              'kind': kind,
              'silent': true,
              'ready': '0.7.1',
            }
            ..installUpdateValue = kind == 'msi'
                ? const {'exit': true}
                : const {'restart': true};
          final desktop = await start();
          expect(desktop.availableUpdate?.version, '0.7.0', reason: kind);
          expect(control.downloadedAssets, isEmpty, reason: kind);
          expect(control.installRelaunches, isEmpty, reason: kind);
          expect(desktop.updateStage, UpdateStage.ready, reason: kind);
          expect(desktop.updateVersion, '0.7.1', reason: kind);
          // A release newer than the put-off one downloads in its place.
          control.checkUpdateValue = releaseReply('0.7.2', newerThanHeld: true);
          control.downloadUpdateValue = {...downloaded, 'version': '0.7.2'};
          desktop.appVersion = '0.6.1+1';
          await pumpEventQueue();
          expect(control.checkedFeeds.last.held, '0.7.1', reason: kind);
          expect(control.downloadedAssets, hasLength(1), reason: kind);
          expect(
            control.downloadedAssets.single.first.name,
            'Elarni-0.7.2-x64.msi',
            reason: kind,
          );
          expect(desktop.updateVersion, '0.7.2', reason: kind);
        }
      },
    );

    // PR #145 review: Not now during a download held a newer release the
    // check saw meanwhile until the next day's check.
    for (final afterDownload in [false, true]) {
      test(
        'a newer release seen while the put-off one downloads downloads next '
        '(Not now ${afterDownload ? 'after' : 'during'} the download)',
        () async {
          final first = Completer<void>();
          control
            ..updateStatusValue = {'kind': 'msi', 'silent': true}
            // The core answers with the version of the release it was handed.
            ..onDownloadUpdate = () async {
              final version = control.downloadedAssets.last.first.name.split(
                '-',
              )[1];
              control.downloadUpdateValue = {...downloaded, 'version': version};
              if (version == '0.7.0') await first.future;
            };
          final desktop = await start();
          expect(desktop.updateStage, UpdateStage.downloading);
          expect(desktop.updateVersion, '0.7.0');
          if (!afterDownload) await desktop.update(dismissedUpdate: '0.7.0');
          control.checkUpdateValue = releaseReply('0.7.1', newerThanHeld: true);
          desktop.appVersion = '0.6.1+1';
          await pumpEventQueue();
          expect(control.checkedFeeds.last.held, '0.7.0');
          expect(desktop.availableUpdate?.version, '0.7.1');
          expect(control.downloadedAssets, hasLength(1));
          first.complete();
          await pumpEventQueue();
          if (afterDownload) {
            // Not held: the downloaded release stays ready until Not now.
            expect(desktop.updateStage, UpdateStage.ready);
            expect(desktop.updateVersion, '0.7.0');
            expect(control.downloadedAssets, hasLength(1));
            await desktop.update(dismissedUpdate: '0.7.0');
            await pumpEventQueue();
          }
          expect(control.downloadedAssets, hasLength(2));
          expect(
            control.downloadedAssets.last.first.name,
            'Elarni-0.7.1-x64.msi',
          );
          expect(desktop.updateStage, UpdateStage.ready);
          expect(desktop.updateVersion, '0.7.1');
          expect(control.installRelaunches, isEmpty);
        },
      );
    }

    testWidgets('Home offers Install for a package that was tried at start', (
      tester,
    ) async {
      stored = [
        jsonEncode({'updateFeedURL': feedURL, 'updateAttempted': '0.7.0'}),
      ];
      control.updateStatusValue = {
        'kind': 'msi',
        'silent': true,
        'ready': '0.7.0',
      };
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(control.installRelaunches, isEmpty);
      expect(find.text('Elarni 0.7.0 is ready to install'), findsOneWidget);
      expect(find.text('Install'), findsOneWidget);
      expect(find.text('Download'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });

    test(
      'an AppImage swaps by itself and runs the new build after a restart',
      () async {
        control
          ..updateStatusValue = {'kind': 'appimage', 'silent': true}
          ..installUpdateValue = {'restart': true};
        final desktop = await start();
        expect(control.downloadedAssets, [assets]);
        expect(control.installRelaunches, [true]);
        expect(desktop.updateStage, UpdateStage.installed);
        expect(quits, isEmpty);
        await desktop.restartForUpdate(reconnect: true);
        expect(saved()['reconnectAfterUpdate'], isTrue);
        expect(quits, [true]);
      },
    );

    test(
      'an install that ends the app asks the window first, and a refused one stays ready with nothing stored',
      () async {
        control.updateStatusValue = {'kind': 'msi', 'silent': true};
        var allow = false, asks = 0;
        final desktop = await start(
          beforeQuit: () async {
            asks++;
            return allow;
          },
        );
        // The download asks nothing.
        expect(desktop.updateStage, UpdateStage.ready);
        expect(asks, 0);
        var notified = 0;
        desktop.addListener(() => notified++);
        final writes = stored.length;
        await desktop.installUpdate(reconnect: true);
        expect(asks, 1);
        expect(control.installRelaunches, isEmpty);
        expect(desktop.updateStage, UpdateStage.ready);
        expect(stored, hasLength(writes));
        expect(quits, isEmpty);
        expect(notified, greaterThan(0));
        // Allowed, it installs as before.
        allow = true;
        await desktop.installUpdate(reconnect: true);
        expect(asks, 2);
        expect(control.installRelaunches, [true]);
        expect(saved()['reconnectAfterUpdate'], isTrue);
        expect(quits, [false]);
        expect(desktop.updateStage, UpdateStage.installing);
      },
    );

    test(
      'the automatic AppImage swap asks nothing; Restart asks, and a refused one keeps the build waiting',
      () async {
        control
          ..updateStatusValue = {'kind': 'appimage', 'silent': true}
          ..installUpdateValue = {'restart': true};
        var asks = 0;
        Future<bool> Function() answer = () async => false;
        final desktop = await start(
          beforeQuit: () {
            asks++;
            return answer();
          },
        );
        expect(control.installRelaunches, [true]);
        expect(desktop.updateStage, UpdateStage.installed);
        expect(asks, 0);
        final writes = stored.length;
        await desktop.restartForUpdate(reconnect: true);
        expect(asks, 1);
        expect(quits, isEmpty);
        expect(desktop.updateStage, UpdateStage.installed);
        expect(stored, hasLength(writes));
        // A step that fails lets the restart go on.
        answer = () async => throw StateError('window gone');
        await desktop.restartForUpdate(reconnect: true);
        expect(asks, 2);
        expect(quits, [true]);
        expect(saved()['reconnectAfterUpdate'], isTrue);
      },
    );

    testWidgets('an installed AppImage offers Restart on Home', (tester) async {
      control
        ..updateStatusValue = {'kind': 'appimage', 'silent': true}
        ..installUpdateValue = {'restart': true};
      await tester.pumpWidget(
        ElarniApp(tunnelControl: control, linux: true, onQuit: quit),
      );
      await tester.pumpAndSettle();
      expect(find.text('Elarni 0.7.0 is installed'), findsOneWidget);
      expect(find.text('Restart Elarni to use it.'), findsOneWidget);
      expect(quits, isEmpty);
      await tester.tap(find.text('Restart'));
      await tester.pumpAndSettle();
      expect(quits, [true]);
      expect(saved()['reconnectAfterUpdate'], isNot(isTrue));
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('a refused download leaves the release page link', (
      tester,
    ) async {
      control
        ..updateStatusValue = {'kind': 'msi', 'silent': true}
        ..downloadUpdateValue = const {'refused': 'update_unsigned'};
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(control.downloadedAssets, hasLength(1));
      expect(find.text('Elarni 0.7.0 is available'), findsOneWidget);
      expect(find.textContaining('You have 0.6.1'), findsOneWidget);
      expect(find.text('Install'), findsNothing);
      await tester.tap(find.text('Download'));
      await tester.pumpAndSettle();
      expect(control.openedUpdateLinks, [page]);
      await tester.pumpWidget(const SizedBox());
    });

    test('a refused download is not tried again in this run', () async {
      control
        ..updateStatusValue = {'kind': 'msi', 'silent': true}
        ..downloadUpdateValue = const {'refused': 'update_unsigned'};
      final desktop = await start();
      expect(desktop.updateStage, UpdateStage.none);
      expect(desktop.updateInstallable, isFalse);
      // Saving the feed checks it again; the refused version stays refused.
      await desktop.update(updateFeedURL: feedURL);
      await pumpEventQueue();
      expect(desktop.availableUpdate?.version, '0.7.0');
      expect(control.downloadedAssets, hasLength(1));
      expect(control.discardUpdateCalls, 0);
      await desktop.installUpdate(reconnect: false);
      expect(control.downloadedAssets, hasLength(1));
      expect(control.installRelaunches, isEmpty);
    });

    test(
      'a download the network cut waits an hour; Install tries it now',
      () async {
        control
          ..updateStatusValue = {'kind': 'msi', 'silent': true}
          ..downloadUpdateError = PlatformException(code: 'cancelled');
        final desktop = await start();
        expect(desktop.updateStage, UpdateStage.none);
        expect(desktop.updateInstallable, isTrue);
        expect(control.downloadedAssets, hasLength(1));
        // The periodic check does not download again within the hour.
        await desktop.checkForUpdate();
        await pumpEventQueue();
        expect(control.downloadedAssets, hasLength(1));
        control.downloadUpdateError = null;
        await desktop.installUpdate(reconnect: false);
        expect(control.downloadedAssets, hasLength(2));
        expect(control.installRelaunches, [true]);
        expect(quits, [false]);
      },
    );

    test(
      'a cancelled approval or a busy installer waits for Install again; a failed install stops',
      () async {
        control
          ..updateStatusValue = {'kind': 'msi', 'silent': false}
          ..installUpdateError = PlatformException(code: 'elevation_denied');
        final desktop = await start();
        expect(desktop.updateStage, UpdateStage.ready);
        await desktop.installUpdate(reconnect: true);
        expect(desktop.updateStage, UpdateStage.ready);
        expect(desktop.reconnectAfterUpdate, isFalse);
        expect(saved()['reconnectAfterUpdate'], isFalse);
        control.installUpdateError = PlatformException(
          code: desktopFailureCode('update_busy', runtime: false),
        );
        await desktop.installUpdate(reconnect: true);
        expect(desktop.updateStage, UpdateStage.ready);
        expect(desktop.updateInstallable, isTrue);
        expect(saved()['reconnectAfterUpdate'], isFalse);
        control.installUpdateError = PlatformException(code: 'update_failed');
        await desktop.installUpdate(reconnect: true);
        expect(control.installRelaunches, [true, true, true]);
        expect(desktop.updateStage, UpdateStage.failed);
        expect(desktop.updateInstallable, isFalse);
        expect(saved()['reconnectAfterUpdate'], isFalse);
        expect(quits, isEmpty);
      },
    );

    testWidgets('a failed install points to the release page', (tester) async {
      control.updateStatusValue = {
        'kind': 'msi',
        'silent': true,
        'failed': '0.7.0',
      };
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(control.downloadedAssets, isEmpty);
      expect(find.text('Elarni 0.7.0 is available'), findsOneWidget);
      expect(
        find.text(
          'Elarni 0.7.0 could not be installed. Download it from the release page.',
        ),
        findsOneWidget,
      );
      expect(find.text('Install'), findsNothing);
      await tester.tap(find.text('Download'));
      await tester.pumpAndSettle();
      expect(control.openedUpdateLinks, [page]);
      await tester.pumpWidget(const SizedBox());
    });

    test('a failed install holds back only its own version', () async {
      control.updateStatusValue = {
        'kind': 'msi',
        'silent': true,
        'failed': '0.6.9',
      };
      final desktop = await start();
      expect(control.downloadedAssets, [assets]);
      expect(desktop.updateStage, UpdateStage.ready);
      expect(desktop.updateVersion, '0.7.0');
    });

    test('the app connects once after an update that asked it to', () async {
      stored = [
        jsonEncode({'reconnectAfterUpdate': true}),
      ];
      final actions = <String>[];
      final desktop = DesktopIntegration()..onAction = actions.add;
      addTearDown(desktop.dispose);
      await desktop.load();
      await pumpEventQueue();
      expect(actions, ['connect']);
      expect(saved()['reconnectAfterUpdate'], isFalse);
      expect(desktop.reconnectAfterUpdate, isFalse);
      desktop.onAction = actions.add;
      expect(actions, ['connect']);
      // The page may take the action only after the preferences loaded.
      stored = [
        jsonEncode({'reconnectAfterUpdate': true}),
      ];
      final later = DesktopIntegration();
      addTearDown(later.dispose);
      await later.load();
      await pumpEventQueue();
      final laterActions = <String>[];
      later.onAction = laterActions.add;
      later.onAction = laterActions.add;
      expect(laterActions, ['connect']);
      expect(saved()['reconnectAfterUpdate'], isFalse);
      // Without the request nothing connects.
      final plain = DesktopIntegration()..onAction = laterActions.add;
      addTearDown(plain.dispose);
      await plain.load();
      await pumpEventQueue();
      expect(laterActions, ['connect']);
    });

    testWidgets(
      'the connect after an update waits for the tunnel state to load',
      (tester) async {
        stored = [
          jsonEncode({'reconnectAfterUpdate': true}),
        ];
        // The preferences load before the core answers, as at a real start.
        final answer = Completer<void>();
        control.onState = () async {
          await answer.future;
          return control.phase;
        };
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: true),
        );
        await tester.pump(const Duration(milliseconds: 100));
        expect(saved()['reconnectAfterUpdate'], isFalse);
        expect(control.connectCalls, 0);
        answer.complete();
        await tester.pumpAndSettle();
        expect(control.connectCalls, 1);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'macOS reads the feed through the core, keeps the release page link and skips install status',
      (tester) async {
        control.updateStatusValue = {
          'kind': 'msi',
          'silent': true,
          'ready': '0.7.0',
        };
        await tester.pumpWidget(ElarniApp(tunnelControl: control));
        await tester.pumpAndSettle();
        expect(control.checkedFeeds, [(url: feedURL, held: null)]);
        expect(control.updateStatusCalls, 0);
        expect(control.discardUpdateCalls, 0);
        expect(control.downloadedAssets, isEmpty);
        expect(control.installRelaunches, isEmpty);
        expect(find.text('Elarni 0.7.0 is available'), findsOneWidget);
        expect(find.text('Download'), findsOneWidget);
        expect(find.text('Install'), findsNothing);
        await tester.pumpWidget(const SizedBox());
      },
    );

    for (final connected in [false, true])
      testWidgets(
        'Install on Home asks to reconnect only while connected ($connected)',
        (tester) async {
          control
            ..phase = connected ? 'connected' : 'disconnected'
            ..updateStatusValue = {'kind': 'msi', 'silent': false};
          Object? reconnect;
          control.onInstallUpdate = () async =>
              reconnect = saved()['reconnectAfterUpdate'];
          await tester.pumpWidget(
            ElarniApp(tunnelControl: control, windows: true, onQuit: quit),
          );
          await tester.pumpAndSettle();
          expect(find.text('Elarni 0.7.0 is ready to install'), findsOneWidget);
          expect(
            find.textContaining('The VPN reconnects after the update.'),
            connected ? findsOneWidget : findsNothing,
          );
          expect(control.installRelaunches, isEmpty);
          await tester.tap(find.text('Install'));
          await settle(tester);
          expect(control.installRelaunches, [true]);
          expect(reconnect == true, connected);
          expect(quits, [false]);
          expect(find.text('Installing Elarni 0.7.0…'), findsOneWidget);
          expect(find.byType(LinearProgressIndicator), findsOneWidget);
          expect(find.text('Install'), findsNothing);
          await tester.pumpWidget(const SizedBox());
        },
      );

    testWidgets(
      'an Install that ends the app asks about the per-app list edited during its download, and a refused save keeps the release waiting',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 1100));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        stored = [
          jsonEncode({'updateFeedURL': feedURL, 'autoUpdate': false}),
        ];
        messenger.setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'getPreferences') return stored.last;
          if (call.method == 'setPreferences')
            stored.add((call.arguments as Map)['json'] as String);
          if (call.method == 'routingApplications')
            return [
              {'name': 'Example Browser', 'process': 'browser.exe'},
            ];
          return null;
        });
        final downloading = Completer<void>();
        control.updateStatusValue = {'kind': 'msi', 'silent': false};
        control.onDownloadUpdate = () => downloading.future;
        control.onUpdate = (_) async =>
            throw PlatformException(code: 'rejected');
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: true,
            onQuit: quit,
            quitGate: QuitGate(),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Install'));
        await settle(tester);
        expect(control.downloadedAssets, [assets]);
        // The list is edited while the release downloads.
        await openPerAppRouting(tester);
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Example Browser'));
        await tester.pumpAndSettle();
        downloading.complete();
        await tester.pumpAndSettle();
        // Asked as a quit asks; Save is refused.
        expect(find.text('Save changes?'), findsOneWidget);
        expect(control.installRelaunches, isEmpty);
        await tester.tap(find.byKey(const Key('per-app-leave-save')));
        await tester.pumpAndSettle();
        expect(control.installRelaunches, isEmpty);
        expect(quits, isEmpty);
        expect(find.textContaining('draft is kept'), findsOneWidget);
        expect(find.byKey(const Key('per-app-back')), findsOneWidget);
        expect(find.text('Example Browser'), findsOneWidget);
        // Saved on the way to Home, the release still waits for Install.
        control.onUpdate = null;
        await tester.tap(find.byKey(const Key('nav-home')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('per-app-leave-save')));
        await tester.pumpAndSettle();
        expect(control.settings.perAppProcesses, ['browser.exe']);
        expect(find.text('Elarni 0.7.0 is ready to install'), findsOneWidget);
        await tester.tap(find.text('Install'));
        await settle(tester);
        expect(control.installRelaunches, [true]);
        expect(quits, [false]);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'the automatic install switch shows only where Elarni replaces itself',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1200, 2800));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        Future<void> openUpdates() async {
          await tester.tap(find.byKey(const Key('nav-settings')));
          await tester.pumpAndSettle();
          await selectCategory(tester, SettingsCategory.general);
          await reveal(tester, find.text('Update feed'));
        }

        const label = 'Install updates automatically';
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: true),
        );
        await tester.pumpAndSettle();
        await openUpdates();
        expect(find.text(label), findsNothing);
        await tester.pumpWidget(const SizedBox());

        stored = [
          jsonEncode({'updateFeedURL': feedURL, 'autoUpdate': false}),
        ];
        control.updateStatusValue = {'kind': 'msi', 'silent': true};
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: true),
        );
        await tester.pumpAndSettle();
        await openUpdates();
        final toggle = find.descendant(
          of: find.widgetWithText(ElarniSwitchTile, label),
          matching: find.byType(ElarniSwitch),
        );
        expect(tester.widget<ElarniSwitch>(toggle).value, isFalse);
        expect(control.downloadedAssets, isEmpty);
        // Turning it on looks for the release at once.
        await tester.tap(find.text(label));
        await tester.pumpAndSettle();
        expect(saved()['autoUpdate'], isTrue);
        expect(control.downloadedAssets, [assets]);
        expect(tester.widget<ElarniSwitch>(toggle).value, isTrue);
        await tester.tap(find.text(label));
        await tester.pumpAndSettle();
        expect(saved()['autoUpdate'], isFalse);
        await tester.pumpWidget(const SizedBox());
      },
    );
    test('isHttpsURL rejects userinfo, whitespace, control characters, and quotes', () {
      expect(isHttpsURL('https://example.com/release.json'), isTrue);
      expect(isHttpsURL('https://mirror.example:000443/feed.json'), isTrue);
      for (final bad in [
        'https://user:pass@example.com/release.json',
        'https://user@example.com/release.json',
        'https://example.com/a b',
        'https://example.com/a\nb',
        'https://example.com/a\rb',
        'https://example.com/a\tb',
        'https://example.com/a"b',
        "https://example.com/a'b",
        'https://example.com/a\x00b',
        'http://example.com/release.json',
        r'https:/\mirror.example:65536/feed?next=https://host/',
        r'https:/\mirror.example:+80/feed?next=https://host/',
        r'https:/\mirror.example:0x50/feed?next=https://host/',
        r'https://mirror.example\evil:443/feed.json',
      ]) {
        expect(isHttpsURL(bad), isFalse, reason: bad);
      }
    });

    test(
      'silent startup install serializes reserveIdleUpdate before saving updateAttempted',
      () async {
        final savedPrefs = <Map<String, Object?>>[];
        final control = FakeTunnelControl()
          ..checkUpdateValue = releaseReply('0.8.0')
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.8.0',
          };
        final desktop = DesktopIntegration()..updateControl = control;
        addTearDown(desktop.dispose);
        messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
          call,
        ) async {
          if (call.method == 'getPreferences') {
            return jsonEncode({'updateFeedURL': 'https://updates.example/feed'});
          }
          if (call.method == 'setPreferences') {
            savedPrefs.add(
              Map<String, Object?>.from(
                jsonDecode((call.arguments as Map)['json'] as String) as Map,
              ),
            );
          }
          return null;
        });

        // 1. Refuse reservation: must NOT save updateAttempted or install.
        control.onReserveIdleUpdate = () async => false;
        await desktop.load();
        desktop.appVersion = '0.7.0';
        await pumpEventQueue();
        expect(control.checkedFeeds, [
          (url: 'https://updates.example/feed', held: '0.8.0'),
        ]);
        expect(control.reserveIdleUpdateCalls, 1);
        expect(control.installRelaunches, isEmpty);
        expect(
          savedPrefs.where((p) => p['updateAttempted'] == '0.8.0'),
          isEmpty,
        );

        // 2. When idle reservation succeeds, updateAttempted is saved AFTER
        //    acquiring reservation and installUpdate runs.
        final events = <String>[];
        control.onReserveIdleUpdate = () async {
          events.add('reserve');
          return true;
        };
        control.onInstallUpdate = () async {
          events.add('install');
        };
        messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
          call,
        ) async {
          if (call.method == 'getPreferences') {
            return jsonEncode({'updateFeedURL': 'https://updates.example/feed'});
          }
          if (call.method == 'setPreferences') {
            final decoded = Map<String, Object?>.from(
              jsonDecode((call.arguments as Map)['json'] as String) as Map,
            );
            if (decoded['updateAttempted'] == '0.8.0') {
              events.add('store_attempted');
            }
            savedPrefs.add(decoded);
          }
          return null;
        });
        final desktop2 = DesktopIntegration()
          ..updateControl = control
          ..onQuit = ({required bool restart}) async {
            events.add('quit:$restart');
          };
        addTearDown(desktop2.dispose);
        await desktop2.load();
        desktop2.appVersion = '0.7.0';
        await pumpEventQueue();
        expect(events, ['reserve', 'store_attempted', 'install', 'quit:false']);
      },
    );

    test(
      'changing or clearing updateFeedURL discards staged package, clears refusals, and blocks stale auto-install',
      () async {
        // Simulate on-disk staged state cleared by discardUpdate().
        control.updateStatusValue = {
          'kind': 'msi',
          'silent': true,
          'ready': '0.7.0',
        };
        control.onDiscardUpdate = () async {
          control.updateStatusValue = const {'kind': 'msi', 'silent': true};
        };
        control.phase = 'connected';
        final desktop = await start();
        expect(desktop.updateStage, UpdateStage.ready);
        expect(desktop.updateVersion, '0.7.0');

        // Switching to a new feed whose check fails clears memory + disk state.
        control.checkUpdateError = PlatformException(code: 'fetch_failed');
        await desktop.update(
          updateFeedURL: 'https://other.example/latest.json',
        );
        await pumpEventQueue();
        expect(control.discardUpdateCalls, 1);
        expect(desktop.updateStage, UpdateStage.none);
        expect(desktop.updateVersion, isNull);
        expect(desktop.availableUpdate, isNull);

        // Next start reads cleared disk state and does not auto-install.
        control.phase = 'disconnected';
        final restarted = await start();
        expect(restarted.updateStage, UpdateStage.none);
        expect(control.installRelaunches, isEmpty);

        // Clearing the feed also discards staged packages and clears refusals.
        stored = [jsonEncode({'updateFeedURL': feedURL})];
        control = FakeTunnelControl()
          ..checkUpdateValue = releaseReply('0.7.0')
          ..updateStatusValue = {'kind': 'msi', 'silent': true}
          ..downloadUpdateValue = const {'refused': 'update_unsigned'};
        final refusedDesktop = await start();
        expect(refusedDesktop.updateInstallable, isFalse);
        await refusedDesktop.update(updateFeedURL: '');
        await pumpEventQueue();
        expect(control.discardUpdateCalls, 1);
        expect(refusedDesktop.updateStage, UpdateStage.none);
        // Switching to a new feed retries the version instead of keeping old refusals.
        control.downloadUpdateValue = downloaded;
        await refusedDesktop.update(
          updateFeedURL: 'https://fresh.example/latest.json',
        );
        await pumpEventQueue();
        expect(control.downloadedAssets, hasLength(2));
        expect(refusedDesktop.updateStage, UpdateStage.ready);
      },
    );

    test(
      'in-flight _readUpdateStatus and _download cannot resurrect a package after feed change',
      () async {
        // 1. In-flight updateStatus completes after updateFeedURL changes.
        final statusGate = Completer<void>();
        control.updateStatusValue = {
          'kind': 'msi',
          'silent': true,
          'ready': '0.7.0',
        };
        control.onUpdateStatus = () => statusGate.future;
        final desktop = DesktopIntegration()
          ..updateControl = control
          ..onQuit = quit;
        addTearDown(desktop.dispose);
        await desktop.load();
        desktop.appVersion = '0.6.1';
        await pumpEventQueue();
        expect(control.updateStatusCalls, 1);

        control.checkUpdateError = PlatformException(code: 'fetch_failed');
        await desktop.update(
          updateFeedURL: 'https://other.example/latest.json',
        );
        statusGate.complete();
        await pumpEventQueue();
        expect(control.discardUpdateCalls, 1);
        expect(desktop.updateStage, UpdateStage.none);
        expect(desktop.updateVersion, isNull);
        expect(control.installRelaunches, isEmpty);

        // 2. In-flight download completes after updateFeedURL changes -> immediately discarded.
        stored = [jsonEncode({'updateFeedURL': feedURL})];
        final downloadGate = Completer<void>();
        control = FakeTunnelControl()
          ..checkUpdateValue = releaseReply('0.7.0')
          ..updateStatusValue = {'kind': 'msi', 'silent': true}
          ..downloadUpdateValue = downloaded
          ..onDownloadUpdate = () => downloadGate.future;
        final downloading = await start();
        expect(downloading.updateStage, UpdateStage.downloading);
        control.checkUpdateError = PlatformException(code: 'fetch_failed');
        await downloading.update(
          updateFeedURL: 'https://other.example/latest.json',
        );
        expect(control.discardUpdateCalls, 1);
        downloadGate.complete();
        await pumpEventQueue();
        expect(control.discardUpdateCalls, 2);
        expect(downloading.updateStage, UpdateStage.none);
        expect(downloading.updateVersion, isNull);
      },
    );

    test(
      'successful feed check with no newer release discards stale package; transient failure preserves it',
      () async {
        control
          ..phase = 'connected'
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          }
          ..checkUpdateError = PlatformException(code: 'fetch_failed');
        final desktop = await start();
        // Transient error on the same feed keeps staged package ready.
        expect(desktop.updateStage, UpdateStage.ready);
        expect(desktop.updateVersion, '0.7.0');
        expect(control.discardUpdateCalls, 0);

        // Successful feed check with newer == false discards stale staged package.
        control
          ..checkUpdateError = null
          ..checkUpdateValue = releaseReply('0.6.1', newer: false);
        desktop.appVersion = '0.6.1+1';
        await pumpEventQueue();
        expect(control.discardUpdateCalls, 1);
        expect(desktop.updateStage, UpdateStage.none);
        expect(desktop.updateVersion, isNull);
        expect(desktop.availableUpdate, isNull);
      },
    );

    test(
      'in-flight download invalidated by no-newer check on same feed is discarded across completion, refusal and error paths',
      () async {
        for (final outcome in ['complete', 'refused', 'error']) {
          stored = [jsonEncode({'updateFeedURL': feedURL})];
          quits.clear();
          final downloadGate = Completer<void>();
          control = FakeTunnelControl()
            ..checkUpdateValue = releaseReply('0.7.0')
            ..updateStatusValue = {'kind': 'msi', 'silent': true}
            ..downloadUpdateValue = outcome == 'refused'
                ? const {'refused': 'approval_required'}
                : downloaded
            ..downloadUpdateError = outcome == 'error'
                ? PlatformException(code: 'cancelled')
                : null
            ..onDownloadUpdate = () async {
              await downloadGate.future;
              // Simulate a signed package present on disk when the download settles.
              control.updateStatusValue = {
                'kind': 'msi',
                'silent': true,
                'ready': '0.7.0',
              };
            }
            ..onDiscardUpdate = () async {
              control.updateStatusValue = const {'kind': 'msi', 'silent': true};
            };
          final desktop = await start();
          expect(desktop.updateStage, UpdateStage.downloading, reason: outcome);

          // Re-saving the same URL returns newer: false while download is open.
          control.checkUpdateValue = releaseReply('0.6.1', newer: false);
          await desktop.update(updateFeedURL: feedURL);
          await pumpEventQueue();
          expect(control.discardUpdateCalls, 0, reason: outcome);
          expect(saved()['updateDiscardPending'], isTrue, reason: outcome);

          downloadGate.complete();
          await pumpEventQueue();
          expect(control.discardUpdateCalls, 1, reason: outcome);
          expect(desktop.updateStage, UpdateStage.none, reason: outcome);
          expect(desktop.updateVersion, isNull, reason: outcome);
          expect(saved()['updateDiscardPending'], isFalse, reason: outcome);

          // Fresh startup with unreachable feed does not recover or auto-install.
          control
            ..phase = 'disconnected'
            ..checkUpdateError = PlatformException(code: 'fetch_failed');
          final restarted = await start();
          expect(restarted.updateStage, UpdateStage.none, reason: outcome);
          expect(restarted.updateVersion, isNull, reason: outcome);
          expect(control.installRelaunches, isEmpty, reason: outcome);
        }
      },
    );

    test(
      'declined or failed install after feed clear, feed change, or no-newer reply discards package and never restores ready',
      () async {
        for (final (trigger, installError) in [
          ('feed clear', 'elevation_denied'),
          ('feed change', 'elevation_denied'),
          ('no-newer reply', 'elevation_denied'),
          ('feed clear failed marker', 'update_failed'),
        ]) {
          stored = [jsonEncode({'updateFeedURL': feedURL})];
          quits.clear();
          final installGate = Completer<void>();
          control = FakeTunnelControl()
            ..checkUpdateValue = releaseReply('0.7.0')
            ..updateStatusValue = {
              'kind': 'msi',
              'silent': false,
              'ready': '0.7.0',
            }
            ..installUpdateError = PlatformException(code: installError)
            ..onInstallUpdate = () async {
              await installGate.future;
              if (installError == 'update_failed') {
                control.updateStatusValue = const {
                  'kind': 'msi',
                  'silent': false,
                  'failed': '0.7.0',
                };
              }
            }
            ..onDiscardUpdate = () async {
              control.updateStatusValue = const {
                'kind': 'msi',
                'silent': false,
              };
            };
          final desktop = await start();
          expect(desktop.updateStage, UpdateStage.ready, reason: trigger);

          final installing = desktop.installUpdate(reconnect: true);
          await pumpEventQueue();
          expect(desktop.updateStage, UpdateStage.installing, reason: trigger);

          if (trigger == 'feed clear' || trigger == 'feed clear failed marker') {
            await desktop.update(updateFeedURL: '');
          } else if (trigger == 'feed change') {
            control.checkUpdateError = PlatformException(code: 'fetch_failed');
            await desktop.update(
              updateFeedURL: 'https://other.example/latest.json',
            );
          } else {
            control.checkUpdateValue = releaseReply('0.6.1', newer: false);
            desktop.appVersion = '0.6.1+1';
          }
          await pumpEventQueue();
          expect(control.discardUpdateCalls, 0, reason: trigger);
          expect(desktop.updateStage, UpdateStage.installing, reason: trigger);
          expect(saved()['updateDiscardPending'], isTrue, reason: trigger);

          final observedStages = <UpdateStage>[];
          desktop.addListener(() => observedStages.add(desktop.updateStage));
          installGate.complete();
          await installing;

          expect(control.discardUpdateCalls, 1, reason: trigger);
          expect(desktop.updateStage, UpdateStage.none, reason: trigger);
          expect(desktop.updateVersion, isNull, reason: trigger);
          expect(desktop.reconnectAfterUpdate, isFalse, reason: trigger);
          expect(saved()['updateDiscardPending'], isFalse, reason: trigger);
          expect(
            observedStages,
            isNot(anyElement(anyOf(UpdateStage.ready, UpdateStage.failed))),
            reason: '$trigger published $observedStages',
          );

          // Fresh startup sees clean cache and does not recover the invalidated package.
          control
            ..phase = 'disconnected'
            ..checkUpdateError = PlatformException(code: 'fetch_failed');
          final restarted = await start();
          expect(restarted.updateStage, UpdateStage.none, reason: trigger);
          expect(restarted.updateVersion, isNull, reason: trigger);
        }
      },
    );

    test(
      'canceled or failed discard persists pending flag and blocks stale startup install across restarts and legacy migration',
      () async {
        // 1. Canceled discard on feed change is honored before updateStatus on restart.
        final discardGate = Completer<void>();
        control = FakeTunnelControl()
          ..phase = 'connected'
          ..checkUpdateError = PlatformException(code: 'fetch_failed')
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          }
          ..onDiscardUpdate = () => discardGate.future;
        final desktop = DesktopIntegration()
          ..updateControl = control
          ..onQuit = quit;
        await desktop.load();
        desktop.appVersion = '0.6.1';
        await pumpEventQueue();
        expect(desktop.updateStage, UpdateStage.ready);
        await desktop.update(
          updateFeedURL: 'https://other.example/latest.json',
        );
        expect(saved()['updateFeedURL'], 'https://other.example/latest.json');
        expect(saved()['updateDiscardPending'], isTrue);
        expect(control.discardUpdateCalls, 1);
        // Dispose simulates app exit canceling the in-flight discard while 0.7.0 stays on disk.
        desktop.dispose();

        final events = <String>[];
        control = FakeTunnelControl()
          ..phase = 'disconnected'
          ..checkUpdateError = PlatformException(code: 'fetch_failed')
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          }
          ..onDiscardUpdate = () async {
            events.add('discard');
            control.updateStatusValue = const {'kind': 'msi', 'silent': true};
          }
          ..onUpdateStatus = () async {
            events.add('status');
          };
        final restarted = await start();
        expect(events, ['discard', 'status']);
        expect(restarted.updateStage, UpdateStage.none);
        expect(restarted.updateVersion, isNull);
        expect(control.installRelaunches, isEmpty);
        expect(saved()['updateDiscardPending'], isFalse);

        // 2. If discard continues to fail on restart, _readUpdateStatus still refuses to arm or install.
        stored = [
          jsonEncode({
            'updateFeedURL': 'https://other.example/latest.json',
            'updateDiscardPending': true,
          }),
        ];
        control = FakeTunnelControl()
          ..phase = 'disconnected'
          ..checkUpdateError = PlatformException(code: 'fetch_failed')
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          }
          ..discardUpdateError = PlatformException(code: 'update_failed');
        final stuck = await start();
        expect(control.discardUpdateCalls, greaterThanOrEqualTo(1));
        expect(stuck.updateStage, UpdateStage.none);
        expect(stuck.updateVersion, isNull);
        expect(control.installRelaunches, isEmpty);
        expect(saved()['updateDiscardPending'], isTrue);

        // 3. Legacy credentialed feed migration clears URL and discards staged package.
        stored = [
          jsonEncode({
            'updateFeedURL': 'https://user@mirror.example/feed.json',
          }),
        ];
        control = FakeTunnelControl()
          ..phase = 'disconnected'
          ..checkUpdateError = PlatformException(code: 'fetch_failed')
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          }
          ..discardUpdateError = PlatformException(code: 'update_failed');
        final migrated = await start();
        expect(migrated.updateFeedURL, '');
        expect(saved()['updateFeedURL'], '');
        expect(saved()['updateDiscardPending'], isTrue);
        expect(control.discardUpdateCalls, 1);
        expect(control.installRelaunches, isEmpty);

        // Next start completes the pending discard cleanly before trusting disk state.
        control = FakeTunnelControl()
          ..phase = 'disconnected'
          ..checkUpdateError = PlatformException(code: 'fetch_failed')
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          }
          ..onDiscardUpdate = () async {
            control.updateStatusValue = const {'kind': 'msi', 'silent': true};
          };
        final afterMigration = await start();
        expect(control.discardUpdateCalls, 1);
        expect(saved()['updateDiscardPending'], isFalse);
        await afterMigration.update(
          updateFeedURL: 'https://other.example/latest.json',
        );
        await pumpEventQueue();
        expect(afterMigration.updateStage, UpdateStage.none);
        expect(control.installRelaunches, isEmpty);

        // 4. Temporarily unavailable installer (update_unsupported / empty kind)
        // keeps pending discard persisted so a later restart discards the old MSI
        // before silent startup install can run.
        stored = [
          jsonEncode({
            'updateFeedURL': 'https://old.example/latest.json',
          }),
        ];
        control = FakeTunnelControl()
          ..phase = 'disconnected'
          ..checkUpdateError = PlatformException(code: 'fetch_failed')
          ..updateStatusValue = const {'kind': '', 'silent': false}
          ..discardUpdateError = PlatformException(code: 'update_unsupported');
        final unavailable = await start();
        await unavailable.update(
          updateFeedURL: 'https://new.example/latest.json',
        );
        await pumpEventQueue();
        expect(control.discardUpdateCalls, greaterThanOrEqualTo(1));
        expect(saved()['updateDiscardPending'], isTrue);

        final returnEvents = <String>[];
        control = FakeTunnelControl()
          ..phase = 'disconnected'
          ..checkUpdateError = PlatformException(code: 'fetch_failed')
          ..updateStatusValue = {
            'kind': 'msi',
            'silent': true,
            'ready': '0.7.0',
          }
          ..onDiscardUpdate = () async {
            returnEvents.add('discard');
            control.updateStatusValue = const {'kind': 'msi', 'silent': true};
          }
          ..onUpdateStatus = () async {
            returnEvents.add('status');
          };
        final recovered = await start();
        expect(returnEvents, ['discard', 'status']);
        expect(recovered.updateStage, UpdateStage.none);
        expect(recovered.updateVersion, isNull);
        expect(control.installRelaunches, isEmpty);
        expect(saved()['updateDiscardPending'], isFalse);
      },
    );
  });
}

// A core that answers one request with [reply] and exits.
final class _OneShotCore implements Process {
  _OneShotCore(this.requests, this.reply);
  final List<List<Object?>> requests;
  final String reply;
  final _output = StreamController<List<int>>();
  final _exit = Completer<int>();

  @override
  late final IOSink stdin = _Requests((line) {
    final request = jsonDecode(line) as Map;
    requests.add([request['method'], request['payload']]);
    _output.add(utf8.encode('$reply\n'));
    kill();
  });
  @override
  Stream<List<int>> get stdout => _output.stream;
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  Future<int> get exitCode => _exit.future;
  @override
  int get pid => 1;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) {
    if (!_exit.isCompleted) {
      _exit.complete(0);
      unawaited(_output.close());
    }
    return true;
  }
}

final class _Requests implements IOSink {
  _Requests(this._line);
  final void Function(String) _line;
  @override
  void writeln([Object? object = '']) => _line('$object');
  @override
  Future<void> flush() async {}
  @override
  Future<void> close() async {}
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
