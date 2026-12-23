import 'dart:async';
import 'dart:convert';

import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/routing_editor.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_overview.dart';
import 'package:elarni/routing_rules_editor.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'elarni_app_test.dart'
    show
        openNetworkRoutes,
        openPerAppRouting,
        openRoutingOverview,
        openSettings,
        reveal,
        selectCategory;
import 'interface_cleanup_test.dart' show routingFixture;
import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

class _UxTestControl extends FakeTunnelControl {
  bool failGeofileRefresh = false;
  bool failUpdateRouting = false;
  bool failRenameSubscription = false;
  bool failRenameNode = false;
  bool failUpdateNodeConfig = false;
  bool failUpdateSettings = false;
  Completer<String>? pendingConnect;

  @override
  Future<RoutingSnapshot> assignRoutingProfile(
    String subscriptionId,
    String? profileId, {
    bool enable = false,
  }) async {
    await super.assignRoutingProfile(subscriptionId, profileId, enable: enable);
    final nextAssignments = Map<String, String>.from(
      routingSnapshot.assignments,
    );
    if (profileId == null) {
      nextAssignments.remove(subscriptionId);
    } else {
      nextAssignments[subscriptionId] = profileId;
    }
    routingSnapshot = RoutingSnapshot(
      profiles: routingSnapshot.profiles,
      assignments: nextAssignments,
    );
    return routingSnapshot;
  }

  @override
  Future<RoutingSnapshot> refreshRoutingGeofiles(
    String id, {
    String? file,
  }) async {
    routingActions.add('refresh:$id:${file ?? 'all'}');
    if (failGeofileRefresh) throw PlatformException(code: 'fetch_failed');
    return routingSnapshot;
  }

  @override
  Future<RoutingSnapshot> updateRoutingProfile(
    String id,
    String content,
  ) async {
    if (failUpdateRouting) throw PlatformException(code: 'invalid_routing');
    return super.updateRoutingProfile(id, content);
  }

  @override
  Future<SubscriptionSnapshot> renameSubscription(
    String id,
    String? name,
  ) async {
    if (failRenameSubscription) throw PlatformException(code: 'rename_failed');
    return super.renameSubscription(id, name);
  }

  @override
  Future<SubscriptionSnapshot> renameNode(String nodeId, String name) async {
    if (failRenameNode) throw PlatformException(code: 'rename_failed');
    return super.renameNode(nodeId, name);
  }

  @override
  Future<SubscriptionSnapshot> updateNodeConfig(
    String nodeId,
    String content,
  ) async {
    if (failUpdateNodeConfig) throw PlatformException(code: 'invalid_config');
    return super.updateNodeConfig(nodeId, content);
  }

  @override
  Future<TunnelSettings> updateTunnelSettings(TunnelSettings value) async {
    if (failUpdateSettings) throw PlatformException(code: 'invalid_settings');
    return super.updateTunnelSettings(value);
  }

  @override
  Future<String> connect() async {
    if (pendingConnect case final completer?) return completer.future;
    return super.connect();
  }
}

Map<String, dynamic> _managedProfileJson() => {
  'Name': 'Managed',
  'RouteOrder': 'block-proxy-direct',
  'GlobalProxy': 'true',
  'RemoteDNSType': 'DoH',
  'RemoteDNSDomain': 'https://1.1.1.1/dns-query',
  'RemoteDNSIP': '1.1.1.1',
  'DomesticDNSType': 'DoU',
  'DomesticDNSIP': '77.88.8.8',
  'ManagedSources': [
    {
      'id': 'source-a',
      'url': 'https://lists.example/a.txt',
      'destination': 'block',
      'matchMode': 'subdomains',
    },
    {
      'id': 'source-b',
      'url': 'https://lists.example/b.txt',
      'destination': 'direct',
      'matchMode': 'exact',
    },
  ],
};

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  Future<void> mountApp(
    WidgetTester tester,
    FakeTunnelControl control, {
    bool windows = true,
    bool linux = false,
    DesktopIntegration? desktop,
    QuitGate? quitGate,
    Future<void> Function({required bool restart})? onQuit,
    Size size = const Size(1280, 1400),
  }) async {
    await tester.binding.setSurfaceSize(size);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      desktop == null
          ? ElarniApp(
              tunnelControl: control,
              windows: windows,
              linux: linux,
              quitGate: quitGate,
              onQuit: onQuit,
            )
          : MaterialApp(
              theme: elarniTheme(
                brightness: Brightness.light,
                accent: ElarniPalette.accents['evergreen']!,
                windows: windows,
              ),
              home: ElarniHome(
                tunnelControl: control,
                windows: windows,
                linux: linux,
                desktop: desktop,
                quitGate: quitGate,
              ),
            ),
    );
    await tester.pumpAndSettle();
  }

  group('1. Unassign routing profile on Routing tab', () {
    testWidgets(
      'profile menu unassigns the active profile and clears the view',
      (tester) async {
        final control = _UxTestControl()
          ..routingSnapshot = RoutingSnapshot(
            profiles: [
              routingFixture.profiles.single,
              RoutingProfile(
                id: 'other',
                name: 'Other rules',
                source: 'custom',
                edited: false,
                enabled: true,
                geofileStatus: 'ready',
                json: routingFixture.profiles.single.json,
              ),
            ],
            assignments: const {'group': 'route'},
          );
        await mountApp(tester, control);
        await openRoutingOverview(tester);

        // Viewing a non-assigned profile does not offer Stop using.
        await tester.tap(find.byKey(const Key('routing-profile-picker')));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(MenuItemButton, 'Other rules'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('routing-actions:other')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-unassign-profile')), findsNothing);
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();

        // Back on the assigned profile, Stop using unassigns it and shows hint.
        await tester.tap(find.byKey(const Key('routing-view-current')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
        await tester.pumpAndSettle();
        final unassign = find.byKey(const Key('routing-unassign-profile'));
        expect(unassign, findsOneWidget);
        expect(find.text('Stop using for Fixture'), findsOneWidget);
        await tester.tap(unassign);
        await tester.pumpAndSettle();

        expect(control.routingActions, ['assign:group:null']);
        expect(
          find.descendant(
            of: find.byKey(const Key('routing-profile-picker')),
            matching: find.text('No custom routing'),
          ),
          findsOneWidget,
        );
        expect(find.textContaining('No routing profile'), findsOneWidget);
        await tester.pumpWidget(const SizedBox());
      },
    );
  });

  group('2. Routing refresh (geofiles + ManagedSources) & source reorder', () {
    testWidgets(
      'refresh refreshes both geofiles and ManagedSources, including on managedError',
      (tester) async {
        final managedJson = jsonEncode(_managedProfileJson());
        final control = _UxTestControl()
          ..routingSnapshot = RoutingSnapshot(
            profiles: [
              RoutingProfile(
                id: 'managed',
                name: 'Managed profile',
                source: 'custom',
                edited: false,
                enabled: true,
                geofileStatus: 'ready',
                json: managedJson,
                managedError: 'HTTP 503',
              ),
              RoutingProfile(
                id: 'plain',
                name: 'Plain profile',
                source: 'custom',
                edited: false,
                enabled: true,
                geofileStatus: 'ready',
                json: routingFixture.profiles.single.json,
              ),
            ],
            assignments: const {'group': 'managed'},
          );
        await mountApp(tester, control);
        await openRoutingOverview(tester);

        // Problem note for managedError shows Refresh routing data and runs both.
        final note = find.byKey(const Key('routing-profile-problem'));
        final noteRefresh = find.descendant(
          of: note,
          matching: find.text('Refresh routing data'),
        );
        expect(noteRefresh, findsOneWidget);
        await tester.tap(noteRefresh);
        await tester.pumpAndSettle();
        expect(control.routingActions, [
          'refresh:managed:all',
          'lists:managed:all',
        ]);

        // Even when geofile refresh fails, managed lists are still refreshed.
        control.routingActions.clear();
        control.failGeofileRefresh = true;
        await tester.tap(find.byKey(const Key('routing-refresh-profile')));
        await tester.pumpAndSettle();
        expect(control.routingActions, [
          'refresh:managed:all',
          'lists:managed:all',
        ]);
        control.failGeofileRefresh = false;

        // A profile without ManagedSources refreshes geofiles only.
        control.routingActions.clear();
        await tester.tap(find.byKey(const Key('routing-profile-picker')));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(MenuItemButton, 'Plain profile'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('routing-refresh-profile')));
        await tester.pumpAndSettle();
        expect(control.routingActions, ['refresh:plain:all']);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'RoutingEditor reorders ManagedSources, reports/undoes order change cleanly',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1300, 1100));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final draft = RoutingEditorDraft();
        String? saved;
        final explain = RoutingExplainClient(
          StandaloneFakeRoutingExplain(),
        );
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: RoutingEditor(
                json: jsonEncode(_managedProfileJson()),
                explain: explain,
                draft: draft,
                initialSection: 2,
                overviewSettle: Duration.zero,
                onSave: (content) async {
                  saved = content;
                  return true;
                },
                onClose: (_) {},
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(draft.dirty, isFalse);
        expect(
          tester
              .widget<IconButton>(
                find.byKey(const ValueKey('routing-source-up:0')),
              )
              .onPressed,
          isNull,
        );
        expect(
          tester
              .widget<IconButton>(
                find.byKey(const ValueKey('routing-source-down:1')),
              )
              .onPressed,
          isNull,
        );

        final down0 = find.byKey(const ValueKey('routing-source-down:0'));
        await tester.ensureVisible(down0);
        await tester.tap(down0);
        await tester.pumpAndSettle();

        expect(draft.dirty, isTrue);
        expect(find.text('~ Downloaded lists order changed'), findsOneWidget);

        // Undo restores original order with zero phantom dirty state.
        await tester.tap(find.byKey(const ValueKey('routing-undo:0')));
        await tester.pumpAndSettle();
        expect(draft.dirty, isFalse);
        expect(find.text('~ Downloaded lists order changed'), findsNothing);

        // Move second item up and save.
        final up1 = find.byKey(const ValueKey('routing-source-up:1'));
        await tester.ensureVisible(up1);
        await tester.tap(up1);
        await tester.pumpAndSettle();
        expect(draft.dirty, isTrue);

        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        final decoded = jsonDecode(saved!) as Map<String, dynamic>;
        final sources = (decoded['ManagedSources'] as List).cast<Map>();
        expect(sources.map((s) => s['id']).toList(), ['source-b', 'source-a']);
      },
    );

    test(
      'routingDraft handles ManagedSources reorder and undo without phantom dirty state',
      () async {
        final client = RoutingExplainClient(
          StandaloneFakeRoutingExplain(),
        );
        final before = _managedProfileJson();
        final reordered = _managedProfileJson();
        final list = (reordered['ManagedSources'] as List).cast<Map>();
        reordered['ManagedSources'] = [list[1], list[0]];

        final changes = formatRoutingDraftChanges(
          (await client.routingDraftDescribe(before: (profile: before, policy: null), after: (profile: reordered, policy: null)))
              .changes,
        );
        expect(changes, hasLength(1));
        expect(changes.single.toString(), '~ Downloaded lists order changed');
        final reverted = (await client.routingDraftUndo(
          before: (profile: before, policy: null),
          after: (profile: reordered, policy: null),
          changeId: changes.single.id,
        )).profile;
        expect(reverted, equals(before));

        // Adding a source when before had no ManagedSources key: undo removes key.
        final withoutKey = Map<String, Object?>.from(before)
          ..remove('ManagedSources');
        final withOne = Map<String, Object?>.from(withoutKey)
          ..['ManagedSources'] = [
            {
              'id': 'added-1',
              'url': 'https://lists.example/new.txt',
              'destination': 'block',
              'matchMode': 'exact',
            },
          ];
        final addChanges = formatRoutingDraftChanges(
          (await client.routingDraftDescribe(
            before: (profile: withoutKey, policy: null),
            after: (profile: withOne, policy: null),
          )).changes,
        );
        expect(addChanges, hasLength(1));
        final afterUndo = (await client.routingDraftUndo(
          before: (profile: withoutKey, policy: null),
          after: (profile: withOne, policy: null),
          changeId: addChanges.single.id,
        )).profile;
        expect(afterUndo.containsKey('ManagedSources'), isFalse);
        expect(afterUndo, equals(withoutKey));
      },
    );
  });

  group('3. Inline errors in 5 modal dialogs', () {
    testWidgets(
      'all 5 dialogs show errors inline and leave no stale page banner on Cancel/Close',
      (tester) async {
        var failClipboard = false;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          if (call.method == 'Clipboard.setData' && failClipboard) {
            throw PlatformException(code: 'clipboard_failed');
          }
          return null;
        });
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        // A host that cannot mark a secret: the config is copied as text.
        messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          (_) async => null,
        );
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );

        final control = _UxTestControl()
          ..routingSnapshot = routingFixture
          ..failUpdateRouting = true
          ..failRenameSubscription = true
          ..failRenameNode = true
          ..failUpdateNodeConfig = true
          ..onSaveFile = (_) async => throw PlatformException(code: 'io_error');
        await mountApp(tester, control);

        // 3a. _editRouting (Edit JSON)
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit JSON'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.widgetWithText(FilledButton, 'Validate and save'),
        );
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text(
              'Routing change failed. The last working profile was kept.',
            ),
          ),
          findsOneWidget,
        );
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(find.byTooltip('Dismiss message'), findsNothing);

        // 3b. _showShared (Share routing profile: save failure & copy failure)
        await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Share routing profile'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('shared-save-text')));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text(
              'The file could not be saved. Choose a writable location and retry.',
            ),
          ),
          findsOneWidget,
        );
        failClipboard = true;
        await tester.tap(find.widgetWithText(FilledButton, 'Copy'));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Could not copy connection details.'),
          ),
          findsOneWidget,
        );
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        expect(find.byTooltip('Dismiss message'), findsNothing);

        // 3c. _renameSubscription
        await tester.tap(find.byKey(const Key('nav-subscriptions')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('subscription-actions:group')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Rename').last);
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Rename failed.'),
          ),
          findsOneWidget,
        );
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(find.byTooltip('Dismiss message'), findsNothing);

        // 3d. _renameNode
        await tester.longPress(
          find.descendant(
            of: find.byKey(const ValueKey('node:a')),
            matching: find.text('Node A'),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Rename server'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Rename failed.'),
          ),
          findsOneWidget,
        );
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(find.byTooltip('Dismiss message'), findsNothing);

        // 3e. _editNodeConfig (Copy failure + Save failure)
        await tester.longPress(
          find.descendant(
            of: find.byKey(const ValueKey('node:a')),
            matching: find.text('Node A'),
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('node-config:a')));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(OutlinedButton, 'Copy'));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Could not copy the config.'),
          ),
          findsOneWidget,
        );
        await tester.tap(
          find.widgetWithText(FilledButton, 'Validate and save'),
        );
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text(
              'Config not saved. It must be valid Xray JSON for one server.',
            ),
          ),
          findsOneWidget,
        );
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(find.byTooltip('Dismiss message'), findsNothing);

        await tester.pumpWidget(const SizedBox());
      },
    );
  });

  group('4. Settings > General > Updates undoes Not now lockout', () {
    const feedURL = 'https://mirror.example/feed.json';
    late List<String> stored;

    setUp(() {
      stored = [
        jsonEncode({'updateFeedURL': feedURL}),
      ];
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        if (call.method == 'getPreferences') return stored.last;
        if (call.method == 'setPreferences') {
          stored.add((call.arguments as Map)['json'] as String);
        }
        return null;
      });
    });

    tearDown(() {
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, null);
    });

    testWidgets(
      'dismissed download-only update still shows Download in Settings and clears dismissal',
      (tester) async {
        // The core reads the feed (checkUpdate).
        final control = FakeTunnelControl()
          ..systemInfoValue = {'appVersion': '0.3.6'}
          ..checkUpdateValue = const {
            'version': '0.4.0',
            'url': 'https://mirror.example/elarni/',
            'newer': true,
            'newerThanHeld': false,
          };
        await mountApp(tester, control);

        // Dismiss on Home.
        const notice = 'Elarni 0.4.0 is available';
        expect(find.text(notice), findsOneWidget);
        final banner = find
            .ancestor(
              of: find.text(notice),
              matching: find.byType(DecoratedBox),
            )
            .first;
        await tester.tap(
          find.descendant(of: banner, matching: find.text('Not now')),
        );
        await tester.pumpAndSettle();
        expect(find.text(notice), findsNothing);
        expect(jsonDecode(stored.last)['dismissedUpdate'], '0.4.0');

        // Still actionable in Settings > General > Updates.
        await openSettings(tester);
        await reveal(tester, find.byKey(const Key('settings-update-action')));
        final tile = find.byKey(const Key('settings-update-action'));
        expect(
          find.descendant(of: tile, matching: find.text(notice)),
          findsOneWidget,
        );
        final download = find.descendant(
          of: tile,
          matching: find.widgetWithText(FilledButton, 'Download'),
        );
        expect(download, findsOneWidget);
        await tester.tap(download);
        await tester.pumpAndSettle();

        expect(control.openedUpdateLinks, ['https://mirror.example/elarni/']);
        expect(jsonDecode(stored.last)['dismissedUpdate'], '');
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'dismissed installable update shows Install in Settings, clears dismissal, and installs',
      (tester) async {
        stored = [
          jsonEncode({'updateFeedURL': feedURL, 'dismissedUpdate': '0.7.0'}),
        ];
        final quits = <bool>[];
        final control = FakeTunnelControl()
          ..systemInfoValue = {'appVersion': '0.6.1'}
          ..checkUpdateValue = const {
            'version': '0.7.0',
            'url': 'https://mirror.example/elarni/0.7.0',
            'newer': true,
            'newerThanHeld': false,
            'assets': [
              {
                'name': 'Elarni-0.7.0-x64.msi',
                'url': 'https://mirror.example/elarni/Elarni-0.7.0-x64.msi',
              },
              {
                'name': 'SHA256SUMS',
                'url': 'https://mirror.example/elarni/SHA256SUMS',
              },
            ],
          }
          ..updateStatusValue = {'kind': 'msi', 'silent': true}
          ..downloadUpdateValue = {
            'version': '0.7.0',
            'name': 'Elarni-0.7.0-x64.msi',
            'silent': true,
          };
        await mountApp(
          tester,
          control,
          onQuit: ({required bool restart}) async => quits.add(restart),
        );

        // Hidden on Home and not auto-downloaded while dismissed.
        expect(find.text('Elarni 0.7.0 is available'), findsNothing);
        expect(control.downloadedAssets, isEmpty);

        // Visible with Install button in Settings > General > Updates.
        await openSettings(tester);
        await reveal(tester, find.byKey(const Key('settings-update-action')));
        final install = find.descendant(
          of: find.byKey(const Key('settings-update-action')),
          matching: find.widgetWithText(FilledButton, 'Install'),
        );
        expect(install, findsOneWidget);
        await tester.tap(install);
        for (var i = 0; i < 10; i++) {
          await tester.pump(const Duration(milliseconds: 50));
        }

        expect(jsonDecode(stored.last)['dismissedUpdate'], '');
        expect(control.downloadedAssets, hasLength(1));
        expect(control.installRelaunches, [true]);
        expect(quits, [false]);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'dismissed installed AppImage shows Restart in Settings and clears dismissal',
      (tester) async {
        final quits = <bool>[];
        final desktop = DesktopIntegration()
          ..available = true
          ..updateFeedURL = feedURL
          ..dismissedUpdate = '0.7.0'
          ..updateStage = UpdateStage.installed
          ..updateVersion = '0.7.0'
          ..onQuit = ({required bool restart}) async => quits.add(restart);
        addTearDown(desktop.dispose);
        await mountApp(
          tester,
          FakeTunnelControl(),
          linux: true,
          windows: false,
          desktop: desktop,
        );

        expect(find.text('Elarni 0.7.0 is installed'), findsNothing);
        await openSettings(tester);
        await reveal(tester, find.byKey(const Key('settings-update-action')));
        final restart = find.descendant(
          of: find.byKey(const Key('settings-update-action')),
          matching: find.widgetWithText(FilledButton, 'Restart'),
        );
        expect(restart, findsOneWidget);
        await tester.tap(restart);
        await tester.pumpAndSettle();

        expect(desktop.dismissedUpdate, '');
        expect(quits, [true]);
        await tester.pumpWidget(const SizedBox());
      },
    );

    test('saving update feed URL clears dismissedUpdate', () async {
      stored = [
        jsonEncode({'updateFeedURL': feedURL, 'dismissedUpdate': '0.7.0'}),
      ];
      final desktop = DesktopIntegration();
      addTearDown(desktop.dispose);
      await desktop.load();
      expect(desktop.dismissedUpdate, '0.7.0');
      await desktop.update(updateFeedURL: feedURL);
      expect(desktop.dismissedUpdate, '');
      expect(jsonDecode(stored.last)['dismissedUpdate'], '');
    });
  });

  group('5. RoutingOverview duplicate ValueKey crash', () {
    testWidgets(
      'renders duplicate managed URLs and duplicate site/IP rules without duplicate key errors',
      (tester) async {
        const dupUrl = 'https://lists.example/dup.txt';
        final profile = RoutingProfile(
          id: 'dup',
          name: 'Duplicates',
          source: 'custom',
          edited: false,
          enabled: true,
          geofileStatus: 'ready',
          json: jsonEncode({
            'DirectSites': ['192.0.2.1', 'geosite:youtube'],
            'DirectIp': ['192.0.2.1', 'geosite:youtube'],
            'ManagedSources': [
              {
                'id': '1',
                'url': dupUrl,
                'destination': 'block',
                'matchMode': 'exact',
              },
              {
                'id': '2',
                'url': dupUrl,
                'destination': 'block',
                'matchMode': 'subdomains',
              },
            ],
          }),
        );
        final explain = RoutingExplainClient(
          StandaloneFakeRoutingExplain(
            handler: (op, _) => op == 'routingOverview'
                ? {
                    'schemaVersion': 1,
                    'groups': [
                      {
                        'action': 'direct',
                        'rules': [
                          {
                            'text': '192.0.2.1',
                            'field': 'sites',
                            'label': {'kind': 'raw', 'value': '192.0.2.1'},
                            'list': null,
                            'inverted': false,
                            'plain': false,
                          },
                          {
                            'text': '192.0.2.1',
                            'field': 'ips',
                            'label': {'kind': 'raw', 'value': '192.0.2.1'},
                            'list': null,
                            'inverted': false,
                            'plain': false,
                          },
                          {
                            'text': 'geosite:youtube',
                            'field': 'sites',
                            'label': {'kind': 'raw', 'value': 'YouTube'},
                            'list': {
                              'kind': 'sites',
                              'code': 'youtube',
                              'count': 5,
                            },
                            'inverted': false,
                            'plain': false,
                          },
                          {
                            'text': 'geosite:youtube',
                            'field': 'ips',
                            'label': {'kind': 'raw', 'value': 'YouTube'},
                            'list': {
                              'kind': 'sites',
                              'code': 'youtube',
                              'count': 5,
                            },
                            'inverted': false,
                            'plain': false,
                          },
                        ],
                      },
                    ],
                    'managed': [
                      {'action': 'block', 'url': dupUrl},
                      {'action': 'block', 'url': dupUrl},
                    ],
                    'proxyFallback': true,
                    'domainStrategy': 'IPIfNonMatch',
                    'networkNote': null,
                    'dns': {
                      'resolvers': const [],
                      'second': null,
                      'hosts': const [],
                      'fakeDns': false,
                    },
                    'overlaps': const [],
                  }
                : null,
          ),
        );
        await tester.binding.setSurfaceSize(const Size(1200, 1400));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SingleChildScrollView(
                child: RoutingOverview(
                  explain: explain,
                  settings: const TunnelSettings(xrayTunEnabled: true),
                  desktopCore: true,
                  profiles: [profile],
                  assignedId: 'dup',
                  subscriptionName: 'Fixture',
                  servers: const [],
                  enabled: true,
                  onEditNetworkRoutes: () {},
                  onEditApps: () {},
                  onEditProfile: (_, {section = 0}) {},
                  onAssign: (_) {},
                  checkSettle: Duration.zero,
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(tester.takeException(), isNull);
        expect(
          find.byKey(const ValueKey('routing-overview-list:$dupUrl')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('routing-overview-list:$dupUrl#2')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('routing-overview-chip:192.0.2.1')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('routing-overview-chip:192.0.2.1#2')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('routing-overview-chip:geosite:youtube')),
          findsOneWidget,
        );
        expect(
          find.byKey(const ValueKey('routing-overview-chip:geosite:youtube#2')),
          findsOneWidget,
        );
      },
    );
  });

  group('6. Per-App sub-view navigation & Quit trap', () {
    testWidgets(
      'validation failure on navigation or quit returns from sub-view to main Per-App screen',
      (tester) async {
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
        final control = FakeTunnelControl()
          ..settings = const TunnelSettings(xrayTunEnabled: true);
        final quitGate = QuitGate();
        await mountApp(tester, control, quitGate: quitGate);

        await openPerAppRouting(tester);
        // Set active mode with 0 apps (invalid to save).
        await tester.tap(find.byKey(const Key('per-app-routing-mode')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.widgetWithText(MenuItemButton, 'Bypass selected'),
        );
        await tester.pumpAndSettle();

        // Enter Add apps sub-view -> navigate away -> returned to main view with error.
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('per-app-routing-mode')), findsNothing);
        expect(find.byKey(const Key('routing-back')), findsNothing);

        await tester.tap(find.byKey(const Key('nav-home')));
        await tester.pumpAndSettle();
        // Asked, Save is refused.
        await tester.tap(find.byKey(const Key('per-app-leave-save')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('per-app-routing-mode')), findsOneWidget);
        expect(find.byKey(const Key('routing-back')), findsOneWidget);
        expect(find.text('Discard all'), findsOneWidget);
        expect(
          find.text('Add at least one app, or set the mode to Off.'),
          findsOneWidget,
        );

        // Enter Help sub-view -> attempt Quit -> blocked & returned to main view.
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Profile & executable tools'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('How app routing works'));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('per-app-routing-mode')), findsNothing);

        final allowed = quitGate.allows();
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('per-app-leave-save')));
        await tester.pumpAndSettle();
        expect(await allowed, isFalse);
        expect(find.byKey(const Key('per-app-routing-mode')), findsOneWidget);
        expect(find.text('Discard all'), findsOneWidget);
        expect(
          find.text('Add at least one app, or set the mode to Off.'),
          findsOneWidget,
        );

        // User can now discard the edits and Quit cleanly.
        await tester.tap(find.text('Discard all'));
        await tester.pumpAndSettle();
        final afterCancel = quitGate.allows();
        await tester.pumpAndSettle();
        expect(await afterCancel, isTrue);
        await tester.pumpWidget(const SizedBox());
      },
    );
  });

  group('7. Kill Switch in Local proxy only mode', () {
    testWidgets(
      'VPN -> Local proxy only -> VPN preserves Kill switch, and turning it off in Local proxy only unblocks Enforce tunnel routes',
      (tester) async {
        final control = FakeTunnelControl()
          ..settings = const TunnelSettings(
            xrayTunEnabled: true,
            blockWithoutVPN: true,
            includedRoutes: ['10.0.0.0/8'],
          );
        await mountApp(tester, control);

        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.connection);

        // System-wide VPN -> Local proxy only keeps blockWithoutVPN saved.
        await tester.tap(find.text('System-wide VPN'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.widgetWithText(MenuItemButton, 'Local proxy only'),
        );
        await tester.pumpAndSettle();
        expect(control.settings.xrayTunEnabled, isFalse);
        expect(control.settings.systemProxyEnabled, isFalse);
        expect(control.settings.blockWithoutVPN, isTrue);

        // Returning to System-wide VPN preserves Kill switch ON.
        await tester.tap(find.text('Local proxy only'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.widgetWithText(MenuItemButton, 'System-wide VPN'),
        );
        await tester.pumpAndSettle();
        expect(control.settings.xrayTunEnabled, isTrue);
        expect(control.settings.blockWithoutVPN, isTrue);

        // Switching to Local proxy only and explicitly turning Kill switch OFF
        // unblocks Enforce tunnel routes.
        await tester.tap(find.text('System-wide VPN'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.widgetWithText(MenuItemButton, 'Local proxy only'),
        );
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Kill switch'));
        await tester.tap(find.text('Kill switch'));
        await tester.pumpAndSettle();
        expect(control.settings.blockWithoutVPN, isFalse);

        // Network routes apply only in System-wide VPN (#338): back there, Kill
        // switch stays off and Enforce tunnel routes can be enabled without error.
        await tester.tap(find.text('Local proxy only'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.widgetWithText(MenuItemButton, 'System-wide VPN'),
        );
        await tester.pumpAndSettle();
        expect(control.settings.xrayTunEnabled, isTrue);
        expect(control.settings.blockWithoutVPN, isFalse);
        await openNetworkRoutes(tester);
        await reveal(tester, find.text('Enforce tunnel routes'));
        await tester.tap(find.text('Enforce tunnel routes'));
        await tester.pump();
        await tester.tap(find.byKey(const Key('per-app-save')));
        await tester.pumpAndSettle();
        expect(control.settings.enforceRoutes, isTrue);
        expect(find.byKey(const Key('network-routes-notice')), findsNothing);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'persisted blockWithoutVPN=true in Local proxy only can be turned OFF, then stays disabled',
      (tester) async {
        final control = FakeTunnelControl()
          ..settings = const TunnelSettings(blockWithoutVPN: true);
        await mountApp(tester, control);

        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.connection);
        await reveal(tester, find.text('Kill switch'));
        await tester.tap(find.text('Kill switch'));
        await tester.pumpAndSettle();
        expect(control.settings.blockWithoutVPN, isFalse);

        // Once off in Local proxy only, tapping cannot turn it back on.
        await tester.tap(find.text('Kill switch'));
        await tester.pumpAndSettle();
        expect(control.settings.blockWithoutVPN, isFalse);
        await tester.pumpWidget(const SizedBox());
      },
    );
  });

  group('8. False open local proxy Home banner in System proxy mode', () {
    testWidgets(
      'Home hides the open local proxy banner in System proxy mode and shows it in Local proxy only',
      (tester) async {
        final systemProxyControl = FakeTunnelControl()
          ..settings = const TunnelSettings(
            xrayTunEnabled: false,
            systemProxyEnabled: true,
            inboundAuthEnabled: false,
          );
        await mountApp(tester, systemProxyControl);
        expect(
          find.text('Your local proxy accepts apps without a login'),
          findsNothing,
        );

        await tester.pumpWidget(const SizedBox());
        final localProxyControl = FakeTunnelControl()
          ..settings = const TunnelSettings(
            xrayTunEnabled: false,
            systemProxyEnabled: false,
            inboundAuthEnabled: false,
          );
        await mountApp(tester, localProxyControl);
        expect(
          find.text('Your local proxy accepts apps without a login'),
          findsOneWidget,
        );
        await tester.pumpWidget(const SizedBox());
      },
    );
  });

  group('9. Copyable proxy username & accurate help text', () {
    testWidgets(
      'Proxy login row copies 32-char username and password, and dialog help text is accurate',
      (tester) async {
        String? copied;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          if (call.method == 'Clipboard.setData') {
            copied = (call.arguments as Map)['text'] as String;
          }
          return null;
        });
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );

        String? secret;
        messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
          call,
        ) async {
          if (call.method != 'copySecret') return null;
          secret = (call.arguments as Map)['text'] as String;
          return true;
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );

        const generatedUser = '0123456789abcdef0123456789abcdef';
        const generatedPass = 'fedcba9876543210fedcba9876543210';
        final control = FakeTunnelControl()
          ..settings = const TunnelSettings(
            inboundAuthEnabled: true,
            inboundCredentialsConfigured: true,
          )
          ..inboundLogin = {
            'username': generatedUser,
            'password': generatedPass,
          };
        await mountApp(tester, control);

        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.connection);
        await reveal(tester, find.text('Proxy login'));

        await tester.tap(find.byKey(const Key('proxy-copy-username')));
        await tester.pumpAndSettle();
        expect(copied, generatedUser);
        expect(secret, isNull);

        // The host marks the password; an ordinary copy would drop the mark.
        await tester.tap(find.byKey(const Key('proxy-copy-password')));
        await tester.pumpAndSettle();
        expect(secret, generatedPass);
        expect(copied, generatedUser);

        await tester.tap(find.text('Proxy login'));
        await tester.pumpAndSettle();
        expect(find.byTooltip(RegExp('never displayed')), findsNothing);
        expect(
          find.byTooltip(RegExp('Saving replaces the existing login')),
          findsOneWidget,
        );
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        await tester.pumpWidget(const SizedBox());
      },
    );
  });

  group('10. desktop.error displayed on General and Server tests', () {
    testWidgets(
      'shows desktop.error notice on General, Server tests (ping), and Appearance',
      (tester) async {
        const errorText = 'App preferences could not be saved.';
        final desktop = DesktopIntegration()
          ..available = true
          ..error = errorText;
        addTearDown(desktop.dispose);
        await mountApp(tester, FakeTunnelControl(), desktop: desktop);

        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.general);
        await reveal(tester, find.text(errorText));
        expect(find.text(errorText), findsOneWidget);

        await selectCategory(tester, SettingsCategory.ping);
        await reveal(tester, find.text(errorText));
        expect(find.text(errorText), findsOneWidget);

        await selectCategory(tester, SettingsCategory.appearance);
        expect(find.text(errorText), findsOneWidget);
        await tester.pumpWidget(const SizedBox());
      },
    );
  });

  group('11. Trusted Wi-Fi always visible & transactional dialog', () {
    testWidgets(
      'Trusted Wi-Fi row is visible while auto-connect is off, keeps dialog on error, and never drops on busy',
      (tester) async {
        final control = _UxTestControl();
        final desktop = DesktopIntegration()..available = true;
        addTearDown(desktop.dispose);
        await mountApp(tester, control, desktop: desktop);

        await openSettings(tester);
        // Visible even before Connect on untrusted Wi-Fi is enabled.
        expect(control.settings.connectOnUntrustedWiFi, isFalse);
        final edit = find.descendant(
          of: find.widgetWithText(ElarniSelectTile, 'Trusted Wi-Fi networks'),
          matching: find.text('Edit'),
        );
        await reveal(tester, edit);
        expect(edit, findsOneWidget);

        await tester.tap(edit);
        await tester.pumpAndSettle();
        expect(
          tester.widget<AlertDialog>(find.byType(AlertDialog)).scrollable,
          isTrue,
        );

        // Save failure keeps dialog open with draft & inline error, no stale banner.
        control.failUpdateSettings = true;
        await tester.enterText(find.byType(TextField).last, 'HomeWifi');
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(
          tester
              .widget<TextField>(find.byType(TextField).last)
              .controller!
              .text,
          'HomeWifi',
        );
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.textContaining('could not be applied'),
          ),
          findsOneWidget,
        );

        // While busy (tray Connect in flight), tapping Save keeps dialog open instead of dropping edits.
        control.failUpdateSettings = false;
        final pending = Completer<String>();
        control.pendingConnect = pending;
        desktop.onAction?.call('connect');
        await tester.pump();
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pump();
        expect(find.byType(AlertDialog), findsOneWidget);
        expect(control.settings.trustedWiFiNetworks, isEmpty);

        // Once busy finishes, Save commits and closes cleanly.
        control.phase = 'connected';
        pending.complete('connected');
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(FilledButton, 'Save'));
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
        expect(control.settings.trustedWiFiNetworks, ['HomeWifi']);
        expect(find.text('HomeWifi'), findsOneWidget);
        expect(find.byTooltip('Dismiss message'), findsNothing);
        await tester.pumpWidget(const SizedBox());
      },
    );
  });
}
