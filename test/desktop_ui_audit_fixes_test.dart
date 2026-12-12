import 'package:elarni/connection_recovery.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/l10n/app_localizations.dart';
import 'package:elarni/logs_view.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_overview.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'elarni_app_test.dart'
    show
        desktopPreferences,
        openNetworkRoutes,
        openPerAppRouting,
        openSettings,
        selectCategory;
import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

void main() {
  testWidgets('disabled IconButton inside ListTile dims via iconButtonTheme', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final theme = elarniTheme(
      brightness: Brightness.light,
      accent: ElarniPalette.accents['evergreen']!,
      windows: true,
    );
    final resolvedDisabled = theme.iconButtonTheme.style!.iconColor!.resolve({
      WidgetState.disabled,
    })!;
    final resolvedEnabled = theme.iconButtonTheme.style!.iconColor!.resolve(
      const <WidgetState>{},
    )!;
    // The palette's disabled role: text at its disabled opacity, as theme.disabledColor.
    expect(
      resolvedDisabled,
      theme.colorScheme.onSurface.withValues(
        alpha: ElarniPalette.disabledOpacity,
      ),
    );
    expect(theme.disabledColor, resolvedDisabled);
    expect(resolvedEnabled.a, 1.0);

    await tester.pumpWidget(
      MaterialApp(
        theme: theme,
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: Scaffold(
          body: ConnectionRecoveryDialog(
            groups: fixtureSubscriptions.subscriptions,
            selectedId: 'a',
            snapshot: const {
              'configuration': {
                'enabled': true,
                'policy': 'orderedFallback',
                'nodeIDs': ['a', 'b'],
                'targets': [],
              },
            },
            save: (_) async {},
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<IconButton>(find.byKey(const ValueKey('backup-up:b')))
          .onPressed,
      isNull,
    );
    expect(
      tester
          .widget<IconButton>(find.byKey(const ValueKey('backup-down:b')))
          .onPressed,
      isNull,
    );
  });

  testWidgets('Home empty state disables filter and search controls', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    desktopPreferences(tester);
    final control = FakeTunnelControl()
      ..snapshot = const SubscriptionSnapshot(
        selectedNodeId: '',
        subscriptions: [],
      );
    await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
    await tester.pumpAndSettle();

    expect(
      tester.widget<TextField>(find.byKey(const Key('node-search'))).enabled,
      isFalse,
    );
    expect(
      tester
          .widget<PopupMenuButton<String>>(find.byKey(const Key('server-sort')))
          .enabled,
      isFalse,
    );
    expect(
      tester
          .widget<PopupMenuButton<String>>(
            find.byKey(const Key('server-location')),
          )
          .enabled,
      isFalse,
    );
    expect(
      tester
          .widget<SegmentSwitch<String>>(find.byType(SegmentSwitch<String>))
          .disabled,
      containsAll(['all', 'favorites', 'country']),
    );
  });

  testWidgets(
    'Settings disables Fragmentation options when off and explains Network routes outside VPN mode',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      desktopPreferences(tester);
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          xrayTunEnabled: false,
          fragmentationEnabled: false,
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.advanced);
      final fragTile = find.ancestor(
        of: find.text('Fragmentation options'),
        matching: find.byType(ElarniSelectTile),
      );
      expect(
        tester
            .widget<OutlinedButton>(
              find.descendant(
                of: fragTile,
                matching: find.byType(OutlinedButton),
              ),
            )
            .onPressed,
        isNull,
      );

      await openNetworkRoutes(tester);
      expect(
        find.byKey(const Key('network-routes-needs-vpn-mode')),
        findsOneWidget,
      );
      for (final label in ['Included routes', 'Excluded routes']) {
        final tile = find.ancestor(
          of: find.text(label),
          matching: find.byType(ElarniSelectTile),
        );
        expect(tester.widget<ElarniSelectTile>(tile).onTap, isNull);
        expect(
          tester
              .widget<OutlinedButton>(
                find.descendant(
                  of: tile,
                  matching: find.byType(OutlinedButton),
                ),
              )
              .onPressed,
          isNull,
        );
      }
      for (final label in [
        'Enforce tunnel routes',
        'Include all networks',
        'Compatibility route exclusions',
      ]) {
        final sw = find.ancestor(
          of: find.text(label),
          matching: find.byType(ElarniSwitchTile),
        );
        expect(tester.widget<ElarniSwitchTile>(sw).onChanged, isNull);
      }

      // Switching to System-wide VPN re-enables route lists and switches.
      final vpnControl = FakeTunnelControl()
        ..settings = const TunnelSettings(xrayTunEnabled: true);
      await tester.pumpWidget(
        ElarniApp(
          key: const ValueKey('vpn-app'),
          tunnelControl: vpnControl,
          windows: true,
        ),
      );
      await tester.pumpAndSettle();
      await openNetworkRoutes(tester);
      expect(
        find.byKey(const Key('network-routes-needs-vpn-mode')),
        findsNothing,
      );
      for (final label in ['Included routes', 'Excluded routes']) {
        final tile = find.ancestor(
          of: find.text(label),
          matching: find.byType(ElarniSelectTile),
        );
        expect(tester.widget<ElarniSelectTile>(tile).onTap, isNotNull);
      }
      for (final label in [
        'Enforce tunnel routes',
        'Include all networks',
        'Compatibility route exclusions',
      ]) {
        final sw = find.ancestor(
          of: find.text(label),
          matching: find.byType(ElarniSwitchTile),
        );
        expect(tester.widget<ElarniSwitchTile>(sw).onChanged, isNotNull);
      }
    },
  );

  testWidgets(
    'Per-app routing hides off-mode targets and resets sub-view when leaving Routing',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      desktopPreferences(tester);
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'off',
          perAppProcesses: ['chrome.exe'],
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      await openPerAppRouting(tester);
      expect(find.byKey(const Key('per-app-mode-summary')), findsOneWidget);
      expect(find.byKey(const Key('per-app-other-apps')), findsNothing);
      expect(find.byKey(const Key('per-app-target:chrome.exe')), findsNothing);
      expect(
        tester
            .widget<FilledButton>(
              find.widgetWithText(FilledButton, 'Save changes'),
            )
            .onPressed,
        isNull,
      );

      // Entering Add apps and leaving via sidebar resets back to Selected apps.
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('per-app-back')), findsOneWidget);
      await tester.tap(find.byKey(const Key('nav-home')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('routing-back')), findsOneWidget);
      expect(find.byKey(const Key('per-app-back')), findsNothing);
    },
  );

  testWidgets(
    'Logs dialog shows Logging is off even when buffered lines exist',
    (tester) async {
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings().copyWith(logLevel: 'none');
      control.logLines.add({
        'seq': 1,
        'time': DateTime.utc(2026, 10, 29, 21, 5, 7).millisecondsSinceEpoch,
        'level': 'info',
        'text': 'old buffered line',
      });
      await tester.pumpWidget(
        MaterialApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(body: LogsView(control: control)),
        ),
      );
      await tester.pump();
      expect(find.textContaining('old buffered line'), findsOneWidget);
      expect(find.textContaining('Logging is off'), findsOneWidget);
    },
  );

  testWidgets('RoutingOverview keeps Step 3 Edit for turned-off profiles', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final offProfile = RoutingProfile(
      id: 'r1',
      name: 'Games',
      source: 'custom',
      edited: false,
      geofileStatus: 'ready',
      json: '{}',
      enabled: false,
    );
    await tester.pumpWidget(
      MaterialApp(
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: Scaffold(
          body: SingleChildScrollView(
            child: RoutingOverview(
              settings: const TunnelSettings(xrayTunEnabled: true),
              desktopCore: true,
              profiles: [offProfile],
              assignedId: 'r1',
              subscriptionName: 'Main',
              servers: const [],
              enabled: true,
              explain: RoutingExplainClient(StandaloneFakeRoutingExplain()),
              files: GeoFilePaths.none,
              onEditNetworkRoutes: () {},
              onEditApps: () {},
              onEditProfile: (_, {section = 0}) {},
              onAssign: (_) {},
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    // Turned-off profile still allows editing Step 3 Rules.
    expect(find.byKey(const Key('routing-edit-rules')), findsOneWidget);
  });

  testWidgets(
    'Leaving Per-app Edit executable rules with unsaved text asks and keeps text on cancel',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      desktopPreferences(tester);
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['chrome.exe'],
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      await openPerAppRouting(tester);
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('per-app-tools')));
      await tester.tap(find.byKey(const Key('per-app-tools')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Edit executable rules'));
      await tester.tap(find.text('Edit executable rules'));
      await tester.pumpAndSettle();

      final field = find.byType(TextField).last;
      await tester.enterText(field, 'chrome.exe\nfirefox.exe');
      await tester.pump();

      // Attempt sidebar navigation -> prompts to discard -> Cancel keeps text.
      await tester.tap(find.byKey(const Key('nav-home')));
      await tester.pumpAndSettle();
      expect(find.text('Discard changes?'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(
        tester.widget<TextField>(field).controller!.text,
        'chrome.exe\nfirefox.exe',
      );
    },
  );

  testWidgets(
    'Tray quit with unsaved per-app text calls QuitGate.beginConfirming before dialog',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      desktopPreferences(tester);
      var presented = 0;
      final quitGate = QuitGate(
        onConfirming: () async {
          presented++;
        },
      );
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['chrome.exe'],
        );
      await tester.pumpWidget(
        ElarniApp(tunnelControl: control, quitGate: quitGate, windows: true),
      );
      await tester.pumpAndSettle();

      await openPerAppRouting(tester);
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('per-app-tools')));
      await tester.tap(find.byKey(const Key('per-app-tools')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Edit executable rules'));
      await tester.tap(find.text('Edit executable rules'));
      await tester.pumpAndSettle();

      final field = find.byType(TextField).last;
      await tester.enterText(field, 'chrome.exe\nfirefox.exe');
      await tester.pump();

      final allows = quitGate.allows();
      await tester.pumpAndSettle();
      expect(presented, 1);
      expect(quitGate.confirming, isTrue);
      expect(find.text('Discard changes?'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(await allows, isFalse);
      expect(quitGate.confirming, isFalse);
    },
  );

  testWidgets(
    'Leaving Per-app Paste routing profile with unsaved text asks and keeps text on cancel',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      desktopPreferences(tester);
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async => call.method == 'Clipboard.getData'
            ? {'text': '{"mode":"bypass","apps":[]}'}
            : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
      );
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'bypass',
          perAppProcesses: ['chrome.exe'],
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      await openPerAppRouting(tester);
      await tester.tap(find.text('Add apps'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(const Key('per-app-tools')));
      await tester.tap(find.byKey(const Key('per-app-tools')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Paste routing profile'));
      await tester.tap(find.text('Paste routing profile'));
      await tester.pumpAndSettle();
      expect(find.text('Routing profile JSON'), findsOneWidget);

      final field = find.byType(TextField).last;
      await tester.enterText(field, '{"mode":"bypass","apps":["custom.exe"]}');
      await tester.pump();

      // Attempt navigation via Routing sidebar item -> prompts -> Cancel keeps text.
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      expect(find.text('Discard changes?'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(
        tester.widget<TextField>(field).controller!.text,
        '{"mode":"bypass","apps":["custom.exe"]}',
      );
    },
  );
}
