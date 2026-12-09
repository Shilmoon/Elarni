import 'package:elarni/connection_recovery.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/l10n/app_localizations.dart';
import 'package:elarni/logs_view.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_overview.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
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
      accent: const Color(0xFF284D42),
      windows: true,
    );
    final resolvedDisabled = theme.iconButtonTheme.style!.iconColor!.resolve({
      WidgetState.disabled,
    })!;
    final resolvedEnabled = theme.iconButtonTheme.style!.iconColor!.resolve(
      const <WidgetState>{},
    )!;
    expect(resolvedDisabled.a, lessThan(0.5));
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
}
