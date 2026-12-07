import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';

void main() {
  ThemeData lightTheme() => elarniTheme(
    brightness: Brightness.light,
    accent: const Color(0xff284d42),
    windows: true,
  );

  testWidgets(
    'Home subscription status uses muted colour while refreshing and bad colour on failure',
    (tester) async {
      SubscriptionGroup group(String status) => SubscriptionGroup(
        id: 'group',
        name: 'Fixture',
        status: status,
        nodes: fixtureSubscriptions.subscriptions.first.nodes,
      );
      Widget wrap(String status) => MaterialApp(
        theme: lightTheme(),
        home: Scaffold(body: SubscriptionUsageIndicators(group: group(status))),
      );

      await tester.pumpWidget(wrap('refreshing'));
      final refreshing = find.text('Refreshing · Last reported information');
      expect(refreshing, findsOneWidget);
      final refreshContext = tester.element(refreshing);
      final refreshColor = tester.widget<Text>(refreshing).style?.color;
      expect(refreshColor, isNot(Theme.of(refreshContext).colorScheme.error));
      expect(refreshColor, isNot(statusToneColors(refreshContext, StatusTone.bad).$1));
      expect(refreshColor, Theme.of(refreshContext).colorScheme.onSurfaceVariant);

      await tester.pumpWidget(wrap('refresh_failed'));
      final failed = find.text('Refresh failed · Last reported information');
      expect(failed, findsOneWidget);
      expect(
        tester.widget<Text>(failed).style?.color,
        statusToneColors(tester.element(failed), StatusTone.bad).$1,
      );
    },
  );

  testWidgets('Rename subscription dialog shows its Name label and no character counter', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1200, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(ElarniApp(tunnelControl: FakeTunnelControl(), windows: true));
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('nav-subscriptions')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('subscription-actions:group')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Rename').last);
    await tester.pumpAndSettle();

    final dialog = find.byType(AlertDialog);
    expect(find.descendant(of: dialog, matching: find.text('Rename subscription')), findsOneWidget);
    await tester.enterText(find.descendant(of: dialog, matching: find.byType(TextField)), '');
    await tester.pump();
    expect(find.descendant(of: dialog, matching: find.text('Name')), findsOneWidget);
    expect(find.descendant(of: dialog, matching: find.text('0/256')), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('update notice omits the version sentence when appVersion is absent', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1200, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final desktop = DesktopIntegration()
      ..availableUpdate = (version: '0.4.0', url: 'https://mirror.example/elarni/');
    addTearDown(desktop.dispose);
    await tester.pumpWidget(
      MaterialApp(
        theme: lightTheme(),
        home: ElarniHome(
          tunnelControl: FakeTunnelControl()..systemInfoValue = {},
          windows: true,
          desktop: desktop,
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Elarni 0.4.0 is available'), findsOneWidget);
    expect(find.textContaining('null'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'unsafe-subscription approval dialog keeps Continue inside an 800x600 window with 30 destinations',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(800, 600));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final control = FakeTunnelControl();
      control.onRefresh = (_) async => SubscriptionOperationResult(
        snapshot: control.snapshot,
        warning: SubscriptionSafetyWarning(
          subscriptionId: 'group',
          risks: SubscriptionRisk.values,
          challenge: 'challenge-1',
          destinations: [
            for (var i = 0; i < 30; i++)
              'https://mirror-$i.subscription-host.example.com:8443/feed',
          ],
        ),
      );
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Refresh Fixture'));
      await tester.pumpAndSettle();

      final confirm = find.widgetWithText(ElarniDangerButton, 'Continue');
      expect(confirm, findsOneWidget);
      final rect = tester.getRect(confirm);
      expect(rect.top, greaterThanOrEqualTo(0));
      expect(rect.bottom, lessThanOrEqualTo(600));
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
