import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_core.dart';
import 'support/fake_tunnel_control.dart';

void main() {
  ThemeData lightTheme() => elarniTheme(
    brightness: Brightness.light,
    accent: ElarniPalette.accents['evergreen']!,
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
    },
  );

  test('DesktopProxy double-mode ping keeps doubleModeGap before killing worker', () async {
    final catalog = {
      ...DesktopCatalog.empty(),
      'selectedNodeId': 'n1',
      'subscriptions': [{
        'id': 's1', 'name': 's1', 'format': 'source', 'status': 'ready',
        'nodes': [{
          'id': 'n1', 'name': 'n1', 'format': 'xrayProfile', 'configurationRevision': 'rev1',
          'config': {'outbounds': [{'protocol': 'freedom'}]},
        }],
      }],
    };
    final proxy = DesktopProxy(
      corePath: 'unused-core', domainPath: 'unused-domain',
      catalogIO: (m, _) async => m == 'loadCatalog'
          ? {'revision': '1', 'catalog': {'version': 1, 'committed': catalog}} : {},
      platformIO: (_, _) async => {},
      domainIO: (op, payload) async {
        if (op == 'prepareConfig') return {'config': payload['config']};
        if (op == 'compileProfile' || op == 'compileOutbound') {
          await Future<void>.delayed(const Duration(milliseconds: 650));
          return {'configUtf8': '{"inbounds":[],"outbounds":[{"protocol":"freedom"}]}'};
        }
        return op == 'profileEndpoints' ? {'endpoints': const <Object?>[]} : {};
      },
      startProcess: (_) async => FakeSessionProcess((req) async {
        if (req['method'] == 'ping') {
          await Future<void>.delayed(const Duration(milliseconds: 1300));
          return {'success': true, 'data': {'delay': 42}};
        }
        return {'success': true, 'data': {}};
      }),
    );
    addTearDown(proxy.dispose);
    await proxy.request('state');
    final result = await proxy.request('pingNode', {
      'nodeId': 'n1', 'protocol': 'proxy', 'method': 'GET',
      'mode': 'double', 'timeout': 1, 'url': 'https://example.invalid/204',
    });
    expect(result['status'], 'success');
    expect(result['latencyMs'], 42);
  });
}
