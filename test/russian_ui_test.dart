import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';

// A file of its own: the app keeps the resolved language in a global, which
// would carry into other tests of the same isolate.
void main() {
  testWidgets('a Russian system shows the interface in Russian', (
    tester,
  ) async {
    tester.platformDispatcher.localesTestValue = const [Locale('ru', 'RU')];
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    await tester.binding.setSurfaceSize(const Size(1200, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      ElarniApp(
        tunnelControl: FakeTunnelControl()
          ..snapshot = const SubscriptionSnapshot(subscriptions: []),
        windows: true,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Подключитесь в три шага'), findsOneWidget);
    expect(find.text('Вставить ссылку'), findsOneWidget);
    for (final page in ['Главная', 'Подписки', 'Маршрутизация', 'Настройки'])
      expect(find.text(page), findsWidgets, reason: page);

    await tester.pumpWidget(const SizedBox());
    await tester.pumpWidget(
      ElarniApp(
        tunnelControl: FakeTunnelControl()
          ..snapshot = const SubscriptionSnapshot(
            selectedNodeId: 'a',
            subscriptions: [
              SubscriptionGroup(
                id: 'group',
                name: 'Fixture',
                status: 'ready',
                nodes: [
                  SubscriptionNode(
                    id: 'a',
                    name: '🇳🇱 Amsterdam',
                    protocol: 'VLESS',
                    transport: 'tcp',
                    security: 'tls',
                    selected: true,
                  ),
                  SubscriptionNode(
                    id: 'b',
                    name: 'Germany 2',
                    protocol: 'VLESS',
                    transport: 'tcp',
                    security: 'tls',
                    selected: false,
                  ),
                ],
              ),
            ],
          ),
        windows: true,
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Подключить'), findsOneWidget);
    expect(find.text('2 сервера'), findsOneWidget);
    expect(find.text('1 сервер'), findsNWidgets(2));
    expect(find.text('Нидерланды'), findsOneWidget);
    expect(find.text('Германия'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Russian monitoring line and accent menu avoid raw English identifiers', (
    tester,
  ) async {
    tester.platformDispatcher.localesTestValue = const [Locale('ru', 'RU')];
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    await tester.binding.setSurfaceSize(const Size(1200, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'getPreferences' ? '{}' : null,
    );
    addTearDown(
      () => messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );

    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(monitoringEnabled: true);
    await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
    await tester.pumpAndSettle();
    expect(find.textContaining('disconnected'), findsNothing);
    expect(find.textContaining('unavailable'), findsNothing);
    await tester.pumpWidget(const SizedBox());

    control.onMetrics = () => {'backend': 'xrayTun', 'state': 'connected'};
    await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
    await tester.pumpAndSettle();
    expect(find.textContaining('xrayTun'), findsNothing);
    await tester.pumpWidget(const SizedBox());

    // The proxy mode is named as the mode picker in Settings names it.
    // TUN and the system proxy are off by default.
    control.onMetrics = () => {'backend': 'xrayProxy', 'state': 'connected'};
    await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
    await tester.pumpAndSettle();
    expect(find.textContaining('Только локальный прокси'), findsWidgets);

    await tester.tap(find.byKey(const Key('nav-settings')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Внешний вид').first);
    await tester.pumpAndSettle();
    final accentRow = find.ancestor(
      of: find.text('Цвет акцента'),
      matching: find.byType(ElarniSelectTile),
    );
    await tester.tap(
      find.descendant(of: accentRow, matching: find.byType(ElarniSelect<String>)),
    );
    await tester.pumpAndSettle();
    expect(find.text('Синий'), findsWidgets);
    expect(find.text('Blue'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });
}
