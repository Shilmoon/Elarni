import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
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
    expect(find.text('Вставить из буфера обмена'), findsOneWidget);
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
                    location: ParsedServerLocation(code: 'NL', displayName: 'Amsterdam'),
                  ),
                  SubscriptionNode(
                    id: 'b',
                    name: 'Germany 2',
                    protocol: 'VLESS',
                    transport: 'tcp',
                    security: 'tls',
                    selected: false,
                    location: ParsedServerLocation(code: 'DE', displayName: 'Germany 2'),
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

  testWidgets(
    'Russian desktop layout keeps nav single-line, localizes dialogs, avoids double period, and stacks long toast actions',
    (tester) async {
      tester.platformDispatcher.localesTestValue = const [Locale('ru', 'RU')];
      addTearDown(tester.platformDispatcher.clearLocalesTestValue);
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(httpInboundEnabled: false)
        ..snapshot = SubscriptionSnapshot(
          selectedNodeId: fixtureSubscriptions.selectedNodeId,
          subscriptions: [
            SubscriptionGroup(
              id: 'group', name: 'boVPN', status: 'ready',
              nodes: fixtureSubscriptions.subscriptions.first.nodes,
              actions: const ['support'],
            ),
          ],
        )
        ..onRefresh = (_) { throw PlatformException(code: 'provider_error'); }
        ..routingSnapshot = const RoutingSnapshot(
          profiles: [
            RoutingProfile(
              id: 'route', name: 'Everyday routing', source: 'subscription',
              edited: false, enabled: true, geofileStatus: 'ready', reductionStatus: 'reduced',
              json: '{"Name":"Everyday routing"}',
              geofiles: [{
                'name': 'geosite', 'bytes': 1863273, 'originalBytes': 7430388,
                'source': 'https://example.com/geosite.dat', 'updatedAt': '2026-12-01T00:00:00Z',
              }],
            ),
          ],
          assignments: {'group': 'route'},
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      // Item 1: Routing nav label stays on one line at 1280x800 in Russian.
      final navLabel = find.descendant(
        of: find.byKey(const Key('nav-routing')), matching: find.text('Маршрутизация'),
      );
      expect(navLabel, findsOneWidget);
      final boxes = tester.renderObject<RenderParagraph>(navLabel)
          .getBoxesForSelection(const TextSelection(baseOffset: 0, extentOffset: 13));
      expect(boxes.map((box) => box.top).toSet().length, 1);

      // Item 3: Routing profile details localizes status, sizes, and date.
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Сведения о профиле').last);
      await tester.pumpAndSettle();
      final profileDialog = find.byType(AlertDialog);
      expect(profileDialog, findsOneWidget);
      for (final raw in ['ready', 'reduced', 'T00:00:00Z', '1863273', '7430388']) {
        expect(find.descendant(of: profileDialog, matching: find.textContaining(raw)), findsNothing, reason: raw);
      }
      expect(find.descendant(of: profileDialog, matching: find.text('geosite')), findsOneWidget);
      await tester.tap(find.descendant(of: profileDialog, matching: find.byType(TextButton)));
      await tester.pumpAndSettle();

      // Item 6: Toast with long action keeps its message >= 300 px wide.
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('refresh-subscription:group')));
      await tester.pumpAndSettle();
      final toastMessage = find.textContaining('сообщил об ошибке');
      expect(toastMessage, findsOneWidget);
      final toast = find
          .ancestor(of: toastMessage, matching: find.byType(Material))
          .first;
      expect(
        find.descendant(
          of: toast,
          matching: find.text('Связаться с провайдером'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('subscription-support:group')),
          matching: find.text('Связаться с провайдером'),
        ),
        findsOneWidget,
      );
      expect(tester.getSize(toastMessage).width, greaterThanOrEqualTo(300));

      // Item 5: Listener ports subtitle has no double period when HTTP is off.
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('settings-tab-connection')));
      await tester.pumpAndSettle();
      expect(find.textContaining('HTTP выкл.'), findsOneWidget);
      expect(find.textContaining('..'), findsNothing);

      // Item 2: Troubleshoot dialog localizes connection state.
      await tester.tap(find.byKey(const Key('settings-tab-system')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Диагностика подключения'));
      await tester.pumpAndSettle();
      final troubleshootDialog = find.byType(AlertDialog);
      expect(troubleshootDialog, findsOneWidget);
      expect(find.descendant(of: troubleshootDialog, matching: find.textContaining('disconnected')), findsNothing);
      expect(find.descendant(of: troubleshootDialog, matching: find.text('Подключение: Отключено')), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'Transient message sits top-centre in the page area without overlapping Connect',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(800, 600));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final control = FakeTunnelControl();
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      control.importListener!('Fixture transient notice');
      await tester.pumpAndSettle();

      final toastText = find.text('Fixture transient notice');
      expect(toastText, findsOneWidget);
      final toastBox = find
          .ancestor(of: toastText, matching: find.byType(Material))
          .first;
      final pageArea = find
          .ancestor(of: toastBox, matching: find.byType(Stack))
          .first;
      final connectButton = find.byKey(const Key('connection-toggle'));
      expect(connectButton, findsOneWidget);

      final toastRect = tester.getRect(toastBox);
      final pageRect = tester.getRect(pageArea);
      final connectRect = tester.getRect(connectButton);
      expect(toastRect.top, lessThan(pageRect.top + pageRect.height / 2));
      expect(toastRect.center.dx, closeTo(pageRect.center.dx, 1));
      expect(toastRect.overlaps(connectRect), isFalse);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
