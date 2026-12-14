import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/per_app_routing.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'elarni_app_test.dart'
    show
        desktopPreferences,
        openNetworkRoutes,
        openPerAppRouting,
        openSettings,
        openTroubleshoot,
        selectCategory;
import 'support/fake_tunnel_control.dart';

Future<void> _mount(
  WidgetTester tester,
  FakeTunnelControl control, {
  Size size = const Size(1280, 800),
}) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('Server tests uses ElarniSelectTile rows and Server list action', (tester) async {
    desktopPreferences(tester);
    await _mount(tester, FakeTunnelControl());
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.ping);

    final label = find.text('Test type');
    final tile = find.ancestor(of: label, matching: find.byType(ElarniSelectTile));
    expect(tile, findsOneWidget);
    final select = find.descendant(of: tile, matching: find.byType(ElarniSelect<String>));
    expect(select, findsOneWidget);
    expect((tester.getCenter(label).dy - tester.getCenter(select).dy).abs(), lessThan(4));

    final serverListTile = find.ancestor(
      of: find.text('Server list'),
      matching: find.byType(ElarniSelectTile),
    );
    expect(serverListTile, findsOneWidget);
    expect(find.descendant(of: serverListTile, matching: find.text('Run the tests there')), findsOneWidget);
    await tester.tap(find.descendant(of: serverListTile, matching: find.widgetWithText(OutlinedButton, 'Open')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('connection-toggle')), findsOneWidget);
  });

  testWidgets('Routing sub-pages use one back link and title without Routing', (tester) async {
    desktopPreferences(tester);
    await _mount(tester, FakeTunnelControl());
    final routingList = find.byKey(const ValueKey('routing-list'));

    await openNetworkRoutes(tester);
    expect(find.descendant(of: routingList, matching: find.text('Routing')), findsNothing);
    expect(find.byKey(const Key('routing-back')), findsOneWidget);
    final networkTitle = DefaultTextStyle.of(tester.element(find.text('Network routes'))).style;
    expect(networkTitle.fontSize, 20);
    expect(networkTitle.fontWeight, FontWeight.w600);

    await openPerAppRouting(tester);
    expect(find.descendant(of: routingList, matching: find.text('Routing')), findsNothing);
    expect(find.byKey(const Key('routing-back')), findsOneWidget);

    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-back')), findsOneWidget);
    expect(find.byKey(const Key('routing-back')), findsNothing);
    expect(find.byIcon(CupertinoIcons.xmark), findsNothing);
    expect(find.byIcon(CupertinoIcons.arrow_left), findsNothing);
    expect(find.descendant(of: find.byKey(const Key('per-app-back')), matching: find.text('Back to apps')), findsOneWidget);

    await tester.ensureVisible(find.byKey(const Key('per-app-tools')));
    await tester.tap(find.byKey(const Key('per-app-tools')));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('How app routing works'));
    await tester.tap(find.text('How app routing works'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('routing-back')), findsNothing);
    expect(find.text('Back to apps'), findsNothing);
    expect(find.descendant(of: find.byKey(const Key('per-app-back')), matching: find.text('Back to Add apps')), findsOneWidget);

    await tester.tap(find.byKey(const Key('per-app-back')));
    await tester.pumpAndSettle();
    expect(find.text('Add apps'), findsOneWidget);
    expect(find.byKey(const Key('routing-back')), findsNothing);

    await tester.tap(find.byKey(const Key('per-app-back')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-back')), findsNothing);
    expect(find.byKey(const Key('routing-back')), findsOneWidget);
  });

  testWidgets('The per-app editor keeps its state when the back link changes', (tester) async {
    desktopPreferences(tester);
    await _mount(tester, FakeTunnelControl());
    await openPerAppRouting(tester);
    final editor = tester.state(find.byType(PerAppRoutingEditor));

    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('routing-back')), findsNothing);
    expect(tester.state(find.byType(PerAppRoutingEditor)), same(editor));

    await tester.tap(find.byKey(const Key('per-app-back')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('routing-back')), findsOneWidget);
    expect(tester.state(find.byType(PerAppRoutingEditor)), same(editor));
  });

  testWidgets('A short menu is as tall as its rows', (tester) async {
    desktopPreferences(tester);
    await _mount(tester, FakeTunnelControl());
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.ping);

    final tile = find.ancestor(of: find.text('Test type'), matching: find.byType(ElarniSelectTile));
    await tester.tap(find.descendant(of: tile, matching: find.byType(ElarniSelect<String>)));
    await tester.pumpAndSettle();

    final item = find.byType(MenuItemButton).last;
    final panel = find.ancestor(of: item, matching: find.byType(Material)).first;
    expect(find.byType(MenuItemButton), findsNWidgets(3));
    expect(tester.getSize(panel).height, lessThanOrEqualTo(3 * 40 + 10));
  });

  testWidgets('Troubleshoot dialog caps width at 548 with Close action and grid', (tester) async {
    for (final size in const [Size(1280, 800), Size(800, 600)]) {
      final control = FakeTunnelControl();
      await _mount(tester, control, size: size);
      await openTroubleshoot(tester);

      final surface = find.descendant(of: find.byType(Dialog), matching: find.byType(Material)).first;
      expect(tester.getSize(surface).width, lessThanOrEqualTo(548));

      final dialog = tester.widget<AlertDialog>(find.byType(AlertDialog));
      expect(dialog.actions, hasLength(1));
      expect(find.descendant(of: find.byWidget(dialog.actions!.single), matching: find.text('Close')), findsOneWidget);

      for (final key in const [
        'troubleshoot-refresh',
        'troubleshoot-check',
        'troubleshoot-retry',
        'troubleshoot-export',
        'troubleshoot-logs',
      ]) {
        expect(find.byKey(Key(key)), findsOneWidget);
      }

      final refreshRect = tester.getRect(find.byKey(const Key('troubleshoot-refresh')));
      final checkRect = tester.getRect(find.byKey(const Key('troubleshoot-check')));
      final retryRect = tester.getRect(find.byKey(const Key('troubleshoot-retry')));
      expect((refreshRect.center.dy - checkRect.center.dy).abs(), lessThan(4));
      expect((refreshRect.width - checkRect.width).abs(), lessThan(1));
      expect(retryRect.width, greaterThan(refreshRect.width));

      control.phase = 'connected';
      await tester.tap(find.byKey(const Key('troubleshoot-refresh')));
      await tester.pumpAndSettle();
      expect(find.text('Connection: Connected'), findsOneWidget);

      await tester.pumpWidget(const SizedBox());
    }

    await _mount(tester, FakeTunnelControl(), size: const Size(380, 700));
    await openTroubleshoot(tester);
    final refreshRect = tester.getRect(find.byKey(const Key('troubleshoot-refresh')));
    final checkRect = tester.getRect(find.byKey(const Key('troubleshoot-check')));
    expect(checkRect.top, greaterThanOrEqualTo(refreshRect.bottom));
  });

  testWidgets('Per-app target menu caps height at 9 rows with Servers heading', (tester) async {
    desktopPreferences(tester);
    await tester.binding.setSurfaceSize(const Size(1000, 800));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    TunnelSettings? saved;
    final servers = [
      ('nl-1', 'NL Amsterdam 01', 'Daily', 'vless'),
      for (var i = 2; i <= 14; i++)
        ('srv-$i', 'Server Node ${i.toString().padLeft(2, '0')}', 'Daily', 'vless'),
    ];
    await tester.pumpWidget(
      MaterialApp(
        theme: elarniTheme(brightness: Brightness.light, accent: ElarniPalette.accents['blue']!, windows: true),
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
              servers: servers,
              onSave: (value) async => saved = value,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.byKey(const Key('per-app-target:/usr/bin/curl')));
    await tester.pumpAndSettle();

    final menuItem = find.widgetWithText(MenuItemButton, 'NL Amsterdam 01').last;
    final menuPanel = find.ancestor(of: menuItem, matching: find.byType(Material)).first;
    expect(tester.getSize(menuPanel).height, lessThanOrEqualTo(9 * 40 + 10));

    final heading = find.text('Servers');
    expect(heading, findsOneWidget);
    expect(find.ancestor(of: heading, matching: find.byType(MenuItemButton)), findsNothing);
    expect(
      tester.widget<ExcludeFocus>(find.ancestor(of: heading, matching: find.byType(ExcludeFocus)).first).excluding,
      isTrue,
    );
    expect(find.textContaining('Server · '), findsNothing);

    await tester.tap(heading);
    await tester.pumpAndSettle();
    expect(menuItem, findsOneWidget);

    await tester.tap(menuItem);
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: find.byKey(const Key('per-app-target:/usr/bin/curl')), matching: find.text('NL Amsterdam 01')),
      findsOneWidget,
    );

    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(saved?.perAppTargets['/usr/bin/curl'], 'node:nl-1');
  });
}
