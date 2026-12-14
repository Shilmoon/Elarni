import 'dart:convert';

import 'package:elarni/connection_recovery.dart';
import 'package:elarni/desktop_camera.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/routing_editor.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'elarni_app_test.dart'
    show openRoutingOverview, openSettings, openSubscriptions, selectCategory;
import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

class _StyleControl extends FakeTunnelControl {
  bool failSystem = false;
  bool failRoutes = false;

  @override
  Future<Map<String, Object?>> systemInfo() async =>
      failSystem ? throw PlatformException(code: 'unknown') : super.systemInfo();

  @override
  Future<Map<String, Object?>> routeTable() async => failRoutes
      ? throw PlatformException(code: 'unavailable')
      : {'table': 'default via 10.0.0.1'};
}

Future<void> _mount(WidgetTester tester, FakeTunnelControl control) async {
  await tester.binding.setSurfaceSize(const Size(1280, 800));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
  await tester.pumpAndSettle();
}

ThemeData _lightTheme() =>
    elarniTheme(brightness: Brightness.light, accent: ElarniPalette.accents['blue']!, windows: true);

void main() {
  testWidgets(
    'confirmations cap at 480 px while wide editors keep width and monospace font',
    (tester) async {
      final control = _StyleControl()
        ..routingSnapshot = const RoutingSnapshot(
          profiles: [
            RoutingProfile(
              id: 'r1',
              name: 'Daily',
              source: 'custom',
              edited: false,
              enabled: true,
              geofileStatus: 'ready',
              json:
                  '{"Name":"Daily","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}',
            ),
          ],
          assignments: {'group': 'r1'},
        );
      await _mount(tester, control);
      Finder dialogSurface() => find
          .descendant(of: find.byType(Dialog), matching: find.byType(Material))
          .first;

      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.backup);
      await tester.tap(find.text('Review repair'));
      await tester.pumpAndSettle();
      expect(tester.getSize(dialogSurface()).width, lessThanOrEqualTo(480));
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();

      await openRoutingOverview(tester);
      await tester.tap(find.byKey(const ValueKey('routing-actions:r1')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Edit JSON'));
      await tester.pumpAndSettle();
      expect(tester.getSize(dialogSurface()).width, greaterThan(700));
      final jsonField = tester.widget<TextField>(find.byType(TextField).last);
      expect(jsonField.style?.fontFamily, elarniMonoStyle.fontFamily);
      expect(jsonField.style?.fontFamilyFallback, elarniMonoStyle.fontFamilyFallback);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();

      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.routes);
      final routeText = tester.widget<Text>(find.text('default via 10.0.0.1'));
      expect(routeText.style?.fontFamily, elarniMonoStyle.fontFamily);
      expect(routeText.style?.fontFamilyFallback, elarniMonoStyle.fontFamilyFallback);
    },
  );

  testWidgets('proxy login dialog uses ElarniField and default dialog styling', (
    tester,
  ) async {
    await _mount(tester, _StyleControl());
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.connection);
    await tester.scrollUntilVisible(
      find.text('Proxy login'),
      200,
      scrollable: find.descendant(
        of: find.byKey(const ValueKey('settings-list-connection')),
        matching: find.byType(Scrollable),
      ),
    );
    await tester.tap(find.text('Proxy login'));
    await tester.pumpAndSettle();

    final dialog = tester.widget<AlertDialog>(find.byType(AlertDialog));
    expect(dialog.titlePadding, isNull);
    expect(dialog.contentPadding, isNull);
    expect(dialog.actionsPadding, isNull);
    for (final label in ['Username', 'Password']) {
      expect(
        find.descendant(of: find.byType(ElarniField), matching: find.text(label)),
        findsOneWidget,
      );
    }
    expect(
      tester.widget<TextButton>(find.widgetWithText(TextButton, 'Cancel')).style,
      isNull,
    );
  });

  testWidgets('server IP type dialog uses AlertDialog, ElarniRadioTile, Cancel', (
    tester,
  ) async {
    final control = _StyleControl();
    await _mount(tester, control);
    await tester.longPress(
      find.descendant(of: find.byKey(const ValueKey('node:b')), matching: find.text('Node B')),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('Server IP type'));
    await tester.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.byType(SimpleDialog), findsNothing);
    expect(find.byType(ElarniRadioTile<String>), findsNWidgets(4));
    expect(find.widgetWithText(TextButton, 'Cancel'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('server-ip-choice:ipv4')));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(control.nodeIPPreferences, [('b', 'ipv4')]);
  });

  testWidgets(
    'routing editor puts labels above Profile name, Sites, Networks, Bootstrap IP',
    (tester) async {
      final profile = jsonEncode({
        'Name': 'Daily',
        'RemoteDNSType': 'DoH',
        'RemoteDNSDomain': 'https://dns.example/dns-query',
        'RemoteDNSIP': '1.1.1.1',
        'DomesticDNSType': 'DoU',
        'DomesticDNSIP': '8.8.8.8',
      });
      final explain = RoutingExplainClient(
        StandaloneFakeRoutingExplain(handler: editorDraftOverview),
      );
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          theme: _lightTheme(),
          home: Scaffold(
            body: RoutingEditor(
              json: profile,
              explain: explain,
              overviewSettle: Duration.zero,
              initialSection: 1,
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      void expectAbove(String key, String label) {
        final field = find.byKey(ValueKey(key));
        expect(
          find.ancestor(of: field, matching: find.byType(ElarniField)),
          findsOneWidget,
        );
        expect(
          tester.getBottomLeft(find.text(label)).dy,
          lessThanOrEqualTo(tester.getTopLeft(field).dy),
        );
      }

      expectAbove('routing-field:RemoteDNSIP', 'Bootstrap IP');
      await tester.tap(find.text('Advanced'));
      await tester.pumpAndSettle();
      expectAbove('routing-field:Name', 'Profile name');
      expectAbove('routing-field:Geositeurl', 'Sites');
      expectAbove('routing-field:Geoipurl', 'Networks');
    },
  );

  testWidgets(
    'ElarniSelect, ElarniField, and Subscription downloads share label style and gap',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: _lightTheme(),
          home: Scaffold(
            body: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const ElarniField(label: 'Field label', child: TextField()),
                ElarniSelect<String>(
                  label: 'Select label',
                  value: 'a',
                  items: const [DropdownMenuItem(value: 'a', child: Text('A'))],
                  onChanged: (_) {},
                ),
              ],
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<Text>(find.text('Select label')).style,
        tester.widget<Text>(find.text('Field label')).style,
      );
      final selectGap =
          tester.getTopLeft(find.byType(OutlinedButton)).dy -
          tester.getBottomLeft(find.text('Select label')).dy;
      final fieldGap =
          tester.getTopLeft(find.byType(TextField)).dy -
          tester.getBottomLeft(find.text('Field label')).dy;
      expect(selectGap, fieldGap);
      expect(selectGap, elarniFieldLabelGap);

      await _mount(tester, _StyleControl());
      await openSubscriptions(tester);
      await tester.tap(find.text('Fixture'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('subscription-actions:group')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Download options'));
      await tester.pumpAndSettle();
      final fallbackStyle =
          DefaultTextStyle.of(tester.element(find.text('Fallback hosts'))).style;
      expect(fallbackStyle.fontSize, 13);
      expect(fallbackStyle.fontWeight, FontWeight.w400);
    },
  );

  testWidgets('unlabelled route and Wi-Fi text areas expose title semantics', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    final control = _StyleControl()
      ..settings = const TunnelSettings(
        xrayTunEnabled: true,
        connectOnUntrustedWiFi: true,
      );
    await _mount(tester, control);

    await openSettings(tester);
    await tester.ensureVisible(find.text('Trusted Wi-Fi networks'));
    await tester.tap(find.text('Trusted Wi-Fi networks'));
    await tester.pumpAndSettle();
    expect(
      tester.getSemantics(find.byType(TextField).last).label,
      contains('Trusted Wi-Fi networks'),
    );
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();

    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-edit-network')));
    await tester.pumpAndSettle();
    for (final title in ['Included routes', 'Excluded routes']) {
      await tester.tap(find.text(title));
      await tester.pumpAndSettle();
      expect(tester.getSemantics(find.byType(TextField).last).label, contains(title));
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
    }
    semantics.dispose();
  });

  testWidgets(
    'settings load errors, recovery note, and camera error use warning DetailNotice',
    (tester) async {
      final control = _StyleControl()
        ..failSystem = true
        ..failRoutes = true;
      await _mount(tester, control);

      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.system);
      await tester.scrollUntilVisible(
        find.text('System settings could not be loaded.'),
        200,
        scrollable: find.descendant(
          of: find.byKey(const ValueKey('settings-list-system')),
          matching: find.byType(Scrollable),
        ),
      );
      expect(
        tester
            .widget<DetailNotice>(
              find.ancestor(
                of: find.text('System settings could not be loaded.'),
                matching: find.byType(DetailNotice),
              ),
            )
            .warning,
        isTrue,
      );

      await selectCategory(tester, SettingsCategory.routes);
      expect(
        tester
            .widget<DetailNotice>(
              find.ancestor(
                of: find.text('The current route table could not be read.'),
                matching: find.byType(DetailNotice),
              ),
            )
            .warning,
        isTrue,
      );

      await tester.pumpWidget(
        MaterialApp(
          theme: _lightTheme(),
          home: Scaffold(
            body: ConnectionRecoveryDialog(
              snapshot: const {'checksSupported': false},
              groups: const [],
              selectedId: 'a',
              save: (_) async {},
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(tester.widget<DetailNotice>(find.byType(DetailNotice)).warning, isTrue);

      final nav = GlobalKey<NavigatorState>();
      const channel = MethodChannel('com.elarni/windows');
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        channel,
        (call) async => throw PlatformException(code: 'camera_unavailable'),
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          channel,
          null,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          navigatorKey: nav,
          theme: _lightTheme(),
          home: const Scaffold(body: SizedBox()),
        ),
      );
      final scan = DesktopCamera(nav).scan((_) async => '');
      await tester.pumpAndSettle();
      final cameraNotice = tester.widget<DetailNotice>(find.byType(DetailNotice));
      expect(cameraNotice.warning, isTrue);
      expect(cameraNotice.title, contains('Camera unavailable'));
      final scanFailed = expectLater(scan, throwsA(isA<PlatformException>()));
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      await scanFailed;
    },
  );
}
