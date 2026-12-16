import 'dart:async';
import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart' show ElarniSelect, SettingsCategory;
import 'package:elarni/routing_editor.dart' show RoutingEditor;
import 'package:elarni/routing_explain.dart' show RoutingPresetsData;
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'elarni_app_test.dart'
    show openRoutingOverview, openSettings, selectCategory;
import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

/// No server and no routing profile: Custom DNS needs neither.
Future<FakeTunnelControl> mount(
  WidgetTester tester, {
  TunnelSettings settings = const TunnelSettings(),
}) async {
  await tester.binding.setSurfaceSize(const Size(1280, 800));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final control = FakeTunnelControl()
    ..explainHandler = editorDraftOverview
    ..settings = settings
    ..routingSnapshot = const RoutingSnapshot(profiles: [], assignments: {});
  await tester.pumpWidget(ElarniApp(tunnelControl: control));
  await tester.pumpAndSettle();
  return control;
}

Future<void> openCustomDns(WidgetTester tester) async {
  await openSettings(tester);
  await selectCategory(tester, SettingsCategory.dns);
  await tester.tap(
    find.descendant(
      of: find.byKey(const Key('settings-custom-dns')),
      matching: find.byType(OutlinedButton),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> typeRemote(WidgetTester tester, String address) async {
  await tester.enterText(
    find.byKey(const ValueKey('routing-dns-ip:0')),
    address,
  );
  await tester.pump();
}

Future<void> save(WidgetTester tester) async {
  await tester.tap(find.text('Validate and save'));
  await tester.pumpAndSettle();
}

Future<void> chooseDns(WidgetTester tester, String label) async {
  await tester.tap(find.byType(ElarniSelect<String>).first);
  await tester.pumpAndSettle();
  await tester.tap(find.widgetWithText(MenuItemButton, label).last);
  await tester.pumpAndSettle();
}

const _saved = <String, Object?>{
  'RemoteDNSType': 'DoU',
  'RemoteDNSIP': '9.9.9.9',
  'DomesticDNSType': 'DoU',
  'DomesticDNSIP': '1.1.1.1',
  'FakeDNS': 'false',
};

void main() {
  testWidgets('Settings DNS opens Custom DNS with nothing in the catalog; '
      'Save stores its DNS fields and chooses it', (tester) async {
    final control = await mount(tester);
    await openCustomDns(tester);
    expect(find.byType(RoutingEditor), findsOneWidget);
    expect(find.text('Back to Settings'), findsOneWidget);
    // Its scope is said before Save; it has no rules, tabs or geodata lists.
    expect(find.byKey(const Key('custom-dns-scope')), findsOneWidget);
    expect(find.byKey(const Key('routing-editor-tabs')), findsNothing);
    expect(find.byKey(const Key('routing-check-panel')), findsNothing);
    await typeRemote(tester, '9.9.9.9');
    await save(tester);
    expect(find.byType(RoutingEditor), findsNothing);
    expect(find.text('Back to Settings'), findsNothing);
    expect(control.settings.profileDNSMode, 'custom');
    final custom = control.settings.customDNS!;
    expect(custom['RemoteDNSIP'], '9.9.9.9');
    final expectedFields = RoutingPresetsData.fromMap(routingPresetsFixture).customDnsFields;
    expect(expectedFields, containsAll(custom.keys));
    // No profile is made or assigned for it.
    expect(control.routingActions, isEmpty);
    expect(find.text('9.9.9.9 · UDP, 1.1.1.1 · UDP'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Cancel leaves the working DNS as it was', (tester) async {
    final control = await mount(tester);
    await openCustomDns(tester);
    await typeRemote(tester, '9.9.9.9');
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    if (find.text('Discard').evaluate().isNotEmpty) {
      await tester.tap(find.text('Discard'));
      await tester.pumpAndSettle();
    }
    expect(find.byType(RoutingEditor), findsNothing);
    expect(control.settings.profileDNSMode, 'inherit');
    expect(control.settings.customDNS, isNull);
    expect(find.text('Not set up yet'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a refused Custom DNS keeps the editor and the working '
      'settings', (tester) async {
    final control = await mount(tester);
    control.onUpdate = (_) async =>
        throw PlatformException(code: 'invalid_settings');
    await openCustomDns(tester);
    await typeRemote(tester, '9.9.9.9');
    await save(tester);
    expect(find.byType(RoutingEditor), findsOneWidget);
    expect(control.settings.profileDNSMode, 'inherit');
    expect(control.settings.customDNS, isNull);
    // The editor still checks what it can before asking.
    control.onUpdate = null;
    await typeRemote(tester, 'dns.example');
    await save(tester);
    expect(find.byType(RoutingEditor), findsOneWidget);
    expect(control.settings.customDNS, isNull);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('another DNS choice keeps Custom DNS saved to choose again', (
    tester,
  ) async {
    final control = await mount(
      tester,
      settings: const TunnelSettings(
        profileDNSMode: 'custom',
        customDNS: _saved,
      ),
    );
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.dns);
    await chooseDns(tester, 'Provider profile');
    expect(control.settings.profileDNSMode, 'inherit');
    expect(control.settings.customDNS, _saved);
    await chooseDns(tester, 'Custom DNS');
    // Saved resolvers are chosen again without opening the editor.
    expect(find.byType(RoutingEditor), findsNothing);
    expect(control.settings.profileDNSMode, 'custom');
    expect(control.settings.customDNS, _saved);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('choosing Custom DNS before it is set up opens its editor, '
      'and the choice waits for Save', (tester) async {
    final control = await mount(tester);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.dns);
    await chooseDns(tester, 'Custom DNS');
    expect(find.byType(RoutingEditor), findsOneWidget);
    expect(control.settings.profileDNSMode, 'inherit');
    await save(tester);
    expect(control.settings.profileDNSMode, 'custom');
    expect(control.settings.customDNS?['RemoteDNSIP'], '1.1.1.1');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('the Routing page opens Custom DNS without a profile and goes '
      'back to it', (tester) async {
    final control = await mount(tester);
    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-dns-custom')));
    await tester.pumpAndSettle();
    expect(find.byType(RoutingEditor), findsOneWidget);
    expect(find.text('Back to Routing'), findsOneWidget);
    await typeRemote(tester, '9.9.9.9');
    await save(tester);
    expect(find.byType(RoutingEditor), findsNothing);
    expect(control.settings.profileDNSMode, 'custom');
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-dns-panel')),
        matching: find.text('Custom DNS, chosen in Settings → DNS.'),
      ),
      findsOneWidget,
    );
    expect(control.routingActions, isEmpty);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('opening Custom DNS when routingPresets fails shows an error without opening a broken editor', (
    tester,
  ) async {
    final control = await mount(tester);
    control.explainHandler = (op, payload) {
      if (op == 'routingPresets') throw PlatformException(code: 'native_unavailable');
      return editorDraftOverview(op, payload);
    };
    await openCustomDns(tester);
    expect(find.byType(RoutingEditor), findsNothing);
    expect(find.text(l10n.routingChangeFailed), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'a late Custom DNS preset response does not replace a newer dirty editor',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final gate = Completer<void>();
      final control = FakeTunnelControl()
        ..explainHandler = editorDraftOverview
        ..explainGate = ((op, _) =>
            op == 'routingPresets' ? gate.future : Future<void>.value())
        ..snapshot = fixtureSubscriptions
        ..routingSnapshot = RoutingSnapshot(
          profiles: [
            RoutingProfile(
              id: 'existing',
              name: 'Existing profile',
              source: 'local',
              edited: false,
              enabled: true,
              geofileStatus: 'ready',
              json: jsonEncode({
                'Name': 'Existing profile',
                'DirectSites': ['example.test'],
                'RemoteDNSType': 'DoU',
                'RemoteDNSIP': '1.1.1.1',
                'DomesticDNSType': 'DoU',
                'DomesticDNSIP': '1.1.1.1',
              }),
            ),
          ],
          assignments: const {'group': 'existing'},
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: control));
      await tester.pumpAndSettle();
      await openRoutingOverview(tester);
      // Trigger Custom DNS while routingPresets is gated.
      await tester.tap(find.byKey(const Key('routing-dns-custom')));
      await tester.pump();
      expect(find.byType(RoutingEditor), findsNothing);
      // Open the existing profile and make a dirty edit before the gate finishes.
      await tester.tap(find.byKey(const Key('routing-edit-rules')));
      await tester.pumpAndSettle();
      expect(find.byType(RoutingEditor), findsOneWidget);
      expect(find.text('Existing profile'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('routing-text:direct')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('routing-field:DirectSites')),
        'example.test\nkept-custom-race.test',
      );
      await tester.pump();
      // Releasing the earlier Custom DNS preset response must not replace the dirty editor.
      gate.complete();
      await tester.pumpAndSettle();
      expect(find.byType(RoutingEditor), findsOneWidget);
      expect(find.text('Existing profile'), findsOneWidget);
      final field = tester.widget<TextField>(
        find.byKey(const ValueKey('routing-field:DirectSites')),
      );
      expect(field.controller!.text, 'example.test\nkept-custom-race.test');
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'switching Settings categories invalidates a pending Custom DNS open',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final gate = Completer<void>();
      final control = FakeTunnelControl()
        ..explainHandler = editorDraftOverview
        ..explainGate = ((op, _) =>
            op == 'routingPresets' ? gate.future : Future<void>.value())
        ..routingSnapshot = const RoutingSnapshot(profiles: [], assignments: {});
      await tester.pumpWidget(ElarniApp(tunnelControl: control));
      await tester.pumpAndSettle();
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.dns);
      // Start Custom DNS setup while routingPresets is pending.
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('settings-custom-dns')),
          matching: find.byType(OutlinedButton),
        ),
      );
      await tester.pump();
      expect(find.byType(RoutingEditor), findsNothing);
      // Switch to another Settings category before the preset response arrives.
      await selectCategory(tester, SettingsCategory.general);
      gate.complete();
      await tester.pumpAndSettle();
      expect(find.byType(RoutingEditor), findsNothing);
      expect(find.byKey(const Key('settings-custom-dns')), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
