import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/routing_editor.dart' show RoutingEditor;
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart' show SettingsCategory;
import 'package:elarni/tunnel_channel.dart';
import 'elarni_app_test.dart'
    show openRoutingOverview, openSettings, openSubscriptions, selectCategory;
import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

/// A catalog with a subscription and no routing profile. New profile's save
/// stores what the backend returns: one more profile, named as saved.
Future<FakeTunnelControl> mount(
  WidgetTester tester, {
  TunnelSettings settings = const TunnelSettings(),
}) async {
  await tester.binding.setSurfaceSize(const Size(1280, 800));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final control = FakeTunnelControl()
    ..explainHandler = editorDraftOverview
    ..snapshot = fixtureSubscriptions
    ..settings = settings
    ..routingSnapshot = const RoutingSnapshot(profiles: [], assignments: {});
  control.onCreateRouting = (content) async {
    final current = control.routingSnapshot;
    final id = 'new-${current.profiles.length + 1}';
    control.routingSnapshot = RoutingSnapshot(
      profiles: [
        ...current.profiles,
        RoutingProfile(
          id: id,
          name: (jsonDecode(content) as Map)['Name'] as String,
          source: 'local',
          edited: false,
          enabled: true,
          geofileStatus: 'ready',
          json: content,
        ),
      ],
      assignments: current.assignments,
      createdId: id,
    );
    return control.routingSnapshot;
  };
  await tester.pumpWidget(ElarniApp(tunnelControl: control));
  await tester.pumpAndSettle();
  return control;
}

Future<void> save(WidgetTester tester) async {
  await tester.tap(find.text('Validate and save'));
  await tester.pumpAndSettle();
}

/// New profile's dialog: types [name] when given, then Create.
Future<void> create(WidgetTester tester, {String? name}) async {
  if (name != null) {
    await tester.enterText(
      find.byKey(const Key('routing-new-profile-name')),
      name,
    );
    await tester.pump();
  }
  await tester.tap(find.byKey(const Key('routing-new-profile-create')));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('a New profile whose Create fails stays open to create again', (
    tester,
  ) async {
    final control = await mount(tester);
    final stored = control.onCreateRouting!;
    control.onCreateRouting = (content) async {
      control.onCreateRouting = stored;
      throw PlatformException(code: 'storage_failed');
    };
    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    await create(tester, name: 'Home lab');
    // The name stays with the reason, and nothing is stored.
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(find.text('Home lab'), findsOneWidget);
    expect(find.textContaining('Routing change failed.'), findsOneWidget);
    expect(control.routingSnapshot.profiles, isEmpty);
    await create(tester);
    expect(find.byType(AlertDialog), findsNothing);
    expect(control.routingActions, ['create', 'create']);
    expect(control.routingSnapshot.profiles.single.name, 'Home lab');
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('New profile asks only for a name, adds the profile and shows '
      'it on the Routing page without assigning it', (tester) async {
    final control = await mount(tester);
    await openRoutingOverview(tester);
    expect(find.byKey(const Key('routing-no-profiles')), findsOneWidget);
    // Cancel stores nothing.
    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(control.routingActions, isEmpty);

    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    // The name is ready to be typed over, and nothing is made without one.
    final field = tester.widget<TextField>(
      find.byKey(const Key('routing-new-profile-name')),
    );
    expect(field.controller!.text, 'My routing');
    expect(field.controller!.selection.textInside('My routing'), 'My routing');
    FilledButton button() => tester.widget<FilledButton>(
      find.byKey(const Key('routing-new-profile-create')),
    );
    await tester.enterText(
      find.byKey(const Key('routing-new-profile-name')),
      '  ',
    );
    await tester.pump();
    expect(button().onPressed, isNull);
    await create(tester, name: ' Home lab ');
    expect(control.routingActions, ['create']);
    final saved =
        jsonDecode(control.routingSnapshot.profiles.single.json) as Map;
    expect(saved['Name'], 'Home lab');
    expect(saved['GlobalProxy'], 'true');
    // The Routing page stays, showing the new profile and offering it for
    // the subscription; its rules are not opened.
    expect(find.byType(AlertDialog), findsNothing);
    expect(find.byType(RoutingEditor), findsNothing);
    expect(find.byKey(const Key('routing-no-profiles')), findsNothing);
    expect(find.byKey(const Key('routing-viewing')), findsOneWidget);
    expect(find.textContaining('Home lab'), findsWidgets);
    expect(control.routingSnapshot.assignments, isEmpty);

    // A second New profile is one more profile, even under the same name.
    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    await create(tester, name: 'Home lab');
    expect(control.routingActions, ['create', 'create']);
    expect(control.routingSnapshot.profiles, hasLength(2));
    expect(
      control.routingActions.where((action) => action.startsWith('assign')),
      isEmpty,
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a name longer than the domain takes is not typed', (
    tester,
  ) async {
    await mount(tester);
    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    final name = find.byKey(const Key('routing-new-profile-name'));
    // 128 bytes: 64 two-byte letters.
    await tester.enterText(name, 'я' * 64);
    await tester.enterText(name, 'я' * 65);
    expect(tester.widget<TextField>(name).controller!.text, 'я' * 64);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Rules names a new profile while none is shown, then opens '
      'its rules', (tester) async {
    final control = await mount(tester);
    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-edit-rules')));
    await tester.pumpAndSettle();
    expect(find.byType(RoutingEditor), findsNothing);
    await create(tester, name: 'Home lab');
    expect(control.routingActions, ['create']);
    expect(
      find.descendant(
        of: find.byType(RoutingEditor),
        matching: find.text('Home lab'),
      ),
      findsOneWidget,
    );
    // Cancel there keeps the profile, and makes no second one.
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();
    expect(control.routingSnapshot.profiles, hasLength(1));
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Rules opens the profile it made, not one a refresh added '
      'meanwhile', (tester) async {
    final control = await mount(tester);
    final stored = control.onCreateRouting!;
    control.onCreateRouting = (content) async {
      // A provider's profile arrives while the dialog is open.
      control.routingSnapshot = const RoutingSnapshot(
        profiles: [
          RoutingProfile(
            id: 'provider',
            name: 'Provider rules',
            source: 'provider',
            edited: false,
            enabled: true,
            geofileStatus: 'ready',
            json: '{"Name":"Provider rules"}',
          ),
        ],
        assignments: {},
      );
      return stored(content);
    };
    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-edit-rules')));
    await tester.pumpAndSettle();
    await create(tester, name: 'Home lab');
    expect(control.routingSnapshot.profiles.map((profile) => profile.id), [
      'provider',
      'new-2',
    ]);
    expect(
      find.descendant(
        of: find.byType(RoutingEditor),
        matching: find.text('Home lab'),
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('an empty subscription routing picker offers New profile', (
    tester,
  ) async {
    final control = await mount(tester);
    await openSubscriptions(tester);
    final offer = find.byKey(const ValueKey('subscription-new-routing:group'));
    await tester.ensureVisible(offer);
    await tester.tap(offer);
    await tester.pumpAndSettle();
    await create(tester);
    expect(control.routingActions, ['create']);
    expect(control.routingSnapshot.profiles.single.name, 'My routing');
    expect(control.routingSnapshot.assignments, isEmpty);
    // Subscriptions stays, its picker now offering the profile.
    expect(find.byType(RoutingEditor), findsNothing);
    expect(offer, findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Settings DNS without a profile opens a new one on its DNS', (
    tester,
  ) async {
    final control = await mount(
      tester,
      settings: const TunnelSettings(profileDNSMode: 'routing'),
    );
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.dns);
    await tester.tap(find.widgetWithText(OutlinedButton, 'New profile'));
    await tester.pumpAndSettle();
    expect(find.byType(RoutingEditor), findsOneWidget);
    expect(find.text('Back to Settings'), findsOneWidget);
    await save(tester);
    expect(control.routingActions, ['create']);
    // Save goes back to Settings, which lists the profile to edit its DNS.
    expect(find.byType(RoutingEditor), findsNothing);
    expect(find.text('My routing'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'a late New profile preset response does not replace a newer dirty editor',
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
      // Trigger New profile while routingPresets is gated.
      await tester.tap(find.byKey(const Key('routing-new-profile')));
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
        'example.test\nkept-dirty.test',
      );
      await tester.pump();
      // Releasing the earlier New profile preset response must not replace the dirty editor.
      gate.complete();
      await tester.pumpAndSettle();
      expect(find.byType(RoutingEditor), findsOneWidget);
      expect(find.text('Existing profile'), findsOneWidget);
      final field = tester.widget<TextField>(
        find.byKey(const ValueKey('routing-field:DirectSites')),
      );
      expect(field.controller!.text, 'example.test\nkept-dirty.test');
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'opening the JSON routing editor invalidates a pending New profile open',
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
      // Start New profile while routingPresets is pending.
      await tester.tap(find.byKey(const Key('routing-new-profile')));
      await tester.pump();
      expect(find.byType(RoutingEditor), findsNothing);
      // Open the JSON routing editor dialog before presets arrive.
      await tester.tap(find.byKey(const ValueKey('routing-actions:existing')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Edit JSON'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      // Releasing the earlier preset request must leave the JSON dialog intact with no structured editor behind it.
      gate.complete();
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.byType(RoutingEditor), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
