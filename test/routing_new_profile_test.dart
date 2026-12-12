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

void main() {
  testWidgets('a New profile whose save fails stays open to save again', (
    tester,
  ) async {
    final control = await mount(tester);
    final create = control.onCreateRouting!;
    control.onCreateRouting = (content) async {
      control.onCreateRouting = create;
      throw PlatformException(code: 'storage_failed');
    };
    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    await save(tester);
    // The draft stays with the reason, and nothing is stored.
    expect(find.byType(RoutingEditor), findsOneWidget);
    expect(find.textContaining('Routing change failed.'), findsWidgets);
    expect(control.routingSnapshot.profiles, isEmpty);
    await save(tester);
    expect(find.byType(RoutingEditor), findsNothing);
    expect(control.routingActions, ['create', 'create']);
    expect(control.routingSnapshot.profiles, hasLength(1));
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('New profile on an empty Routing page adds one profile and '
      'shows it without assigning it', (tester) async {
    final control = await mount(tester);
    await openRoutingOverview(tester);
    expect(find.byKey(const Key('routing-no-profiles')), findsOneWidget);
    // Cancel stores nothing.
    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    expect(find.byType(RoutingEditor), findsOneWidget);
    await tester.tap(find.text('Cancel').last);
    await tester.pumpAndSettle();
    expect(find.byType(RoutingEditor), findsNothing);
    expect(control.routingActions, isEmpty);

    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    await save(tester);
    expect(control.routingActions, ['create']);
    expect(find.byType(RoutingEditor), findsNothing);
    // The page shows the new profile, offering it for the subscription.
    expect(find.byKey(const Key('routing-no-profiles')), findsNothing);
    expect(find.byKey(const Key('routing-viewing')), findsOneWidget);
    expect(find.textContaining('My routing'), findsWidgets);
    expect(control.routingSnapshot.assignments, isEmpty);

    // A second New profile is one more profile, even under the same name.
    await tester.tap(find.byKey(const Key('routing-new-profile')));
    await tester.pumpAndSettle();
    await save(tester);
    expect(control.routingActions, ['create', 'create']);
    expect(control.routingSnapshot.profiles, hasLength(2));
    expect(
      control.routingActions.where((action) => action.startsWith('assign')),
      isEmpty,
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Rules opens a new profile while none is shown', (tester) async {
    await mount(tester);
    await openRoutingOverview(tester);
    await tester.tap(find.byKey(const Key('routing-edit-rules')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byType(RoutingEditor),
        matching: find.text('My routing'),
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
    final create = find.byKey(
      const ValueKey('subscription-new-routing:group'),
    );
    await tester.ensureVisible(create);
    await tester.tap(create);
    await tester.pumpAndSettle();
    await save(tester);
    expect(control.routingActions, ['create']);
    expect(control.routingSnapshot.assignments, isEmpty);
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
}
