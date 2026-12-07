import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/per_app_routing.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'elarni_app_test.dart'
    show openRecovery, openRouting, openSettings, selectCategory;
import 'support/fake_tunnel_control.dart';

void _expectOnlyElarniSwitch(WidgetTester tester, String screen) {
  expect(find.byType(Checkbox), findsNothing, reason: '$screen has Checkbox');
  expect(
    find.byType(CheckboxListTile),
    findsNothing,
    reason: '$screen has CheckboxListTile',
  );
  expect(
    find.byType(Switch),
    findsNothing,
    reason: '$screen has Material Switch',
  );
  expect(
    find.byType(SwitchListTile),
    findsNothing,
    reason: '$screen has SwitchListTile',
  );
  final tiles = find.byType(ElarniSwitchTile);
  for (final element in tiles.evaluate()) {
    expect(
      find.descendant(
        of: find.byElementPredicate((e) => e == element),
        matching: find.byType(ElarniSwitch),
      ),
      findsOneWidget,
      reason: '$screen switch tile missing ElarniSwitch',
    );
  }
}

void main() {
  testWidgets(
    'desktop on/off controls use ElarniSwitch with no Checkbox or Material Switch',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final control = FakeTunnelControl()
        ..routingSnapshot = const RoutingSnapshot(
          profiles: [
            RoutingProfile(
              id: 'p1',
              name: 'Default',
              source: 'custom',
              edited: false,
              enabled: true,
              geofileStatus: 'ready',
              json: '{}',
            ),
          ],
          assignments: {'group': 'p1'},
        )
        ..automation = {
          'enabled': true,
          'policySupported': true,
          'policy': 'orderedFallback',
          'configuration': {
            'enabled': true,
            'policy': 'orderedFallback',
            'nodeIDs': ['a', 'b'],
          },
        };

      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      // Settings: every category uses ElarniSwitch, never Checkbox or Switch.
      await openSettings(tester);
      var totalSettingsSwitches = 0;
      for (final category in SettingsCategory.values) {
        if (find
            .byKey(Key('settings-tab-${category.name}'))
            .evaluate()
            .isEmpty) {
          continue;
        }
        await selectCategory(tester, category);
        _expectOnlyElarniSwitch(tester, 'Settings/${category.name}');
        final switches = find.byType(ElarniSwitch).evaluate().length;
        expect(
          switches,
          find.byType(ElarniSwitchTile).evaluate().length,
          reason: 'Settings/${category.name} switches match tiles',
        );
        totalSettingsSwitches += switches;
      }
      expect(totalSettingsSwitches, greaterThanOrEqualTo(6));

      // Connection recovery dialog: both on/off rows use ElarniSwitch.
      await openRecovery(tester);
      _expectOnlyElarniSwitch(tester, 'Connection recovery');
      for (final key in const [
        Key('recovery-enabled'),
        Key('recovery-fastest'),
      ]) {
        expect(
          find.descendant(
            of: find.byKey(key),
            matching: find.byType(ElarniSwitch),
          ),
          findsOneWidget,
        );
      }
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();

      // Routing page: profile enabled toggle uses ElarniSwitch and keeps its
      // screen-reader label from the tooltip text.
      final semantics = tester.ensureSemantics();
      await openRouting(tester);
      _expectOnlyElarniSwitch(tester, 'Routing');
      expect(
        find.descendant(
          of: find.byKey(const Key('routing-profile-enabled')),
          matching: find.byType(ElarniSwitch),
        ),
        findsOneWidget,
      );
      await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
      semantics.dispose();
      await tester.pumpWidget(const SizedBox());

      // App rule details dialog: both on/off rows use ElarniSwitch.
      const python = '/opt/Python/3.12/bin/python';
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: const TunnelSettings(
                  xrayTunEnabled: true,
                  perAppMode: 'bypass',
                  perAppProcesses: [python],
                ),
                windows: false,
                linux: true,
                checkRules: (_, {apps = const []}) async =>
                    const ProcessRuleChecks({
                      python: ProcessRuleCheck(
                        python,
                        0,
                        [],
                        versions: [
                          ProcessRuleVersion(python, 0, own: true),
                          ProcessRuleVersion('/opt/Python/3.13/bin/python', 0),
                        ],
                        follows: true,
                      ),
                    }),
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Details'));
      await tester.pumpAndSettle();
      _expectOnlyElarniSwitch(tester, 'App rule details');
      for (final key in const [
        Key('per-app-include-children'),
        Key('per-app-follow-updates'),
      ]) {
        expect(
          find.descendant(
            of: find.byKey(key),
            matching: find.byType(ElarniSwitch),
          ),
          findsOneWidget,
        );
      }
      await tester.pumpWidget(const SizedBox());
    },
  );
}
