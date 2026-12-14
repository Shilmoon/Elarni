import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'elarni_app_test.dart' show openRoutingOverview, showRoutingProfile;
import 'support/fake_tunnel_control.dart';

void main() {
  testWidgets('ElarniHelpLabel renders a 24x24 button with tooltip click', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: elarniTheme(
          brightness: Brightness.light,
          accent: ElarniPalette.accents['blue']!,
          windows: true,
        ),
        home: const Scaffold(
          body: Center(
            child: ElarniHelpLabel(
              'Proxy login',
              help: 'Requires credentials.',
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final button = find.descendant(
      of: find.byType(ElarniHelpLabel),
      matching: find.byType(IconButton),
    );
    expect(button, findsOneWidget);
    expect(tester.getSize(button), const Size(24, 24));

    await tester.tap(button);
    await tester.pumpAndSettle();
    expect(find.text('Requires credentials.'), findsOneWidget);
  });

  for (final brightness in Brightness.values) {
    testWidgets(
      'Home warning notice uses statusToneColors and routing viewing strip is neutral (${brightness.name})',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 800));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        tester.platformDispatcher.platformBrightnessTestValue = brightness;
        addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);

        final control = FakeTunnelControl()
          ..settings = const TunnelSettings(
            xrayTunEnabled: false,
            inboundAuthEnabled: false,
          )
          ..routingSnapshot = const RoutingSnapshot(
            profiles: [
              RoutingProfile(
                id: 'assigned',
                name: 'Assigned routing',
                source: 'subscription',
                edited: false,
                enabled: true,
                geofileStatus: 'ready',
                json: '{"Name":"Assigned routing"}',
              ),
              RoutingProfile(
                id: 'other',
                name: 'Other routing',
                source: 'custom',
                edited: false,
                enabled: true,
                geofileStatus: 'ready',
                json: '{"Name":"Other routing"}',
              ),
            ],
            assignments: {'group': 'assigned'},
          );

        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: true),
        );
        await tester.pumpAndSettle();

        final homeNoticeText = find.text(
          'Your local proxy accepts apps without a login',
        );
        expect(homeNoticeText, findsOneWidget);
        final homeNoticeBox = find
            .ancestor(of: homeNoticeText, matching: find.byType(DecoratedBox))
            .first;
        final homeContext = tester.element(homeNoticeBox);
        expect(Theme.of(homeContext).brightness, brightness);
        final (_, expectedWarningBg) = statusToneColors(
          homeContext,
          StatusTone.warning,
        );
        final homeDecoration =
            tester.widget<DecoratedBox>(homeNoticeBox).decoration
                as BoxDecoration;
        expect(homeDecoration.color, expectedWarningBg);

        await openRoutingOverview(tester);
        await showRoutingProfile(tester, 'Other routing');

        final viewingStrip = find.byKey(const Key('routing-viewing'));
        expect(viewingStrip, findsOneWidget);
        final stripContext = tester.element(viewingStrip);
        expect(Theme.of(stripContext).brightness, brightness);
        final stripScheme = Theme.of(stripContext).colorScheme;
        final stripDecoration =
            tester.widget<Container>(viewingStrip).decoration! as BoxDecoration;
        expect(
          stripDecoration.color,
          stripScheme.surfaceContainerHighest.withValues(alpha: .5),
        );
        expect(
          stripDecoration.border,
          Border.all(color: stripScheme.outlineVariant),
        );
        final backText = tester.widget<Text>(
          find.descendant(
            of: find.byKey(const Key('routing-view-current')),
            matching: find.byType(Text),
          ),
        );
        expect(backText.style?.decoration, isNot(TextDecoration.underline));
      },
    );
  }
}
