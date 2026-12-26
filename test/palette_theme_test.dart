import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/routing_explain.dart' show RuleAction;
import 'package:elarni/routing_overview.dart' show RuleOutcome;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

ThemeData theme(Brightness brightness, String accent) => elarniTheme(
  brightness: brightness,
  accent: ElarniPalette.accents[accent]!,
  windows: false,
);

void main() {
  test('The desktop theme takes its accent, error and progress colors from the palette', () {
    for (final MapEntry(key: name, value: accent) in ElarniPalette.accents.entries) {
      for (final brightness in Brightness.values) {
        final scheme = theme(brightness, name).colorScheme;
        // The dark accent was the light one blended with white, unlike the iPhone and Android.
        expect(scheme.primary, accent.tint(brightness), reason: '$name $brightness');
        expect(scheme.error, ElarniPalette.danger.of(brightness));
        expect(theme(brightness, name).progressIndicatorTheme.color, scheme.primary);
      }
    }
  });

  testWidgets('Route tags keep their colors whatever the accent', (tester) async {
    for (final brightness in Brightness.values) {
      for (final accent in ['evergreen', 'purple']) {
        await tester.pumpWidget(
          MaterialApp(
            theme: theme(brightness, accent),
            home: const Scaffold(
              body: Column(
                children: [
                  RuleOutcome(RuleAction.block, key: Key('block')),
                  RuleOutcome(RuleAction.direct, key: Key('direct')),
                  RuleOutcome(RuleAction.proxy, key: Key('proxy')),
                ],
              ),
            ),
          ),
        );
        // MaterialApp animates from the previous theme.
        await tester.pumpAndSettle();
        for (final (key, color) in [
          ('block', ElarniPalette.danger),
          ('direct', ElarniPalette.info),
          ('proxy', ElarniPalette.good),
        ]) {
          final label = tester.widget<Text>(
            find.descendant(of: find.byKey(Key(key)), matching: find.byType(Text)),
          );
          expect(label.style?.color, color.of(brightness), reason: '$key $accent $brightness');
        }
      }
    }
  });

  testWidgets('Menu buttons and plain icons draw in the icon buttons\' grey, and dim with them', (tester) async {
    for (final brightness in Brightness.values) {
      for (final enabled in [true, false]) {
        await tester.pumpWidget(
          MaterialApp(
            theme: theme(brightness, 'evergreen'),
            home: Scaffold(
              body: Row(
                children: [
                  IconButton(
                    key: const Key('button'),
                    onPressed: enabled ? () {} : null,
                    icon: const Icon(Icons.refresh),
                  ),
                  PopupMenuButton<int>(
                    key: const Key('menu'),
                    enabled: enabled,
                    itemBuilder: (_) => const [PopupMenuItem(value: 1, child: Text('One'))],
                  ),
                  const Icon(Icons.drag_handle, key: Key('plain')),
                  Expanded(
                    child: ListTile(
                      trailing: IconButton(
                        key: const Key('tile'),
                        onPressed: enabled ? () {} : null,
                        icon: const Icon(Icons.refresh),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
        Color? drawn(String key) => tester
            .widget<RichText>(
              find.descendant(of: find.byKey(Key(key)), matching: find.byType(RichText)),
            )
            .text
            .style
            ?.color;
        final ThemeData(colorScheme: scheme, :disabledColor) = theme(brightness, 'evergreen');
        final expected = enabled
            ? scheme.onSurfaceVariant
            : scheme.onSurface.withValues(alpha: ElarniPalette.disabledOpacity);
        expect(drawn('button'), expected, reason: '$brightness enabled=$enabled');
        expect(drawn('menu'), expected, reason: '$brightness enabled=$enabled');
        expect(drawn('tile'), expected, reason: '$brightness enabled=$enabled');
        if (!enabled) expect(disabledColor, expected);
        if (enabled) expect(drawn('plain'), scheme.onSurfaceVariant);
      }
    }
  });
}
