import 'package:elarni/elarni_widgets.dart';
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  ThemeData themeFor(Brightness brightness) => elarniTheme(
    brightness: brightness,
    accent: ElarniPalette.accents['blue']!,
    windows: true,
  );

  testWidgets('SegmentSwitch selected and unselected label colours match theme', (
    tester,
  ) async {
    Future<void> pump(Brightness brightness) async {
      await tester.pumpWidget(
        MaterialApp(
          theme: themeFor(brightness),
          home: Scaffold(
            body: SegmentSwitch<String>(
              segments: const [
                (value: 'a', label: 'Alpha'),
                (value: 'b', label: 'Beta'),
              ],
              selected: 'a',
              onSelected: (_) {},
              keyPrefix: 'seg',
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    await pump(Brightness.dark);
    final darkScheme = Theme.of(tester.element(find.text('Alpha'))).colorScheme;
    expect(
      tester.widget<Text>(find.text('Alpha')).style?.color,
      darkScheme.onSurface,
    );
    expect(
      tester.widget<Text>(find.text('Beta')).style?.color,
      darkScheme.onSurfaceVariant,
    );

    await pump(Brightness.light);
    final lightScheme = Theme.of(
      tester.element(find.text('Alpha')),
    ).colorScheme;
    expect(
      tester.widget<Text>(find.text('Alpha')).style?.color,
      lightScheme.primary,
    );
  });

  testWidgets('Selected settings category title resolves to onSurface in dark', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 700));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final search = TextEditingController();
    addTearDown(search.dispose);

    await tester.pumpWidget(
      MaterialApp(
        theme: themeFor(Brightness.dark),
        home: Scaffold(
          body: ElarniSettings(
            category: SettingsCategory.general,
            onSelect: (_) {},
            search: search,
            onSearch: (_) {},
            children: const [],
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final tab = find.byKey(const Key('settings-tab-general'));
    final title = find.descendant(of: tab, matching: find.byType(Text));
    expect(title, findsOneWidget);
    final titleElement = tester.element(title);
    final scheme = Theme.of(titleElement).colorScheme;
    final resolved = DefaultTextStyle.of(
      titleElement,
    ).style.merge(tester.widget<Text>(title).style);
    expect(resolved.color, scheme.onSurface);
  });

  test('Dark theme tooltip decoration is styled with onSurface text', () {
    final dark = themeFor(Brightness.dark);
    final decoration = dark.tooltipTheme.decoration as BoxDecoration?;
    expect(decoration, isNotNull);
    expect(decoration!.color, isNot(Colors.white));
    expect(decoration.color, dark.colorScheme.surfaceContainerHighest);
    expect(dark.tooltipTheme.textStyle?.color, dark.colorScheme.onSurface);
  });

  testWidgets('Home side navigation uses CupertinoIcons.house when selected', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1000, 700));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await tester.pumpWidget(
      MaterialApp(
        theme: themeFor(Brightness.dark),
        home: ElarniShell(
          page: DesktopPage.home,
          onNavigate: (_) {},
          onImport: (_) {},
          importBusy: false,
          child: const SizedBox.expand(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final homeNav = find.byKey(const Key('nav-home'));
    final icon = tester.widget<Icon>(
      find.descendant(of: homeNav, matching: find.byType(Icon)),
    );
    expect(icon.icon, CupertinoIcons.house);
  });
}
