import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';

String _app(int i) => 'app${'$i'.padLeft(3, '0')}.exe';

/// Per-app routing with [count] apps, open in a window of 1200 by 800.
Future<ScrollPosition> _open(WidgetTester tester, int count) async {
  await tester.binding.setSurfaceSize(const Size(1200, 800));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(
    DesktopIntegration.channel,
    (call) async => switch (call.method) {
      'routingApplications' => [],
      'getPreferences' => '{}',
      _ => null,
    },
  );
  addTearDown(
    () => messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
  );
  final control = FakeTunnelControl()
    ..settings = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: [for (var i = 0; i < count; i++) _app(i)],
    );
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('nav-routing')));
  await tester.pumpAndSettle();
  final edit = find.byKey(const Key('routing-edit-apps'));
  await tester.ensureVisible(edit);
  await tester.tap(edit);
  await tester.pumpAndSettle();
  return tester
      .state<ScrollableState>(
        find
            .descendant(of: _list, matching: find.byType(Scrollable))
            .first,
      )
      .position;
}

final _list = find.byKey(const ValueKey('routing-list'));

Finder _target(int i) =>
    find.byKey(ValueKey('per-app-target:${_app(i)}'), skipOffstage: false);

Finder _remove(int i) => find.byWidgetPredicate(
  (widget) => widget is IconButton && widget.tooltip == 'Remove ${_app(i)}',
  skipOffstage: false,
);

final _built = find.byWidgetPredicate(
  (widget) => switch (widget.key) {
    ValueKey<String>(:final value) => value.startsWith('per-app-target:'),
    _ => false,
  },
  skipOffstage: false,
);

void _focus(WidgetTester tester, Finder button) => Focus.of(
  tester.element(
    find
        .descendant(
          of: button,
          matching: find.byWidgetPredicate(
            (widget) => widget is Icon || widget is RichText,
          ),
          skipOffstage: false,
        )
        .first,
  ),
).requestFocus();

/// Whether the focus is in [widget].
bool _has(Finder widget) {
  final elements = widget.evaluate().toSet();
  var found = false;
  FocusManager.instance.primaryFocus!.context!.visitAncestorElements((element) {
    found = elements.contains(element);
    return !found;
  });
  return found;
}

Future<void> _press(
  WidgetTester tester,
  LogicalKeyboardKey key, {
  bool shift = false,
}) async {
  if (shift) await tester.sendKeyDownEvent(LogicalKeyboardKey.shift);
  await tester.sendKeyEvent(key);
  if (shift) await tester.sendKeyUpEvent(LogicalKeyboardKey.shift);
  await tester.pumpAndSettle();
}

void _expectOnScreen(WidgetTester tester) {
  final page = tester.getRect(_list);
  final button = FocusManager.instance.primaryFocus!.rect;
  expect(button.top, greaterThanOrEqualTo(page.top));
  expect(button.bottom, lessThanOrEqualTo(page.bottom));
}

void main() {
  testWidgets('per-app routing makes only the apps near the window', (
    tester,
  ) async {
    final position = await _open(tester, 200);
    // What fits the page and the 250 px above and under it.
    int most() {
      final row = tester.getRect(_target(1)).top - tester.getRect(_target(0)).top;
      return ((position.viewportDimension + 2 * 250) / row).ceil() + 2;
    }

    final limit = most();
    expect(_built, findsAtLeast(3));
    expect(_built.evaluate().length, lessThanOrEqualTo(limit));
    position.jumpTo(position.maxScrollExtent / 2);
    await tester.pumpAndSettle();
    expect(_built, findsAtLeast(3));
    expect(_built.evaluate().length, lessThanOrEqualTo(limit));
  });

  testWidgets('taking an app off keeps the page where it is', (tester) async {
    final position = await _open(tester, 200);
    position.jumpTo(3000);
    await tester.pumpAndSettle();
    final shown = [
      for (var i = 0; i < 200; i++)
        if (_remove(i).hitTestable().evaluate().isNotEmpty) i,
    ];
    final app = shown[shown.length ~/ 2];
    final at = tester.getRect(_target(app + 1));
    await tester.tap(_remove(app));
    await tester.pumpAndSettle();
    expect(position.pixels, 3000);
    expect(
      find.byKey(ValueKey('per-app-removed:${_app(app)}')),
      findsOneWidget,
    );
    expect(tester.getRect(_target(app + 1)).top, closeTo(at.top, 12));
  });

  testWidgets('taking an app off by key leaves the focus beside it', (
    tester,
  ) async {
    final position = await _open(tester, 200);
    position.jumpTo(3000);
    await tester.pumpAndSettle();
    final app = [
      for (var i = 0; i < 200; i++)
        if (_remove(i).hitTestable().evaluate().isNotEmpty) i,
    ][2];
    _focus(tester, _remove(app));
    await tester.pumpAndSettle();
    for (var i = 0; i < 3; i++) {
      await _press(tester, LogicalKeyboardKey.tab);
    }
    expect(_has(_remove(app + 1)), isTrue);
    await _press(tester, LogicalKeyboardKey.space);
    expect(
      find.byKey(ValueKey('per-app-removed:${_app(app + 1)}')),
      findsOneWidget,
    );
    expect(_has(_remove(app)), isTrue);
    expect(position.pixels, 3000);

    // The next one, further up, is no matter of the row taken off before.
    _focus(tester, _remove(app - 2));
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.space);
    final restore = find.byKey(Key('per-app-restore:${_app(app - 2)}'));
    expect(_has(restore), isTrue, reason: '${FocusManager.instance.primaryFocus}');
    expect(position.pixels, 3000);
  });

  testWidgets('taking an app off by key after scrolling leaves the focus by it', (
    tester,
  ) async {
    final position = await _open(tester, 200);
    position.jumpTo(3000);
    await tester.pumpAndSettle();
    final app = [
      for (var i = 0; i < 200; i++)
        if (_remove(i).hitTestable().evaluate().isNotEmpty) i,
    ][2];
    _focus(tester, _remove(app - 1));
    await tester.pumpAndSettle();
    for (var i = 0; i < 3; i++) {
      await _press(tester, LogicalKeyboardKey.tab);
    }
    expect(_has(_remove(app)), isTrue);
    // The row that had the focus before is dropped, and made anew.
    position.jumpTo(9000);
    await tester.pumpAndSettle();
    position.jumpTo(3000);
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.space);
    final restore = find.byKey(Key('per-app-restore:${_app(app)}'));
    expect(restore, findsOneWidget);
    expect(_has(restore), isTrue, reason: '${FocusManager.instance.primaryFocus}');
    expect(position.pixels, 3000);

    // Also from a row that is off screen: what the focus is on comes back.
    _focus(tester, _remove(app + 1));
    await tester.pumpAndSettle();
    position.jumpTo(9000);
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.space);
    final next = find.byKey(Key('per-app-restore:${_app(app + 1)}'));
    expect(_has(next), isTrue);
    _expectOnScreen(tester);
    await _press(tester, LogicalKeyboardKey.space);
    expect(next, findsNothing);
  });

  // A row just above or under the window is built, and the one beyond it is
  // not: the focus has nowhere to go until the row is back on screen.
  for (final (name, key, shift, under) in const [
    ('Tab under the window', LogicalKeyboardKey.tab, false, true),
    ('Shift+Tab over the window', LogicalKeyboardKey.tab, true, false),
    ('Down under the window', LogicalKeyboardKey.arrowDown, false, true),
    ('Up over the window', LogicalKeyboardKey.arrowUp, false, false),
  ]) {
    testWidgets('$name goes on from the last app that is built', (
      tester,
    ) async {
      final position = await _open(tester, 200);
      final page = tester.getRect(_list);
      position.jumpTo(5000);
      await tester.pumpAndSettle();
      final from = [
        for (var i = 0; i < 200; i++)
          if (_remove(i).hitTestable().evaluate().isNotEmpty) i,
      ][3];
      // The last button of the row for Tab, the first one for Shift+Tab. The
      // arrows open the target's menu, so they start from a button.
      _focus(tester, shift ? _target(from) : _remove(from));
      await tester.pumpAndSettle();

      final wanted = under ? from + 1 : from - 1;
      for (var i = 0; i < 200 && _target(wanted).evaluate().isNotEmpty; i++) {
        await tester.sendEventToBinding(
          PointerScrollEvent(
            position: page.center,
            scrollDelta: Offset(0, under ? -10 : 10),
          ),
        );
        await tester.pump();
      }
      await tester.pumpAndSettle();
      expect(_target(wanted), findsNothing);
      expect(tester.getRect(_target(from)).overlaps(page), isFalse);

      await _press(tester, key, shift: shift);
      expect(_has(_target(wanted)) || _has(_remove(wanted)), isTrue);
      _expectOnScreen(tester);
    });
  }

  testWidgets('an app far off screen keeps the focus, and Tab goes on from it', (
    tester,
  ) async {
    final position = await _open(tester, 200);
    _focus(tester, _remove(4));
    await tester.pumpAndSettle();
    position.jumpTo(8000);
    await tester.pumpAndSettle();
    expect(_has(_remove(4)), isTrue);
    await _press(tester, LogicalKeyboardKey.tab);
    expect(_has(_target(5)), isTrue);
    _expectOnScreen(tester);
  });

  testWidgets('Tab from Add apps goes to the first app from any offset', (
    tester,
  ) async {
    final position = await _open(tester, 200);
    final add = find.widgetWithText(
      OutlinedButton,
      'Add apps',
      skipOffstage: false,
    );
    _focus(tester, add);
    await tester.pumpAndSettle();
    position.jumpTo(8000);
    await tester.pumpAndSettle();
    expect(_has(add), isTrue);
    await _press(tester, LogicalKeyboardKey.tab);
    expect(_has(_target(0)), isTrue);
    _expectOnScreen(tester);
  });

  testWidgets('Shift+Tab goes back into the list at its last app', (
    tester,
  ) async {
    final position = await _open(tester, 200);
    // Without edits the window's first control comes after the list.
    _focus(tester, find.byKey(const Key('import-toggle')));
    await tester.pumpAndSettle();
    await _press(tester, LogicalKeyboardKey.tab, shift: true);
    expect(_has(_remove(199)), isTrue);
    _expectOnScreen(tester);

    position.jumpTo(0);
    await tester.pumpAndSettle();
    await tester.tap(_remove(0));
    await tester.pumpAndSettle();
    _focus(tester, find.byKey(const Key('per-app-save')));
    await tester.pumpAndSettle();
    // From Save to Discard the page stays.
    await _press(tester, LogicalKeyboardKey.tab, shift: true);
    expect(_has(find.byKey(const Key('per-app-revert'))), isTrue);
    expect(position.pixels, 0);
    await _press(tester, LogicalKeyboardKey.tab, shift: true);
    expect(_has(_remove(199)), isTrue);
    _expectOnScreen(tester);
  });

  testWidgets('a key right after Shift+Tab into the list presses nothing', (
    tester,
  ) async {
    final position = await _open(tester, 200);
    await tester.tap(_remove(0));
    await tester.pumpAndSettle();
    final discard = find.byKey(const Key('per-app-revert'));
    final save = find.byKey(const Key('per-app-save'));
    final removed = find.byKey(
      ValueKey('per-app-removed:${_app(0)}'),
      skipOffstage: false,
    );
    Future<void> back() async {
      position.jumpTo(0);
      _focus(tester, discard);
      await tester.pumpAndSettle();
      await tester.sendKeyDownEvent(LogicalKeyboardKey.shift);
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.shift);
    }

    await back();
    await tester.sendKeyEvent(LogicalKeyboardKey.space);
    await tester.pumpAndSettle();
    expect(discard, findsOneWidget, reason: 'the edits are gone');
    expect(_has(_remove(199)), isTrue);
    position.jumpTo(0);
    await tester.pumpAndSettle();
    expect(removed, findsOneWidget);

    // The focus went elsewhere meanwhile: it stays there, and keys work at once.
    await back();
    _focus(tester, save);
    await tester.idle();
    expect(_has(save), isTrue);
    await _press(tester, LogicalKeyboardKey.space);
    expect(discard, findsNothing);
  });

  testWidgets('a screen reader is told which item of the page is on top', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    final position = await _open(tester, 200);
    position.jumpTo(5000);
    await tester.pumpAndSettle();
    final indexes = <int>[];
    void visit(SemanticsNode node) {
      if (node.scrollIndex case final index?) indexes.add(index);
      node.visitChildren((child) {
        visit(child);
        return true;
      });
    }

    visit(tester.getSemantics(find.byType(ElarniHome)));
    // The editor under the link back is one item of the page.
    expect(indexes, [1]);
    semantics.dispose();
  });
}
