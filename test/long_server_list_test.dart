import 'package:elarni/elarni_app.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';
import 'support/subscriptions_page.dart';

SubscriptionSnapshot _servers(int count, {bool pickers = false}) =>
    SubscriptionSnapshot(
      selectedNodeId: '0',
      subscriptions: [
        SubscriptionGroup(
          id: 'group',
          name: 'Fixture',
          status: 'ready',
          nodes: [
            for (var i = 0; i < count; i++)
              SubscriptionNode(
                id: '$i',
                name: 'Server $i',
                protocol: 'VLESS',
                transport: 'tcp',
                security: 'tls',
                selected: i == 0,
                groups: [
                  // The far half is much taller than the near one.
                  if (pickers && i > count ~/ 2)
                    for (var group = 0; group < i % 4; group++)
                      ProfileGroupChoice(
                        name: 'Group $group',
                        options: const ['One', 'Two'],
                        selected: 'One',
                      ),
                ],
              ),
          ],
        ),
      ],
    );

Future<void> _open(WidgetTester tester, FakeTunnelControl control) async {
  await tester.binding.setSurfaceSize(const Size(1200, 800));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('nav-subscriptions')));
  await tester.pumpAndSettle();
}

ScrollPosition _scroll(WidgetTester tester, String list) => tester
    .state<ScrollableState>(
      find
          .descendant(
            of: find.byKey(ValueKey(list)),
            matching: find.byType(Scrollable),
          )
          .first,
    )
    .position;

Finder get _rows => find.byWidgetPredicate(
  (widget) =>
      widget is ListTile &&
      widget.key is ValueKey<String> &&
      (widget.key! as ValueKey<String>).value.startsWith('node:'),
);

void main() {
  testWidgets('the subscriptions page makes only the rows near the window', (
    tester,
  ) async {
    await _open(tester, FakeTunnelControl()..snapshot = _servers(300));
    final position = _scroll(tester, 'subscriptions-list');
    // What fits the page and the 250 px above and under it.
    int most() {
      final row = tester.getSize(_rows.first).height;
      return ((position.viewportDimension + 2 * 250) / row).ceil() + 2;
    }

    expect(_rows, findsAtLeast(3));
    expect(_rows.evaluate().length, lessThanOrEqualTo(most()));
    position.jumpTo(position.maxScrollExtent / 2);
    await tester.pumpAndSettle();
    expect(_rows, findsAtLeast(3));
    expect(_rows.evaluate().length, lessThanOrEqualTo(most()));
  });

  testWidgets('a selection takes in servers that are off screen', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..snapshot = _servers(300)
      ..onPing = (id) async => throw PlatformException(code: 'timeout');
    await _open(tester, control);
    await subscriptionMenu(tester, 'group', 'Select servers');
    await tester.tap(find.text('Select unreachable'));
    await tester.pumpAndSettle();
    // All but the selected server.
    expect(find.text('299 selected'), findsOneWidget);
  });

  testWidgets('the routing profile is reached under rows of unequal height', (
    tester,
  ) async {
    await _open(
      tester,
      FakeTunnelControl()..snapshot = _servers(1000, pickers: true),
    );
    final footer = find.byKey(const ValueKey('subscription-new-routing:group'));
    expect(footer, findsNothing);
    await subscriptionMenu(tester, 'group', 'Routing profile');
    final page = tester.getRect(
      find.byKey(const ValueKey('subscriptions-list')),
    );
    expect(tester.getRect(footer).top, greaterThan(page.top));
    expect(tester.getRect(footer).bottom, lessThanOrEqualTo(page.bottom));
    expect(find.byKey(const ValueKey('node:999')), findsOneWidget);
  });

  testWidgets('a row scrolled away keeps the focus, and Tab goes on from it', (
    tester,
  ) async {
    await _open(tester, FakeTunnelControl()..snapshot = _servers(300));
    BuildContext focused() => FocusManager.instance.primaryFocus!.context!;
    Key? row() => focused().findAncestorWidgetOfExactType<ListTile>()?.key;
    Focus.of(
      tester.element(find.byKey(const ValueKey('ping:4'))),
    ).requestFocus();
    for (var i = 0; i < 20 && row() != const ValueKey('node:4'); i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
    }
    expect(row(), const ValueKey('node:4'));

    final position = _scroll(tester, 'subscriptions-list');
    position.jumpTo(8000);
    await tester.pumpAndSettle();
    expect(row(), const ValueKey('node:4'));

    for (var i = 0; i < 4 && row() != const ValueKey('node:5'); i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pumpAndSettle();
    }
    expect(row(), const ValueKey('node:5'));
    final page = tester.getRect(
      find.byKey(const ValueKey('subscriptions-list')),
    );
    final shown = tester.getRect(find.byKey(const ValueKey('node:5')));
    expect(shown.top, greaterThanOrEqualTo(page.top));
    expect(shown.bottom, lessThanOrEqualTo(page.bottom));
  });
}
