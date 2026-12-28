import 'package:elarni/elarni_app.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';
import 'support/subscriptions_page.dart';

/// The control of a connected desktop core that runs server groups.
final class _PolicyControl extends FakeTunnelControl
    implements RoutingPolicyControl {
  int asked = 0, sequence = 1, latency = 40;
  bool fails = false;
  Map<String, Object?> repair = {};

  @override
  Future<LivePolicyGroupsSnapshot> policyGroupStatus() async {
    asked++;
    if (fails) throw PlatformException(code: 'operation_failed');
    return LivePolicyGroupsSnapshot.decode({
      'active': true,
      'session': 'session',
      'revision': 1,
      'policySequence': sequence,
      'groups': [
        {
          'groupId': 'group',
          'slot': 0,
          'generation': 1,
          'strategy': 'url-test',
          'state': 'ready',
          'active': 0,
          'activeMemberId': 'member',
          'members': [
            {
              'memberId': 'member',
              'slot': 0,
              'state': 'active',
              'latencyMs': latency,
              'sampleAgeMs': asked * 5000,
            },
          ],
        },
      ],
    });
  }

  @override
  Future<Map<String, Object?>> policyRepairState() async => {...repair};
}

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

  testWidgets('each row has a ticker switch of its own that follows the page', (
    tester,
  ) async {
    // Every animated widget listens to the nearest switch. With one for all
    // rows, dropping many of them at once takes quadratic time.
    for (final (page, list) in const [
      (false, 'servers-list'),
      (true, 'subscriptions-list'),
    ]) {
      final parent = ValueNotifier(true);
      addTearDown(parent.dispose);
      await tester.binding.setSurfaceSize(const Size(1200, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ValueListenableBuilder(
          valueListenable: parent,
          builder: (context, enabled, child) =>
              TickerMode(enabled: enabled, child: child!),
          child: ElarniApp(
            tunnelControl: FakeTunnelControl()..snapshot = _servers(20),
            windows: true,
          ),
        ),
      );
      await tester.pumpAndSettle();
      if (page) {
        await tester.tap(find.byKey(const Key('nav-subscriptions')));
        await tester.pumpAndSettle();
      }
      final rows = _rows.evaluate().toList();
      expect(rows.length, greaterThan(1), reason: list);
      expect(
        {for (final row in rows) TickerMode.getValuesNotifier(row)}.length,
        rows.length,
        reason: list,
      );
      parent.value = false;
      await tester.pump();
      for (final row in _rows.evaluate()) {
        expect(TickerMode.valuesOf(row).enabled, isFalse, reason: list);
      }
      await tester.pumpWidget(const SizedBox());
    }
  });

  group('the periodic reading of the server groups', () {
    late _PolicyControl control;
    late int drawn;

    Future<void> connected(WidgetTester tester) async {
      control = _PolicyControl()
        ..phase = 'connected'
        ..snapshot = _servers(3);
      await _open(tester, control);
      drawn = 0;
      debugOnRebuildDirtyWidget = (element, _) {
        if (element.widget is ElarniHome) drawn++;
      };
    }

    /// Runs [body], then takes the counter back before the test's own checks.
    Future<void> counting(
      WidgetTester tester,
      Future<void> Function() body,
    ) async {
      try {
        await connected(tester);
        await body();
      } finally {
        debugOnRebuildDirtyWidget = null;
      }
      await tester.pumpWidget(const SizedBox());
    }

    Future<void> read(WidgetTester tester) async {
      final asked = control.asked;
      await tester.pump(const Duration(seconds: 5));
      await tester.pump();
      expect(control.asked, greaterThan(asked));
    }

    testWidgets('draws nothing when no widget shows a difference', (
      tester,
    ) async {
      await counting(tester, () async {
        await read(tester);
        drawn = 0;
        for (var i = 0; i < 4; i++) {
          // The core moved on, and its latency samples are older.
          control.sequence++;
          await read(tester);
        }
        expect(drawn, 0);
      });
    });

    testWidgets('draws a changed group, a changed repair and a failure', (
      tester,
    ) async {
      await counting(tester, () async {
        await read(tester);
        for (final change in [
          () => control
            ..sequence += 1
            ..latency = 90,
          () => control.repair = {'runningSnapshotDiverged': true},
          () => control.fails = true,
        ]) {
          drawn = 0;
          change();
          await read(tester);
          expect(drawn, greaterThan(0));
          // A second failure in a row still changes the state, to unknown.
          await read(tester);
          drawn = 0;
          await read(tester);
          expect(drawn, 0);
        }
      });
    });

    testWidgets('draws a server test that went stale', (tester) async {
      await counting(tester, () async {
        final now = DateTime.now().millisecondsSinceEpoch / 1000;
        control.onPing = (id) async => PingResult(
          nodeId: id,
          status: 'success',
          latencyMs: 40,
          timestamp: now - 297,
        );
        await tester.tap(find.byKey(const ValueKey('ping:1')));
        await tester.pump();
        await tester.pump();
        expect(find.textContaining('stale'), findsNothing);
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 3200)),
        );
        await read(tester);
        expect(find.textContaining('stale'), findsOneWidget);
      });
    });
  });
}
