import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/tunnel_channel.dart';
import 'support/fake_tunnel_control.dart';
import 'support/subscriptions_page.dart';

SubscriptionNode _node(String id, String name, {bool selected = false}) =>
    SubscriptionNode(
      id: id,
      name: name,
      protocol: 'VLESS',
      transport: 'tcp',
      security: 'tls',
      selected: selected,
    );

SubscriptionSnapshot _fixture({bool local = true}) => SubscriptionSnapshot(
  selectedNodeId: 'a',
  subscriptions: [
    SubscriptionGroup(
      id: 'source',
      name: 'Personal subscription',
      status: 'ready',
      isLocal: local,
      nodes: [
        _node('a', 'Current server', selected: true),
        _node('b', 'Replacement server'),
        _node('c', 'Spare server'),
      ],
    ),
    SubscriptionGroup(
      id: 'other',
      name: 'Work subscription',
      status: 'ready',
      isLocal: true,
      nodes: [_node('w', 'Work server')],
    ),
  ],
);

const _targets = {
  'C:/Apps/Telegram/telegram.exe': 'node:b',
  'children:game.exe': 'node:b',
  'browser.exe': 'node:w',
  'steam.exe': 'node:c',
  'C:/Apps/Mail/mail.exe': 'direct',
};

final _settings = TunnelSettings(
  xrayTunEnabled: true,
  perAppMode: 'bypass',
  perAppProcesses: _targets.keys.toList(),
  perAppTargets: _targets,
);

/// Records settings saves and deletes in the order they arrive.
final class _DeleteControl extends FakeTunnelControl {
  final calls = <String>[];
  final saved = <Map<String, String>>[];
  // Thrown by the next saves, in turn.
  final saveFailures = <Object>[];
  Object? deleteFailure;

  @override
  Future<TunnelSettings> updateTunnelSettings(TunnelSettings value) async {
    calls.add('save');
    saved.add(value.perAppTargets);
    if (saveFailures.isNotEmpty) throw saveFailures.removeAt(0);
    return settings = value;
  }

  Future<SubscriptionSnapshot> _delete(String call) async {
    calls.add(call);
    if (deleteFailure case final error?) throw error;
    return snapshot;
  }

  @override
  Future<SubscriptionSnapshot> deleteNode(String nodeId) =>
      _delete('deleteNode $nodeId');

  @override
  Future<SubscriptionSnapshot> deleteNodes(List<String> nodeIds) =>
      _delete('deleteNodes ${nodeIds.join(',')}');

  @override
  Future<SubscriptionSnapshot> deleteSubscription(String id) =>
      _delete('deleteSubscription $id');
}

enum _Delete { server, servers, subscription }

Future<_DeleteControl> _open(
  WidgetTester tester, {
  bool local = true,
  TunnelSettings? settings,
}) async {
  final control = _DeleteControl()
    ..snapshot = _fixture(local: local)
    ..settings = settings ?? _settings;
  await tester.binding.setSurfaceSize(const Size(1280, 1400));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
  await tester.pumpAndSettle();
  return control;
}

/// Opens the confirmation of [kind]: server b; servers b and c; or the Work
/// subscription.
Future<void> _ask(
  WidgetTester tester,
  _Delete kind, {
  bool local = true,
}) async {
  final verb = local ? 'Delete' : 'Hide';
  switch (kind) {
    case _Delete.server:
      final menu = find.byKey(const ValueKey('server-menu:b'));
      await tester.ensureVisible(menu);
      await tester.pumpAndSettle();
      await tester.tap(menu);
      await tester.pumpAndSettle();
      await tester.tap(find.text('$verb server'));
    case _Delete.servers:
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      await showSubscription(tester, 'Personal subscription');
      await subscriptionMenu(tester, 'source', 'Select servers');
      await tester.tap(find.byKey(const ValueKey('select-node:b')));
      await tester.tap(find.byKey(const ValueKey('select-node:c')));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(TextButton, verb));
    case _Delete.subscription:
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      await showSubscription(tester, 'Work subscription');
      await subscriptionMenu(tester, 'other', 'Delete');
  }
  await tester.pumpAndSettle();
}

Future<void> _confirm(WidgetTester tester, {bool local = true}) async {
  await tester.tap(
    find.descendant(
      of: find.byType(AlertDialog),
      matching: find.widgetWithText(FilledButton, local ? 'Delete' : 'Hide'),
    ),
  );
  await tester.pumpAndSettle();
}

Finder _inDialog(String text) =>
    find.descendant(of: find.byType(AlertDialog), matching: find.text(text));

void main() {
  // What each delete takes, the apps routed through it and the call it makes.
  const cases = {
    _Delete.server: (
      question: 'Delete Replacement server?',
      apps: 'telegram.exe, game.exe',
      rules: ['C:/Apps/Telegram/telegram.exe', 'children:game.exe'],
      call: 'deleteNode b',
    ),
    _Delete.servers: (
      question: 'They are removed from Personal subscription.',
      apps: 'telegram.exe, game.exe, steam.exe',
      rules: [
        'C:/Apps/Telegram/telegram.exe',
        'children:game.exe',
        'steam.exe',
      ],
      call: 'deleteNodes b,c',
    ),
    _Delete.subscription: (
      question: 'Delete Work subscription and its stored nodes?',
      apps: 'browser.exe',
      rules: ['browser.exe'],
      call: 'deleteSubscription other',
    ),
  };

  for (final MapEntry(key: kind, value: expected) in cases.entries) {
    // A deleted server an app was routed through failed every later Connect
    // with "a server that no longer exists", and the dialog did not say so.
    testWidgets(
      'a ${kind.name} delete names the apps routed through it and moves them to the routing rules first',
      (tester) async {
        final control = await _open(tester);
        await _ask(tester, kind);
        expect(_inDialog(expected.question), findsOneWidget);
        expect(
          _inDialog(
            'Per-app routing sends these apps through it: ${expected.apps}. '
            'They will follow the routing rules instead.',
          ),
          findsOneWidget,
        );
        await _confirm(tester);
        expect(control.calls, ['save', expected.call]);
        final moved = {
          ..._targets,
          for (final rule in expected.rules) rule: 'routing',
        };
        expect(control.saved, [moved]);
        expect(control.settings.perAppTargets, moved);
        // The apps and the other targets stay as they were.
        expect(control.settings.perAppProcesses, _targets.keys.toList());
        expect(control.settings.perAppMode, 'bypass');
        expect(find.textContaining('Delete failed'), findsNothing);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a ${kind.name} delete does not run when its apps could not be moved',
      (tester) async {
        final control = await _open(tester);
        control.saveFailures.add(PlatformException(code: 'busy'));
        await _ask(tester, kind);
        await _confirm(tester);
        expect(control.calls, ['save']);
        expect(control.settings.perAppTargets, _targets);
        // The save's own failure.
        expect(
          find.text(
            'Setting could not be applied. Another operation is in progress. '
            'Wait for it to finish, then retry.',
          ),
          findsOneWidget,
        );
        expect(find.textContaining('Delete failed'), findsNothing);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a ${kind.name} delete that fails gives the apps their server back',
      (tester) async {
        final control = await _open(tester);
        control.deleteFailure = StateError('Synthetic delete failure');
        await _ask(tester, kind);
        await _confirm(tester);
        expect(control.calls, ['save', expected.call, 'save']);
        expect(control.saved.last, _targets);
        expect(control.settings.perAppTargets, _targets);
        // An error without a known code keeps the plain text.
        expect(find.text('Delete failed.'), findsOneWidget);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'a ${kind.name} delete that no app is routed through is unchanged, and a refusal says why',
      (tester) async {
        final control = await _open(
          tester,
          settings: _settings.copyWith(
            perAppTargets: {'C:/Apps/Mail/mail.exe': 'node:a'},
          ),
        );
        control.deleteFailure = PlatformException(code: 'busy');
        await _ask(tester, kind);
        expect(_inDialog(expected.question), findsOneWidget);
        expect(find.textContaining('Per-app routing sends'), findsNothing);
        await _confirm(tester);
        expect(control.calls, [expected.call]);
        expect(
          find.text(
            'Delete failed. Another operation is in progress. '
            'Wait for it to finish, then retry.',
          ),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );
  }

  testWidgets(
    'hiding a provider server moves its apps too, and puts them back when it fails',
    (tester) async {
      final control = await _open(tester, local: false);
      control.deleteFailure = StateError('Synthetic hide failure');
      await _ask(tester, _Delete.server, local: false);
      expect(
        _inDialog(
          'Replacement server stays hidden after refreshes. Show it again from Hidden servers.',
        ),
        findsOneWidget,
      );
      expect(
        _inDialog(
          'Per-app routing sends these apps through it: telegram.exe, game.exe. '
          'They will follow the routing rules instead.',
        ),
        findsOneWidget,
      );
      await _confirm(tester, local: false);
      expect(control.calls, ['save', 'deleteNode b', 'save']);
      expect(control.saved.first, {
        ..._targets,
        'C:/Apps/Telegram/telegram.exe': 'routing',
        'children:game.exe': 'routing',
      });
      expect(control.settings.perAppTargets, _targets);
      expect(find.text('Hide failed.'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
