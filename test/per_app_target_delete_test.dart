import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/tunnel_channel.dart';
import 'support/fake_tunnel_control.dart';
import 'support/live_domain.dart';
import 'support/subscription_domain.dart';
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

SubscriptionSnapshot _fixture({bool local = true, String selected = 'a'}) =>
    SubscriptionSnapshot(
      selectedNodeId: selected,
      subscriptions: [
        SubscriptionGroup(
          id: 'source',
          name: 'Personal subscription',
          status: 'ready',
          isLocal: local,
          nodes: [
            _node('a', 'Current server', selected: selected == 'a'),
            _node('b', 'Replacement server', selected: selected == 'b'),
            _node('c', 'Spare server', selected: selected == 'c'),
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
  // Thrown by the next saves, in turn; null lets that save through.
  final saveFailures = <Object?>[];
  Object? deleteFailure;
  // Runs as each save or delete begins.
  void Function()? onCall;

  @override
  Future<TunnelSettings> updateTunnelSettings(TunnelSettings value) async {
    calls.add('save');
    onCall?.call();
    saved.add(value.perAppTargets);
    if (saveFailures.isNotEmpty) {
      if (saveFailures.removeAt(0) case final error?) throw error;
    }
    return settings = value;
  }

  Future<SubscriptionSnapshot> _delete(String call) async {
    calls.add(call);
    onCall?.call();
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
            'Wait for it to finish, then delete again.',
          ),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    // The delete and the restore can both fail, as when another operation
    // holds the core; the apps then stayed on the routing rules unsaid.
    testWidgets(
      'a ${kind.name} delete whose apps cannot be given back names them, '
      'and holds off Connect throughout',
      (tester) async {
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          (call) async => call.method == 'getPreferences' ? '{}' : null,
        );
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );
        Future<void> trayConnect() async {
          const channel = DesktopIntegration.channel;
          await messenger.handlePlatformMessage(
            channel.name,
            channel.codec.encodeMethodCall(
              const MethodCall('action', 'connect'),
            ),
            null,
          );
        }

        final control = await _open(tester);
        control
          ..deleteFailure = PlatformException(code: 'busy')
          ..saveFailures.addAll([null, PlatformException(code: 'busy')])
          // A tray Connect as each step begins.
          ..onCall = () => unawaited(trayConnect());
        await _ask(tester, kind);
        await _confirm(tester);
        expect(control.calls, ['save', expected.call, 'save']);
        expect(control.connectCalls, 0);
        final moved = {
          ..._targets,
          for (final rule in expected.rules) rule: 'routing',
        };
        expect(control.settings.perAppTargets, moved);
        expect(
          find.text(
            'Delete failed. Another operation is in progress. Wait for it to '
            'finish, then delete again. Per-app routing was not restored: '
            '${expected.apps} still follow the routing rules. Choose their '
            'server again in Per-app routing.',
          ),
          findsOneWidget,
        );
        // Once it ends, the tray's Connect goes through.
        control.onCall = null;
        await trayConnect();
        await tester.pumpAndSettle();
        expect(control.connectCalls, 1);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );
  }

  // A refusal said the Connect text for its code, which sent the user to the
  // wrong fix. The backend keeps the selected server and a subscription's
  // last one, and refuses a server already gone the same way; the window
  // offers none of these, so only a list out of date sends one. [selected]
  // is the backend's selection by the time of the delete: the tray or a
  // failover can select one of the servers being deleted.
  for (final (name, kind, local, error, selected, text) in [
    (
      'servers one of which was selected meanwhile',
      _Delete.servers,
      true,
      'invalid_profile',
      'b',
      'Delete failed. The selected server cannot be deleted: select another '
          'server first.',
    ),
    (
      'a server selected meanwhile',
      _Delete.server,
      false,
      'invalid_profile',
      'b',
      'Hide failed. The selected server cannot be hidden: select another '
          'server first.',
    ),
    (
      'a server the backend no longer has',
      _Delete.server,
      true,
      'invalid_profile',
      'a',
      'Delete failed: the server list changed meanwhile. Check it, then '
          'delete again.',
    ),
    (
      'servers the backend no longer has',
      _Delete.servers,
      false,
      'invalid_profile',
      'a',
      'Hide failed: the server list changed meanwhile. Check it, then hide '
          'again.',
    ),
    (
      'a server, stopped by another action,',
      _Delete.server,
      true,
      'cancelled',
      'a',
      'Delete was stopped by another action, and nothing was deleted. Delete '
          'again.',
    ),
    (
      'a server, while another operation runs,',
      _Delete.server,
      false,
      'busy',
      'a',
      'Hide failed. Another operation is in progress. Wait for it to finish, '
          'then hide again.',
    ),
    // The subscription's own delete has no such reason: it is already gone.
    (
      'a subscription already gone',
      _Delete.subscription,
      true,
      'invalid_profile',
      'a',
      'Delete failed.',
    ),
  ]) {
    testWidgets('a refused ${local ? 'delete' : 'hide'} of $name says why in '
        'words about it', (tester) async {
      final control = await _open(tester, local: local);
      control
        ..deleteFailure = PlatformException(code: error)
        ..onCall = () {
          if (control.calls.last.startsWith('delete'))
            control.snapshot = _fixture(local: local, selected: selected);
        };
      await _ask(tester, kind, local: local);
      await _confirm(tester, local: local);
      expect(find.text(text), findsOneWidget);
      expect(find.textContaining('selected configuration'), findsNothing);
      expect(find.textContaining('manual action'), findsNothing);
      // Moved apps are given back.
      expect(control.settings.perAppTargets, _targets);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    });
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

  test(
    'v2 policy impact preserves Per-App Follow routing rules rewrite on delete and leaves targets intact on refusal',
    () {
      CatalogMap vless(String id) => {
        'id': id,
        'name': id,
        'format': 'xrayProfile',
        'config': {
          'outbounds': [
            {
              'tag': 'proxy',
              'protocol': 'vless',
              'settings': {
                'vnext': [
                  {
                    'address': '$id.example',
                    'port': 443,
                    'users': [
                      {'id': '11111111-1111-1111-1111-111111111111'},
                    ],
                  },
                ],
              },
            },
          ],
        },
      };
      final catalog = DesktopCatalog(
        {
          ...DesktopCatalog.empty(),
          'version': 2,
          'revision': 1,
          'selectedNodeId': 'keep',
          'settings': const TunnelSettings(
            xrayTunEnabled: true,
            perAppMode: 'bypass',
            perAppProcesses: ['app.exe', 'other.exe'],
            perAppTargets: {'app.exe': 'node:drop', 'other.exe': 'node:keep'},
          ).toMap(),
          'policyGroups': <Object?>[],
          'policyBindings': <Object?>[],
          'subscriptions': [
            {
              'id': 's1',
              'name': 'Local',
              'nodes': [vless('keep'), vless('drop')],
            },
          ],
          'profiles': [
            {
              'id': 'p1',
              'name': 'Work',
              'enabled': true,
              'profile': {'Name': 'Work', 'RouteOrder': 'block-proxy-direct'},
              'routeModel': {'rules': const <Object?>[]},
              'policy': {
                'version': 1,
                'rules': [
                  {'kind': 'builtin', 'action': 'block'},
                  {
                    'kind': 'custom',
                    'id': 'r1',
                    'domains': ['domain:work.example'],
                    'ips': <String>[],
                    'target': {
                      'kind': 'server',
                      'server': {'subscriptionId': 's1', 'nodeId': 'drop'},
                    },
                  },
                  {'kind': 'builtin', 'action': 'proxy'},
                  {'kind': 'builtin', 'action': 'direct'},
                ],
              },
            },
          ],
          'assignments': {'s1': 'p1'},
        },
        (_, _) async => {},
        (op, payload) {
          if (op == 'catalogMutation') {
            return subscriptionDomain(op, payload)!;
          }
          if (op == 'catalogIdentity') {
            return {'identity': DesktopCatalog.identity(payload)};
          }
          if (op == 'policyNodeFacts') return liveDomain(op, payload);
          if (op == 'routingPolicyImpact') {
            final cat = catalogMap(payload['catalog']);
            return {
              'policyVersion': 1,
              'revision': cat['revision'],
              'hasImpact': true,
              'requiresResolution': true,
              'affectedProfiles': [
                {'profileId': 'p1'},
              ],
              'affectedGroups': const <Object?>[],
              'affectedPerApp': [
                {
                  'appId': 'app.exe',
                  'server': {'subscriptionId': 's1', 'nodeId': 'drop'},
                  'consequence': 'followRoutingRules',
                },
              ],
              'affectedAssignments': const <Object?>[],
            };
          }
          if (op == 'reconcileRoutingPolicy') {
            return {
              'policyVersion': 1,
              'revision': payload['revision'],
              'profiles': payload['profiles'],
              'policyGroups': payload['policyGroups'],
              'bindings': payload['bindings'],
              'outcomes': const <Object?>[],
              'cacheInvalidated': true,
              'pendingIdentityChanges': 0,
            };
          }
          throw StateError(op);
        },
      );

      // Without explicit policyResolution, delete refuses and Per-App target stays untouched.
      expect(
        () => catalog.deleteNode('drop'),
        throwsA(
          isA<PlatformException>().having(
            (e) => e.code,
            'code',
            'policy_reference_missing',
          ),
        ),
      );
      expect(catalog.settings.perAppTargets['app.exe'], 'node:drop');

      // With explicit resolution, Per-App target rewrites to Follow routing rules ('routing')
      // while policy rule takes the explicit resolution ('block').
      catalog.deleteNode('drop', policyResolution: {'action': 'block'});
      expect(catalog.settings.perAppTargets, {
        'app.exe': 'routing',
        'other.exe': 'node:keep',
      });
      final rule = catalogList(
        catalogMap(catalog.route('p1')['policy'])['rules'],
      ).firstWhere((r) => r['id'] == 'r1');
      expect(rule['target'], {'kind': 'block'});
    },
  );
}
