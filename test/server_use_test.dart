import 'dart:async';
import 'dart:convert';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/routing_explain.dart' show RuleAction;
import 'package:elarni/routing_overview.dart' show RuleOutcome;
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';
import 'support/live_domain.dart';

/// The compiler's `serverUse` for a server, by the user's own choices as the
/// catalog keeps them.
void main() {
  CatalogMap outbound(String tag, String protocol) => {
    'tag': tag,
    'protocol': protocol,
    'settings': protocol == 'socks'
        ? {'address': 'edge.example', 'port': 1080}
        : <String, Object?>{},
  };

  DesktopCatalog catalog(CatalogMap config) => DesktopCatalog(
    {
      ...DesktopCatalog.empty(),
      'selectedNodeId': 'n1',
      'subscriptions': [
        {
          'id': 's1',
          'name': 'Provider',
          'status': 'ready',
          'format': 'source',
          'nodes': [
            {
              'id': 'n1',
              'name': 'Server',
              'format': 'xrayProfile',
              'config': config,
            },
          ],
        },
      ],
    },
    (_, _) async => {},
    liveDomain,
  );

  Object? serverUse(DesktopCatalog catalog) =>
      DesktopProxy.compileProfileForTest(
        liveDomain,
        catalog,
        catalog.node('n1'),
      )['serverUse'];

  test('a configuration that sends everything Direct is not the user\'s', () {
    final direct = catalog({
      'outbounds': [outbound('direct', 'freedom'), outbound('proxy', 'socks')],
    });
    expect(serverUse(direct), 'unused');
    final server = catalog({
      'outbounds': [outbound('proxy', 'socks'), outbound('direct', 'freedom')],
    });
    expect(serverUse(server), isNull);
  });

  test(
    'a routing profile that sends everything Direct is the user\'s once they assign it',
    () {
      final server = catalog({
        'outbounds': [outbound('proxy', 'socks')],
      });
      final id = server.importRouting(
        jsonEncode({'Name': 'All Direct', 'GlobalProxy': 'false'}),
      )!;
      server.assignRouting('s1', id, byUser: false);
      expect(serverUse(server), 'unused');
      server.assignRouting('s1', id);
      expect(serverUse(server), 'chosen');
    },
  );

  test(
    'a provider\'s routing profile that turns Direct is not the user\'s, though they assigned it, until they edit it',
    () {
      final server = catalog({
        'outbounds': [outbound('proxy', 'socks')],
      });
      String profile({required bool proxy}) =>
          jsonEncode({'Name': 'Theirs', 'GlobalProxy': '$proxy'});
      final id = server.importRouting(profile(proxy: true), provider: 's1')!;
      server.assignRouting('s1', id);
      expect(serverUse(server), isNull);
      // A refresh brings the provider's new version.
      server.importRouting(profile(proxy: false), provider: 's1');
      expect(serverUse(server), 'unused');
      server.importRouting(profile(proxy: false), update: id);
      expect(serverUse(server), 'chosen');
    },
  );

  test('Direct is the user\'s once they pick it in the provider\'s group', () {
    CatalogMap grouped(String selected) => {
      'outbounds': [
        outbound('PROXY', 'blackhole'),
        outbound('one', 'socks'),
        outbound('DIRECT', 'freedom'),
      ],
      'elarniGroups': [
        {
          'name': 'PROXY',
          'type': 'select',
          'options': ['one', 'DIRECT'],
          'selected': selected,
        },
      ],
    };
    expect(serverUse(catalog(grouped('DIRECT'))), 'unused');
    final server = catalog(grouped('one'));
    expect(serverUse(server), isNull);
    server.selectGroup('n1', 'PROXY', 'DIRECT');
    expect(serverUse(server), 'chosen');
  });

  test(
    'the host says where a server\'s own configuration sends the rest',
    () async {
      Future<Object?> direct(List<CatalogMap> outbounds) async {
        final proxy = DesktopProxy(
          corePath: 'unused-core',
          domainPath: 'unused-domain',
          catalogIO: (_, _) async => {
            'revision': 'r',
            'catalog': {
              'version': 1,
              'committed': catalog({'outbounds': outbounds}).data,
            },
          },
          platformIO: (_, _) async => {},
          domainSync: liveDomain,
          domainIO: (operation, payload) async =>
              liveDomain(operation, payload),
        );
        addTearDown(proxy.dispose);
        return (await proxy.request('serverDefault', {'id': 'n1'}))['direct'];
      }

      final server = outbound('proxy', 'socks');
      expect(await direct([outbound('direct', 'freedom'), server]), true);
      expect(await direct([server, outbound('direct', 'freedom')]), false);
    },
  );

  testWidgets(
    'the Routing page says it for the selected server before it connects',
    (tester) async {
      SubscriptionNode node(String id) => SubscriptionNode(
        id: id,
        name: 'Node $id',
        protocol: 'VLESS',
        transport: 'tcp',
        security: 'tls',
        selected: id == 'a',
        serverRouting: id == 'a',
      );
      SubscriptionSnapshot selecting(String id) => SubscriptionSnapshot(
        selectedNodeId: id,
        subscriptions: [
          SubscriptionGroup(
            id: 'group',
            name: 'Fixture',
            status: 'ready',
            nodes: [node('a'), node('b')],
          ),
        ],
      );
      await tester.binding.setSurfaceSize(const Size(2000, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final step = find.byKey(const Key('routing-step-other'));
      Future<RuleAction> tag(String selected) async {
        final control = FakeTunnelControl()
          ..snapshot = selecting(selected)
          ..restDirect.add('a');
        await tester.pumpWidget(
          ElarniApp(key: UniqueKey(), tunnelControl: control, windows: true),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('nav-routing')));
        await tester.pumpAndSettle();
        expect(step, findsOneWidget);
        return tester
            .widget<RuleOutcome>(
              find.descendant(of: step, matching: find.byType(RuleOutcome)),
            )
            .action;
      }

      expect(await tag('a'), RuleAction.direct);
      expect(await tag('b'), RuleAction.proxy);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('a late answer for the server before does not replace this one', (
    tester,
  ) async {
    SubscriptionSnapshot selecting(String id) => SubscriptionSnapshot(
      selectedNodeId: id,
      subscriptions: [
        SubscriptionGroup(
          id: 'group',
          name: 'Fixture',
          status: 'ready',
          nodes: [
            for (final node in ['a', 'b'])
              SubscriptionNode(
                id: node,
                name: 'Node $node',
                protocol: 'VLESS',
                transport: 'tcp',
                security: 'tls',
                selected: node == id,
                serverRouting: true,
              ),
          ],
        ),
      ],
    );
    final control = _SlowRest()..snapshot = selecting('a');
    await tester.binding.setSurfaceSize(const Size(2000, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    // The test font is wider than the app's.
    tester.platformDispatcher.textScaleFactorTestValue = 0.9;
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    await tester.pumpWidget(
      ElarniApp(key: UniqueKey(), tunnelControl: control),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('nav-routing')));
    await tester.pumpAndSettle();
    control.snapshot = selecting('b');
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(control.asked.keys, ['a', 'b']);
    control.asked['b']!.complete(true);
    await tester.pumpAndSettle();
    control.asked['a']!.complete(true);
    await tester.pumpAndSettle();
    final outcome = find.descendant(
      of: find.byKey(const Key('routing-step-other')),
      matching: find.byType(RuleOutcome),
    );
    expect(outcome, findsOneWidget);
    expect(tester.widget<RuleOutcome>(outcome).action, RuleAction.direct);
    await tester.pumpWidget(const SizedBox());
  });
}

/// Answers where a server's configuration sends the rest when it is told to.
class _SlowRest extends FakeTunnelControl {
  final asked = <String, Completer<bool>>{};
  @override
  Future<bool> serverRestDirect(String nodeId) =>
      (asked[nodeId] = Completer<bool>()).future;
}
