import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'desktop_catalog_test.dart' show feedCatalog;
import 'support/fake_tunnel_control.dart';
import 'support/live_domain.dart';

/// The provider moved a subscription to another host: Home says so until the
/// user hides it, and the subscription's details keep the record.
void main() {
  // Each call is one refresh, whose reply names [next] as the new address.
  (DesktopCatalog, Future<CatalogMap?> Function(String? next)) feed() {
    String? address;
    final catalog = feedCatalog(
      (_) => {
        'profiles': [
          {
            'format': 'xrayProfile',
            'name': 'a',
            'config': {
              'outbounds': [
                {
                  'protocol': 'trojan',
                  'settings': {'address': 'a.example', 'port': 443},
                },
              ],
            },
          },
        ],
        'provider': <String, Object?>{},
        'newSourceURL': ?address,
      },
    );
    return (
      catalog,
      (next) async {
        address = next;
        catalog.applyFeed('feed', await catalog.fetchFeed('feed'));
        return catalog.source('feed')['moved'] as CatalogMap?;
      },
    );
  }

  test('the first reply already can move it', () async {
    final (_, refresh) = feed();
    expect(
      await refresh('https://next.example/sub'),
      containsPair('to', 'next.example'),
    );
  });

  test('a refresh records the move to another host, and only that', () async {
    final (catalog, refresh) = feed();
    CatalogMap? shown() =>
        catalogList(catalog.snapshot()['subscriptions']).single['moved']
            as CatalogMap?;

    expect(await refresh(null), isNull);
    expect(shown(), isNull);
    // Another path or key on the same host is no move.
    expect(await refresh('https://FEED.example/other?key=2'), isNull);
    final moved = await refresh('https://next.example/sub/secret');
    expect(moved, {
      'from': 'feed.example',
      'to': 'next.example',
      'at': isA<double>(),
      'hidden': false,
    });
    expect(shown(), moved);
    // Later refreshes keep it, hidden or not, until the next move.
    expect(await refresh(null), moved);
    catalog.putSource({
      ...catalog.source('feed'),
      'moved': {...moved!, 'hidden': true},
    });
    expect((await refresh('https://next.example/sub/new'))!['hidden'], true);
    final again = (await refresh('https://пример.example/sub'))!;
    expect(again['from'], 'next.example');
    expect(again['to'], 'xn--e1afmkfd.example');
    expect(again['hidden'], false);
    // Only hosts are stored: neither path nor key.
    expect(again.toString(), isNot(contains('sub')));
  });

  test('a hidden notice stays hidden after a restart', () async {
    var committed = {
      ...DesktopCatalog.empty(),
      'subscriptions': [
        {
          'id': 's1',
          'name': 'Provider',
          'url': 'https://next.example/sub',
          'status': 'ready',
          'format': 'source',
          'nodes': <Object?>[],
          'moved': {
            'from': 'feed.example',
            'to': 'next.example',
            'at': 1766325780.0,
            'hidden': false,
          },
        },
      ],
    };
    var revision = 1;
    DesktopProxy start() {
      final proxy = DesktopProxy(
        corePath: 'unused-core',
        domainPath: 'unused-domain',
        catalogIO: (method, payload) async {
          if (method == 'saveCatalog') {
            committed = catalogMap(catalogMap(payload['catalog'])['committed']);
            return {'revision': '${++revision}'};
          }
          return {
            'revision': '$revision',
            'catalog': {'version': 1, 'committed': committed},
          };
        },
        platformIO: (_, _) async => {},
        domainSync: liveDomain,
        domainIO: (_, _) async => {},
      );
      addTearDown(proxy.dispose);
      return proxy;
    }

    ({String from, String to, double at, bool hidden})? moved(
      SubscriptionSnapshot snapshot,
    ) => snapshot.subscriptions.single.moved;

    final first = start();
    expect(moved(await first.control.subscriptions())?.hidden, false);
    expect(moved(await first.control.hideSubscriptionMove('s1')), (
      from: 'feed.example',
      to: 'next.example',
      at: 1766325780.0,
      hidden: true,
    ));
    final second = start();
    expect(moved(await second.control.subscriptions())?.hidden, true);
  });

  SubscriptionSnapshot snapshot({required bool hidden}) => SubscriptionSnapshot(
    selectedNodeId: 'a',
    subscriptions: [
      SubscriptionGroup(
        id: 'acme',
        name: 'boVPN Premium',
        status: 'ready',
        nodes: const [
          SubscriptionNode(
            id: 'a',
            name: 'NL-4',
            protocol: 'VLESS',
            transport: 'tcp',
            security: 'tls',
            selected: true,
          ),
        ],
        metadata: const {'skippedServers': 2, 'skippedKinds': ''},
        moved: (
          from: 'sub.bovpn.example',
          to: 'sub.fastcdn.example',
          at:
              DateTime(
                DateTime.now().year,
                12,
                21,
                14,
                3,
              ).millisecondsSinceEpoch /
              1000,
          hidden: hidden,
        ),
      ),
    ],
  );

  testWidgets('Home says it until it is hidden, and the details always', (
    tester,
  ) async {
    final hid = <String>[];
    final control = FakeTunnelControl()
      ..snapshot = snapshot(hidden: false)
      ..onHideMove = (id) {
        hid.add(id);
        return snapshot(hidden: true);
      };
    await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
    await tester.pumpAndSettle();
    final notice = find.byKey(const ValueKey('subscription-moved:acme'));
    Finder inNotice(String text) =>
        find.descendant(of: notice, matching: find.text(text));
    expect(inNotice('Subscription address changed'), findsOneWidget);
    expect(
      inNotice(
        'The provider moved “boVPN Premium” from sub.bovpn.example to '
        'sub.fastcdn.example. If you did not expect this, ask the provider.',
      ),
      findsOneWidget,
    );
    await tester.tap(inNotice('Hide'));
    await tester.pumpAndSettle();
    expect(hid, ['acme']);
    expect(notice, findsNothing);

    await tester.tap(find.byKey(const Key('nav-subscriptions')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('subscription-details:acme')));
    await tester.pumpAndSettle();
    final titles = [
      for (final record in tester.widgetList<DetailNotice>(
        find.byType(DetailNotice),
      ))
        (record.title, record.warning),
    ];
    expect(titles, [
      ('Subscription address changed', false),
      ('Servers not added', false),
    ]);
    expect(
      find.text(
        '21 Dec, 14:03: sub.bovpn.example → sub.fastcdn.example. '
        'Set by the provider.',
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox());
  });
}
