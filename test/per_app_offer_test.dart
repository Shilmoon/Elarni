import 'dart:async';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/per_app_routing.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'desktop_catalog_test.dart' show feedCatalog;
import 'support/fake_tunnel_control.dart';
import 'support/live_domain.dart';

/// The app routing a provider suggests (Happ's per-app-proxy parameters): an
/// offer until the user saves it in the per-app editor.
void main() {
  PerAppOffer offer(
    String mode,
    List<String> processes, {
    bool replace = false,
    bool hidden = false,
  }) => (mode: mode, processes: processes, replace: replace, hidden: hidden);

  test('a refresh keeps the offer, hidden until it is another one', () async {
    Map<String, Object?>? offered;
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
        'provider': <String, Object?>{'perApp': ?offered},
      },
    );
    Future<PerAppOffer?> refresh(List<String>? processes) async {
      offered = processes == null
          ? null
          : {'mode': 'bypass', 'processes': processes, 'replace': false};
      catalog.applyFeed('feed', await catalog.fetchFeed('feed'));
      return SubscriptionSnapshot.fromMap(
        catalog.snapshot(),
      ).subscriptions.single.perApp;
    }

    expect(await refresh(null), isNull);
    final first = (await refresh(['a', 'b']))!;
    expect((first.mode, first.replace, first.hidden), ('bypass', false, false));
    expect(first.processes, ['a', 'b']);
    final source = catalog.source('feed');
    catalog.putSource({
      ...source,
      'perApp': {...source['perApp']! as Map, 'hidden': true},
    });
    expect((await refresh(['a', 'b']))!.hidden, true);
    expect((await refresh(['a']))!.hidden, false);
    expect(await refresh(null), isNull);
  });

  test('the list joins the user\'s only under the same mode', () {
    const saved = TunnelSettings(
      xrayTunEnabled: true,
      perAppMode: 'bypass',
      perAppProcesses: ['Bank.exe', 'game.exe'],
      perAppTargets: {'Bank.exe': 'block', 'game.exe': 'routing'},
    );
    (String, List<String>, Map<String, String>) after(
      PerAppOffer offer, {
      bool windows = true,
    }) {
      final next = withPerAppOffer(saved, offer, windows: windows);
      return (next.perAppMode, next.perAppProcesses, next.perAppTargets);
    }

    void expectAfter(
      (String, List<String>, Map<String, String>) got,
      String mode,
      List<String> processes,
      Map<String, String> targets,
    ) {
      expect(got.$1, mode);
      expect(got.$2, processes);
      expect(got.$3, targets);
    }

    expectAfter(after(offer('bypass', ['bank.exe', 'chat.exe'])), 'bypass', [
      'Bank.exe',
      'game.exe',
      'chat.exe',
    ], saved.perAppTargets);
    // Linux tells letter case apart.
    expect(after(offer('bypass', ['bank.exe']), windows: false).$2, [
      'Bank.exe',
      'game.exe',
      'bank.exe',
    ]);
    // Bypassed apps must not turn into the only ones that use the VPN.
    expectAfter(
      after(offer('proxyOnly', ['bank.exe', 'chat.exe'])),
      'proxyOnly',
      ['Bank.exe', 'chat.exe'],
      {'Bank.exe': 'block'},
    );
    expect(after(offer('bypass', ['chat.exe'], replace: true)).$2, [
      'chat.exe',
    ]);
    expect(
      perAppOfferChanges(saved, offer('bypass', ['GAME.EXE']), windows: true),
      false,
    );
    expect(
      perAppOfferChanges(saved, offer('bypass', ['x.exe']), windows: true),
      true,
    );
  });

  test('an answer hides only the offer it was given to', () async {
    var committed = {
      ...DesktopCatalog.empty(),
      'subscriptions': [
        {
          'id': 's1',
          'name': 'Provider',
          'url': 'https://feed.example/sub',
          'status': 'ready',
          'format': 'source',
          'nodes': <Object?>[],
          'perApp': {
            'mode': 'bypass',
            'processes': ['b.exe'],
            'replace': false,
            'hidden': false,
          },
        },
      ],
    };
    var revision = 1;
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
    Future<bool> hidden(PerAppOffer answered) async =>
        (await proxy.control.hideSubscriptionPerApp(
          's1',
          answered,
        )).subscriptions.single.perApp!.hidden;
    // A refresh replaced the reviewed offer before it was saved.
    expect(await hidden(offer('bypass', ['a.exe'])), false);
    expect(await hidden(offer('bypass', ['b.exe'], replace: true)), false);
    expect(await hidden(offer('bypass', ['b.exe'])), true);
  });

  test('a macOS name is every bundle of that name, each with its target', () {
    const bundle = '/Applications/Firefox.app/';
    (List<String>, Map<String, String>) after(
      TunnelSettings saved,
      PerAppOffer offer, [
      List<(String, String)> apps = const [('Firefox', bundle)],
    ]) {
      final next = withOfferedBundles(
        withPerAppOffer(saved, offer, windows: false),
        saved,
        offer,
        apps: apps,
      );
      return (next.perAppProcesses, next.perAppTargets);
    }

    TunnelSettings blocked(String rule) => TunnelSettings(
      perAppMode: 'bypass',
      perAppProcesses: [rule],
      perAppTargets: {rule: 'block'},
    );
    for (final mode in ['bypass', 'proxyOnly']) {
      final (rules, targets) = after(
        blocked(bundle),
        offer(mode, ['firefox', 'Slack'], replace: true),
      );
      expect(rules, [bundle, 'Slack']);
      expect(targets, {bundle: 'block'});
    }
    // So does the rule of its exact place, and no second rule joins it.
    const exact = 'exact:$bundle';
    for (final replace in [true, false]) {
      final (rules, targets) = after(
        blocked(exact),
        offer('bypass', ['firefox', 'shown name'], replace: replace),
        const [('Shown Name', bundle)],
      );
      expect(rules, [exact]);
      expect(targets, {exact: 'block'});
    }
    // An app that moved since: the rule of its old place is not enough.
    const left = '/Users/a/Downloads/Firefox.app/';
    final (rules, _) = after(blocked(left), offer('proxyOnly', ['firefox']));
    expect(rules, containsAll([left, bundle]));
    // The rule of an app's children is not the app's own, in either order.
    const children = 'children:$bundle';
    for (final saved in [
      [bundle, children],
      [children, bundle],
    ]) {
      final (rules, targets) = after(
        TunnelSettings(
          perAppMode: 'bypass',
          perAppProcesses: saved,
          perAppTargets: const {bundle: 'block', children: 'direct'},
        ),
        offer('bypass', ['firefox'], replace: true),
      );
      expect(rules, [bundle]);
      expect(targets, {bundle: 'block'});
    }
    // Home does not offer what is in effect.
    for (final (mode, changes) in [('bypass', false), ('proxyOnly', true)]) {
      expect(
        perAppOfferChanges(
          blocked(bundle),
          offer(mode, ['firefox']),
          windows: false,
        ),
        changes,
      );
    }
  });

  SubscriptionSnapshot snapshot(PerAppOffer? perApp) => SubscriptionSnapshot(
    selectedNodeId: 'a',
    subscriptions: [
      SubscriptionGroup(
        id: 'acme',
        name: 'Northwind',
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
        perApp: perApp,
      ),
    ],
  );

  final notice = find.byKey(const ValueKey('subscription-per-app:acme'));

  Future<(FakeTunnelControl, List<TunnelSettings>, List<String>)> open(
    WidgetTester tester,
    PerAppOffer offered, {
    bool windows = true,
    List<Object?> apps = const [],
    Future<void> Function()? appsReady,
    TunnelSettings settings = const TunnelSettings(xrayTunEnabled: true),
  }) async {
    tester.view.physicalSize = const Size(1100, 1200);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'routingApplications') await appsReady?.call();
      return switch (call.method) {
        'routingApplications' => apps,
        'getPreferences' => '{}',
        _ => null,
      };
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    final saved = <TunnelSettings>[], hid = <String>[];
    final control = FakeTunnelControl()
      ..snapshot = snapshot(offered)
      ..settings = settings
      ..onUpdate = (value) async {
        saved.add(value);
        return value;
      }
      ..onHidePerApp = (id, answered) {
        expect(answered, offered);
        hid.add(id);
        return snapshot((
          mode: offered.mode,
          processes: offered.processes,
          replace: offered.replace,
          hidden: true,
        ));
      };
    await tester.pumpWidget(
      ElarniApp(tunnelControl: control, windows: windows),
    );
    await tester.pumpAndSettle();
    return (control, saved, hid);
  }

  testWidgets('Review fills the editor, and only Save applies it', (
    tester,
  ) async {
    final (_, saved, hid) = await open(
      tester,
      offer('bypass', ['bank.exe', 'chat.exe']),
    );
    Finder inNotice(String text) =>
        find.descendant(of: notice, matching: find.text(text));
    expect(inNotice('Provider suggests app routing'), findsOneWidget);
    expect(inNotice('Northwind: Bypass selected · 2 apps'), findsOneWidget);
    await tester.tap(inNotice('Review'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-save-bar')), findsOneWidget);
    expect(find.textContaining('+ bank'), findsOneWidget);
    expect(saved, isEmpty);
    expect(hid, isEmpty);

    await tester.tap(find.byKey(const Key('per-app-save')));
    await tester.pumpAndSettle();
    expect(saved.single.perAppMode, 'bypass');
    expect(saved.single.perAppProcesses, ['bank.exe', 'chat.exe']);
    expect(hid, ['acme']);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('dropped edits leave the offer on Home', (tester) async {
    final (_, saved, hid) = await open(tester, offer('proxyOnly', ['a.exe']));
    await tester.tap(find.text('Review'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-revert')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-save-bar')), findsNothing);
    await tester.tap(find.byKey(const Key('nav-home')));
    await tester.pumpAndSettle();
    expect(notice, findsOneWidget);
    expect(saved, isEmpty);
    expect(hid, isEmpty);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Hide keeps the offer in the details', (tester) async {
    final (_, saved, hid) = await open(tester, offer('proxyOnly', ['a.exe']));
    await tester.tap(find.descendant(of: notice, matching: find.text('Hide')));
    await tester.pumpAndSettle();
    expect(notice, findsNothing);
    expect(hid, ['acme']);
    await tester.tap(find.byKey(const Key('nav-subscriptions')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('subscription-details:acme')));
    await tester.pumpAndSettle();
    expect(find.byType(DetailNotice), findsOneWidget);
    expect(find.text('Only selected · 1 app'), findsOneWidget);
    await tester.tap(find.text('Review'));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-save-bar')), findsOneWidget);
    expect(saved, isEmpty);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('on macOS a name becomes its app\'s own rule', (tester) async {
    final (_, saved, _) = await open(
      tester,
      offer('bypass', ['firefox', 'unknown']),
      windows: false,
      apps: [
        {'name': 'Firefox', 'process': '/Applications/Firefox.app/'},
        // Hosts list the draft's own names too.
        {'name': 'firefox', 'process': 'firefox'},
      ],
    );
    await tester.tap(find.text('Review'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-save')));
    await tester.pumpAndSettle();
    expect(saved.single.perAppProcesses, [
      '/Applications/Firefox.app/',
      'unknown',
    ]);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('on macOS nothing is saved before the names are matched', (
    tester,
  ) async {
    // The first read of the app list hangs and fails, the next one works.
    final first = Completer<void>();
    var reads = 0;
    final (_, saved, hid) = await open(
      tester,
      offer('proxyOnly', ['firefox']),
      windows: false,
      apps: [
        {'name': 'Firefox', 'process': '/Applications/Firefox.app/'},
      ],
      appsReady: () async {
        if (reads++ == 0) await first.future;
      },
    );
    final save = find.byKey(const Key('per-app-save'));
    Future<void> frames() async {
      for (var i = 0; i < 5; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
    }

    await tester.tap(find.text('Review'));
    await frames();
    await tester.tap(save);
    await frames();
    expect(find.text('Loading apps…'), findsOneWidget);
    expect(saved, isEmpty);
    expect(hid, isEmpty);

    first.completeError(PlatformException(code: 'failed'));
    await tester.pumpAndSettle();
    expect(find.text('Loading apps…'), findsNothing);
    // Save reads the list again rather than save a bare name.
    await tester.tap(save);
    await tester.pumpAndSettle();
    expect(saved, isEmpty);
    expect(reads, 2);
    await tester.tap(save);
    await tester.pumpAndSettle();
    expect(saved.single.perAppProcesses, ['/Applications/Firefox.app/']);
    expect(hid, ['acme']);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('on macOS an old text edit cannot bring a bare name back', (
    tester,
  ) async {
    // The bundle's file and shown names differ, so only the app list ties
    // the offered name to the app blocked in the saved settings.
    final ready = Completer<void>();
    final (_, saved, _) = await open(
      tester,
      offer('proxyOnly', ['shown name'], replace: true),
      windows: false,
      apps: [
        {'name': 'Shown Name', 'process': '/Applications/File.app/'},
      ],
      appsReady: () => ready.future,
      settings: const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['/Applications/File.app/'],
        perAppTargets: {'/Applications/File.app/': 'block'},
      ),
    );
    Future<void> tap(Finder finder) async {
      await tester.ensureVisible(finder);
      await tester.tap(finder);
      for (var i = 0; i < 5; i++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
    }

    await tap(find.text('Review'));
    await tap(find.text('Add apps').first);
    await tap(find.text('Profile & executable tools'));
    await tap(find.text('Edit executable rules'));
    ready.complete();
    await tester.pumpAndSettle();
    await tap(find.text('Update draft'));
    await tap(find.byKey(const Key('per-app-save')));
    await tester.pumpAndSettle();
    expect(saved.single.perAppMode, 'proxyOnly');
    expect(saved.single.perAppProcesses, ['/Applications/File.app/']);
    expect(saved.single.perAppTargets, {'/Applications/File.app/': 'block'});
    await tester.pumpWidget(const SizedBox());
  });
}
