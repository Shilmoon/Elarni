import 'dart:async';

import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/per_app_routing.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'desktop_catalog_test.dart' show feedCatalog;
import 'support/fake_tunnel_control.dart';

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
      ..settings = const TunnelSettings(xrayTunEnabled: true)
      ..onUpdate = (value) async {
        saved.add(value);
        return value;
      }
      ..onHidePerApp = (id) {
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
}
