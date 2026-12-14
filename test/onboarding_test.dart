import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/tunnel_channel.dart';
import 'support/fake_tunnel_control.dart';

Future<FakeTunnelControl> pumpEmpty(
  WidgetTester tester, {
  bool windows = true,
  bool vpn = false,
}) async {
  await tester.binding.setSurfaceSize(const Size(1200, 900));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final control = FakeTunnelControl()
    ..snapshot = const SubscriptionSnapshot(subscriptions: [])
    ..settings = TunnelSettings(xrayTunEnabled: vpn);
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: windows));
  await tester.pumpAndSettle();
  return control;
}

void main() {
  // Elarni ships no servers, so an empty Home says where one comes from.
  testWidgets('an empty Home walks through adding a first server', (
    tester,
  ) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async => call.method == 'Clipboard.getData'
          ? {'text': 'https://fixture.example/feed'}
          : null,
    );
    addTearDown(
      () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
    );
    final control = await pumpEmpty(tester);
    expect(find.text('Get connected in three steps'), findsOneWidget);
    expect(
      find.textContaining('Elarni has no servers of its own'),
      findsOneWidget,
    );
    // The desktop default is the local proxy, which connects only set-up apps.
    expect(find.textContaining('turn on System-wide VPN'), findsOneWidget);
    for (final source in ['camera', 'file']) {
      await tester.tap(find.byKey(Key('onboarding-$source')));
      await tester.pumpAndSettle();
    }
    expect(find.text('Get connected in three steps'), findsOneWidget);
    control.onImport = (_, _) async {
      control.snapshot = fixtureSubscriptions;
      return const SubscriptionOperationResult(snapshot: fixtureSubscriptions);
    };
    await tester.tap(find.byKey(const Key('onboarding-clipboard')));
    await tester.pumpAndSettle();
    expect(control.importedSources, ['camera', 'file', 'text']);
    expect(control.importedProfiles.last, 'https://fixture.example/feed');
    expect(find.text('Get connected in three steps'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  // Enter subscription URL adds what the user typed as a subscription only:
  // a refused link stays in the field with the reason, the clipboard is never
  // touched, and a first download that fails keeps the subscription.
  testWidgets('a typed subscription link keeps its draft until it is added', (
    tester,
  ) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    final clipboard = <String>[];
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      // A text field asks whether there is something to paste; reading or
      // writing the clipboard is what the dialog must not do.
      if (const {
        'Clipboard.getData',
        'Clipboard.setData',
      }.contains(call.method))
        clipboard.add(call.method);
      return null;
    });
    addTearDown(
      () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
    );
    final control = await pumpEmpty(tester);
    final field = find.byKey(const Key('subscription-url-field'));
    Future<void> add() async {
      // Typing enables Add on the next frame.
      await tester.pump();
      await tester.tap(find.byKey(const Key('subscription-url-add')));
      await tester.pumpAndSettle();
    }

    await tester.tap(find.byKey(const Key('onboarding-url')));
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<FilledButton>(find.byKey(const Key('subscription-url-add')))
          .onPressed,
      isNull,
    );
    // A subscription stored while the dialog is open is not the typed link's:
    // a refusal still stays in the dialog.
    const other = SubscriptionGroup(
      id: 'other',
      name: 'Other',
      status: 'ready',
      nodes: [],
    );
    control.snapshot = const SubscriptionSnapshot(subscriptions: [other]);
    control.onAdd = () async =>
        throw PlatformException(code: 'not_subscription_url');
    await tester.enterText(field, '  http://127.0.0.1:8080  ');
    await add();
    expect(control.addedURLs, ['http://127.0.0.1:8080']);
    expect(find.textContaining('This is not a subscription link'), findsOne);
    expect(tester.widget<TextField>(field).controller!.text, contains('8080'));
    control.onAdd = () async => throw PlatformException(code: 'invalid_url');
    await tester.enterText(field, 'https://provider.example:65536/feed');
    await tester.pumpAndSettle();
    // Editing clears the reason.
    expect(find.textContaining('This is not a subscription link'), findsNothing);
    await add();
    expect(find.textContaining('This is not a valid link'), findsOne);
    // A download that fails with nothing stored says so in the dialog too.
    control.onAdd = () async => throw PlatformException(code: 'fetch_failed');
    await tester.enterText(field, 'https://provider.example/feed');
    await add();
    expect(find.textContaining('Could not import'), findsOne);
    expect(control.snapshot.subscriptions.map((group) => group.id), ['other']);
    // Cancel closes it with nothing added.
    await tester.tap(find.byKey(const Key('subscription-url-cancel')));
    await tester.pumpAndSettle();
    expect(field, findsNothing);
    expect(control.addedURLs, hasLength(3));

    // From the import menu: a failed first download keeps the subscription.
    await tester.tap(find.byKey(const Key('import-toggle')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('import-url')));
    await tester.pumpAndSettle();
    expect(tester.widget<TextField>(field).controller!.text, isEmpty);
    control.onAdd = () async {
      control.snapshot = SubscriptionSnapshot(
        selectedNodeId: 'a',
        subscriptions: [other, ...fixtureSubscriptions.subscriptions],
      );
      throw PlatformException(code: 'fetch_failed');
    };
    await tester.enterText(field, 'https://provider.example/feed');
    await add();
    expect(field, findsNothing);
    expect(
      find.text(
        'Subscription added, but the first download failed. Refresh to retry.',
      ),
      findsOne,
    );
    expect(control.importedSources, isEmpty);
    expect(clipboard, isEmpty);
    await tester.pumpWidget(const SizedBox());
  });

  // Only a link the shared reader calls no subscription is refused before
  // it is stored; any other failure may come from the first download of a
  // subscription that was kept.
  for (final code in ['input_too_large', 'invalid_target', 'invalid_url']) {
    testWidgets('a typed link kept before $code opens as added', (
      tester,
    ) async {
      final control = await pumpEmpty(tester);
      await tester.tap(find.byKey(const Key('onboarding-url')));
      await tester.pumpAndSettle();
      control.onAdd = () async {
        control.snapshot = fixtureSubscriptions;
        throw PlatformException(code: code);
      };
      await tester.enterText(
        find.byKey(const Key('subscription-url-field')),
        'https://provider.example/feed',
      );
      await tester.pump();
      await tester.tap(find.byKey(const Key('subscription-url-add')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('subscription-url-field')), findsNothing);
      expect(
        find.text(
          'Subscription added, but the first download failed. Refresh to retry.',
        ),
        findsOne,
      );
      await tester.pumpWidget(const SizedBox());
    });
  }

  testWidgets('an empty Subscriptions page adds a typed subscription link', (
    tester,
  ) async {
    final control = await pumpEmpty(tester);
    await tester.tap(find.byKey(const Key('nav-subscriptions')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('subscriptions-enter-url')));
    await tester.pumpAndSettle();
    control.onAdd = () async {
      control.snapshot = fixtureSubscriptions;
      return const SubscriptionOperationResult(snapshot: fixtureSubscriptions);
    };
    await tester.enterText(
      find.byKey(const Key('subscription-url-field')),
      'https://provider.example/feed',
    );
    await tester.pump();
    await tester.tap(find.byKey(const Key('subscription-url-add')));
    await tester.pumpAndSettle();
    expect(control.addedURLs, ['https://provider.example/feed']);
    expect(find.byKey(const Key('subscription-url-field')), findsNothing);
    expect(find.text('No subscriptions yet'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  for (final (name, windows, vpn, step) in [
    (
      'Windows VPN',
      true,
      true,
      'Administrator approval is requested on the first VPN connection',
    ),
    ('macOS', false, false, 'macOS asks once to allow the VPN configuration'),
  ])
    testWidgets('the last step says what Connect asks for on $name', (
      tester,
    ) async {
      await pumpEmpty(tester, windows: windows, vpn: vpn);
      expect(find.textContaining(step), findsOneWidget);
      expect(find.textContaining('System-wide VPN'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    });
}
