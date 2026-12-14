import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/tunnel_channel.dart';
import 'onboarding_test.dart' show pumpEmpty;
import 'support/fake_tunnel_control.dart';

Finder field(String name) => find.byKey(Key('new-server-$name'));

Future<void> add(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('new-server-add')));
  await tester.pumpAndSettle();
}

void main() {
  // New server adds the one server typed into its form through the import a
  // pasted link takes: the core composes the link, nothing is downloaded,
  // and a refusal keeps the draft with the field to fix.
  testWidgets('a server typed field by field is added as one server', (
    tester,
  ) async {
    final control = await pumpEmpty(tester);
    await tester.tap(find.byKey(const Key('onboarding-server')));
    await tester.pumpAndSettle();
    // Technical input is taken as typed, and secrets are masked.
    final host = tester.widget<TextField>(
      field('host'),
    );
    expect(host.smartQuotesType, SmartQuotesType.disabled);
    expect(host.smartDashesType, SmartDashesType.disabled);
    expect(host.autocorrect, isFalse);
    expect(
      tester
          .widget<TextField>(
            field('id'),
          )
          .obscureText,
      isTrue,
    );

    control.onComposeServer = (fields, text) => (text: null, field: 'host');
    await add(tester);
    expect(find.text('Required'), findsOne);
    expect(control.importedSources, isEmpty);

    await tester.tap(field('protocol'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('SOCKS5').last);
    await tester.pumpAndSettle();
    expect(field('id'), findsNothing);
    await tester.enterText(field('name'), 'Office "1"');
    await tester.enterText(field('host'), '[::1]');
    await tester.enterText(field('port'), '1080');
    await tester.enterText(field('username'), 'user');
    await tester.enterText(field('password'), 'p@ss:w/rd');
    await tester.pump();
    // Editing the named field clears its reason.
    expect(find.text('Required'), findsNothing);
    control.onComposeServer = null;
    control.onImport = (_, _) async {
      control.snapshot = fixtureSubscriptions;
      return const SubscriptionOperationResult(snapshot: fixtureSubscriptions);
    };
    await add(tester);
    expect(control.composedServers.last['fields'], {
      'protocol': 'socks',
      'name': 'Office "1"',
      'host': '[::1]',
      'port': 1080,
      'username': 'user',
      'password': 'p@ss:w/rd',
    });
    expect(control.importedSources, ['text']);
    expect(control.importedProfiles, ['socks://[::1]:1080#Office "1"']);
    expect(field('host'), findsNothing);
    // Nothing was fetched or added as a subscription.
    expect(control.addedURLs, isEmpty);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('New server keeps its draft when the server is refused', (
    tester,
  ) async {
    final control = await pumpEmpty(tester);
    await tester.tap(find.byKey(const Key('nav-subscriptions')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('subscriptions-new-server')));
    await tester.pumpAndSettle();
    await tester.enterText(field('host'), 'vless.example');
    await tester.enterText(field('port'), '443');
    await tester.enterText(field('id'), '00000000-0000-4000-8000-000000000001');
    // A server the importer refuses after the core composed it.
    control.onImport = (_, _) async =>
        throw PlatformException(code: 'unsupported_profile');
    await add(tester);
    expect(find.byKey(const Key('new-server-error')), findsOne);
    expect(
      tester.widget<TextField>(
        field('host'),
      ).controller!.text,
      'vless.example',
    );
    // Fields that make no usable server say so for the whole form.
    control.onComposeServer = (fields, text) => (text: null, field: 'server');
    await add(tester);
    expect(
      find.text('These settings do not make a server Elarni can use.'),
      findsOne,
    );

    // Advanced takes one link or configuration; a list or a subscription
    // link is refused in the field.
    await tester.tap(find.text('Advanced'));
    await tester.pumpAndSettle();
    control.onComposeServer = (fields, text) => (text: null, field: 'config');
    await tester.enterText(field('config'), 'https://provider.example/sub');
    await add(tester);
    expect(control.composedServers.last, {
      'text': 'https://provider.example/sub',
    });
    expect(find.textContaining('Enter one server link'), findsOne);
    expect(control.importedSources, ['text']);

    // Cancel closes it with nothing more imported.
    await tester.tap(find.byKey(const Key('new-server-cancel')));
    await tester.pumpAndSettle();
    expect(field('config'), findsNothing);
    expect(control.importedSources, ['text']);
    expect(control.addedURLs, isEmpty);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('the import menu offers New server', (tester) async {
    await pumpEmpty(tester);
    await tester.tap(find.byKey(const Key('import-toggle')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('import-server')));
    await tester.pumpAndSettle();
    expect(find.text('New server'), findsWidgets);
    expect(field('host'), findsOne);
    await tester.pumpWidget(const SizedBox());
  });
}
