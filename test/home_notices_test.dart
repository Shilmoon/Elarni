import 'package:elarni/elarni_app.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';

void main() {
  Future<FakeTunnelControl> pump(
    WidgetTester tester,
    FakeTunnelControl control, {
    bool windows = false,
  }) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      ElarniApp(tunnelControl: control, windows: windows),
    );
    await tester.pumpAndSettle();
    return control;
  }

  FakeTunnelControl reset(List<String>? names) => FakeTunnelControl()
    ..settings = TunnelSettings.fromMap({
      'inboundAuthEnabled': true,
      'resetSettings': ?names,
    });

  testWidgets('Home names a reset setting, opens its page and hides', (
    tester,
  ) async {
    final control = await pump(tester, reset(['customDNS']));
    expect(find.text('Setting reset: ${l10n.customDns}'), findsOneWidget);
    await tester.tap(find.text('Open settings'));
    await tester.pumpAndSettle();
    expect(find.text(l10n.resolveServerBeforeConnecting), findsOneWidget);
    await tester.tap(find.text(l10n.home).first);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Hide'));
    await tester.pumpAndSettle();
    expect(control.resetSettingsHides, 1);
    expect(find.textContaining('reset'), findsNothing);
  });

  testWidgets('per-app routing opens its view of the Routing page', (
    tester,
  ) async {
    await pump(tester, reset(['perAppMode']));
    expect(find.text('Setting reset: ${l10n.perAppRouting}'), findsOneWidget);
    await tester.tap(find.text('Open settings'));
    await tester.pumpAndSettle();
    expect(find.text('Open settings'), findsNothing);
    expect(find.text(l10n.perAppRouting), findsWidgets);
  });

  testWidgets('several reset settings are named together, unknown ones not', (
    tester,
  ) async {
    for (final (names, title) in [
      (
        ['customDNS', 'perAppMode'],
        'Settings reset: ${l10n.customDns}, ${l10n.perAppRouting}',
      ),
      // Both ports are one row of Settings.
      (['httpPort', 'socksPort'], 'Setting reset: ${l10n.socksAndHttpPorts}'),
      (['logLevel'], 'Setting reset: Log level'),
      (<String>[], 'Settings reset'),
      (['ofAnotherVersion'], 'Settings reset'),
    ]) {
      await tester.pumpWidget(const SizedBox());
      await pump(tester, reset(names));
      expect(find.text(title), findsOneWidget, reason: '$names');
    }
    await tester.tap(find.text('Open settings'));
    await tester.pumpAndSettle();
    expect(find.text(l10n.settingsGeneral), findsWidgets);
  });

  testWidgets('nothing is said without a reset setting', (tester) async {
    await pump(tester, reset(null));
    expect(find.text('Open settings'), findsNothing);
  });
}
