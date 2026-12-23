import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/routing_editor.dart' show RoutingEditor;
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart'
    show ElarniDangerButton, SettingsCategory;
import 'package:elarni/tunnel_channel.dart';
import 'elarni_app_test.dart'
    show
        openRoutingOverview,
        openSettings,
        openSubscriptions,
        selectCategory,
        showRoutingProfile;
import 'support/fake_tunnel_control.dart';

const routingFixture = RoutingSnapshot(
  profiles: [
    RoutingProfile(
      id: 'route',
      name: 'Everyday routing',
      source: 'subscription',
      edited: false,
      enabled: true,
      geofileStatus: 'ready',
      reductionStatus: 'reduced',
      json:
          '{"Name":"Everyday routing","RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSType":"DoU","DomesticDNSIP":"8.8.8.8"}',
      geofiles: [
        {
          'name': 'geoip',
          'bytes': 363273,
          'originalBytes': 430388,
          'source': 'https://example.com/geoip.dat',
          'updatedAt': '2026-09-12T00:00:00Z',
        },
      ],
    ),
  ],
  assignments: {'group': 'route'},
);

class EditableRoutingControl extends FakeTunnelControl {
  EditableRoutingControl() {;
  }

  String? savedRouting;

  @override
  Future<RoutingSnapshot> updateRoutingProfile(
    String id,
    String content,
  ) async {
    savedRouting = content;
    return routingSnapshot;
  }
}

void main() {
  for (final windows in [false, true]) {
    Future<void> mount(WidgetTester tester, FakeTunnelControl control) async {
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ElarniApp(tunnelControl: control, windows: windows),
      );
      await tester.pumpAndSettle();
    }

    testWidgets(
      'routing ownership groups keep duplicate names and unassociated profiles reachable ($windows)',
      (tester) async {
        RoutingProfile profile(String id, String? owner) => RoutingProfile(
          id: id,
          name: 'Same routing',
          source: owner == null ? 'custom' : 'subscription',
          providerSubscriptionId: owner,
          edited: false,
          enabled: true,
          geofileStatus: 'ready',
          json: routingFixture.profiles.single.json,
        );
        final control = FakeTunnelControl()
          ..snapshot = const SubscriptionSnapshot(
            subscriptions: [
              SubscriptionGroup(
                id: 'one',
                name: 'BoVpn',
                status: 'ready',
                nodes: [],
              ),
              SubscriptionGroup(
                id: 'two',
                name: 'Second provider',
                status: 'ready',
                nodes: [],
              ),
            ],
          )
          ..routingSnapshot = RoutingSnapshot(
            profiles: [
              profile('a', 'one'),
              profile('b', 'two'),
              profile('c', 'one'),
              profile('local', null),
              profile('orphan', 'deleted-provider'),
            ],
            assignments: const {'two': 'a'},
          );
        await mount(tester, control);
        await openRoutingOverview(tester);
        // The picker lists each subscription's profiles under its name, in
        // the subscriptions' order, then the others.
        await tester.tap(find.byKey(const Key('routing-profile-picker')));
        await tester.pumpAndSettle();
        double top(Finder finder) => tester.getTopLeft(finder).dy;
        Finder row(String id) =>
            find.byKey(ValueKey('routing-picker-item:$id'));
        // Each profile is listed once, under the list it belongs to.
        expect(find.text('Same routing'), findsNWidgets(5));
        final lists = [
          for (final title in ['BoVpn', 'Second provider', 'Other profiles'])
            top(find.text(title)),
          double.infinity,
        ];
        String listOf(String id) {
          final y = top(row(id));
          return switch (lists.indexWhere((start) => start > y) - 1) {
            0 => 'BoVpn',
            1 => 'Second provider',
            2 => 'Other profiles',
            _ => 'none',
          };
        }

        expect(
          {
            for (final id in ['a', 'b', 'c', 'local', 'orphan']) id: listOf(id),
          },
          {
            'a': 'BoVpn',
            'c': 'BoVpn',
            'b': 'Second provider',
            'local': 'Other profiles',
            'orphan': 'Other profiles',
          },
        );
        expect(top(row('a')), lessThan(top(row('c'))));
        expect(find.textContaining('for Second provider'), findsOneWidget);
        // Picking one shows it; its switch turns it off.
        await tester.tap(
          find.descendant(of: row('b'), matching: find.text('Same routing')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('routing-profile-enabled')));
        await tester.pumpAndSettle();
        expect(control.routingActions, ['enable:b:false']);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets('leaving a routing editor with changes asks first ($windows)', (
      tester,
    ) async {
      final control = EditableRoutingControl()
        ..routingSnapshot = routingFixture;
      await mount(tester, control);
      await openRoutingOverview(tester);
      await tester.tap(find.byKey(const Key('routing-edit-rules')));
      await tester.pumpAndSettle();
      // Nothing changed: Back leaves at once.
      await tester.tap(find.byKey(const Key('routing-back')));
      await tester.pumpAndSettle();
      expect(find.byType(RoutingEditor), findsNothing);
      expect(find.byKey(const Key('routing-overview')), findsOneWidget);

      await openRoutingOverview(tester);
      await tester.tap(find.byKey(const Key('routing-edit-rules')));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('routing-add:direct')),
        'domain:example.org',
      );
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      for (final leave in [
        find.byKey(const Key('nav-home')),
        find.byKey(const Key('routing-back')),
      ]) {
        await tester.tap(leave);
        await tester.pumpAndSettle();
        expect(find.text('Discard changes?'), findsOneWidget);
        await tester.tap(find.text('Cancel').last);
        await tester.pumpAndSettle();
        // Kept, with the change.
        expect(find.text('domain:example.org'), findsNothing);
        expect(find.text('example.org and its subdomains.'), findsNothing);
        expect(find.byType(RoutingEditor), findsOneWidget);
        expect(find.textContaining('example.org, in Direct'), findsOneWidget);
      }
      await tester.tap(find.byKey(const Key('nav-home')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Discard'));
      await tester.pumpAndSettle();
      expect(find.byType(RoutingEditor), findsNothing);
      expect(control.savedRouting, isNull);
      // Routing opens where the editor was opened from, without it.
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      expect(find.byType(RoutingEditor), findsNothing);
      expect(find.text('Everyday routing'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
      'an import closes a routing editor opened before it ($windows)',
      (tester) async {
        final control = EditableRoutingControl()
          ..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        expect(find.byType(RoutingEditor), findsOneWidget);
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(
          SystemChannels.platform,
          (call) async =>
              call.method == 'Clipboard.getData' ? {'text': 'vless://x'} : null,
        );
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        // Imported from the sidebar with the editor still open.
        await tester.tap(find.byKey(const Key('import-toggle')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('import-clipboard')));
        await tester.pumpAndSettle();
        expect(control.importedProfiles, ['vless://x']);
        // The import lands on Home; Routing then shows the profile as imported,
        // not the editor holding it as it was.
        expect(find.byType(RoutingEditor), findsNothing);
        await tester.tap(find.byKey(const Key('nav-routing')));
        await tester.pumpAndSettle();
        expect(find.byType(RoutingEditor), findsNothing);
        expect(find.byKey(const Key('routing-overview')), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'routing editor retains draft across Rules DNS and Advanced sections ($windows)',
      (tester) async {
        final control = EditableRoutingControl()
          ..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const Key('routing-edit-rules')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('routing-text:direct')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const ValueKey('routing-field:DirectSites')),
          'domain:example.org',
        );
        await tester.tap(find.text('DNS'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const ValueKey('routing-dns-ip:0')),
          '9.9.9.9',
        );
        await tester.tap(find.text('Advanced'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const ValueKey('routing-field:Name')),
          'Draft name',
        );
        await tester.tap(find.text('Rules'));
        await tester.pumpAndSettle();
        // The rule typed before shows as a chip, and in the group's text.
        expect(
          find.byKey(const ValueKey('routing-chip:domain:example.org')),
          findsOneWidget,
        );
        await tester.tap(find.byKey(const ValueKey('routing-text:direct')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(
                find.byKey(const ValueKey('routing-field:DirectSites')),
              )
              .controller!
              .text,
          'domain:example.org',
        );
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        final saved = jsonDecode(control.savedRouting!) as Map;
        expect(saved['Name'], 'Draft name');
        expect(saved['RemoteDNSIP'], '9.9.9.9');
        expect(saved['DirectSites'], ['domain:example.org']);
        expect(find.byType(RoutingEditor), findsNothing);
        // Save goes back to the profiles it was opened from.
        expect(find.text('Everyday routing'), findsOneWidget);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'one import menu dispatches each source and preserves cancellation ($windows)',
      (tester) async {
        final control = FakeTunnelControl();
        await mount(tester, control);
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(
          SystemChannels.platform,
          (call) async => call.method == 'Clipboard.getData'
              ? {'text': '  synthetic profile\n'}
              : null,
        );
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        expect(find.byKey(const Key('open-settings')), findsNothing);
        expect(find.byKey(const Key('add-subscription-toggle')), findsNothing);
        for (final source in ['clipboard', 'file', 'qrImage', 'camera']) {
          await tester.tap(find.byKey(const Key('import-toggle')));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(Key('import-$source')));
          await tester.pumpAndSettle();
        }
        expect(control.importedSources, ['text', 'file', 'qrImage', 'camera']);
        expect(control.importedProfiles, [
          'synthetic profile',
          null,
          null,
          null,
        ]);
        expect(find.text('synthetic profile'), findsNothing);
        control.importError = PlatformException(code: 'cancelled');
        await tester.tap(find.byKey(const Key('import-toggle')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('import-file')));
        await tester.pumpAndSettle();
        expect(find.byTooltip('Dismiss message'), findsNothing);
        expect(find.byKey(const ValueKey('node:a')), findsOneWidget);
        expect(control.connectCalls, 0);
        expect(control.disconnectCalls, 0);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'a cancelled camera scan stays silent like a cancelled file ($windows)',
      (tester) async {
        final control = FakeTunnelControl();
        await mount(tester, control);
        // macOS reports a cancelled camera scan as operation_cancelled.
        control.importError = PlatformException(code: 'operation_cancelled');
        await tester.tap(find.byKey(const Key('import-toggle')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('import-camera')));
        await tester.pumpAndSettle();
        expect(find.byTooltip('Dismiss message'), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'a long routing JSON scrolls inside its dialog in a small window ($windows)',
      (tester) async {
        final control = FakeTunnelControl()..routingSnapshot = routingFixture;
        await mount(tester, control);
        await tester.binding.setSurfaceSize(const Size(800, 600));
        await tester.pumpAndSettle();
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Edit JSON'));
        await tester.pumpAndSettle();
        final dialog = find.byType(AlertDialog);
        await tester.enterText(
          find.descendant(of: dialog, matching: find.byType(TextField)),
          [for (var line = 0; line < 30; line++) '"line$line": 0,'].join('\n'),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        // The field scrolls with the dialog; Save stays inside the window.
        final save = find.widgetWithText(FilledButton, 'Validate and save');
        expect(tester.getRect(save).bottom, lessThanOrEqualTo(600));
        await tester.tap(find.text('Cancel').last);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'routing stays compact while every action and file detail is available ($windows)',
      (tester) async {
        final control = FakeTunnelControl()..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        expect(find.byKey(const ValueKey('routing-list')), findsOneWidget);
        expect(find.text('Everyday routing'), findsOneWidget);
        expect(find.textContaining('354.8 KB'), findsNothing);
        expect(find.textContaining('https://example.com'), findsNothing);
        // Refresh sits on the title's row.
        expect(
          (tester.getCenter(find.byTooltip('Refresh profiles')).dy -
                  tester
                      .getCenter(
                        find.descendant(
                          of: find.byKey(const ValueKey('routing-list')),
                          matching: find.text('Routing'),
                        ),
                      )
                      .dy)
              .abs(),
          lessThan(8),
        );
        await tester.tap(find.byTooltip('Refresh profiles'));
        await tester.pumpAndSettle();
        expect(control.routingReads, 2);
        Future<void> action(String label) async {
          await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
          await tester.pumpAndSettle();
          await tester.tap(find.text(label));
          await tester.pumpAndSettle();
        }

        await tester.tap(find.byKey(const Key('routing-profile-enabled')));
        await tester.pumpAndSettle();
        expect(control.routingActions, ['enable:route:false']);

        await action('Profile details');
        expect(find.textContaining('354.8 KB'), findsOneWidget);
        expect(find.text('https://example.com/geoip.dat'), findsOneWidget);
        await tester.tap(find.byTooltip('Refresh geoip'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        // Refresh sits beside the picker, as a subscription's does.
        await tester.tap(find.byKey(const Key('routing-refresh-profile')));
        await tester.pumpAndSettle();
        await action('Duplicate');
        // Destructive actions ask first; Cancel leaves the profile alone.
        await action('Delete');
        await tester.tap(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text('Cancel'),
          ),
        );
        await tester.pumpAndSettle();
        for (final (label, confirm) in [
          ('Reset to subscription version', 'Reset'),
          ('Delete', 'Delete'),
        ]) {
          await action(label);
          await tester.tap(find.widgetWithText(FilledButton, confirm));
          await tester.pumpAndSettle();
        }
        expect(control.routingActions, [
          'enable:route:false',
          'refresh:route:geoip',
          'refresh:route:all',
          'duplicate:route',
          'reset:route',
          'delete:route',
        ]);
        await action('Edit JSON');
        expect(find.byType(AlertDialog), findsOneWidget);
        await tester.tap(find.text('Cancel').last);
        await tester.pumpAndSettle();
        await action('Edit routing and DNS');
        expect(find.text('Rules'), findsOneWidget);
        expect(find.text('DNS'), findsOneWidget);
        expect(find.text('Advanced'), findsOneWidget);
        await tester.tap(find.text('Cancel').last);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'routing details survive the profile being removed while open ($windows)',
      (tester) async {
        final control = FakeTunnelControl()..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Profile details'));
        await tester.pumpAndSettle();
        control.routingSnapshot = const RoutingSnapshot(
          profiles: [],
          assignments: {},
        );
        await tester.tap(find.byTooltip('Refresh geoip'));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        expect(
          find.text('This routing profile no longer exists.'),
          findsOneWidget,
        );
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
      },
    );

    // Windows and Linux report a provider's profile as 'provider', macOS as 'subscription'.
    testWidgets(
      'Share routing profile shows and copies the profile JSON ($windows)',
      (tester) async {
        final copied = <String>[];
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(SystemChannels.platform, (
          call,
        ) async {
          if (call.method == 'Clipboard.setData')
            copied.add((call.arguments as Map)['text'] as String);
          return null;
        });
        addTearDown(
          () =>
              messenger.setMockMethodCallHandler(SystemChannels.platform, null),
        );
        // The export holds no credentials, so it is no secret to mark.
        messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          (call) async => call.method == 'copySecret' ? true : null,
        );
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );
        final control = FakeTunnelControl()..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Share routing profile'));
        await tester.pumpAndSettle();
        final json = routingFixture.profiles.single.json;
        final dialog = find.byType(AlertDialog);
        expect(
          find.descendant(of: dialog, matching: find.text('Everyday routing')),
          findsOneWidget,
        );
        expect(
          tester
              .widget<SelectableText>(
                find.byKey(const Key('shared-routing-json')),
              )
              .data,
          json,
        );
        await tester.tap(find.widgetWithText(FilledButton, 'Copy'));
        await tester.pumpAndSettle();
        // The same text Android and iOS share: the profile as JSON.
        expect(copied, [json]);
        expect(jsonDecode(copied.single), isA<Map>());
        expect(dialog, findsNothing);
        expect(control.routingActions, isEmpty);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'Share routing profile shows its QR code and saves the JSON and the image ($windows)',
      (tester) async {
        final png = File('test/windows_profile_qr.png').readAsBytesSync();
        final control = FakeTunnelControl()
          ..routingSnapshot = routingFixture
          ..qrReply = base64Encode(png);
        await mount(tester, control);
        await openRoutingOverview(tester);
        Future<void> share() async {
          await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Share routing profile'));
          await tester.pumpAndSettle();
        }

        final json = routingFixture.profiles.single.json;
        final dialog = find.byType(AlertDialog);
        await share();
        expect(control.qrTexts, [json]);
        expect(find.bySemanticsLabel('Connection QR code'), findsOneWidget);
        // A cancelled save panel leaves the dialog open and says nothing.
        control.onSaveFile = (_) async => false;
        await tester.tap(find.byKey(const Key('shared-save-qr')));
        await tester.pumpAndSettle();
        expect(dialog, findsOneWidget);
        expect(find.text('File saved.'), findsNothing);
        expect(find.textContaining('could not be saved'), findsNothing);
        control.onSaveFile = null;
        await tester.tap(find.byKey(const Key('shared-save-qr')));
        await tester.pumpAndSettle();
        expect(dialog, findsNothing);
        expect(find.text('File saved.'), findsOneWidget);
        await share();
        await tester.tap(find.text('Save to file…'));
        await tester.pumpAndSettle();
        expect(dialog, findsNothing);
        expect(
          [
            for (final (kind, bytes) in control.savedFiles) [kind, bytes],
          ],
          [
            ['png', png],
            ['png', png],
            ['text', utf8.encode(json)],
          ],
        );
        // Without a QR code the JSON is still there to copy and save.
        control.qrReply = PlatformException(code: 'sharing_failed');
        await share();
        expect(find.bySemanticsLabel('Connection QR code'), findsNothing);
        expect(find.byKey(const Key('shared-save-qr')), findsNothing);
        expect(find.byKey(const Key('shared-save-text')), findsOneWidget);
        expect(
          find.text('This configuration is too large for a QR code. Use Copy.'),
          findsNothing,
        );
        expect(find.byKey(const Key('shared-routing-json')), findsOneWidget);
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        expect(control.routingActions, isEmpty);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'Export JSON saves the routing profile as a JSON file ($windows)',
      (tester) async {
        final control = FakeTunnelControl()..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        Future<void> export() async {
          await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Export JSON…'));
          await tester.pumpAndSettle();
        }

        final json = utf8.encode(routingFixture.profiles.single.json);
        const failed =
            'The file could not be saved. Choose a writable location and retry.';
        await export();
        expect(find.text('File saved.'), findsOneWidget);
        // The panels answer a cancel with an error on Windows and Linux.
        control.onSaveFile = (_) async =>
            throw PlatformException(code: 'cancelled');
        await export();
        expect(find.text('File saved.'), findsNothing);
        expect(find.text(failed), findsNothing);
        control.onSaveFile = (_) async =>
            throw PlatformException(code: 'save_failed');
        await export();
        expect(find.text(failed), findsOneWidget);
        expect(
          [
            for (final (kind, bytes) in control.savedFiles) [kind, bytes],
          ],
          [
            ['json', json],
            ['json', json],
            ['json', json],
          ],
        );
        expect(control.routingActions, isEmpty);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'routing details refresh the managed lists and show a failure ($windows)',
      (tester) async {
        final managed = jsonEncode({
          ...jsonDecode(routingFixture.profiles.single.json) as Map,
          'ManagedSources': [
            {
              'id': 'ads',
              'url': 'https://lists.example/ads.txt',
              'destination': 'block',
              'matchMode': 'exact',
            },
          ],
        });
        final control = FakeTunnelControl()
          ..routingSnapshot = RoutingSnapshot(
            profiles: [
              RoutingProfile.fromMap({
                'id': 'route',
                'name': 'Everyday routing',
                'source': 'subscription',
                'edited': false,
                'enabled': true,
                'geofileStatus': 'ready',
                'json': managed,
              }),
              RoutingProfile.fromMap({
                'id': 'plain',
                'name': 'Plain routing',
                'source': 'custom',
                'edited': false,
                'enabled': true,
                'geofileStatus': 'ready',
                'json': routingFixture.profiles.single.json,
              }),
            ],
            assignments: const {},
          );
        await mount(tester, control);
        await openRoutingOverview(tester);
        Future<void> details(String id, String name) async {
          await showRoutingProfile(tester, name);
          await tester.tap(find.byKey(ValueKey('routing-actions:$id')));
          await tester.pumpAndSettle();
          await tester.tap(find.text('Profile details'));
          await tester.pumpAndSettle();
        }

        // A profile without managed lists has nothing to refresh.
        await details('plain', 'Plain routing');
        expect(find.text('Refresh lists'), findsNothing);
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        await details('route', 'Everyday routing');
        final refresh = find.byKey(
          const ValueKey('routing-refresh-lists:route'),
        );
        await tester.tap(refresh);
        await tester.pumpAndSettle();
        expect(control.routingActions, ['lists:route:all']);
        const failed =
            'Routing change failed. The last working profile was kept.';
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text(failed),
          ),
          findsNothing,
        );
        control.managedRefreshError = PlatformException(code: 'fetch_failed');
        await tester.tap(refresh);
        await tester.pumpAndSettle();
        expect(control.routingActions, ['lists:route:all', 'lists:route:all']);
        // Shown in the dialog, as a failed geofile refresh is.
        expect(
          find.descendant(
            of: find.byType(AlertDialog),
            matching: find.text(failed),
          ),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets('a provider routing profile can be reset ($windows)', (
      tester,
    ) async {
      final control = FakeTunnelControl()
        ..routingSnapshot = RoutingSnapshot(
          profiles: [
            RoutingProfile.fromMap({
              'id': 'route',
              'name': 'Everyday routing',
              'source': 'provider',
              'edited': true,
              'enabled': true,
              'geofileStatus': 'ready',
              'json': routingFixture.profiles.single.json,
            }),
          ],
          assignments: const {},
        );
      await mount(tester, control);
      await showRoutingProfile(tester, 'Everyday routing');
      expect(find.textContaining('Subscription · Edited'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
      await tester.pumpAndSettle();
      expect(find.text('Reset to subscription version'), findsOneWidget);
    });

    testWidgets('Duplicate shows the copy on the Routing page ($windows)', (
      tester,
    ) async {
      final control = FakeTunnelControl()..routingSnapshot = routingFixture;
      await mount(tester, control);
      await openRoutingOverview(tester);
      // The core answers with the copy added.
      final original = routingFixture.profiles.single;
      control.routingSnapshot = RoutingSnapshot(
        profiles: [
          original,
          // A provider's profile that arrived meanwhile is not the copy.
          RoutingProfile(
            id: 'arrived',
            name: 'Everyday routing',
            source: 'subscription',
            edited: false,
            enabled: true,
            geofileStatus: 'ready',
            json: original.json,
          ),
          RoutingProfile(
            id: 'copy',
            name: 'Everyday routing copy',
            source: 'custom',
            edited: false,
            enabled: true,
            geofileStatus: 'ready',
            json: original.json,
          ),
        ],
        assignments: routingFixture.assignments,
      );
      await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Duplicate'));
      await tester.pumpAndSettle();
      expect(control.routingActions, ['duplicate:route']);
      expect(
        find.byKey(const ValueKey('routing-actions:copy')),
        findsOneWidget,
      );
      // Shown, not given to the subscription.
      expect(find.byKey(const Key('routing-viewing')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
      'duplicate opens the exact duplicatedId returned by the backend ($windows)',
      (tester) async {
        final control = FakeTunnelControl()..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        final original = routingFixture.profiles.single;
        control.routingSnapshot = RoutingSnapshot(
          profiles: [
            original,
            RoutingProfile(
              id: 'exact-copy',
              name: 'Everyday routing copy',
              source: 'custom',
              edited: false,
              enabled: true,
              geofileStatus: 'ready',
              json: original.json,
            ),
            // Even another new custom profile with the same prefix after it.
            RoutingProfile(
              id: 'unrelated',
              name: 'Everyday routing imported',
              source: 'custom',
              edited: false,
              enabled: true,
              geofileStatus: 'ready',
              json: original.json,
            ),
          ],
          assignments: routingFixture.assignments,
          duplicatedId: 'exact-copy',
        );
        await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Duplicate'));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const ValueKey('routing-actions:exact-copy')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'switching server clears a pinned routing preview ($windows)',
      (tester) async {
        final original = routingFixture.profiles.single;
        final second = RoutingProfile(
          id: 'second-route',
          name: 'Second rules',
          source: 'custom',
          edited: false,
          enabled: true,
          geofileStatus: 'ready',
          json: original.json,
        );
        final preview = RoutingProfile(
          id: 'preview-route',
          name: 'Preview rules',
          source: 'custom',
          edited: false,
          enabled: true,
          geofileStatus: 'ready',
          json: original.json,
        );
        const groups = [
          SubscriptionGroup(
            id: 'g1',
            name: 'Provider One',
            status: 'ready',
            nodes: [
              SubscriptionNode(
                id: 'n1',
                name: 'DE-1',
                protocol: 'VLESS',
                transport: 'TCP',
                security: 'REALITY',
                selected: true,
              ),
            ],
          ),
          SubscriptionGroup(
            id: 'g2',
            name: 'Provider Two',
            status: 'ready',
            nodes: [
              SubscriptionNode(
                id: 'n2',
                name: 'NL-1',
                protocol: 'VLESS',
                transport: 'TCP',
                security: 'REALITY',
                selected: false,
              ),
            ],
          ),
        ];
        final control = FakeTunnelControl()
          ..snapshot = const SubscriptionSnapshot(
            selectedNodeId: 'n1',
            subscriptions: groups,
          )
          ..routingSnapshot = RoutingSnapshot(
            profiles: [original, second, preview],
            assignments: const {'g1': 'route', 'g2': 'second-route'},
          );
        control.onSelect = () async {
          control.snapshot = const SubscriptionSnapshot(
            selectedNodeId: 'n2',
            subscriptions: groups,
          );
          return NodeSelectionResult(
            state: control.phase,
            subscriptions: control.snapshot,
          );
        };
        await mount(tester, control);
        await openRoutingOverview(tester);
        await showRoutingProfile(tester, 'Preview rules');
        expect(find.byKey(const Key('routing-viewing')), findsOneWidget);
        // Switch server on Home to Provider Two.
        await tester.tap(find.byKey(const Key('nav-home')));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.text('NL-1'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('NL-1'));
        await tester.pumpAndSettle();
        expect(control.selectedIDs, ['n2']);
        await openRoutingOverview(tester);
        // Routing follows Provider Two's assigned profile, not the old preview.
        expect(find.byKey(const Key('routing-viewing')), findsNothing);
        expect(
          find.byKey(const ValueKey('routing-actions:second-route')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'using a turned-off profile turns it on, and Back to current leaves it ($windows)',
      (tester) async {
        final original = routingFixture.profiles.single;
        final control = FakeTunnelControl()
          ..routingSnapshot = RoutingSnapshot(
            profiles: [
              original,
              RoutingProfile(
                id: 'old',
                name: 'Old rules',
                source: 'custom',
                edited: false,
                enabled: false,
                geofileStatus: 'ready',
                json: original.json,
              ),
            ],
            assignments: routingFixture.assignments,
          );
        await mount(tester, control);
        await openRoutingOverview(tester);
        await showRoutingProfile(tester, 'Old rules');
        expect(find.byKey(const Key('routing-viewing')), findsOneWidget);
        await tester.tap(find.byKey(const Key('routing-use-profile')));
        await tester.pumpAndSettle();
        expect(control.routingActions, ['assign:group:old:enable']);

        await tester.tap(find.byKey(const Key('routing-view-current')));
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('routing-viewing')), findsNothing);
        expect(
          find.byKey(const ValueKey('routing-actions:route')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'a failed routing data refresh shows the error it left ($windows)',
      (tester) async {
        final control = _FailingGeofiles()..routingSnapshot = routingFixture;
        await mount(tester, control);
        await openRoutingOverview(tester);
        expect(find.byKey(const Key('routing-profile-problem')), findsNothing);
        await tester.tap(find.byKey(const Key('routing-refresh-profile')));
        await tester.pumpAndSettle();
        expect(control.routingActions, ['refresh:route:all']);
        expect(
          find.byKey(const Key('routing-profile-problem')),
          findsOneWidget,
        );
        expect(tester.takeException(), isNull);
      },
    );

    test('macOS list errors read as the profile\'s managed error', () {
      RoutingProfile read(Object? error) => RoutingProfile.fromMap({
        'id': 'a',
        'name': 'A',
        'source': 'manual',
        'edited': false,
        'enabled': true,
        'geofileStatus': 'ready',
        'json': '{}',
        'managedStatus': [
          {'id': 'one', 'error': null},
          {'id': 'two', 'error': error},
        ],
      });
      expect(read(null).managedError, isNull);
      expect(read('refresh').managedErrorCode, 'fetch_failed');
      expect(read('authorization').managedErrorCode, 'approval_required');
      expect(read('refresh').managedError, isNotEmpty);
      expect(read('authorization').managedStatus, [
        (id: 'one', lastSuccessfulFetch: null, error: null),
        (id: 'two', lastSuccessfulFetch: null, error: 'authorization'),
      ]);
    });

    testWidgets('Edit DNS from Settings goes back to Settings ($windows)', (
      tester,
    ) async {
      final control = EditableRoutingControl()
        ..routingSnapshot = routingFixture
        // DNS from the routing profile lists the profiles to edit.
        ..settings = const TunnelSettings(
          profileDNSMode: 'routing',
          useDNSFromJSON: true,
        );
      await mount(tester, control);
      for (final leave in ['routing-back', 'Cancel']) {
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.dns);
        await tester.tap(find.text('Edit DNS'));
        await tester.pumpAndSettle();
        expect(find.byType(RoutingEditor), findsOneWidget);
        expect(find.text('Back to Settings'), findsOneWidget);
        await tester.tap(
          leave == 'Cancel'
              ? find.text('Cancel').last
              : find.byKey(const Key('routing-back')),
        );
        await tester.pumpAndSettle();
        expect(find.byType(RoutingEditor), findsNothing);
        expect(find.text('Edit DNS'), findsOneWidget);
      }
      // Routing itself shows its overview, not the editor.
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('routing-overview')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets('a routing save waits for a tray Connect ($windows)', (
      tester,
    ) async {
      final connecting = Completer<String>();
      final control = FakeTunnelControl()
        ..routingSnapshot = routingFixture
        ..onConnect = () => connecting.future;
      await mount(tester, control);
      await openRoutingOverview(tester);
      await tester.tap(find.byKey(const Key('routing-edit-rules')));
      await tester.pumpAndSettle();
      const channel = DesktopIntegration.channel;
      await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
        channel.name,
        channel.codec.encodeMethodCall(const MethodCall('action', 'connect')),
        null,
      );
      await tester.pump();
      expect(control.connectCalls, 1);
      await tester.tap(find.text('Validate and save'));
      await tester.pump();
      // Saving would take Connect's busy flag and drop its result.
      expect(control.routingActions, isEmpty);
      control.phase = 'connected';
      connecting.complete('connected');
      await tester.pumpAndSettle();
      await tester.tap(find.text('Validate and save'));
      await tester.pumpAndSettle();
      expect(control.routingActions, ['update:route']);
    });

    testWidgets('routing shows why managed lists were not updated ($windows)', (
      tester,
    ) async {
      const reason = 'This source needs approval before it can be contacted.';
      final control = FakeTunnelControl()
        ..routingSnapshot = RoutingSnapshot(
          profiles: [
            RoutingProfile.fromMap({
              'id': 'route',
              'name': 'Everyday routing',
              'source': 'subscription',
              'edited': false,
              'enabled': true,
              'geofileStatus': 'ready',
              'json': routingFixture.profiles.single.json,
              'managedError': reason,
            }),
          ],
          assignments: const {},
        );
      await mount(tester, control);
      await showRoutingProfile(tester, 'Everyday routing');
      // Said under the picker, with the details that say why.
      final note = find.byKey(const Key('routing-profile-problem'));
      expect(
        find.descendant(
          of: note,
          matching: find.text('Managed lists need attention'),
        ),
        findsOneWidget,
      );
      await tester.tap(
        find.descendant(of: note, matching: find.text('Profile details')),
      );
      await tester.pumpAndSettle();
      expect(find.text('Managed lists: $reason'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    // The backend's message is English; its code picks the interface's text.
    testWidgets('routing words download failures by their code ($windows)', (
      tester,
    ) async {
      final control = FakeTunnelControl()
        ..routingSnapshot = RoutingSnapshot(
          profiles: [
            RoutingProfile.fromMap({
              'id': 'route',
              'name': 'Everyday routing',
              'source': 'subscription',
              'edited': false,
              'enabled': true,
              'geofileStatus': 'failed',
              'json': routingFixture.profiles.single.json,
              'geofileError': 'native geofile text',
              'geofileErrorCode': 'assets_missing',
              'managedError': 'native list text',
              'managedErrorCode': 'route_model_too_large',
            }),
          ],
          assignments: const {},
        );
      await mount(tester, control);
      await showRoutingProfile(tester, 'Everyday routing');
      await tester.tap(
        find.descendant(
          of: find.byKey(const Key('routing-profile-problem')),
          matching: find.text('Profile details'),
        ),
      );
      await tester.pumpAndSettle();
      expect(
        find.text(
          'The routing profile’s geofiles are missing. Open Routing and use Refresh routing data, then connect again.',
        ),
        findsOneWidget,
      );
      expect(
        find.text(
          'Managed lists: The routing profile is too large: its rules and lists exceed 8 MB. Remove some rules or managed lists, then connect again.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('native'), findsNothing);
    });

    testWidgets(
      'pending import blocks duplicates and stays on Home after importing routing ($windows)',
      (tester) async {
        final pending = Completer<SubscriptionOperationResult>();
        final control = FakeTunnelControl()
          ..onImport = (_, _) => pending.future;
        await mount(tester, control);
        await tester.tap(find.byKey(const Key('import-toggle')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('import-file')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<OutlinedButton>(find.byKey(const Key('import-toggle')))
              .onPressed,
          isNull,
        );
        expect(control.importedSources, ['file']);
        control.routingSnapshot = routingFixture;
        pending.complete(
          SubscriptionOperationResult(snapshot: control.snapshot),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const ValueKey('home-list')), findsOneWidget);
        expect(find.byKey(const ValueKey('routing-list')), findsNothing);
        expect(tester.takeException(), isNull);
      },
    );
  }

  testWidgets(
    'delete subscription uses ElarniDangerButton and Share dialog orders Close, Save to file, Save QR, Copy',
    (tester) async {
      final png = File('test/windows_profile_qr.png').readAsBytesSync();
      final control = FakeTunnelControl()
        ..routingSnapshot = routingFixture
        ..qrReply = base64Encode(png);
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      await openSubscriptions(tester);
      await tester.tap(find.byKey(const ValueKey('subscription-actions:group')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Delete').last);
      await tester.pumpAndSettle();
      final dialog = find.byType(AlertDialog);
      expect(
        find.descendant(
          of: dialog,
          matching: find.widgetWithText(ElarniDangerButton, 'Delete'),
        ),
        findsOneWidget,
      );
      // A long list of affected apps scrolls instead of pushing the buttons out of a short window.
      expect(tester.widget<AlertDialog>(dialog).scrollable, isTrue);
      await tester.tap(
        find.descendant(
          of: dialog,
          matching: find.widgetWithText(TextButton, 'Cancel'),
        ),
      );
      await tester.pumpAndSettle();

      await openRoutingOverview(tester);
      await tester.tap(find.byKey(const ValueKey('routing-actions:route')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Share routing profile'));
      await tester.pumpAndSettle();
      final close = find.descendant(
        of: dialog,
        matching: find.widgetWithText(TextButton, 'Close'),
      );
      final saveFile = find.descendant(
        of: dialog,
        matching: find.byKey(const Key('shared-save-text')),
      );
      final saveQr = find.descendant(
        of: dialog,
        matching: find.byKey(const Key('shared-save-qr')),
      );
      final copy = find.descendant(
        of: dialog,
        matching: find.widgetWithText(FilledButton, 'Copy'),
      );
      expect(close, findsOneWidget);
      expect(tester.widget<Widget>(saveFile), isA<OutlinedButton>());
      expect(tester.widget<Widget>(saveQr), isA<OutlinedButton>());
      expect(copy, findsOneWidget);
      expect(tester.getRect(close).left, lessThan(tester.getRect(saveFile).left));
      expect(tester.getRect(saveFile).left, lessThan(tester.getRect(saveQr).left));
      expect(tester.getRect(saveQr).left, lessThan(tester.getRect(copy).left));
      await tester.pumpWidget(const SizedBox());
    },
  );
}

/// The core saves why a routing data download failed, then reports it.
final class _FailingGeofiles extends FakeTunnelControl {
  @override
  Future<RoutingSnapshot> refreshRoutingGeofiles(
    String id, {
    String? file,
  }) async {
    routingActions.add('refresh:$id:${file ?? 'all'}');
    final profile = routingSnapshot.profiles.single;
    routingSnapshot = RoutingSnapshot(
      profiles: [
        RoutingProfile(
          id: profile.id,
          name: profile.name,
          source: profile.source,
          edited: profile.edited,
          enabled: profile.enabled,
          geofileStatus: 'failed',
          geofileError: 'The download failed.',
          geofileErrorCode: 'fetch_failed',
          json: profile.json,
          geofiles: profile.geofiles,
        ),
      ],
      assignments: routingSnapshot.assignments,
    );
    throw PlatformException(code: 'fetch_failed');
  }
}
