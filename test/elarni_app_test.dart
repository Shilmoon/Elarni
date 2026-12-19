import 'dart:async';
import 'dart:convert';
import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart' show LicenseRegistry;
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/routing_explain.dart'
    show DirectCertainty, DirectSource, DirectSourceId;
import 'package:elarni/routing_policy.dart';
import 'package:elarni/strings.dart' show appLocale;
import 'package:elarni/tunnel_channel.dart';
import 'support/fake_tunnel_control.dart';
import 'support/field_finder.dart';

const reservedPort10890 =
    'Windows refused local port 10890: it is in a reserved port range '
    '(Hyper-V, WSL and Docker reserve them) or another program holds it for '
    'itself. Choose another port in Settings › Connection, under Local proxy.';

/// Answers `directSources` only once [answer] completes.
class _LateDirectSources extends FakeTunnelControl {
  final answer = Completer<void>();

  @override
  Future<List<DirectSource>?> directSources() async {
    await answer.future;
    return const [DirectSource(DirectSourceId.rules, DirectCertainty.certain)];
  }
}

Future<void> pumpApp(
  WidgetTester tester,
  FakeTunnelControl control, {
  bool windows = false,
  bool linux = false,
}) async {
  await tester.binding.setSurfaceSize(const Size(1200, 900));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(
    ElarniApp(tunnelControl: control, windows: windows, linux: linux),
  );
  await tester.pumpAndSettle();
}

Future<void> reveal(WidgetTester tester, Finder finder) async {
  if (finder.evaluate().isNotEmpty) {
    await tester.ensureVisible(finder.first);
    await tester.pumpAndSettle();
    return;
  }
  final servers = find.descendant(
    of: find.byKey(const ValueKey('servers-list')),
    matching: find.byType(Scrollable),
  );
  final settings = find.descendant(
    of: find.byWidgetPredicate(
      (widget) =>
          widget is ListView &&
          widget.key is ValueKey<String> &&
          (widget.key! as ValueKey<String>).value.startsWith('settings-list-'),
    ),
    matching: find.byType(Scrollable),
  );
  await tester.scrollUntilVisible(
    finder,
    400,
    scrollable: servers.evaluate().isNotEmpty
        ? servers
        : settings.evaluate().isNotEmpty
        ? settings.first
        : find.byType(Scrollable).first,
  );
  await tester.pumpAndSettle();
}

Future<void> openSubscriptions(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('nav-subscriptions')));
  await tester.pumpAndSettle();
}

Future<void> openRouting(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('nav-routing')));
  await tester.pumpAndSettle();
}

Future<void> openSettings(WidgetTester tester) async {
  final button = find.byKey(const Key('nav-settings'));
  if (button.evaluate().isNotEmpty) {
    await tester.tap(button);
    await tester.pumpAndSettle();
  }
}

Future<void> closeSettings(WidgetTester tester) async {
  final button = find.byKey(const Key('nav-home'));
  if (button.evaluate().isNotEmpty) {
    await tester.tap(button);
    await tester.pumpAndSettle();
  }
}

Future<void> openImport(WidgetTester tester) async {
  await closeSettings(tester);
  await tester.tap(find.byKey(const Key('import-toggle')));
  await tester.pumpAndSettle();
}

Future<void> importClipboard(WidgetTester tester, String text) async {
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(
    SystemChannels.platform,
    (call) async => call.method == 'Clipboard.getData' ? {'text': text} : null,
  );
  addTearDown(
    () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
  );
  await openImport(tester);
  await tester.tap(find.byKey(const Key('import-clipboard')));
  await tester.pumpAndSettle();
}

Future<void> selectCategory(
  WidgetTester tester,
  SettingsCategory category,
) async {
  final tab = find.byKey(Key('settings-tab-${category.name}'));
  if (tab.evaluate().isNotEmpty) {
    await tester.ensureVisible(tab);
    await tester.tap(tab);
  } else {
    await tester.tap(find.byType(ElarniSelect<SettingsCategory>));
    await tester.pumpAndSettle();
    final item = find.widgetWithText(MenuItemButton, category.label);
    await tester.ensureVisible(item);
    await tester.tap(item);
  }
  await tester.pumpAndSettle();
}

/// Opens the Routing page on its path, with the profile picker and the
/// shown profile's menu; Routing opens on the view it was left on, so a view
/// open already is left first.
Future<void> openRoutingOverview(WidgetTester tester) async {
  await openRouting(tester);
  if (find.byKey(const Key('routing-back')).evaluate().isNotEmpty) {
    await tester.tap(find.byKey(const Key('routing-back')));
    await tester.pumpAndSettle();
  }
}

/// Opens the Routing page on the profile named [name], picked in its picker
/// unless the page shows it already.
Future<void> showRoutingProfile(WidgetTester tester, String name) async {
  await openRoutingOverview(tester);
  final picker = find.byKey(const Key('routing-profile-picker'));
  if (find
      .descendant(of: picker, matching: find.text(name))
      .evaluate()
      .isNotEmpty) {
    return;
  }
  await tester.tap(picker);
  await tester.pumpAndSettle();
  await tester.tap(find.text(name).last);
  await tester.pumpAndSettle();
}

/// Opens a step's page from the Routing page's overview.
Future<void> _openRoutingView(WidgetTester tester, String key) async {
  await openRoutingOverview(tester);
  await tester.ensureVisible(find.byKey(Key(key)));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(Key(key)));
  await tester.pumpAndSettle();
}

Future<void> openPerAppRouting(WidgetTester tester) =>
    _openRoutingView(tester, 'routing-edit-apps');

Future<void> openNetworkRoutes(WidgetTester tester) =>
    _openRoutingView(tester, 'routing-edit-network');

/// Answers the desktop host as the per-app editor and the preferences use it:
/// no apps to list, and preferences kept in memory. Returns them as stored.
Map<String, Object?> Function() desktopPreferences(
  WidgetTester tester, [
  String initial = '{}',
]) {
  var stored = initial;
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(DesktopIntegration.channel, (call) async {
    switch (call.method) {
      case 'routingApplications':
        return [];
      case 'getPreferences':
        return stored;
      case 'setPreferences':
        stored = (call.arguments as Map)['json'] as String;
    }
    return null;
  });
  addTearDown(
    () => messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
  );
  return () => jsonDecode(stored) as Map<String, Object?>;
}

const perAppNeedsVpnModeText =
    'Per-app routing works only in the System-wide VPN connection mode. What '
    'you set here is saved and starts to apply when you switch to it.';
// macOS has no connection mode, only the Xray TUN switch.
const perAppNeedsXrayTunText =
    'Per-app routing works only with Xray TUN on. What you set here is saved '
    'and starts to apply when you turn it on.';

// Troubleshoot and recovery live in Settings, not on Home.
Future<void> openTroubleshoot(WidgetTester tester) async {
  await openSettings(tester);
  await selectCategory(tester, SettingsCategory.system);
  await reveal(tester, find.text('Troubleshoot connection'));
  await tester.tap(find.text('Troubleshoot connection'));
  await tester.pumpAndSettle();
}

Future<void> openRecovery(WidgetTester tester) async {
  await openSettings(tester);
  await selectCategory(tester, SettingsCategory.general);
  final edit = find.descendant(
    of: find.widgetWithText(ElarniSelectTile, 'Connection recovery'),
    matching: find.widgetWithText(OutlinedButton, 'Edit'),
  );
  await reveal(tester, edit);
  await tester.tap(edit);
  await tester.pumpAndSettle();
}

SubscriptionOperationResult warning(String challenge) =>
    SubscriptionOperationResult(
      snapshot: fixtureSubscriptions,
      warning: SubscriptionSafetyWarning(
        subscriptionId: 'group',
        risks: [SubscriptionRisk.loopbackTarget],
        challenge: challenge,
        destinations: const ['http://127.0.0.1:8080'],
      ),
    );

Future<void> addSubscription(WidgetTester tester) async {
  final control =
      tester.widget<ElarniApp>(find.byType(ElarniApp)).tunnelControl!
          as FakeTunnelControl;
  control.onImport = (_, content) => control.addSubscription(content!);
  await importClipboard(tester, 'https://fixture.example/feed');
}

void main() {
  for (final platform in [TargetPlatform.macOS, TargetPlatform.windows]) {
    // Native traffic checks cannot catch a help click accidentally toggling a
    // setting, inaccessible keyboard help, or overflow with enlarged text.
    testWidgets(
      'settings help preserves controls and supports pointer and keyboard on ${platform.name}',
      (tester) async {
        const fragmentationHelp =
            'VLESS over TCP or XHTTP with TLS or Reality. '
            'XHTTP over HTTP/3 and existing dialer chains are unsupported. '
            'Servers that cannot use it connect without it.';
        const muxHelp =
            'Imported mux settings take precedence. This preference '
            'applies only to VLESS; it does not enable mux for Hysteria.';
        const updateHelp =
            'Updates all subscriptions while Elarni is running. Default: 4 hours.';
        final control = FakeTunnelControl();
        final original = control.settings.toMap();
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() {
          tester.binding.setSurfaceSize(null);
          tester.platformDispatcher.clearTextScaleFactorTestValue();
        });
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        await openSettings(tester);
        expect(find.text(updateHelp), findsNothing);
        await tester.tap(find.byTooltip(updateHelp));
        await tester.pumpAndSettle();
        expect(find.text(updateHelp), findsOneWidget);
        expect(control.settings.toMap(), original);
        Tooltip.dismissAllToolTips();
        await tester.pumpAndSettle();

        await selectCategory(tester, SettingsCategory.advanced);
        expect(find.text(fragmentationHelp), findsNothing);
        expect(find.text(muxHelp), findsNothing);
        expect(find.text('tlshello · 100-200 bytes · 0-1 ms'), findsOneWidget);
        await tester.tap(find.byTooltip(fragmentationHelp));
        await tester.pumpAndSettle();
        expect(find.text(fragmentationHelp), findsOneWidget);
        expect(control.settings.toMap(), original);
        Tooltip.dismissAllToolTips();
        await tester.pumpAndSettle();

        final muxIcon = find.descendant(
          of: find.byTooltip(muxHelp),
          matching: find.byIcon(CupertinoIcons.question_circle),
        );
        Focus.of(tester.element(muxIcon)).requestFocus();
        await tester.pump();
        await tester.sendKeyEvent(LogicalKeyboardKey.enter);
        await tester.pumpAndSettle();
        expect(find.text(muxHelp), findsOneWidget);
        expect(control.settings.toMap(), original);
        Tooltip.dismissAllToolTips();
        await tester.pumpAndSettle();

        final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
        await mouse.addPointer(location: Offset.zero);
        await mouse.moveTo(tester.getCenter(find.byTooltip(fragmentationHelp)));
        await tester.pumpAndSettle();
        expect(find.text(fragmentationHelp), findsOneWidget);
        await mouse.removePointer();
        Tooltip.dismissAllToolTips();
        await tester.pumpAndSettle();

        await tester.binding.setSurfaceSize(const Size(420, 760));
        tester.platformDispatcher.textScaleFactorTestValue = 1.6;
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip(fragmentationHelp));
        await tester.pumpAndSettle();
        expect(find.text(fragmentationHelp), findsOneWidget);
        expect(tester.takeException(), isNull);
        Tooltip.dismissAllToolTips();
        await tester.pumpAndSettle();
        await tester.tap(find.text('Enable fragmentation'));
        await tester.pumpAndSettle();
        expect(control.settings.fragmentationEnabled, isTrue);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'server IP choices leave app default intact on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl();
        final original = control.settings.toMap();
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.connection);
        final choice = find.byKey(const ValueKey('node-ip-a'));
        await reveal(tester, choice);
        expect(
          find.descendant(of: choice, matching: find.text('Use app default')),
          findsOneWidget,
        );
        for (final label in ['IPv4', 'IPv6', 'Automatic']) {
          await tester.tap(choice);
          await tester.pumpAndSettle();
          await tester.tap(find.text(label).last);
          await tester.pumpAndSettle();
        }
        expect(control.nodeIPPreferences, [
          ('a', 'ipv4'),
          ('a', 'ipv6'),
          ('a', 'automatic'),
        ]);
        expect(control.settings.toMap(), original);
      },
    );

    testWidgets('connected node selection on ${platform.name}', (tester) async {
      final pending = Completer<NodeSelectionResult>();
      final control = FakeTunnelControl()
        ..phase = 'connected'
        ..onSelect = () => pending.future;
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ElarniApp(
          tunnelControl: control,
          windows: platform == TargetPlatform.windows,
        ),
      );
      await tester.pumpAndSettle();
      await reveal(
        tester,
        find.descendant(
          of: find.byKey(const ValueKey('node:b')),
          matching: find.text('Node B'),
        ),
      );
      await tester.tap(
        find.descendant(
          of: find.byKey(const ValueKey('node:b')),
          matching: find.text('Node B'),
        ),
      );
      await tester.pump();
      expect(control.selectedIDs, ['b']);
      expect(
        tester.widget<ListTile>(find.byKey(const ValueKey('node:a'))).onTap,
        isNull,
      );
      await tester.drag(find.byType(ListView).first, const Offset(0, 10000));
      await tester.pump();
      expect(find.text('Reconnecting…'), findsOneWidget);

      pending.complete(
        NodeSelectionResult(
          state: 'connected',
          subscriptions: SubscriptionSnapshot.fromMap({
            'selectedNodeId': 'b',
            'subscriptions': [
              {
                'id': 'group',
                'name': 'Fixture',
                'status': 'ready',
                'nodes': [
                  for (final id in ['a', 'b'])
                    {
                      'id': id,
                      'name': 'Node ${id.toUpperCase()}',
                      'protocol': 'VLESS',
                      'transport': 'tcp',
                      'security': 'tls',
                      'selected': id == 'b',
                    },
                ],
              },
            ],
          }),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('Connected'), findsOneWidget);
      expect(find.text('Node switched.'), findsNothing);
      await reveal(
        tester,
        find.descendant(
          of: find.byKey(const ValueKey('node:b')),
          matching: find.text('Node B'),
        ),
      );
      expect(
        tester.widget<ListTile>(find.byKey(const ValueKey('node:b'))).selected,
        isTrue,
      );
      expect(
        tester.widget<ListTile>(find.byKey(const ValueKey('node:a'))).selected,
        isFalse,
      );
      expect(control.connectCalls, 0);
    });

    testWidgets('desktop memory choices on ${platform.name}', (tester) async {
      final control = FakeTunnelControl();
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ElarniApp(
          tunnelControl: control,
          windows: platform == TargetPlatform.windows,
        ),
      );
      await tester.pumpAndSettle();
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.advanced);
      await tester.pumpAndSettle();
      await reveal(tester, find.text('Xray memory limit (MB)'));
      final setting = find.byKey(
        const ValueKey('setting:Xray memory limit (MB)'),
      );
      final choices = tester
          .widget<ElarniSelect<int>>(setting)
          .items
          .map((item) => item.value)
          .toList();
      expect(choices, containsAll([0, 64, 256, 4096]));
      expect(choices.contains(45), platform == TargetPlatform.windows);
      await tester.tap(setting);
      await tester.pumpAndSettle();
      final option = find.widgetWithText(MenuItemButton, '256');
      await tester.ensureVisible(option);
      await tester.tap(option);
      await tester.pumpAndSettle();
      expect(control.settings.memoryLimitMB, 256);
      expect(tester.widget<ElarniSelect<int>>(setting).value, 256);
      await tester.tap(setting);
      await tester.pumpAndSettle();
      final automatic = find.widgetWithText(MenuItemButton, 'Automatic');
      await tester.ensureVisible(automatic);
      await tester.tap(automatic);
      await tester.pumpAndSettle();
      expect(control.settings.memoryLimitMB, 0);
      expect(tester.widget<ElarniSelect<int>>(setting).value, 0);
      expect(tester.takeException(), isNull);
    });

    testWidgets(
      'backup passwords and repair confirmation on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl();
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.backup);
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Create encrypted backup'));
        await tester.tap(find.text('Create encrypted backup'));
        await tester.pumpAndSettle();
        expect(
          find.text('Subscriptions, servers and routing in one file'),
          findsOneWidget,
        );
        expect(
          find.byTooltip(
            'Also group choices. Leaves out subscriptions whose provider '
            'disables sharing and ones never updated.',
          ),
          findsOneWidget,
        );
        expect(
          find.text('Keep this password. It cannot be recovered.'),
          findsOneWidget,
        );
        final fields = find.descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(TextField),
        );
        expect(tester.widget<TextField>(fields.first).obscureText, isTrue);
        await tester.enterText(fields.first, 'too short');
        await tester.tap(find.text('Save backup'));
        await tester.pumpAndSettle();
        expect(control.exportedPasswords, isEmpty);
        await tester.enterText(fields.first, 'synthetic backup password');
        await tester.enterText(fields.last, 'different confirmation');
        await tester.tap(find.text('Save backup'));
        await tester.pumpAndSettle();
        expect(control.exportedPasswords, isEmpty);
        await tester.enterText(fields.last, 'synthetic backup password');
        await tester.tap(find.text('Save backup'));
        await tester.pumpAndSettle();
        expect(control.exportedPasswords, ['synthetic backup password']);
        await reveal(tester, find.text('Restore backup'));
        await tester.tap(find.text('Restore backup'));
        await tester.pumpAndSettle();
        expect(
          find.text(
            'Replaces subscriptions, servers and routing on this computer.',
          ),
          findsOneWidget,
        );
        expect(
          find.byTooltip(
            'Automatic failover is disabled. Refresh subscriptions and '
            'downloaded routing data afterward. Tunnel settings and login '
            'credentials stay on this device.',
          ),
          findsOneWidget,
        );
        await tester.enterText(fields, 'synthetic backup password');
        await tester.tap(
          find.widgetWithText(ElarniDangerButton, 'Choose backup and restore'),
        );
        await tester.pumpAndSettle();
        expect(control.restoredPasswords, ['synthetic backup password']);
        await reveal(tester, find.text('Repair VPN setup'));
        await tester.tap(find.text('Repair VPN setup'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(control.repairCalls, 0);
        await tester.tap(find.text('Repair VPN setup'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(ElarniDangerButton, 'Repair'));
        await tester.pumpAndSettle();
        expect(control.repairCalls, 1);
        expect(tester.takeException(), isNull);
      },
    );

    // A backup leaves out what it may not hold instead of failing; the
    // message names those subscriptions and why.
    testWidgets(
      'a saved backup names the subscriptions it left out on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl();
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.backup);
        await tester.pumpAndSettle();
        Future<void> save() async {
          await reveal(tester, find.text('Create encrypted backup'));
          await tester.tap(find.text('Create encrypted backup'));
          await tester.pumpAndSettle();
          final fields = find.descendant(
            of: find.byType(AlertDialog),
            matching: find.byType(TextField),
          );
          await tester.enterText(fields.first, 'synthetic backup password');
          await tester.enterText(fields.last, 'synthetic backup password');
          await tester.tap(find.text('Save backup'));
          await tester.pumpAndSettle();
        }

        await save();
        expect(find.text('Encrypted backup saved.'), findsOneWidget);
        control.backupExclusions = [
          (name: 'Provider A', reason: 'sharing_disabled'),
          (name: 'Provider B', reason: 'sharing_disabled'),
        ];
        await save();
        expect(
          find.text(
            'Backup saved without 2 subscriptions: Provider A, Provider B. '
            'Their providers do not allow backups.',
          ),
          findsOneWidget,
        );
        control.backupExclusions = [
          (name: 'Fresh', reason: 'sharing_refresh_required'),
        ];
        await save();
        expect(
          find.text(
            'Backup saved without 1 subscription: Fresh. Update it once first.',
          ),
          findsOneWidget,
        );
        control.backupExclusions = [
          (name: 'Fresh', reason: 'sharing_refresh_required'),
          (name: 'Provider A', reason: 'sharing_disabled'),
        ];
        await save();
        expect(
          find.text(
            'Backup saved without 1 subscription: Provider A. '
            'Its provider does not allow backups. '
            'Also left out 1 subscription that was never updated: Fresh. '
            'Update it once first.',
          ),
          findsOneWidget,
        );
        expect(control.exportedPasswords.length, 4);
        expect(tester.takeException(), isNull);
      },
    );

    testWidgets(
      'home import and settings remain usable in a narrow window on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl()
          ..snapshot = const SubscriptionSnapshot(subscriptions: []);
        await tester.binding.setSurfaceSize(const Size(420, 760));
        tester.platformDispatcher.textScaleFactorTestValue = 1.6;
        addTearDown(() {
          tester.binding.setSurfaceSize(null);
          tester.platformDispatcher.clearTextScaleFactorTestValue();
        });
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('connection-toggle')))
              .onPressed,
          isNull,
        );
        await reveal(tester, find.byKey(const Key('ping-all')));
        expect(
          tester
              .widget<IconButton>(find.byKey(const Key('ping-all')))
              .onPressed,
          isNull,
        );
        await reveal(tester, find.byKey(const Key('onboarding-file')));
        expect(find.text('Get connected in three steps'), findsOneWidget);
        expect(find.text('Tunnel settings'), findsNothing);
        expect(find.byKey(const Key('ping-settings')), findsNothing);
        expect(find.byKey(const Key('routing-import')), findsNothing);
        await openImport(tester);
        for (final source in ['file', 'clipboard', 'qrImage', 'camera']) {
          expect(
            find.byKey(Key('import-$source')).hitTestable(),
            findsOneWidget,
          );
        }
        await tester.tap(find.byKey(const Key('import-toggle')));
        await tester.pumpAndSettle();
        await openSettings(tester);
        expect(find.byKey(const Key('connection-toggle')), findsNothing);
        await selectCategory(tester, SettingsCategory.ping);
        expect(find.byKey(const Key('ping-url')), findsNothing);
        await tester.tap(find.text('Direct TCP'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(MenuItemButton, 'Proxy'));
        await tester.pumpAndSettle();
        await reveal(tester, find.byKey(const Key('ping-url')));
        expect(find.byKey(const Key('ping-url')), findsOneWidget);
        await closeSettings(tester);
        control.snapshot = fixtureSubscriptions;
        await addSubscription(tester);
        expect(control.addedURLs, ['https://fixture.example/feed']);
        await reveal(
          tester,
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        await tester.tap(
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        await tester.pumpAndSettle();
        expect(control.selectedIDs, ['b']);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'a cleared expected status still tests for HTTP 204 on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl();
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.ping);
        await tester.tap(find.text('Direct TCP'));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(MenuItemButton, 'Proxy'));
        await tester.pumpAndSettle();
        final status = find.byKey(const Key('ping-expected-status'));
        await reveal(tester, status);
        await tester.enterText(status, '');
        await tester.pumpAndSettle();
        await closeSettings(tester);
        await reveal(tester, find.byKey(const ValueKey('ping:a')));
        control.pingCalls.clear();
        await tester.tap(find.byKey(const ValueKey('ping:a')));
        await tester.pumpAndSettle();
        expect(control.pingCalls.single.expectedStatus, 204);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'bulk ping paints results and permits selection before completion on ${platform.name}',
      (tester) async {
        final first = Completer<PingResult>();
        final second = Completer<PingResult>();
        final selection = Completer<NodeSelectionResult>();
        final control = FakeTunnelControl()..onSelect = () => selection.future;
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        control.onPing = (id) => id == 'a' ? first.future : second.future;
        await reveal(tester, find.byKey(const Key('ping-all')));
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pump();
        await reveal(
          tester,
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        first.complete(
          PingResult(
            nodeId: 'a',
            status: 'success',
            latencyMs: 23,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          ),
        );
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 16));
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('ping:a')),
            matching: find.text('23 ms'),
          ),
          findsOneWidget,
        );
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('ping:b')),
            matching: find.text('Testing…'),
          ),
          findsOneWidget,
        );
        expect(second.isCompleted, isFalse);
        await tester.tap(
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        await tester.pump();
        expect(control.selectedIDs, ['b']);
        second.complete(
          PingResult(
            nodeId: 'b',
            status: 'success',
            latencyMs: 99,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          ),
        );
        await tester.pumpAndSettle();
        expect(find.textContaining(' · 99 ms'), findsNothing);
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('connection-toggle')))
              .onPressed,
          isNull,
        );
        selection.complete(
          const NodeSelectionResult(
            state: 'prepared',
            subscriptions: fixtureSubscriptions,
          ),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Connect'));
        await tester.pumpAndSettle();
        expect(control.connectCalls, 1);
        expect(find.textContaining('Tested '), findsNothing);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'a test batch waits out the spacing of the batch before it on ${platform.name}',
      (tester) async {
        // Test all starts its own batch right after the load batch; its first
        // test shares a server with the test the load batch just started.
        final calls = <String>[];
        SubscriptionNode server(String id) => SubscriptionNode(
          id: id,
          name: 'Node $id',
          protocol: 'VLESS',
          transport: 'tcp',
          security: 'reality',
          selected: false,
          probeKeys: {'sni-$id.example', 'shared.example'},
        );
        final control = FakeTunnelControl()
          ..snapshot = SubscriptionSnapshot(
            subscriptions: [
              SubscriptionGroup(
                id: 'group',
                name: 'Fixture',
                status: 'ready',
                nodes: [server('a0'), server('b0')],
              ),
            ],
          )
          ..onPing = (id) {
            calls.add(id);
            return Future.value(
              PingResult(
                nodeId: id,
                status: 'success',
                latencyMs: 10,
                timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
              ),
            );
          };
        // Tall enough that Test all is built and shown without scrolling.
        await tester.binding.setSurfaceSize(const Size(1200, 3000));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pump(const Duration(milliseconds: 10));
        expect(calls, ['a0']);
        for (var i = 0; i < 100 && calls.length < 2; i++) {
          await tester.pump(const Duration(milliseconds: 10));
        }
        expect(calls, ['a0', 'b0']);
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 300));
        expect(calls, [
          'a0',
          'b0',
        ], reason: 'the next batch started within 500 ms of b0');
        await tester.pump(const Duration(milliseconds: 250));
        expect(calls, ['a0', 'b0', 'a0']);
        await tester.pumpWidget(const SizedBox());
        await tester.pump(const Duration(seconds: 1));
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'bulk ping spaces shared endpoints and caps concurrent probes on ${platform.name}',
      (tester) async {
        // TSPU freezes an SNI after more than 3 near-simultaneous handshakes.
        final pending = List.generate(8, (_) => Completer<PingResult>());
        final calls = <int>[];
        final control = FakeTunnelControl()
          ..snapshot = SubscriptionSnapshot(
            subscriptions: [
              SubscriptionGroup(
                id: 'group',
                name: 'Fixture',
                status: 'ready',
                nodes: [
                  for (var i = 0; i < 8; i++)
                    SubscriptionNode(
                      id: '$i',
                      name: 'Node $i',
                      protocol: 'VLESS',
                      transport: 'tcp',
                      security: 'reality',
                      selected: false,
                      probeKeys: {
                        'sni-$i.example',
                        i < 6 ? 'shared.example' : 'other.example',
                      },
                    ),
                ],
              ),
            ],
          );
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        // The first open group is tested on load and also follows the spacing.
        for (var i = 0; i < 8; i++) {
          await tester.pump(const Duration(milliseconds: 500));
        }
        await tester.pumpAndSettle();
        control.onPing = (id) {
          calls.add(int.parse(id));
          return pending[int.parse(id)].future;
        };
        PingResult passed(int i) => PingResult(
          nodeId: '$i',
          status: 'success',
          latencyMs: 10,
          timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
        );
        await reveal(tester, find.byKey(const Key('ping-all')));
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pump();
        expect(calls.toSet(), {0, 6});
        await tester.pump(const Duration(milliseconds: 499));
        expect(calls.toSet(), {0, 6});
        await tester.pump(const Duration(milliseconds: 1));
        expect(calls.toSet(), {0, 1, 6, 7});
        await tester.pump(const Duration(milliseconds: 500));
        expect(calls.toSet(), {0, 1, 6, 7});
        pending[0].complete(passed(0));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 16));
        expect(calls.where((i) => i < 6).toSet(), {0, 1, 2});
        for (var i = 1; i < 8; i++) {
          if (!pending[i].isCompleted) pending[i].complete(passed(i));
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 500));
        }
        await tester.pumpAndSettle();
        expect(calls.toSet(), {0, 1, 2, 3, 4, 5, 6, 7});
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'Cancel tests ends a bulk test and ignores its late results on ${platform.name}',
      (tester) async {
        final pending = List.generate(6, (_) => Completer<PingResult>());
        final control = FakeTunnelControl()
          ..snapshot = SubscriptionSnapshot(
            subscriptions: [
              SubscriptionGroup(
                id: 'group',
                name: 'Fixture',
                status: 'ready',
                nodes: [
                  for (var i = 0; i < 6; i++)
                    SubscriptionNode(
                      id: '$i',
                      name: 'Node $i',
                      protocol: 'VLESS',
                      transport: 'tcp',
                      security: 'reality',
                      selected: false,
                      probeKeys: const {'shared.example'},
                    ),
                ],
              ),
            ],
          );
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        for (var i = 0; i < 6; i++) {
          await tester.pump(const Duration(milliseconds: 500));
        }
        await tester.pumpAndSettle();
        control.pingCalls.clear();
        control.onPing = (id) => pending[int.parse(id)].future;
        List<String> called() => [
          for (final call in control.pingCalls) call.nodeId,
        ];
        PingResult passed(int i) => PingResult(
          nodeId: '$i',
          status: 'success',
          latencyMs: 41,
          timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
        );
        await reveal(tester, find.byKey(const Key('ping-all')));
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 500));
        // Two probes share the SNI; the rest wait for them.
        expect(called(), ['0', '1']);
        expect(find.text('Testing…'), findsWidgets);
        final cancel = find.byKey(const Key('ping-cancel'));
        expect(find.byKey(const Key('ping-all')), findsNothing);
        expect(tester.widget<IconButton>(cancel).tooltip, 'Cancel tests');
        await tester.tap(cancel);
        await tester.pump();
        expect(find.text('Testing…'), findsNothing);
        expect(cancel, findsNothing);
        // A new test would run beside the two still out, so it waits for them.
        IconButton testAll() =>
            tester.widget<IconButton>(find.byKey(const Key('ping-all')));
        expect(testAll().onPressed, isNull);
        pending[0].complete(passed(0));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 16));
        expect(called(), ['0', '1'], reason: 'nothing more is tested');
        expect(find.text('41 ms'), findsNothing, reason: 'a late result');
        expect(testAll().onPressed, isNull);
        pending[1].complete(passed(1));
        await tester.pumpAndSettle();
        expect(called(), ['0', '1']);
        expect(find.text('41 ms'), findsNothing);
        expect(find.text('Unavailable'), findsNothing);
        expect(find.textContaining('Tested '), findsNothing);
        expect(testAll().onPressed, isNotNull);
        // The next test runs from the start.
        for (var i = 2; i < 6; i++) {
          pending[i].complete(passed(i));
        }
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pumpAndSettle();
        for (var i = 0; i < 6; i++) {
          await tester.pump(const Duration(milliseconds: 500));
        }
        await tester.pumpAndSettle();
        expect(called().toSet(), {'0', '1', '2', '3', '4', '5'});
        expect(find.text('41 ms'), findsWidgets);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'bulk ping limits concurrent work and gives queued nodes their own deadline on ${platform.name}',
      (tester) async {
        final pending = List.generate(34, (_) => Completer<PingResult>());
        final calls = <int>[];
        final control = FakeTunnelControl()
          ..snapshot = SubscriptionSnapshot(
            subscriptions: [
              SubscriptionGroup(
                id: 'group',
                name: 'Fixture',
                status: 'ready',
                nodes: [
                  for (var i = 0; i < 34; i++)
                    SubscriptionNode(
                      id: '$i',
                      name: 'Node $i',
                      protocol: 'VLESS',
                      transport: 'tcp',
                      security: 'tls',
                      selected: false,
                    ),
                ],
              ),
            ],
          );
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        control.onPing = (id) {
          calls.add(int.parse(id));
          return pending[int.parse(id)].future;
        };
        await reveal(tester, find.byKey(const Key('ping-all')));
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pump();
        expect(calls, List.generate(32, (i) => i));
        await tester.pump(const Duration(seconds: 6));
        pending[0].complete(
          PingResult(
            nodeId: '0',
            status: 'success',
            latencyMs: 10,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          ),
        );
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 16));
        expect(calls, List.generate(33, (i) => i));
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
        expect(calls, List.generate(34, (i) => i));
        for (var i = 1; i < 34; i++) {
          pending[i].complete(
            PingResult(
              nodeId: '$i',
              status: 'success',
              latencyMs: 10,
              timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
            ),
          );
        }
        await tester.pumpAndSettle();
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(find.text('Tested 3 of 34 nodes.'), findsOneWidget);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'incompatible probes are skipped in single and batch tests on ${platform.name}',
      (tester) async {
        var incompatible = false;
        Future<void> openPingSettings() async {
          await openSettings(tester);
          await selectCategory(tester, SettingsCategory.ping);
        }

        final control = FakeTunnelControl();
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        control.onPing = (id) async {
          if (incompatible && id == 'a') {
            throw PlatformException(code: 'unsupported_ping_method');
          }
          return PingResult(
            nodeId: id,
            status: 'success',
            latencyMs: 20,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          );
        };
        final ping = find.byKey(const ValueKey('ping:a'));
        await closeSettings(tester);
        await reveal(tester, ping);
        await tester.tap(ping);
        await tester.pumpAndSettle();
        expect(find.widgetWithText(TextButton, '20 ms'), findsOneWidget);

        await openPingSettings();
        expect(find.text('Direct TCP'), findsOneWidget);
        incompatible = true;
        await closeSettings(tester);
        await reveal(tester, ping);
        await tester.tap(ping);
        await tester.pumpAndSettle();
        expect(find.text('Skipped'), findsOneWidget);
        expect(find.text('20 ms'), findsNothing);
        expect(
          find.descendant(of: ping, matching: find.text('Unavailable')),
          findsNothing,
        );
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(find.textContaining('Skipped: Direct TCP'), findsOneWidget);

        await closeSettings(tester);
        await reveal(tester, find.byKey(const Key('ping-all')));
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(
          find.text(
            'Tested 1 of 1 nodes. Skipped 1: incompatible with this test method.',
          ),
          findsOneWidget,
        );

        await openPingSettings();
        await reveal(tester, find.text('Direct TCP'));
        await tester.tap(find.text('Direct TCP'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Proxy').last);
        await tester.pumpAndSettle();
        incompatible = false;
        await closeSettings(tester);
        await reveal(tester, ping);
        await tester.tap(ping);
        await tester.pumpAndSettle();
        expect(find.text('Skipped'), findsNothing);
        expect(find.widgetWithText(TextButton, '20 ms'), findsNWidgets(2));
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'tests the VPN cannot run while connected are skipped on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl()..phase = 'connected';
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        control.onPing = (id) async {
          if (id == 'a') throw PlatformException(code: 'disconnect_to_test');
          return PingResult(
            nodeId: id,
            status: 'success',
            latencyMs: 20,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          );
        };
        final ping = find.byKey(const ValueKey('ping:a'));
        await reveal(tester, ping);
        await tester.tap(ping);
        await tester.pumpAndSettle();
        expect(
          find.descendant(of: ping, matching: find.text('Skipped')),
          findsOneWidget,
        );
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(
          find.text(
            'Skipped: while connected, this test can’t reach the server. Disconnect to test it.',
          ),
          findsOneWidget,
        );

        await reveal(tester, find.byKey(const Key('ping-all')));
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pumpAndSettle();
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(
          find.text('Tested 1 of 1 nodes. Skipped 1: disconnect to test them.'),
          findsOneWidget,
        );
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'ICMP requires confirmation and reports restoration failure on ${platform.name}',
      (tester) async {
        var probes = 0;
        final control = FakeTunnelControl()..phase = 'connected';
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        control.onPing = (_) async {
          probes++;
          control.phase = 'failed';
          throw PlatformException(code: 'icmp_restore_failed');
        };
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.ping);
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Direct TCP'));
        await tester.tap(find.text('Direct TCP'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Direct ICMP').last);
        await tester.pumpAndSettle();
        final ping = find.byKey(const ValueKey('ping:a'));
        await closeSettings(tester);
        await reveal(tester, ping);
        await tester.tap(ping);
        await tester.pumpAndSettle();
        expect(find.text('Run ICMP test?'), findsOneWidget);
        expect(probes, 0);
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(probes, 0);
        await tester.tap(ping);
        await tester.pumpAndSettle();
        await tester.tap(
          find.widgetWithText(ElarniDangerButton, 'Continue'),
        );
        await tester.pumpAndSettle();
        expect(probes, 1);
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(find.text('Connection failed'), findsOneWidget);
        expect(
          find.text(
            'ICMP finished, but the previous tunnel connection could not be restored.',
          ),
          findsOneWidget,
        );
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'connection layout and status are shared on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl()
          ..settings = const TunnelSettings(xrayTunEnabled: true);
        await tester.binding.setSurfaceSize(const Size(800, 600));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        expect(find.byKey(const Key('connection-toggle')), findsOneWidget);
        expect(find.text('Local proxy mode'), findsNothing);
        expect(find.text('System-wide VPN').hitTestable(), findsNothing);
        expect(find.text('Tunnel settings'), findsNothing);
        expect(
          find
              .descendant(
                of: find.byKey(const ValueKey('node:a')),
                matching: find.text('Node A'),
              )
              .hitTestable(),
          findsOneWidget,
        );
        await reveal(tester, find.byKey(const ValueKey('node:b')));
        expect(
          find
              .descendant(
                of: find.byKey(const ValueKey('node:b')),
                matching: find.text('Node B'),
              )
              .hitTestable(),
          findsOneWidget,
        );
        await reveal(tester, find.byKey(const Key('ping-all')));
        expect(find.byKey(const Key('ping-all')).hitTestable(), findsOneWidget);
        expect(
          find.byKey(const Key('import-toggle')).hitTestable(),
          findsOneWidget,
        );
        await tester.tap(find.text('Connect'));
        await tester.pumpAndSettle();
        expect(find.text('Connected.'), findsNothing);
        expect(find.text('Connected'), findsOneWidget);
        await tester.tap(find.text('Disconnect'));
        await tester.pumpAndSettle();
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.connection);
        await tester.pumpAndSettle();
        await reveal(tester, find.text('SOCKS5 and HTTP ports'));
        expect(find.text('SOCKS5 and HTTP ports'), findsOneWidget);
        await tester.tap(find.text('SOCKS5 and HTTP ports'));
        await tester.pumpAndSettle();
        expect(fieldLabeled('SOCKS5 port'), findsOneWidget);
        expect(fieldLabeled('HTTP port'), findsOneWidget);
        expect(tester.takeException(), isNull);
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'subscription download editor validates and saves on ${platform.name}',
      (tester) async {
        final control = FakeTunnelControl();
        await tester.binding.setSurfaceSize(const Size(900, 1100));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        await openSubscriptions(tester);
        await reveal(tester, find.text('Fixture'));
        await tester.tap(find.text('Fixture'));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('subscription-actions:group')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Download options'));
        await tester.pumpAndSettle();
        const tokenWarning =
            'Your subscription link and token are sent to these hosts. Add '
            'only hosts your provider gave you.';
        // Without a provider interval, the default radio follows the app setting.
        expect(find.text("App's schedule"), findsOneWidget);
        expect(find.text('Every 4 hours'), findsOneWidget);
        expect(find.text('None set'), findsOneWidget);
        expect(find.text('Connect address'), findsNothing);
        expect(find.text(tokenWarning), findsNothing);
        await tester.enterText(
          find.byKey(const Key('subscription-fallback-hosts')),
          'https://invalid/path',
        );
        await tester.pumpAndSettle();
        expect(find.text(tokenWarning), findsOneWidget);
        await tester.tap(find.text('Save'));
        await tester.pumpAndSettle();
        expect(control.savedFetchOptions, isEmpty);
        await tester.enterText(
          find.byKey(const Key('subscription-fallback-hosts')),
          '',
        );
        await tester.pumpAndSettle();
        expect(find.text(tokenWarning), findsNothing);
        await tester.enterText(
          find.byKey(const Key('subscription-fallback-hosts')),
          'fallback.example\nfallback.example',
        );
        await tester.pumpAndSettle();
        expect(find.text(tokenWarning), findsOneWidget);
        await tester.enterText(
          find.byKey(const Key('subscription-connect-address')),
          '192.0.2.1',
        );
        await tester.enterText(
          find.byKey(const Key('subscription-http-host')),
          'provider.example',
        );
        await tester.ensureVisible(find.text('Fragment TLS ClientHello'));
        await tester.tap(find.text('Fragment TLS ClientHello'));
        await tester.pumpAndSettle();
        await tester.ensureVisible(
          find.byKey(const Key('subscription-refresh-own')),
        );
        await tester.tap(find.byKey(const Key('subscription-refresh-own')));
        await tester.pumpAndSettle();
        for (final hours in ['0', '169', '1.5', '02']) {
          await tester.enterText(
            find.byKey(const Key('subscription-refresh-hours')),
            hours,
          );
          await tester.tap(find.text('Save'));
          await tester.pumpAndSettle();
          expect(control.savedFetchOptions, isEmpty, reason: hours);
          expect(
            find.text('Refresh takes whole hours from 1 to 168.'),
            findsOneWidget,
          );
        }
        await tester.enterText(
          find.byKey(const Key('subscription-refresh-hours')),
          '2',
        );
        await tester.tap(find.text('Save'));
        await tester.pumpAndSettle();
        expect(control.savedFetchOptions.single, {
          'id': 'group',
          'fallbackHosts': ['fallback.example'],
          'refreshHours': '2',
          'connectAddress': '192.0.2.1',
          'httpHost': 'provider.example',
          'fragmentLength': '80-250',
          'fragmentInterval': '10-100',
        });
        expect(tester.takeException(), isNull);
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'subscription downloads handles provider schedule, saved options, and closed advanced errors on ${platform.name}',
      (tester) async {
        SubscriptionSnapshot feed([Map<String, String> opts = const {}]) =>
            SubscriptionSnapshot(
              selectedNodeId: 'a',
              subscriptions: [
                SubscriptionGroup(
                  id: 'group',
                  name: 'Fixture',
                  status: 'ready',
                  metadata: const {'updateIntervalHours': 12},
                  fetchOptions: opts,
                  nodes: fixtureSubscriptions.subscriptions.single.nodes,
                ),
              ],
            );
        Future<void> tap(Finder target) async {
          await tester.tap(target);
          await tester.pumpAndSettle();
        }
        Future<void> openEditor() async {
          await tap(find.byKey(const ValueKey('subscription-actions:group')));
          await tap(find.text('Download options'));
        }

        final control = FakeTunnelControl()..snapshot = feed();
        await tester.binding.setSurfaceSize(const Size(900, 1100));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        await openSubscriptions(tester);
        await reveal(tester, find.text('Fixture'));
        await tap(find.text('Fixture'));

        // 1. Provider's schedule and Advanced closed; Save sends no refreshHours.
        await openEditor();
        expect(find.text("Provider's schedule"), findsOneWidget);
        expect(find.text('Every 12 hours'), findsOneWidget);
        expect(find.text('None set'), findsOneWidget);
        expect(find.byKey(const Key('subscription-refresh-hours')), findsNothing);
        expect(find.byKey(const Key('subscription-user-agent')), findsNothing);
        await tap(find.text('Save'));
        expect(control.savedFetchOptions.last, {
          'id': 'group',
          'fallbackHosts': <String>[],
          'connectAddress': '',
          'httpHost': '',
          'fragmentLength': '',
          'fragmentInterval': '',
        });

        // 2. "My own" with 6 saves refreshHours: '6'; 0 and 169 fail validation.
        await openEditor();
        await tap(find.byKey(const Key('subscription-refresh-own')));
        final hoursField = find.byKey(const Key('subscription-refresh-hours'));
        for (final bad in ['0', '169']) {
          await tester.enterText(hoursField, bad);
          await tap(find.text('Save'));
          expect(control.savedFetchOptions.length, 1);
          expect(
            find.text('Refresh takes whole hours from 1 to 168.'),
            findsOneWidget,
          );
        }
        await tester.enterText(hoursField, '6');
        await tap(find.text('Save'));
        expect(control.savedFetchOptions.last['refreshHours'], '6');

        // 5. Invalid connect address with Advanced closed opens Advanced on Save.
        await openEditor();
        final advanced = find.byKey(const Key('subscription-advanced'));
        final addr = find.byKey(const Key('subscription-connect-address'));
        await tap(advanced);
        await tester.enterText(addr, 'https://bad/host');
        await tester.pumpAndSettle();
        await tap(advanced);
        expect(addr, findsNothing);
        await tap(find.text('Save'));
        expect(control.savedFetchOptions.length, 2);
        expect(
          find.text('Check the host names and fragmentation ranges.'),
          findsOneWidget,
        );
        expect(addr, findsOneWidget);
        await tap(find.text('Cancel'));

        // 3. Saved user agent opens Advanced open with "1 set" and keeps it.
        control.snapshot = feed(const {'userAgent': 'CustomClient/1.0'});
        await tap(find.byKey(const ValueKey('refresh-subscription:group')));
        await openEditor();
        expect(find.text('1 set'), findsOneWidget);
        expect(find.byKey(const Key('subscription-user-agent')), findsOneWidget);
        await tap(find.text('Save'));
        expect(control.savedFetchOptions.last['userAgent'], 'CustomClient/1.0');
        expect(tester.takeException(), isNull);
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'subscription announcement renders on ${platform.name}',
      (tester) async {
        const announcement = 'Provider notice\nService is available.';
        final control = FakeTunnelControl()
          ..snapshot = SubscriptionSnapshot(
            selectedNodeId: 'a',
            subscriptions: [
              SubscriptionGroup(
                id: 'group',
                name: 'Fixture',
                status: 'ready',
                metadata: const {
                  'announcement': announcement,
                  'online': true,
                  'bannerText': 'Free provider banner',
                  'bannerButtonText': 'Visit provider',
                  'bannerBackground': '#102030',
                  'bannerButtonColor': '#fefefe',
                },
                actions: const ['banner'],
                nodes: fixtureSubscriptions.subscriptions.single.nodes,
              ),
            ],
          );
        await tester.binding.setSurfaceSize(const Size(800, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        await reveal(tester, find.text('Message from Fixture'));
        await tester.tap(find.text('Message from Fixture'));
        await tester.pumpAndSettle();
        await reveal(tester, find.text(announcement));
        expect(find.text(announcement), findsOneWidget);
        await reveal(tester, find.text('Free provider banner'));
        expect(find.text('Visit provider'), findsOneWidget);
        await openSubscriptions(tester);
        await reveal(tester, find.text('Message from Fixture'));
        await tester.tap(find.text('Message from Fixture'));
        await tester.pumpAndSettle();
        await reveal(tester, find.text(announcement));
        expect(find.text(announcement), findsOneWidget);
        await reveal(
          tester,
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        await tester.tap(
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        await tester.pumpAndSettle();
        // A table row selects its server, as on Home.
        expect(control.selectedIDs, ['b']);
        expect(tester.takeException(), isNull);
      },
      variant: TargetPlatformVariant.only(platform),
    );
  }

  for (final platform in [TargetPlatform.macOS, TargetPlatform.windows]) {
    testWidgets(
      'parallel probes each have a seven-second deadline on ${platform.name}',
      (tester) async {
        final first = Completer<PingResult>();
        final calls = <String>[];
        final control = FakeTunnelControl()..phase = 'connected';
        await tester.binding.setSurfaceSize(const Size(1200, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          ElarniApp(
            tunnelControl: control,
            windows: platform == TargetPlatform.windows,
          ),
        );
        await tester.pumpAndSettle();
        control.onPing = (id) {
          calls.add(id);
          return id == 'a'
              ? first.future
              : Future.value(
                  PingResult(
                    nodeId: id,
                    status: 'success',
                    latencyMs: 20,
                    timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
                  ),
                );
        };
        await reveal(tester, find.byKey(const Key('ping-all')));
        await tester.tap(find.byKey(const Key('ping-all')));
        await tester.pump();
        expect(calls, ['a', 'b']);
        await tester.pump(const Duration(seconds: 6));
        // Still running: the button cancels the test instead of starting one.
        expect(find.byKey(const Key('ping-all')), findsNothing);
        expect(find.byKey(const Key('ping-cancel')), findsOneWidget);
        await tester.pump(const Duration(seconds: 1));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<IconButton>(find.byKey(const Key('ping-all')))
              .onPressed,
          isNotNull,
        );
        first.complete(
          PingResult(
            nodeId: 'a',
            status: 'success',
            latencyMs: 10,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          ),
        );
        await tester.pumpAndSettle();
        expect(calls, ['a', 'b']);
        expect(find.text('Unavailable'), findsOneWidget);
        expect(find.widgetWithText(TextButton, '20 ms'), findsOneWidget);
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(find.text('Tested 1 of 2 nodes.'), findsOneWidget);
        expect(control.disconnectCalls, 0);
        expect(control.connectCalls, 0);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'disabling clicked button keeps scroll position on ${platform.name}',
      (tester) async {
        final pending = Completer<String>();
        final control = FakeTunnelControl()..onConnect = () => pending.future;
        await pumpApp(tester, control);
        await openImport(tester);
        await tester.tap(find.byKey(const Key('import-toggle')));
        await tester.pumpAndSettle();
        final position = tester
            .state<ScrollableState>(find.byType(Scrollable).first)
            .position;
        expect(position.pixels, 0);
        final button = find.byKey(const Key('connection-toggle'));
        Focus.of(
          tester.element(
            find.descendant(of: button, matching: find.byType(InkWell)),
          ),
        ).requestFocus();
        await tester.pump();
        await tester.tap(button);
        await tester.pumpAndSettle();
        expect(position.pixels, 0);
        pending.complete('connected');
        await tester.pumpAndSettle();
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );
  }

  testWidgets(
    'Windows exposes catalog and VPN controls, polls failure, and disposes',
    (tester) async {
      final control = FakeTunnelControl()
        ..phase = 'connected'
        ..settings = const TunnelSettings(httpInboundEnabled: true);
      var disposed = false;
      await tester.binding.setSurfaceSize(const Size(1200, 1000));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ElarniApp(
          tunnelControl: control,
          windows: true,
          onDispose: () async {
            disposed = true;
          },
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('connection-toggle')), findsOneWidget);
      expect(find.text('Local proxy mode'), findsOneWidget);
      expect(find.text('Tunnel settings'), findsNothing);
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.connection);
      expect(find.text('Connection mode'), findsOneWidget);
      await tester.tap(find.text('Local proxy only'));
      await tester.pumpAndSettle();
      expect(
        find.widgetWithText(MenuItemButton, 'System-wide VPN'),
        findsOneWidget,
      );
      await tester.tap(find.widgetWithText(MenuItemButton, 'System proxy'));
      await tester.pumpAndSettle();
      expect(
        (control.settings.systemProxyEnabled, control.settings.xrayTunEnabled),
        (true, false),
      );
      await reveal(tester, find.text('SOCKS5 and HTTP ports'));
      expect(find.text('SOCKS5 and HTTP ports'), findsOneWidget);
      // The listeners System proxy mode needs are fixed while it is on.
      expect(
        find.text(
          'In System proxy mode, apps on this computer use the HTTP port without a login.',
        ),
        findsOneWidget,
      );
      await selectCategory(tester, SettingsCategory.ping);
      expect(find.byKey(const Key('ping-url')), findsNothing);
      await tester.tap(find.text('Direct TCP'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, 'Proxy'));
      await tester.pumpAndSettle();
      await reveal(tester, find.byKey(const Key('ping-url')));
      expect(find.byKey(const Key('ping-url')), findsOneWidget);
      await closeSettings(tester);
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('routing-list')), findsOneWidget);
      await openImport(tester);
      for (final source in ['file', 'clipboard', 'qrImage', 'camera']) {
        expect(find.byKey(Key('import-$source')).hitTestable(), findsOneWidget);
      }
      expect(find.byKey(const Key('routing-import')), findsNothing);
      expect(find.byKey(const Key('subscription-url')), findsNothing);
      await tester.tap(find.byKey(const Key('import-toggle')));
      await tester.pumpAndSettle();
      control.phase = 'failed';
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(find.text('Connection failed'), findsOneWidget);
      expect(
        find.text('Connection stopped unexpectedly. Reconnect to retry.'),
        findsOneWidget,
      );
      expect(
        tester
            .widget<FilledButton>(find.byKey(const Key('connection-toggle')))
            .onPressed,
        isNotNull,
      );
      await tester.pumpWidget(const SizedBox());
      await tester.pump();
      expect(disposed, isTrue);
      expect(control.importListener, isNull);
    },
  );

  // Per-app routing works only in VPN mode. Leaving VPN mode turned it off,
  // and coming back left it off, so the apps went through the default server.
  testWidgets(
    'leaving VPN mode pauses per-app routing and coming back resumes it',
    (tester) async {
      var stored = '{}';
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        if (call.method == 'getPreferences') return stored;
        if (call.method == 'setPreferences')
          stored = (call.arguments as Map)['json'] as String;
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          xrayTunEnabled: true,
          perAppMode: 'proxyOnly',
          perAppProcesses: ['fixture.exe'],
          perAppTargets: {'fixture.exe': 'direct'},
        );
      Future<void> choose(String current, String mode) async {
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.connection);
        await tester.tap(find.text(current));
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(MenuItemButton, mode));
        await tester.pumpAndSettle();
      }

      await pumpApp(tester, control, windows: true);
      await choose('System-wide VPN', 'Local proxy only');
      expect(
        (control.settings.xrayTunEnabled, control.settings.perAppMode),
        (false, 'off'),
      );
      expect(control.settings.perAppProcesses, ['fixture.exe']);
      expect(control.settings.perAppTargets, {'fixture.exe': 'direct'});
      expect(jsonDecode(stored)['pausedPerAppMode'], 'proxyOnly');
      // A switch between the proxy modes keeps the paused mode.
      await choose('Local proxy only', 'System proxy');
      expect(control.settings.systemProxyEnabled, isTrue);
      expect(jsonDecode(stored)['pausedPerAppMode'], 'proxyOnly');
      // It survives a restart.
      await tester.pumpWidget(const SizedBox());
      await pumpApp(tester, control, windows: true);
      await choose('System proxy', 'System-wide VPN');
      expect(
        (control.settings.xrayTunEnabled, control.settings.perAppMode),
        (true, 'proxyOnly'),
      );
      expect(control.settings.perAppTargets, {'fixture.exe': 'direct'});
      expect(jsonDecode(stored)['pausedPerAppMode'], '');
      // Per-app routing that was off stays off.
      control.settings = control.settings.copyWith(perAppMode: 'off');
      await tester.pumpWidget(const SizedBox());
      await pumpApp(tester, control, windows: true);
      await choose('System-wide VPN', 'Local proxy only');
      expect(jsonDecode(stored)['pausedPerAppMode'], '');
      await choose('Local proxy only', 'System-wide VPN');
      expect(
        (control.settings.xrayTunEnabled, control.settings.perAppMode),
        (true, 'off'),
      );

      // macOS turns VPN mode on and off with the Xray TUN switch.
      control.settings = control.settings.copyWith(perAppMode: 'bypass');
      await tester.pumpWidget(const SizedBox());
      await pumpApp(tester, control);
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.connection);
      final tun = find.widgetWithText(ElarniSwitchTile, 'Xray TUN');
      await reveal(tester, tun);
      await tester.tap(tun);
      await tester.pumpAndSettle();
      expect(
        (control.settings.xrayTunEnabled, control.settings.perAppMode),
        (false, 'off'),
      );
      expect(jsonDecode(stored)['pausedPerAppMode'], 'bypass');
      await tester.tap(tun);
      await tester.pumpAndSettle();
      expect(
        (control.settings.xrayTunEnabled, control.settings.perAppMode),
        (true, 'bypass'),
      );
      expect(jsonDecode(stored)['pausedPerAppMode'], '');
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  // macOS polls the connection state only once its native host answered.
  void answerDesktopHost(WidgetTester tester) {
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      DesktopIntegration.channel,
      (call) async => call.method == 'getPreferences' ? '{}' : null,
    );
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
  }

  // The macOS provider keeps its routes when its core stops, so the system reports it as reconnecting.
  for (final before in ['connected', 'reasserting']) {
    testWidgets('macOS says a core that stopped while $before has failed', (
      tester,
    ) async {
      answerDesktopHost(tester);
      final control = FakeTunnelControl()..phase = before;
      await pumpApp(tester, control);
      expect(
        find.text('Connection stopped unexpectedly. Reconnect to retry.'),
        findsNothing,
      );
      control.phase = 'failed';
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(find.text('Connection failed'), findsOneWidget);
      expect(
        find.text('Connection stopped unexpectedly. Reconnect to retry.'),
        findsOneWidget,
      );
      expect(
        tester
            .widget<FilledButton>(find.byKey(const Key('connection-toggle')))
            .onPressed,
        isNotNull,
      );
      await tester.pumpWidget(const SizedBox());
    });
  }

  testWidgets('macOS keeps quiet when a server switch ends connected', (
    tester,
  ) async {
    answerDesktopHost(tester);
    final control = FakeTunnelControl()..phase = 'reasserting';
    await pumpApp(tester, control);
    control.phase = 'connected';
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(
      find.text('Connection stopped unexpectedly. Reconnect to retry.'),
      findsNothing,
    );
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'local proxy can cancel startup without a late cancellation becoming failure',
    (tester) async {
      final started = Completer<String>();
      final control = FakeTunnelControl()..onConnect = () => started.future;
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Connect'));
      await tester.pump();
      await tester.tap(find.text('Disconnect'));
      await tester.pumpAndSettle();
      started.completeError(PlatformException(code: 'cancelled'));
      await tester.pumpAndSettle();
      expect(control.disconnectCalls, 1);
      expect(find.text('Disconnected'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'unsupported imports explain the compatible format without exposing credentials',
    (tester) async {
      final control = FakeTunnelControl()
        ..importError = PlatformException(
          code: 'unsupported_profile',
          message: 'provider-secret',
        );
      await pumpApp(tester, control);
      await importClipboard(tester, 'fixture-client-profile');
      expect(
        find.text(
          'This profile uses unsupported settings. Try the provider’s Xray JSON format.',
        ),
        findsOneWidget,
      );
      expect(find.textContaining('provider-secret'), findsNothing);
    },
  );

  // The subscription stays saved, so calling the link invalid led to duplicates.
  testWidgets('a new subscription whose first download fails says so', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    control.onImport = (_, _) async {
      control.snapshot = SubscriptionSnapshot(
        selectedNodeId: control.snapshot.selectedNodeId,
        subscriptions: [
          ...control.snapshot.subscriptions,
          const SubscriptionGroup(
            id: 'added',
            name: 'provider.example',
            status: 'refresh_failed',
            nodes: [],
          ),
        ],
      );
      throw PlatformException(code: 'fetch_failed');
    };
    await pumpApp(tester, control);
    await importClipboard(tester, 'https://provider.example/sub');
    expect(
      find.text(
        'Subscription added, but the first download failed. Refresh to retry.',
      ),
      findsOneWidget,
    );
  });

  // A provider sending what Elarni cannot read is not a network problem.
  testWidgets('a new subscription whose content is unreadable says why', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    control.onImport = (_, _) async {
      control.snapshot = SubscriptionSnapshot(
        selectedNodeId: control.snapshot.selectedNodeId,
        subscriptions: [
          ...control.snapshot.subscriptions,
          const SubscriptionGroup(
            id: 'added',
            name: 'provider.example',
            status: 'refresh_failed',
            nodes: [],
          ),
        ],
      );
      throw PlatformException(code: 'unsupported_profile');
    };
    await pumpApp(tester, control);
    await importClipboard(tester, 'https://provider.example/sub');
    expect(
      find.text(
        'Subscription added, but Elarni cannot read what the provider sent: '
        'its format or one of its settings is not supported. '
        'Try the provider’s Xray JSON link, or ask the provider.',
      ),
      findsOneWidget,
    );
  });

  // "Try the provider's Xray JSON link" is no way out: Xray refuses the same
  // server in that format.
  testWidgets('a new subscription of unencrypted servers says so', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    control.onImport = (_, _) async {
      control.snapshot = SubscriptionSnapshot(
        selectedNodeId: control.snapshot.selectedNodeId,
        subscriptions: [
          ...control.snapshot.subscriptions,
          const SubscriptionGroup(
            id: 'added',
            name: 'provider.example',
            status: 'refresh_failed',
            nodes: [],
          ),
        ],
      );
      throw PlatformException(code: 'unencrypted_server');
    };
    await pumpApp(tester, control);
    await importClipboard(tester, 'https://provider.example/sub');
    expect(
      find.text(
        'Subscription added, but its servers have no encryption: no TLS, '
        'REALITY or VLESS encryption. Elarni accepts such a server only on a '
        'private network. Ask the provider for a server with encryption.',
      ),
      findsOneWidget,
    );
  });

  for (final (code, text) in [
    ('import_too_large', 'The file is larger than Elarni can import.'),
    ('input_too_large', 'The file is larger than Elarni can import.'),
    ('invalid_qr_image', 'No QR code was found in this image.'),
  ]) {
    testWidgets('an import refused as $code says why', (tester) async {
      final control = FakeTunnelControl()
        ..importError = PlatformException(code: code, message: 'secret');
      await pumpApp(tester, control);
      await importClipboard(tester, 'fixture-client-profile');
      expect(find.text(text), findsOneWidget);
      expect(find.textContaining('secret'), findsNothing);
    });
  }

  testWidgets('routing imports without a selected server ask for one', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..importError = PlatformException(
        code: 'no_selected_subscription',
        message: 'provider-secret',
      );
    await pumpApp(tester, control);
    await importClipboard(tester, 'happ://routing/onadd/e30=');
    expect(
      find.text(
        'Select a server first. This routing link turns its profile on for the selected server’s subscription.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('provider-secret'), findsNothing);
  });

  testWidgets(
    'external import errors are visible and listeners detach on disposal',
    (tester) async {
      final control = FakeTunnelControl();
      await pumpApp(tester, control);
      control.importListener?.call('The client link could not be imported.');
      await tester.pumpAndSettle();
      expect(
        find.text('The client link could not be imported.'),
        findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox());
      expect(control.importListener, isNull);
    },
  );

  // Windows and Linux send a code, which the interface words in its language.
  testWidgets('a backend notice code shows in the interface language', (
    tester,
  ) async {
    tester.platformDispatcher.localesTestValue = const [Locale('ru', 'RU')];
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    addTearDown(() => appLocale = const Locale('en'));
    final control = FakeTunnelControl();
    await pumpApp(tester, control, windows: true);
    control.importListener?.call('connection_stopped_repair');
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Подключение неожиданно прервалось. Переподключитесь, чтобы повторить; '
        'если сайты останутся недоступны, используйте «Исправить настройку VPN».',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('connection_stopped'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  // A notice sent while Connect ran, such as a per-app server whose address
  // was not found, was cleared as soon as the connection was up.
  for (final (code, notice) in [
    (
      'per_app_target_unresolved',
      'A server that an app is routed through could not be found by its '
          'address. That app has no network until you reconnect or choose '
          'another server for it in Per-app routing.',
    ),
    (
      'managed_list_missing',
      'A domain list of the routing profile is not downloaded yet, so its '
          'rules do not apply. Elarni downloads it now that the connection '
          'is up.',
    ),
  ]) {
    testWidgets('a $code notice sent while connecting stays once connected', (
      tester,
    ) async {
      final control = FakeTunnelControl();
      control.onConnect = () async {
        control.importListener?.call(code);
        return control.phase = 'connected';
      };
      await pumpApp(tester, control, windows: true);
      await tester.tap(find.text('Connect'));
      await tester.pumpAndSettle();
      expect(find.text('Disconnect'), findsWidgets);
      expect(find.text(notice), findsOneWidget);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    });
  }

  // A server switch restarts the tunnel, which sends the same notice; the
  // switch cleared it as soon as it returned.
  testWidgets('a per_app_target_unresolved notice sent while switching '
      'servers stays', (tester) async {
    final control = FakeTunnelControl()..phase = 'connected';
    control.onSelect = () async {
      control.importListener?.call('per_app_target_unresolved');
      return NodeSelectionResult(
        state: 'connected',
        subscriptions: control.snapshot,
      );
    };
    await pumpApp(tester, control, windows: true);
    // A notice from before the switch is not shown again after it.
    control.importListener?.call('managed_list_missing');
    await tester.pumpAndSettle();
    final node = find.descendant(
      of: find.byKey(const ValueKey('node:b')),
      matching: find.text('Node B'),
    );
    await reveal(tester, node);
    await tester.tap(node);
    await tester.pumpAndSettle();
    expect(control.selectedIDs, ['b']);
    expect(
      find.text(
        'A server that an app is routed through could not be found by its '
        'address. That app has no network until you reconnect or choose '
        'another server for it in Per-app routing.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('domain list'), findsNothing);
    // A switch without a notice ends with no message.
    control.onSelect = null;
    await reveal(tester, node);
    await tester.tap(node);
    await tester.pumpAndSettle();
    expect(control.selectedIDs, ['b', 'b']);
    expect(find.byTooltip('Dismiss message'), findsNothing);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a Connect without a notice ends with no message', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    await pumpApp(tester, control, windows: true);
    // A notice from before the Connect is not shown again after it.
    control.importListener?.call('managed_list_missing');
    await tester.pumpAndSettle();
    expect(find.byTooltip('Dismiss message'), findsOneWidget);
    await tester.tap(find.text('Connect'));
    await tester.pumpAndSettle();
    expect(find.text('Disconnect'), findsWidgets);
    expect(find.byTooltip('Dismiss message'), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a notice dismissed while connecting stays away', (tester) async {
    final control = FakeTunnelControl();
    final connected = Completer<void>();
    control.onConnect = () async {
      control.importListener?.call('managed_list_missing');
      await connected.future;
      return control.phase = 'connected';
    };
    await pumpApp(tester, control, windows: true);
    await tester.tap(find.text('Connect'));
    await tester.pump();
    await tester.pump();
    await tester.tap(find.byTooltip('Dismiss message'));
    await tester.pump();
    expect(find.byTooltip('Dismiss message'), findsNothing);
    connected.complete();
    await tester.pumpAndSettle();
    expect(find.text('Disconnect'), findsWidgets);
    expect(find.byTooltip('Dismiss message'), findsNothing);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });

  // A Connect that throws, and one that ends in the failed state.
  for (final (name, fail) in [
    (
      'throws',
      (FakeTunnelControl control) async =>
          throw PlatformException(code: 'connection_failed'),
    ),
    (
      'ends failed',
      (FakeTunnelControl control) async => control.phase = 'failed',
    ),
  ]) {
    testWidgets(
      'a Connect that $name shows its failure, not a notice sent meanwhile',
      (tester) async {
        final control = FakeTunnelControl();
        control.onConnect = () async {
          control.importListener?.call('per_app_target_unresolved');
          return fail(control);
        };
        await pumpApp(tester, control, windows: true);
        await tester.tap(find.text('Connect'));
        await tester.pumpAndSettle();
        expect(
          find.text(
            'The selected server could not establish working access. '
            'Retry this server and check its configuration or subscription.',
          ),
          findsOneWidget,
        );
        expect(
          find.textContaining('could not be found by its address'),
          findsNothing,
        );
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );
  }

  testWidgets(
    'profile group selector sends the node group and selected member',
    (tester) async {
      final control = FakeTunnelControl()
        ..snapshot = const SubscriptionSnapshot(
          subscriptions: [
            SubscriptionGroup(
              id: 'provider',
              name: 'Grouped provider',
              status: 'ready',
              nodes: [
                SubscriptionNode(
                  id: 'profile',
                  name: 'Provider profile',
                  protocol: 'Xray profile',
                  transport: 'raw',
                  security: 'TLS',
                  selected: true,
                  format: 'xrayProfile',
                  groups: [
                    ProfileGroupChoice(
                      name: 'PROXY',
                      options: ['one', 'two'],
                      selected: 'one',
                    ),
                  ],
                ),
              ],
            ),
          ],
        );
      await pumpApp(tester, control);
      await openSubscriptions(tester);
      await reveal(tester, find.text('Grouped provider'));
      await tester.tap(find.text('Grouped provider'));
      await tester.pumpAndSettle();
      await reveal(tester, find.text('one'));
      await tester.tap(find.text('one'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('two').last);
      await tester.pumpAndSettle();
      expect(control.groupChoices, [
        ['profile', 'PROXY', 'two'],
      ]);
      expect(control.connectCalls, 0);
    },
  );

  testWidgets(
    'manual imports clear credentials and Telegram opens only on activation',
    (tester) async {
      final control = FakeTunnelControl()
        ..snapshot = const SubscriptionSnapshot(
          subscriptions: [
            SubscriptionGroup(
              id: 'local',
              name: 'Local profiles',
              status: 'ready',
              isLocal: true,
              nodes: [
                SubscriptionNode(
                  id: 'telegram',
                  name: 'Telegram proxy',
                  protocol: 'MTProto',
                  transport: 'Telegram',
                  security: 'MTProto',
                  selected: false,
                  format: 'telegram',
                ),
              ],
            ),
          ],
        );
      await pumpApp(tester, control);
      await importClipboard(tester, 'fixture-client-profile');
      expect(control.importedProfiles, ['fixture-client-profile']);
      expect(find.byKey(const Key('client-profile-import')), findsNothing);
      expect(control.telegramIDs, isEmpty);
      await reveal(tester, find.byKey(const ValueKey('ping:telegram')));
      await tester.tap(find.byKey(const ValueKey('ping:telegram')));
      await tester.pumpAndSettle();
      expect(control.telegramIDs, ['telegram']);
      expect(control.selectedIDs, isEmpty);
      expect(control.connectCalls, 0);
    },
  );

  testWidgets('connect allows Stop and polls to the native terminal state', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    final pending = Completer<String>();
    control.onConnect = () => pending.future;
    await pumpApp(tester, control);
    await tester.tap(find.text('Connect'));
    await tester.pump();
    expect(
      tester
          .widget<FilledButton>(find.byKey(const Key('connection-toggle')))
          .onPressed,
      isNotNull,
    );
    expect(control.connectCalls, 1);
    control.phase = 'connected';
    pending.complete('connecting');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    await tester.pumpAndSettle();
    expect(find.text('Connected'), findsOneWidget);
    await tester.tap(find.text('Disconnect'));
    await tester.pumpAndSettle();
    expect(control.disconnectCalls, 1);
    expect(find.text('Disconnected'), findsOneWidget);
  });

  testWidgets(
    'cancelling unsafe subscription approval never retries the fetch',
    (tester) async {
      final control = FakeTunnelControl()..onAdd = () async => warning('first');
      await pumpApp(tester, control);
      await addSubscription(tester);
      expect(find.text('Approve unsafe subscription?'), findsOneWidget);
      // The prompt named the risk and not the address the approval is for.
      expect(find.text('Destinations: http://127.0.0.1:8080.'), findsOneWidget);
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(control.addedURLs, ['https://fixture.example/feed']);
      expect(control.challenges, isEmpty);
      expect(find.byKey(const Key('subscription-url')), findsNothing);
    },
  );

  testWidgets('each redirect approval retries with its current challenge', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..onAdd = (() async => warning('first'))
      ..onRefresh = (challenge) async => challenge == 'first'
          ? warning('second')
          : const SubscriptionOperationResult(snapshot: fixtureSubscriptions);
    await pumpApp(tester, control);
    await addSubscription(tester);
    for (var i = 0; i < 2; i++) {
      await tester.tap(find.text('Continue'));
      await tester.pumpAndSettle();
    }
    expect(control.challenges, ['first', 'second']);
    expect(find.text('Approve unsafe subscription?'), findsNothing);
  });

  // On macOS a provider's update or removal changes its routing records too.
  testWidgets('updating or deleting a subscription reads routing again', (
    tester,
  ) async {
    final deleted = <String>[];
    final control = _DeletingControl(deleted);
    await tester.binding.setSurfaceSize(const Size(1200, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
    await tester.pumpAndSettle();
    final reads = control.routingReads;
    await openSubscriptions(tester);
    await tester.tap(find.byKey(const ValueKey('refresh-subscription:group')));
    await tester.pumpAndSettle();
    expect(control.routingReads, reads + 1);
    await tester.tap(find.byKey(const ValueKey('subscription-actions:group')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Delete').last);
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.widgetWithText(FilledButton, 'Delete'),
      ),
    );
    await tester.pumpAndSettle();
    expect(deleted, ['group']);
    expect(control.routingReads, reads + 2);
  });

  // macOS words the server a refresh replaced in the refresh's result.
  testWidgets('a refresh result notice is shown once', (tester) async {
    const notice = 'Node A is gone from Fixture. Connected to Node B.';
    final control = FakeTunnelControl()
      ..onAdd = (() async => warning('first'))
      ..onRefresh = (_) async => const SubscriptionOperationResult(
        snapshot: fixtureSubscriptions,
        notice: notice,
      );
    await pumpApp(tester, control);
    await addSubscription(tester);
    expect(find.text(notice), findsNothing);
    await tester.tap(find.text('Continue'));
    await tester.pumpAndSettle();
    expect(control.challenges, ['first']);
    expect(find.text(notice), findsOneWidget);
  });

  for (final entry in {
    'node_switch_failed_restored':
        'The replacement failed; the previous configuration was restored. Check access before retrying another server.',
    'node_switch_restore_failed':
        'The connection could not be restored safely. Disconnect before retrying. If that fails, use Repair VPN setup.',
  }.entries) {
    testWidgets(
      'node switch displays ${entry.key} and reloads native selection',
      (tester) async {
        final control = FakeTunnelControl()
          ..phase = 'connected'
          ..onSelect = () async => throw PlatformException(code: entry.key);
        await pumpApp(tester, control);
        await reveal(
          tester,
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        await tester.tap(
          find.descendant(
            of: find.byKey(const ValueKey('node:b')),
            matching: find.text('Node B'),
          ),
        );
        await tester.pumpAndSettle();
        expect(control.selectedIDs, ['b']);
        await tester.drag(find.byType(ListView).first, const Offset(0, 10000));
        await tester.pumpAndSettle();
        expect(find.text(entry.value), findsOneWidget);
        expect(find.text('Connected'), findsOneWidget);
      },
    );
  }

  // Per-app routing works only in VPN mode. Saving it in a proxy mode switched
  // the whole connection to VPN mode without a word; there it is saved
  // paused, as leaving VPN mode pauses it. On macOS the same goes for Xray
  // TUN off.
  for (final (mac, vpn) in [(false, false), (false, true), (true, false)])
    testWidgets(
      vpn
          ? 'per-app editor saves selections in VPN mode'
          : mac
          ? 'per-app editor saves selections paused with Xray TUN off on macOS'
          : 'per-app editor saves selections paused outside VPN mode',
      (tester) async {
        final preferences = desktopPreferences(tester);
        final control = FakeTunnelControl()
          ..settings = TunnelSettings(xrayTunEnabled: vpn);
        await pumpApp(tester, control, windows: !mac);
        await openPerAppRouting(tester);
        final needsVpn = find.text(perAppNeedsVpnModeText);
        final needsTun = find.text(perAppNeedsXrayTunText);
        void expectLine() {
          expect(needsVpn, !vpn && !mac ? findsOneWidget : findsNothing);
          expect(needsTun, !vpn && mac ? findsOneWidget : findsNothing);
        }

        // Said before anything is saved.
        expectLine();
        expect(find.text('Routing mode'), findsNothing);
        await tester.tap(find.byKey(const Key('per-app-routing-mode')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Bypass selected'));
        await tester.pumpAndSettle();
        await tester.sendKeyEvent(LogicalKeyboardKey.arrowDown);
        await tester.pumpAndSettle();
        expect(
          find.widgetWithText(MenuItemButton, 'Bypass selected'),
          findsOneWidget,
        );
        await tester.sendKeyEvent(LogicalKeyboardKey.escape);
        await tester.pumpAndSettle();
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Profile & executable tools'));
        await tester.pumpAndSettle();
        // The line outside VPN mode moves it below the window.
        await reveal(tester, find.text('Edit executable rules'));
        await tester.tap(find.text('Edit executable rules'));
        await tester.pumpAndSettle();
        await tester.enterText(
          fieldLabeled('Executable names or full paths'),
          'curl\nbrowser.exe',
        );
        await tester.tap(find.text('Update draft'));
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Back to apps'));
        await tester.tap(find.text('Back to apps'));
        await tester.pumpAndSettle();
        final target = find.byKey(const Key('per-app-target:curl'));
        await reveal(tester, target);
        await tester.tap(target);
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(MenuItemButton, 'Block').last);
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Save changes'));
        await tester.tap(find.text('Save changes'));
        await tester.pumpAndSettle();
        expect(control.settings.perAppProcesses, ['curl', 'browser.exe']);
        expect(control.settings.perAppTargets, {'curl': 'block'});
        expect(control.settings.xrayTunEnabled, vpn);
        expect(control.settings.perAppMode, vpn ? 'bypass' : 'off');
        expect(preferences()['pausedPerAppMode'] ?? '', vpn ? '' : 'bypass');
        expectLine();
        expect(tester.takeException(), isNull);
      },
    );

  // Saved outside VPN mode, per-app routing waits for VPN mode as after
  // leaving it: shown as saved, applied when VPN mode starts and paused again
  // when it ends. A refused save keeps nothing.
  testWidgets('per-app routing saved outside VPN mode starts with VPN mode', (
    tester,
  ) async {
    final preferences = desktopPreferences(tester);
    final updates = <TunnelSettings>[];
    Object? refusal;
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        perAppProcesses: ['fixture.exe'],
        perAppTargets: {'fixture.exe': 'direct'},
      );
    control.onUpdate = (value) async {
      updates.add(value);
      if (refusal case final error?) {
        refusal = null;
        throw error;
      }
      return control.settings = value;
    };
    final modeSelect = find.byKey(const Key('per-app-routing-mode'));
    String? shownMode() =>
        tester.widget<ElarniSelect<String>>(modeSelect).value;
    Future<void> pickMode(String label) async {
      await tester.tap(modeSelect);
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, label).last);
      await tester.pumpAndSettle();
    }

    Future<void> save() async {
      await reveal(tester, find.text('Save changes'));
      await tester.tap(find.text('Save changes'));
      await tester.pumpAndSettle();
    }

    Future<void> choose(String current, String mode) async {
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.connection);
      await tester.tap(find.text(current));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, mode));
      await tester.pumpAndSettle();
    }

    (bool, String) connection() =>
        (control.settings.xrayTunEnabled, control.settings.perAppMode);

    await pumpApp(tester, control, windows: true);
    await openPerAppRouting(tester);
    expect(find.text(perAppNeedsVpnModeText), findsOneWidget);
    expect(shownMode(), 'off');
    await pickMode('Only selected');
    refusal = PlatformException(code: 'invalid_settings');
    await save();
    expect(updates, hasLength(1));
    expect(connection(), (false, 'off'));
    expect(preferences()['pausedPerAppMode'] ?? '', '');
    // The editor says why, once; nothing is said over the page.
    expect(
      find.text(
        'Not saved. The selected configuration cannot be used. Review its '
        'settings or refresh the affected subscription. Your draft is kept.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('Setting could not be applied'), findsNothing);
    // The refused edit is still there to save.
    expect(shownMode(), 'proxyOnly');
    await save();
    expect(updates, hasLength(2));
    expect(connection(), (false, 'off'));
    expect(control.settings.perAppProcesses, ['fixture.exe']);
    expect(control.settings.perAppTargets, {'fixture.exe': 'direct'});
    expect(preferences()['pausedPerAppMode'], 'proxyOnly');

    // Shown as saved, with nothing left to save: leaving the page saves no
    // edit, also after a restart.
    await openSettings(tester);
    await openPerAppRouting(tester);
    expect(shownMode(), 'proxyOnly');
    await tester.pumpWidget(const SizedBox());
    await pumpApp(tester, control, windows: true);
    await openPerAppRouting(tester);
    expect(shownMode(), 'proxyOnly');
    expect(find.text(perAppNeedsVpnModeText), findsOneWidget);
    await openSettings(tester);
    expect(updates, hasLength(2));

    await choose('Local proxy only', 'System-wide VPN');
    expect(connection(), (true, 'proxyOnly'));
    expect(control.settings.perAppProcesses, ['fixture.exe']);
    expect(control.settings.perAppTargets, {'fixture.exe': 'direct'});
    expect(preferences()['pausedPerAppMode'], '');
    await openPerAppRouting(tester);
    expect(find.text(perAppNeedsVpnModeText), findsNothing);
    expect(shownMode(), 'proxyOnly');
    await choose('System-wide VPN', 'Local proxy only');
    expect(connection(), (false, 'off'));
    expect(preferences()['pausedPerAppMode'], 'proxyOnly');
    expect(tester.takeException(), isNull);
  });

  testWidgets('per-app routing turned off outside VPN mode stays off', (
    tester,
  ) async {
    final preferences = desktopPreferences(
      tester,
      jsonEncode({'pausedPerAppMode': 'bypass'}),
    );
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        systemProxyEnabled: true,
        perAppProcesses: ['fixture.exe'],
      );
    final modeSelect = find.byKey(const Key('per-app-routing-mode'));
    await pumpApp(tester, control, windows: true);
    await openPerAppRouting(tester);
    expect(tester.widget<ElarniSelect<String>>(modeSelect).value, 'bypass');
    await tester.tap(modeSelect);
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Off').last);
    await tester.pumpAndSettle();
    await reveal(tester, find.text('Save changes'));
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(preferences()['pausedPerAppMode'], '');
    expect(
      (control.settings.xrayTunEnabled, control.settings.perAppMode),
      (false, 'off'),
    );
    expect(control.settings.perAppProcesses, ['fixture.exe']);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.connection);
    await tester.tap(find.text('System proxy'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'System-wide VPN'));
    await tester.pumpAndSettle();
    expect(
      (control.settings.xrayTunEnabled, control.settings.perAppMode),
      (true, 'off'),
    );
    expect(tester.takeException(), isNull);
  });

  // Unremembered, the mode chosen outside VPN mode would not start with it.
  testWidgets(
    'a per-app mode that could not be remembered outside VPN mode is a save that did not complete',
    (tester) async {
      var stored = '{}';
      var failing = false;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        switch (call.method) {
          case 'routingApplications':
            return [];
          case 'getPreferences':
            return stored;
          case 'setPreferences':
            if (failing) throw PlatformException(code: 'preferences_failed');
            stored = (call.arguments as Map)['json'] as String;
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(perAppProcesses: ['fixture.exe']);
      final modeSelect = find.byKey(const Key('per-app-routing-mode'));
      Future<void> save() async {
        await reveal(tester, find.text('Save changes'));
        await tester.tap(find.text('Save changes'));
        await tester.pumpAndSettle();
      }

      await pumpApp(tester, control, windows: true);
      await openPerAppRouting(tester);
      await tester.tap(modeSelect);
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, 'Only selected').last);
      await tester.pumpAndSettle();
      failing = true;
      await save();
      const failed = 'The operation failed. Try again; your draft is kept.';
      expect(find.text(failed), findsOneWidget);
      expect(tester.widget<ElarniSelect<String>>(modeSelect).value, 'proxyOnly');
      expect(jsonDecode(stored)['pausedPerAppMode'] ?? '', '');
      // Saved again once the mode can be remembered.
      failing = false;
      await save();
      expect(find.text(failed), findsNothing);
      expect(jsonDecode(stored)['pausedPerAppMode'], 'proxyOnly');
      expect(
        (control.settings.xrayTunEnabled, control.settings.perAppMode),
        (false, 'off'),
      );
      expect(tester.takeException(), isNull);
    },
  );

  // Before the settings are read, an edit is on defaults: Save reads them
  // first, and the editor alone says why nothing was saved.
  for (final readable in [false, true])
    testWidgets(
      'a per-app save before the settings are read is refused in the editor, '
      'settings readable then: $readable',
      (tester) async {
        desktopPreferences(tester);
        const notLoaded = 'Tunnel settings could not be loaded.';
        final updates = <TunnelSettings>[];
        var reads = 0;
        final control = FakeTunnelControl()
          ..onUpdate = (value) async {
            updates.add(value);
            return value;
          };
        control.onSettings = () async {
          reads++;
          if (reads == 1 || !readable) {
            throw PlatformException(code: 'core_unavailable');
          }
          return control.settings;
        };
        await pumpApp(tester, control, windows: true);
        // The first read failed, and the page said so.
        expect(find.text(notLoaded), findsOneWidget);
        await tester.tap(find.byTooltip('Dismiss message'));
        await tester.pumpAndSettle();
        await openPerAppRouting(tester);
        await tester.tap(find.text('Add apps'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Profile & executable tools'));
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Edit executable rules'));
        await tester.tap(find.text('Edit executable rules'));
        await tester.pumpAndSettle();
        await tester.enterText(
          fieldLabeled('Executable names or full paths'),
          'curl',
        );
        await tester.tap(find.text('Update draft'));
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Back to apps'));
        await tester.tap(find.text('Back to apps'));
        await tester.pumpAndSettle();
        await reveal(tester, find.text('Save changes'));
        final readsBefore = reads;
        await tester.tap(find.text('Save changes'));
        // Before the page's next poll of unread settings, which says so over
        // the page by itself.
        await tester.pump();
        await tester.pump();
        expect(reads, readsBefore + 1);
        expect(updates, isEmpty);
        final refusal = find.text(
          readable
              ? 'Not saved. Settings were reloaded. Save again. Your draft is '
                    'kept.'
              : 'Not saved. Tunnel settings could not be loaded. Your draft '
                    'is kept.',
        );
        expect(refusal, findsOneWidget);
        expect(
          find.text('The operation failed. Try again; your draft is kept.'),
          findsNothing,
        );
        // Nothing is said over the page.
        expect(
          find.text('Settings were reloaded. Make the change again.'),
          findsNothing,
        );
        expect(find.text(notLoaded), findsNothing);
        await tester.pumpAndSettle();
        expect(refusal, findsOneWidget);
        expect(updates, isEmpty);
        expect(find.text('curl'), findsWidgets);
        if (readable) {
          // The draft is still there, and saves on the read settings.
          await reveal(tester, find.text('Save changes'));
          await tester.tap(find.text('Save changes'));
          await tester.pumpAndSettle();
          expect(updates.single.perAppProcesses, ['curl']);
        }
        expect(tester.takeException(), isNull);
      },
    );

  testWidgets('a route checkbox saved while per-app edits are open keeps both', (
    tester,
  ) async {
    const desktop = MethodChannel('com.elarni/desktop');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      desktop,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(() => messenger.setMockMethodCallHandler(desktop, null));
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['curl'],
        // Enforcement refuses default routes, so the fixture names specific ones.
        includedRoutes: ['10.0.0.0/8'],
      );
    await pumpApp(tester, control);
    await openPerAppRouting(tester);
    // The narrowed routes note opens the tab where they are set.
    await reveal(tester, find.byKey(const Key('per-app-open-network-routes')));
    await tester.tap(find.byKey(const Key('per-app-open-network-routes')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-routing-mode')), findsNothing);
    await reveal(tester, find.text('Enforce tunnel routes'));
    await tester.tap(find.text('Enforce tunnel routes'));
    await tester.pump();
    // Leaving for per-app routing asks; Save saves the checkbox, and there
    // the mode changes unsaved.
    await tester.tap(find.byKey(const Key('routing-back')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-leave-save')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('routing-edit-apps')));
    await tester.pumpAndSettle();
    await reveal(tester, find.byKey(const Key('per-app-routing-mode')));
    await tester.tap(find.byKey(const Key('per-app-routing-mode')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Only selected'));
    await tester.pumpAndSettle();
    expect(control.settings.enforceRoutes, isTrue);
    expect(control.settings.perAppMode, 'bypass');
    await reveal(tester, find.text('Save changes'));
    await tester.tap(find.text('Save changes'));
    await tester.pumpAndSettle();
    expect(control.settings.perAppMode, 'proxyOnly');
    expect(control.settings.perAppProcesses, ['curl']);
    expect(control.settings.enforceRoutes, isTrue);
  });

  testWidgets(
    'a route checkbox not saved on leaving never overrides a kill switch turned on later',
    (tester) async {
      const desktop = MethodChannel('com.elarni/desktop');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        desktop,
        (call) async => call.method == 'routingApplications' ? [] : null,
      );
      addTearDown(() => messenger.setMockMethodCallHandler(desktop, null));
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          xrayTunEnabled: true,
          includedRoutes: ['10.0.0.0/8'],
        );
      await pumpApp(tester, control);
      // Settings opens on Connection later, without waiting through the pause.
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.connection);
      await openNetworkRoutes(tester);
      await reveal(tester, find.text('Enforce tunnel routes'));
      await tester.tap(find.text('Enforce tunnel routes'));
      await tester.pump();
      // Leaving asks; not saved, the kill switch (Include all networks on
      // macOS) is turned on in Settings.
      await tester.tap(find.byKey(const Key('nav-settings')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('per-app-leave-discard')));
      for (var frame = 0; frame < 5; frame++) {
        await tester.pump(const Duration(milliseconds: 20));
      }
      // On macOS the kill switch is Include all networks at its Strict level.
      await tester.ensureVisible(find.byKey(const Key('kill-switch-level:strict')));
      await tester.pump();
      await tester.tap(find.byKey(const Key('kill-switch-level:strict')));
      for (var frame = 0; frame < 5; frame++) {
        await tester.pump(const Duration(milliseconds: 20));
      }
      expect(control.settings.includeAllNetworks, isTrue);
      expect(control.settings.enforceRoutes, isFalse);
      // The dropped checkbox is not saved later, and the kill switch stays
      // on: back on Network routes nothing waits to be saved.
      await tester.pump(settingsAutoApplyDelay);
      await tester.pumpAndSettle();
      expect(control.settings.includeAllNetworks, isTrue);
      expect(control.settings.enforceRoutes, isFalse);
      await openNetworkRoutes(tester);
      expect(find.byKey(const Key('per-app-save-bar')), findsNothing);
    },
  );

  group('macOS kill switch levels', () {
    const offLine = 'If the VPN fails, traffic goes outside the tunnel.';
    const standardLine =
        "If the VPN fails, traffic the tunnel's routes cover is blocked. "
        'Direct rules work.';
    const strictLine =
        'The system sends every connection into the tunnel. '
        'Route exclusions do not apply.';
    const warningTitle = 'In Strict mode macOS blocks Direct connections';
    const sources = [
      DirectSource(DirectSourceId.rules, DirectCertainty.certain),
      DirectSource(DirectSourceId.dns, DirectCertainty.possible),
    ];
    const strict = TunnelSettings(includeAllNetworks: true);
    Finder level(KillSwitchLevel value) =>
        find.byKey(Key('kill-switch-level:${value.name}'));
    String help(WidgetTester tester) => tester
        .widget<ElarniHelpLabel>(
          find.byWidgetPredicate(
            (widget) => widget is ElarniHelpLabel && widget.title == 'Kill switch',
          ),
        )
        .help;
    Future<void> openKillSwitch(WidgetTester tester) async {
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.connection);
      await reveal(tester, find.text('Kill switch'));
    }

    (bool, bool) saved(FakeTunnelControl control) => (
      control.settings.includeAllNetworks,
      control.settings.protectOnFailure,
    );

    testWidgets('three levels; each saves both fields and says what it does', (
      tester,
    ) async {
      final control = FakeTunnelControl();
      await pumpApp(tester, control);
      await openKillSwitch(tester);
      for (final value in KillSwitchLevel.values) {
        expect(level(value), findsOneWidget);
      }
      expect(find.text(offLine), findsOneWidget);
      for (final (value, fields, line, said) in [
        (
          KillSwitchLevel.standard,
          (false, true),
          standardLine,
          'If the tunnel fails, its routes stay in place',
        ),
        (
          KillSwitchLevel.strict,
          (true, true),
          strictLine,
          'Direct rules and directly dialled DNS do not work: macOS blocks them.',
        ),
        (
          KillSwitchLevel.off,
          (false, false),
          offLine,
          'After a failure Elarni may stop and restart the tunnel',
        ),
      ]) {
        await tester.tap(level(value));
        await tester.pumpAndSettle();
        expect(saved(control), fields, reason: value.name);
        expect(find.text(line), findsOneWidget);
        expect(help(tester), contains(said));
      }
      expect(help(tester), isNot(contains('Direct rules work')));
    });

    for (final linux in [false, true])
      testWidgets(
        '${linux ? 'Linux' : 'Windows'} keeps its kill switch one switch',
        (tester) async {
          final control = FakeTunnelControl()
            ..settings = const TunnelSettings(xrayTunEnabled: true)
            ..directSourceReply = sources;
          await pumpApp(tester, control, windows: !linux, linux: linux);
          await openKillSwitch(tester);
          expect(level(KillSwitchLevel.standard), findsNothing);
          expect(
            find.descendant(
              of: find.widgetWithText(ElarniSwitchTile, 'Kill switch'),
              matching: find.byType(ElarniSwitch),
            ),
            findsOneWidget,
          );
          expect(control.directSourceCalls, 0);
        },
      );

    testWidgets('Strict with Direct sources names them and offers Standard', (
      tester,
    ) async {
      final control = FakeTunnelControl()
        ..settings = strict
        ..directSourceReply = sources;
      await pumpApp(tester, control);
      await openKillSwitch(tester);
      expect(find.text(warningTitle), findsOneWidget);
      expect(
        find.text(
          'Going Direct now: routing rules, DNS (possibly). Standard removes '
          'the system-level block and keeps Direct working.',
        ),
        findsOneWidget,
      );
      await reveal(tester, find.text('Switch to Standard'));
      await tester.tap(find.text('Switch to Standard'));
      await tester.pumpAndSettle();
      expect(saved(control), (false, true));
      expect(find.text(warningTitle), findsNothing);
      expect(find.text(standardLine), findsOneWidget);
    });

    testWidgets('each Direct source has its name, in the order it came', (
      tester,
    ) async {
      final control = FakeTunnelControl()
        ..settings = strict
        ..directSourceReply = const [
          DirectSource(DirectSourceId.profileOwn, DirectCertainty.certain),
          DirectSource(DirectSourceId.perApp, DirectCertainty.possible),
          DirectSource(DirectSourceId.defaultRoute, DirectCertainty.certain),
        ];
      await pumpApp(tester, control);
      await openKillSwitch(tester);
      expect(
        find.textContaining(
          "Going Direct now: the provider profile's own rules, per-app rules "
          '(possibly), the default route.',
        ),
        findsOneWidget,
      );
    });

    for (final (name, settings, reply) in [
      ('Standard', const TunnelSettings(protectOnFailure: true), sources),
      ('Off', const TunnelSettings(), sources),
      ('an answer not known', strict, null),
      ('nothing Direct', strict, const <DirectSource>[]),
    ])
      testWidgets('no warning with $name', (tester) async {
        final stored = desktopPreferences(tester);
        final control = FakeTunnelControl()
          ..settings = settings
          ..directSourceReply = reply;
        await pumpApp(tester, control);
        expect(find.byType(AlertDialog), findsNothing);
        expect(stored()['strictDirectNoticeShown'], isNot(true));
        await openKillSwitch(tester);
        expect(find.text(warningTitle), findsNothing);
        await openRoutingOverview(tester);
        expect(find.text(warningTitle), findsNothing);
      });

    testWidgets('the routing overview warns while Strict goes Direct', (
      tester,
    ) async {
      final control = FakeTunnelControl()
        ..settings = strict
        ..directSourceReply = sources;
      await pumpApp(tester, control);
      await openRoutingOverview(tester);
      final overview = find.byKey(const Key('routing-overview'));
      expect(
        find.descendant(of: overview, matching: find.text(warningTitle)),
        findsOneWidget,
      );
      await tester.tap(
        find.descendant(
          of: overview,
          matching: find.text('Switch to Standard'),
        ),
      );
      await tester.pumpAndSettle();
      expect(saved(control), (false, true));
      expect(find.text(warningTitle), findsNothing);
    });

    testWidgets('PR 34B R1 #6: Standard mode loads directSources and renders Standard Direct warning on Routing Overview via production controller', (
      tester,
    ) async {
      final stored = desktopPreferences(tester);
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(protectOnFailure: true)
        ..directSourceReply = const [
          DirectSource(DirectSourceId.rules, DirectCertainty.certain),
          DirectSource(DirectSourceId.profileOwn, DirectCertainty.possible),
        ];
      await pumpApp(tester, control);
      expect(control.directSourceCalls, greaterThanOrEqualTo(1));
      // Standard mode must NEVER trigger the Strict one-time modal or Strict warning.
      expect(find.byType(AlertDialog), findsNothing);
      expect(stored()['strictDirectNoticeShown'], isNot(true));

      await openKillSwitch(tester);
      expect(find.text(warningTitle), findsNothing);

      await openRoutingOverview(tester);
      final overview = find.byKey(const Key('routing-overview'));
      expect(
        find.descendant(
          of: overview,
          matching: find.byKey(const Key('routing-direct-sources-standard')),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: overview,
          matching: find.text('Direct traffic is allowed in Standard mode'),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: overview,
          matching: find.byKey(const Key('direct-sources-user')),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: overview,
          matching: find.byKey(const Key('direct-sources-profile-own')),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: overview,
          matching: find.byKey(const Key('direct-sources-possible-note')),
        ),
        findsOneWidget,
      );
      expect(
        find.descendant(
          of: overview,
          matching: find.byKey(const Key('routing-direct-sources-strict')),
        ),
        findsNothing,
      );
      expect(find.text(warningTitle), findsNothing);

      // Switching Kill Switch Off clears the Standard Direct banner.
      await openKillSwitch(tester);
      await reveal(tester, level(KillSwitchLevel.off));
      await tester.tap(level(KillSwitchLevel.off));
      await tester.pumpAndSettle();
      await openRoutingOverview(tester);
      expect(
        find.byKey(const Key('routing-direct-sources-standard')),
        findsNothing,
      );
    });

    testWidgets('the answer is asked again on a change, never polled', (
      tester,
    ) async {
      final control = FakeTunnelControl()..settings = strict;
      await pumpApp(tester, control);
      await openKillSwitch(tester);
      final asked = control.directSourceCalls;
      expect(asked, 1);
      expect(find.text(warningTitle), findsNothing);
      // Periodic reads that change nothing ask nothing.
      await tester.pump(const Duration(seconds: 11));
      await tester.pumpAndSettle();
      expect(control.directSourceCalls, asked);
      // A saved setting asks again.
      control.directSourceReply = sources;
      await reveal(tester, find.text('HTTP inbound'));
      await tester.tap(find.text('HTTP inbound'));
      await tester.pumpAndSettle();
      expect(control.directSourceCalls, asked + 1);
      await reveal(tester, find.text(warningTitle));
      expect(find.text(warningTitle), findsOneWidget);
      // So does another selected server.
      control.directSourceReply = const [];
      control.snapshot = SubscriptionSnapshot(
        selectedNodeId: 'b',
        subscriptions: fixtureSubscriptions.subscriptions,
      );
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(control.directSourceCalls, asked + 2);
      expect(find.text(warningTitle), findsNothing);
    });

    testWidgets('Strict going Direct is said once, and not again', (
      tester,
    ) async {
      final stored = desktopPreferences(tester);
      FakeTunnelControl strictDirect() => FakeTunnelControl()
        ..settings = strict
        ..directSourceReply = sources;
      final control = strictDirect();
      await pumpApp(tester, control);
      final dialog = find.byType(AlertDialog);
      expect(
        find.descendant(of: dialog, matching: find.text(warningTitle)),
        findsOneWidget,
      );
      expect(stored()['strictDirectNoticeShown'], isTrue);
      await tester.tap(find.descendant(of: dialog, matching: find.text('Not now')));
      await tester.pumpAndSettle();
      expect(dialog, findsNothing);
      expect(saved(control), (true, false));
      // Asked again after a saved setting: not said again.
      await openKillSwitch(tester);
      await reveal(tester, find.text('HTTP inbound'));
      await tester.tap(find.text('HTTP inbound'));
      await tester.pumpAndSettle();
      expect(control.directSourceCalls, 2);
      expect(dialog, findsNothing);
      // Nor at the next launch.
      await tester.pumpWidget(const SizedBox());
      await pumpApp(tester, strictDirect());
      expect(dialog, findsNothing);
    });

    testWidgets('the notice waits for a known answer and offers Standard', (
      tester,
    ) async {
      final stored = desktopPreferences(tester);
      final control = FakeTunnelControl()..settings = strict;
      await pumpApp(tester, control);
      final dialog = find.byType(AlertDialog);
      expect(dialog, findsNothing);
      expect(stored()['strictDirectNoticeShown'], isNot(true));
      // Known at the next launch: said then.
      control.directSourceReply = sources;
      await tester.pumpWidget(const SizedBox());
      await pumpApp(tester, control);
      expect(dialog, findsOneWidget);
      expect(stored()['strictDirectNoticeShown'], isTrue);
      await tester.tap(
        find.descendant(of: dialog, matching: find.text('Switch to Standard')),
      );
      await tester.pumpAndSettle();
      expect(dialog, findsNothing);
      expect(saved(control), (false, true));
    });

    testWidgets('the notice waits for a hidden window', (tester) async {
      final stored = desktopPreferences(tester);
      final notice = find.widgetWithText(AlertDialog, warningTitle);
      addTearDown(
        () => tester.binding.handleAppLifecycleStateChanged(
          AppLifecycleState.resumed,
        ),
      );
      final control = _LateDirectSources()..settings = strict;
      await pumpApp(tester, control);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      control.answer.complete();
      await tester.pump();
      await tester.pump(const Duration(seconds: 1));
      expect(stored()['strictDirectNoticeShown'], isNot(true));
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(notice, findsOneWidget);
      expect(stored()['strictDirectNoticeShown'], isTrue);
    });

    testWidgets('the notice waits for another dialog to close', (tester) async {
      final stored = desktopPreferences(tester);
      final notice = find.widgetWithText(AlertDialog, warningTitle);
      final control = _LateDirectSources()..settings = strict;
      await pumpApp(tester, control);
      final home = tester.element(find.byType(ElarniHome));
      unawaited(
        showDialog<void>(
          context: home,
          builder: (_) => const AlertDialog(title: Text('Another')),
        ),
      );
      await tester.pumpAndSettle();
      control.answer.complete();
      await tester.pump();
      await tester.pump(const Duration(seconds: 1));
      expect(notice, findsNothing);
      expect(stored()['strictDirectNoticeShown'], isNot(true));
      // It closes with no change to the page.
      Navigator.of(home).pop();
      await tester.pumpAndSettle();
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(notice, findsOneWidget);
      expect(stored()['strictDirectNoticeShown'], isTrue);
    });
  });

  testWidgets('trusted Wi-Fi networks are edited one name per line', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..automation = {'wifi': 'locationDenied'};
    await pumpApp(tester, control, windows: true);
    await openSettings(tester);
    await reveal(tester, find.text('Connect on untrusted Wi-Fi'));
    await tester.tap(find.text('Connect on untrusted Wi-Fi'));
    await tester.pumpAndSettle();
    expect(control.settings.connectOnUntrustedWiFi, isTrue);
    expect(
      find.textContaining('Let desktop apps access your location'),
      findsOneWidget,
    );
    final edit = find.descendant(
      of: find.widgetWithText(ElarniSelectTile, 'Trusted Wi-Fi networks'),
      matching: find.text('Edit'),
    );
    await reveal(tester, edit);
    await tester.tap(edit);
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).last, 'x' * 33);
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();
    expect(find.textContaining('at most 32 bytes'), findsOneWidget);
    await tester.enterText(
      find.byType(TextField).last,
      'Home\n Office 5G \n\nHome',
    );
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();
    expect(control.settings.trustedWiFiNetworks, ['Home', 'Office 5G']);
    expect(find.text('Home, Office 5G'), findsOneWidget);
  });

  testWidgets('Linux says when it cannot read the Wi-Fi name', (tester) async {
    final control = FakeTunnelControl()
      ..automation = {'wifi': 'nameUnreadable'};
    await pumpApp(tester, control, linux: true);
    await openSettings(tester);
    await reveal(tester, find.text('Connect on untrusted Wi-Fi'));
    await tester.tap(find.text('Connect on untrusted Wi-Fi'));
    await tester.pumpAndSettle();
    expect(find.textContaining("NetworkManager's nmcli or iw"), findsOneWidget);
    expect(find.textContaining('Let desktop apps'), findsNothing);
  });

  Future<void> openTrustedWiFi(WidgetTester tester) async {
    await openSettings(tester);
    final edit = find.descendant(
      of: find.widgetWithText(ElarniSelectTile, 'Trusted Wi-Fi networks'),
      matching: find.text('Edit'),
    );
    await reveal(tester, edit);
    await tester.tap(edit);
    await tester.pumpAndSettle();
  }

  String trustedWiFiField(WidgetTester tester) =>
      tester.widget<TextField>(find.byType(TextField).last).controller!.text;
  final trustButton = find.widgetWithText(OutlinedButton, 'Trust');
  const notTrustedHere = 'Not trusted. The VPN connects here.';
  const trustedHere = 'Trusted. The VPN stays as it is here.';

  testWidgets('the trusted Wi-Fi editor trusts the joined network', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        connectOnUntrustedWiFi: true,
        trustedWiFiNetworks: ['Home'],
      )
      ..currentWiFiReply = () async => {'name': 'Cafe', 'denied': false};
    await pumpApp(tester, control, windows: true);
    await openTrustedWiFi(tester);
    expect(find.text('Connected now'), findsOneWidget);
    expect(find.text('Cafe'), findsOneWidget);
    expect(find.text(notTrustedHere), findsOneWidget);
    await tester.tap(trustButton);
    await tester.pumpAndSettle();
    expect(trustedWiFiField(tester), 'Home\nCafe');
    expect(find.text(trustedHere), findsOneWidget);
    expect(trustButton, findsNothing);
    expect(control.settings.trustedWiFiNetworks, [
      'Home',
    ], reason: 'Nothing is saved until Save');
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();
    expect(control.settings.trustedWiFiNetworks, ['Home', 'Cafe']);
    expect(control.currentWiFiCalls, 1);
  });

  testWidgets('the trusted Wi-Fi editor follows the field as it is edited', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        connectOnUntrustedWiFi: true,
        trustedWiFiNetworks: ['Home', 'Cafe'],
      )
      ..currentWiFiReply = () async => {'name': 'Cafe', 'denied': false};
    await pumpApp(tester, control, linux: true);
    await openTrustedWiFi(tester);
    expect(find.text('Cafe'), findsOneWidget);
    expect(find.text(trustedHere), findsOneWidget);
    expect(trustButton, findsNothing);
    await tester.enterText(find.byType(TextField).last, 'Home\n Cafe ');
    await tester.pump();
    expect(find.text(trustedHere), findsOneWidget, reason: 'Lines are trimmed');
    await tester.enterText(find.byType(TextField).last, 'Home\n');
    await tester.pump();
    expect(find.text(notTrustedHere), findsOneWidget);
    await tester.tap(trustButton);
    await tester.pump();
    expect(trustedWiFiField(tester), 'Home\nCafe');
    expect(find.text(trustedHere), findsOneWidget);
  });

  testWidgets(
    'the trusted Wi-Fi editor shows no joined network without a name',
    (tester) async {
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(connectOnUntrustedWiFi: true);
      await pumpApp(tester, control, windows: true);
      final pending = Completer<Map<String, Object?>>();
      for (final reply in <Future<Map<String, Object?>> Function()>[
        // Wired or mobile, a name the system keeps from Elarni, a failed read.
        () async => {'name': null, 'denied': false},
        () async => {'name': null, 'denied': true},
        () async => throw PlatformException(code: 'unsupported_method'),
        () => pending.future,
      ]) {
        control.currentWiFiReply = reply;
        await openTrustedWiFi(tester);
        expect(find.text('Trusted Wi-Fi networks'), findsWidgets);
        expect(find.text('Connected now'), findsNothing);
        expect(trustButton, findsNothing);
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
      }
      // A reading that comes after the editor closed is dropped.
      pending.complete({'name': 'Cafe', 'denied': false});
      await tester.pumpAndSettle();
      expect(find.text('Connected now'), findsNothing);
      expect(control.currentWiFiCalls, 4);
      control.currentWiFiReply = () async => {'name': null, 'denied': false};
      await openTrustedWiFi(tester);
      await tester.enterText(find.byType(TextField).last, 'Office');
      await tester.tap(find.text('Save'));
      await tester.pumpAndSettle();
      expect(control.settings.trustedWiFiNetworks, ['Office']);
    },
  );

  testWidgets(
    'the trusted Wi-Fi editor offers no Trust for a name it cannot save',
    (tester) async {
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(connectOnUntrustedWiFi: true);
      await pumpApp(tester, control, windows: true);
      // Save trims lines and splits at line ends: each of these would be
      // stored as another network's name.
      for (final name in ['Office ', ' Office', 'Cafe\nHome', 'Lab\t1']) {
        control.currentWiFiReply = () async => {'name': name, 'denied': false};
        await openTrustedWiFi(tester);
        expect(find.text('Connected now'), findsOneWidget, reason: name);
        expect(find.text(name), findsOneWidget, reason: name);
        expect(find.text(notTrustedHere), findsOneWidget, reason: name);
        expect(trustButton, findsNothing, reason: name);
        await tester.tap(find.text(name));
        await tester.pump();
        expect(trustedWiFiField(tester), isEmpty, reason: name);
        await tester.tap(find.text('Save'));
        await tester.pumpAndSettle();
        expect(control.settings.trustedWiFiNetworks, isEmpty, reason: name);
      }
    },
  );

  testWidgets('the trusted Wi-Fi editor is on screen before the network is read', (
    tester,
  ) async {
    bool? shownAtRead;
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(connectOnUntrustedWiFi: true);
    control.currentWiFiReply = () async {
      shownAtRead = find.text('One network name per line').evaluate().isNotEmpty;
      return {'name': 'Cafe', 'denied': false};
    };
    await pumpApp(tester, control, windows: true);
    await openTrustedWiFi(tester);
    expect(shownAtRead, isTrue);
    expect(find.text('Cafe'), findsOneWidget);
  });

  testWidgets('macOS does not ask the desktop core for the joined network', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(connectOnUntrustedWiFi: true)
      ..currentWiFiReply = () async => {'name': 'Cafe', 'denied': false};
    await pumpApp(tester, control);
    await openTrustedWiFi(tester);
    expect(find.byType(TextField), findsWidgets);
    expect(find.text('Connected now'), findsNothing);
    expect(control.currentWiFiCalls, 0);
  });

  testWidgets('macOS offers Connect on untrusted Wi-Fi through On Demand', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    await pumpApp(tester, control);
    await openSettings(tester);
    await reveal(tester, find.text('Connect on untrusted Wi-Fi'));
    expect(
      find.byTooltip(RegExp('even before you press Connect')),
      findsOneWidget,
    );
    await tester.tap(find.text('Connect on untrusted Wi-Fi'));
    await tester.pumpAndSettle();
    expect(control.settings.connectOnUntrustedWiFi, isTrue);
    expect(
      find.widgetWithText(ElarniSelectTile, 'Trusted Wi-Fi networks'),
      findsOneWidget,
    );
  });

  // Windows and Linux reconnect until Stop by default, so the switch would do nothing.
  testWidgets('Windows offers no On Demand switch', (tester) async {
    final control = FakeTunnelControl();
    await pumpApp(tester, control, windows: true);
    await openSettings(tester);
    await reveal(tester, find.text('Connect on untrusted Wi-Fi'));
    expect(find.text('On Demand'), findsNothing);
  });

  // While minimized the window must stay idle between catalog changes.
  testWidgets(
    'the idle Windows window neither rebuilds for a growing health age nor polls servers',
    (tester) async {
      final control = FakeTunnelControl()
        ..automation = {
          'enabled': true,
          'policySupported': true,
          'status': 'healthy',
          'healthNodeID': 'a',
          'healthAgeSeconds': 1.0,
        };
      await pumpApp(tester, control, windows: true);
      final reads = control.subscriptionReads;
      var rebuilds = 0;
      debugOnRebuildDirtyWidget = (element, _) {
        if (element.widget is ElarniHome) rebuilds++;
      };
      try {
        for (final age in [6.0, 11.0, 16.0]) {
          control.automation = {...control.automation, 'healthAgeSeconds': age};
          await tester.pump(const Duration(seconds: 5));
        }
        expect(rebuilds, 0);
        expect(control.subscriptionReads, reads);
        // Past 90 s the page says the check is stale.
        control.automation = {...control.automation, 'healthAgeSeconds': 95.0};
        await tester.pump(const Duration(seconds: 5));
        await tester.pump();
        expect(rebuilds, greaterThan(0));
      } finally {
        debugOnRebuildDirtyWidget = null;
      }
    },
  );

  testWidgets('macOS still polls servers', (tester) async {
    final control = FakeTunnelControl();
    await pumpApp(tester, control);
    final reads = control.subscriptionReads;
    await tester.pump(const Duration(seconds: 5));
    expect(control.subscriptionReads, greaterThan(reads));
  });

  void setLifecycle(WidgetTester tester, AppLifecycleState target) {
    final current = tester.binding.lifecycleState;
    if (current == target) return;
    if (current != null && current != AppLifecycleState.inactive) {
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    }
    tester.binding.handleAppLifecycleStateChanged(target);
  }

  Future<FakeTunnelControl> pumpHidden(
    WidgetTester tester, {
    String phase = 'connected',
    bool windows = false,
    bool linux = false,
    List<Map<Object?, Object?>>? statuses,
  }) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'getPreferences') return '{}';
      if (call.method == 'setStatus') {
        statuses?.add(call.arguments as Map<Object?, Object?>);
      }
      return null;
    });
    addTearDown(() {
      setLifecycle(tester, AppLifecycleState.resumed);
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, null);
    });
    final control = FakeTunnelControl()..phase = phase;
    await pumpApp(tester, control, windows: windows, linux: linux);
    setLifecycle(tester, AppLifecycleState.hidden);
    await tester.pump();
    return control;
  }

  Future<void> pumpSeconds(WidgetTester tester, int seconds) async {
    for (var i = 0; i < seconds; i++) {
      await tester.pump(const Duration(seconds: 1));
    }
  }

  testWidgets('hidden macOS window reads calm state every 10 s', (
    tester,
  ) async {
    final control = await pumpHidden(tester);
    final reads = control.stateReads;
    await pumpSeconds(tester, 30);
    expect(control.stateReads - reads, inInclusiveRange(2, 4));
  });

  testWidgets('hidden macOS window reacts to stateChanged at once', (
    tester,
  ) async {
    final statuses = <Map<Object?, Object?>>[];
    final control = await pumpHidden(tester, statuses: statuses);
    final reads = control.stateReads;
    control.phase = 'disconnected';
    control.stateListener!();
    await tester.pump();
    expect(control.stateReads, reads + 1);
    expect(
      statuses.last,
      allOf(
        containsPair('state', 'disconnected'),
        containsPair('canConnect', true),
        containsPair('canDisconnect', false),
      ),
    );
    setLifecycle(tester, AppLifecycleState.resumed);
    await tester.pumpWidget(const SizedBox());
    expect(control.stateListener, isNull);
  });

  testWidgets('stateChanged during an in-flight read runs a follow-up read', (
    tester,
  ) async {
    final statuses = <Map<Object?, Object?>>[];
    final control = await pumpHidden(tester, statuses: statuses);
    final pending = Completer<String>();
    control.onState = () {
      control.onState = null;
      return pending.future;
    };
    final reads = control.stateReads;
    for (var i = 0; i < 10 && control.stateReads == reads; i++) {
      await tester.pump(const Duration(seconds: 1));
    }
    expect(control.stateReads, reads + 1);
    control.phase = 'disconnected';
    control.stateListener!();
    control.stateListener!();
    pending.complete('connected');
    await tester.pump();
    expect(control.stateReads, reads + 2);
    expect(
      statuses.last,
      allOf(
        containsPair('state', 'disconnected'),
        containsPair('canConnect', true),
        containsPair('canDisconnect', false),
      ),
    );
  });

  testWidgets('resuming during an in-flight read runs a follow-up read', (
    tester,
  ) async {
    final statuses = <Map<Object?, Object?>>[];
    final control = await pumpHidden(tester, statuses: statuses);
    final pending = Completer<String>();
    control.onState = () {
      control.onState = null;
      return pending.future;
    };
    final reads = control.stateReads;
    for (var i = 0; i < 10 && control.stateReads == reads; i++) {
      await tester.pump(const Duration(seconds: 1));
    }
    expect(control.stateReads, reads + 1);
    control.phase = 'disconnected';
    setLifecycle(tester, AppLifecycleState.resumed);
    await tester.pump();
    pending.complete('connected');
    await tester.pump();
    expect(control.stateReads, reads + 2);
    expect(
      statuses.last,
      allOf(
        containsPair('state', 'disconnected'),
        containsPair('canConnect', true),
        containsPair('canDisconnect', false),
      ),
    );
  });

  testWidgets('Home follows the active server without changing selection', (
    tester,
  ) async {
    final control = FakeTunnelControl()..phase = 'connected';
    control.automation['core'] = {'activeNodeID': 'b', 'switches': 1};
    await pumpApp(tester, control);
    final name = find.byKey(const Key('selected-server-name'));
    expect(tester.widget<Text>(name).data, 'Node B');
    expect(control.snapshot.selectedNodeId, 'a');
    control.automation = {
      ...control.automation,
      'core': {'activeNodeID': 'a', 'switches': 2},
    };
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(tester.widget<Text>(name).data, 'Node A');
  });

  testWidgets('a spent provider group reports failure and still allows Disconnect', (tester) async {
    final statuses = <Map<Object?, Object?>>[];
    final control = await pumpHidden(tester, statuses: statuses);
    control.liveness = 'exhausted';
    control.stateListener!();
    await tester.pump();
    expect(statuses.last, containsPair('state', 'failed'));
    expect(statuses.last, containsPair('canConnect', false));
    expect(statuses.last, containsPair('canDisconnect', true));
    control.liveness = 'ok';
    control.stateListener!();
    await tester.pump();
    expect(statuses.last, containsPair('state', 'connected'));
  });

  testWidgets('hidden macOS window polls every 1 s when not calm', (
    tester,
  ) async {
    final control = await pumpHidden(tester, phase: 'connecting');
    var reads = control.stateReads;
    await pumpSeconds(tester, 5);
    expect(control.stateReads - reads, 5);
    control.phase = 'connected';
    control.liveness = 'noTraffic';
    await tester.pump(const Duration(seconds: 1));
    reads = control.stateReads;
    await pumpSeconds(tester, 5);
    expect(control.stateReads - reads, 5);
  });

  testWidgets('resuming hidden macOS window refreshes all at once', (
    tester,
  ) async {
    final control = await pumpHidden(tester);
    final before = (
      control.stateReads,
      control.automationReads,
      control.subscriptionReads,
    );
    setLifecycle(tester, AppLifecycleState.resumed);
    await tester.pump();
    expect(
      (control.stateReads, control.automationReads, control.subscriptionReads),
      (before.$1 + 1, before.$2 + 1, before.$3 + 1),
    );
  });

  testWidgets('hidden macOS window polls servers every 60 s', (tester) async {
    final control = await pumpHidden(tester);
    final reads = control.subscriptionReads;
    await pumpSeconds(tester, 25);
    expect(control.subscriptionReads, reads);
    await pumpSeconds(tester, 35);
    expect(control.subscriptionReads, reads + 1);
  });

  for (final (linux, phase) in [(false, 'connected'), (true, 'connected'), (false, 'prepared'), (true, 'prepared')])
    testWidgets(
      'hidden ${linux ? 'Linux' : 'Windows'} window in $phase calms polling, reacts to stateListener, and refreshes on reveal',
      (tester) async {
        final statuses = <Map<Object?, Object?>>[];
        final control = await pumpHidden(tester, phase: phase, windows: !linux, linux: linux, statuses: statuses);
        final stateBefore = control.stateReads, autoBefore = control.automationReads;
        await pumpSeconds(tester, 30);
        expect(control.stateReads - stateBefore, inInclusiveRange(2, 4));
        expect(control.automationReads, autoBefore);
        await pumpSeconds(tester, 30);
        expect(control.automationReads, autoBefore + 1);
        final pushed = control.stateReads;
        final nextPhase = phase == 'connected' ? 'disconnected' : 'connected';
        control.phase = nextPhase;
        control.stateListener!();
        await tester.pump();
        expect(control.stateReads, pushed + 1);
        expect(statuses.last, containsPair('state', nextPhase));
        final before = (control.stateReads, control.automationReads, control.subscriptionReads);
        setLifecycle(tester, AppLifecycleState.resumed);
        await tester.pump();
        expect(
          (control.stateReads, control.automationReads, control.subscriptionReads),
          (before.$1 + 1, before.$2 + 1, before.$3 + 1),
        );
      },
    );

  testWidgets(
    'reordered subscription and automation maps trigger zero macOS rebuilds',
    (tester) async {
      var flip = false;
      final control = _ReorderingPollControl(() {
        flip = !flip;
        return flip;
      });
      await pumpApp(tester, control);
      final initialSubs = control.subscriptionReads;
      final initialAuto = control.automationReads;
      var rebuilds = 0;
      debugOnRebuildDirtyWidget = (element, _) {
        if (element.widget is ElarniHome) rebuilds++;
      };
      try {
        await pumpSeconds(tester, 15);
        expect(control.subscriptionReads, greaterThan(initialSubs));
        expect(control.automationReads, greaterThan(initialAuto));
        expect(rebuilds, 0);

        // An actual value change still triggers a rebuild.
        control.nodeName = 'Tokyo';
        await pumpSeconds(tester, 5);
        await tester.pump();
        expect(rebuilds, greaterThan(0));
      } finally {
        debugOnRebuildDirtyWidget = null;
      }
    },
  );

  testWidgets('sidebar brand icon decodes at bounded Retina cache dimensions', (
    tester,
  ) async {
    final control = FakeTunnelControl();
    await pumpApp(tester, control);
    final images = tester
        .widgetList<Image>(find.byType(Image))
        .where((widget) {
          final provider = widget.image;
          return provider is ResizeImage &&
              provider.imageProvider is AssetImage &&
              (provider.imageProvider as AssetImage).assetName ==
                  'assets/branding/elarni-app-icon.png';
        })
        .toList();
    expect(images, hasLength(1));
    final resized = images.single.image as ResizeImage;
    expect(resized.width, 84);
    expect(resized.height, 84);
  });

  testWidgets(
    'visible disconnected macOS window polls state every 5 s and reacts to stateChanged at once',
    (tester) async {
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        return call.method == 'getPreferences' ? '{}' : null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = FakeTunnelControl()..phase = 'disconnected';
      await pumpApp(tester, control);
      final reads = control.stateReads;
      await pumpSeconds(tester, 4);
      expect(control.stateReads, reads);
      await tester.pump(const Duration(seconds: 1));
      expect(control.stateReads, reads + 1);

      // Platform push still delivers state changes immediately between 5 s polls.
      control.phase = 'connected';
      control.stateListener!();
      await tester.pump();
      expect(control.stateReads, reads + 2);

      // Connected visible macOS window resumes 1 s state polling.
      final connectedReads = control.stateReads;
      await pumpSeconds(tester, 3);
      expect(control.stateReads - connectedReads, 3);
    },
  );

  for (final linux in [false, true])
    testWidgets(
      'start hidden in the tray needs launch at login (${linux ? 'Linux' : 'Windows'})',
      (tester) async {
        final control = FakeTunnelControl()
          ..systemInfoValue = {
            'launchAtLoginStatus': 'notRegistered',
            'launchHidden': false,
          };
        await pumpApp(tester, control, windows: !linux, linux: linux);
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.general);
        final login = find.widgetWithText(
          ElarniSwitchTile,
          'Launch app at login',
        );
        final hidden = find.widgetWithText(
          ElarniSwitchTile,
          'Start hidden in the tray',
        );
        await reveal(tester, hidden);
        expect(
          find.widgetWithText(ElarniSwitchTile, 'Start hidden in the menu bar'),
          findsNothing,
        );
        ElarniSwitchTile row() => tester.widget<ElarniSwitchTile>(hidden);
        expect(row().value, isFalse);
        expect(row().onChanged, isNull);
        await tester.tap(hidden);
        await tester.pumpAndSettle();
        expect(control.launchAtLoginChanges, isEmpty);

        await tester.tap(login);
        await tester.pumpAndSettle();
        expect(control.launchAtLoginChanges, [(enabled: true, hidden: false)]);
        expect(row().onChanged, isNotNull);
        expect(row().value, isFalse);

        await tester.tap(hidden);
        await tester.pumpAndSettle();
        expect(control.launchAtLoginChanges.last, (
          enabled: true,
          hidden: true,
        ));
        expect(row().value, isTrue);
        await tester.tap(hidden);
        await tester.pumpAndSettle();
        expect(control.launchAtLoginChanges.last, (
          enabled: true,
          hidden: false,
        ));
        expect(row().value, isFalse);

        // Turning launch at login off and on again does not bring the choice back.
        await tester.tap(hidden);
        await tester.pumpAndSettle();
        await tester.tap(login);
        await tester.pumpAndSettle();
        expect(control.launchAtLoginChanges.last, (
          enabled: false,
          hidden: false,
        ));
        expect(row().onChanged, isNull);
        expect(row().value, isFalse);
        await tester.tap(login);
        await tester.pumpAndSettle();
        expect(control.launchAtLoginChanges.last, (
          enabled: true,
          hidden: false,
        ));
        expect(row().value, isFalse);
        expect(control.launchAtLoginChanges, hasLength(6));
      },
    );

  testWidgets('start hidden in the tray shows the registered entry', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..systemInfoValue = {
        'launchAtLoginStatus': 'enabled',
        'launchHidden': true,
      };
    await pumpApp(tester, control, windows: true);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.general);
    final hidden = find.widgetWithText(
      ElarniSwitchTile,
      'Start hidden in the tray',
    );
    await reveal(tester, hidden);
    final row = tester.widget<ElarniSwitchTile>(hidden);
    expect(row.value, isTrue);
    expect(row.onChanged, isNotNull);
  });

  // A window started hidden in the tray draws no frames; the tray's label and
  // its Connect and Disconnect items still follow the connection.
  testWidgets('the tray follows a tray Connect while the window is hidden', (
    tester,
  ) async {
    final statuses = <Map<Object?, Object?>>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'getPreferences') return '{}';
      if (call.method == 'setStatus') {
        statuses.add(call.arguments as Map<Object?, Object?>);
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    final control = FakeTunnelControl();
    await pumpApp(tester, control, windows: true);
    expect(statuses.last, containsPair('canConnect', true));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    const channel = DesktopIntegration.channel;
    await messenger.handlePlatformMessage(
      channel.name,
      channel.codec.encodeMethodCall(const MethodCall('action', 'connect')),
      null,
    );
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(control.connectCalls, 1);
    expect(
      statuses.last,
      allOf(
        containsPair('state', 'connected'),
        containsPair('canConnect', false),
        containsPair('canDisconnect', true),
      ),
    );
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpWidget(const SizedBox());
  });

  // macOS keeps the choice beside its login item, which starts the app with no
  // argument, and has a menu bar item instead of a tray icon.
  testWidgets('macOS starts hidden in the menu bar', (tester) async {
    final control = FakeTunnelControl()
      ..systemInfoValue = {
        'launchAtLoginStatus': 'notRegistered',
        'launchHidden': false,
      };
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.general);
    final login = find.widgetWithText(ElarniSwitchTile, 'Launch app at login');
    final hidden = find.widgetWithText(
      ElarniSwitchTile,
      'Start hidden in the menu bar',
    );
    await reveal(tester, hidden);
    expect(
      find.widgetWithText(ElarniSwitchTile, 'Start hidden in the tray'),
      findsNothing,
    );
    ElarniSwitchTile row() => tester.widget<ElarniSwitchTile>(hidden);
    expect(row().value, isFalse);
    expect(row().onChanged, isNull);
    await tester.tap(hidden);
    await tester.pumpAndSettle();
    expect(control.launchAtLoginChanges, isEmpty);

    await tester.tap(login);
    await tester.pumpAndSettle();
    expect(control.launchAtLoginChanges, [(enabled: true, hidden: false)]);
    expect(row().onChanged, isNotNull);
    expect(row().value, isFalse);
    await tester.tap(hidden);
    await tester.pumpAndSettle();
    expect(control.launchAtLoginChanges.last, (enabled: true, hidden: true));
    expect(row().value, isTrue);
  });

  testWidgets('Windows lets this account connect without the approval prompt', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..systemInfoValue = {'vpnService': false, 'appVersion': '0.3.6+9'};
    await pumpApp(tester, control, windows: true);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.connection);
    final row = find.widgetWithText(
      ElarniSwitchTile,
      'Connect without administrator approval',
    );
    bool checked() => tester.widget<ElarniSwitchTile>(row).value;
    await reveal(tester, row);
    expect(checked(), isFalse);
    await tester.tap(row);
    await tester.pumpAndSettle();
    expect(control.vpnServiceChanges, [true]);
    expect(checked(), isTrue);
    // A cancelled prompt leaves it on and says why.
    control.vpnServiceError = PlatformException(
      code: 'elevation_denied',
      message: 'Administrator permission was cancelled.',
    );
    await tester.tap(row);
    await tester.pumpAndSettle();
    expect(control.vpnServiceChanges, [true, false]);
    expect(checked(), isTrue);
    // The code picks the interface's text; the native message is English.
    expect(
      find.text(
        'VPN permission was denied. Retry and allow the system permission request.',
      ),
      findsWidgets,
    );
    expect(find.text('Administrator permission was cancelled.'), findsNothing);
    // A code the interface has no text for keeps the native message.
    control.vpnServiceError = PlatformException(
      code: 'operation_failed',
      message: 'The operation failed. Endpoint details were redacted.',
    );
    await tester.tap(row);
    await tester.pumpAndSettle();
    expect(checked(), isTrue);
    expect(
      find.text('The operation failed. Endpoint details were redacted.'),
      findsWidgets,
    );
    // The change keeps the rest of the system information.
    control.vpnServiceError = null;
    await tester.tap(row);
    await tester.pumpAndSettle();
    expect(checked(), isFalse);
    await selectCategory(tester, SettingsCategory.system);
    await tester.pumpAndSettle();
    await reveal(tester, find.textContaining('Elarni 0.3.6+9'));
    expect(find.textContaining('Elarni 0.3.6+9'), findsOneWidget);
  });

  String connectionModeHelp(WidgetTester tester) => tester
      .widget<ElarniHelpLabel>(
        find.widgetWithText(ElarniHelpLabel, 'Connection mode'),
      )
      .help;

  // The service needs systemd; without it the row would only fail.
  testWidgets('Linux has no administrator approval row without the service', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..systemInfoValue = {'vpnService': false, 'vpnServiceSupported': false};
    await pumpApp(tester, control, linux: true);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.connection);
    await reveal(tester, find.text('Connection mode'));
    expect(find.text('Connection mode'), findsOneWidget);
    expect(find.text('Connect without administrator approval'), findsNothing);
    expect(
      connectionModeHelp(tester),
      isNot(contains('Connect without administrator approval')),
    );
  });

  testWidgets('Linux lets this account connect without the approval prompt', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..systemInfoValue = {'vpnService': false, 'vpnServiceSupported': true};
    await pumpApp(tester, control, linux: true);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.connection);
    final row = find.widgetWithText(
      ElarniSwitchTile,
      'Connect without administrator approval',
    );
    await reveal(tester, row);
    expect(row, findsOneWidget);
    expect(
      tester
          .widget<ElarniHelpLabel>(
            find.widgetWithText(
              ElarniHelpLabel,
              'Connect without administrator approval',
            ),
          )
          .help,
      startsWith('A system service starts the VPN helper for this account'),
    );
    expect(
      connectionModeHelp(tester),
      contains('unless Connect without administrator approval is on'),
    );
    await tester.tap(row);
    await tester.pumpAndSettle();
    expect(control.vpnServiceChanges, [true]);
    expect(tester.widget<ElarniSwitchTile>(row).value, isTrue);
  });

  testWidgets('macOS has no administrator approval service row', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..systemInfoValue = {'vpnService': true, 'vpnServiceSupported': true};
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.connection);
    await reveal(tester, find.text('Kill switch'));
    expect(find.text('Kill switch'), findsOneWidget);
    expect(find.text('Connect without administrator approval'), findsNothing);
  });

  testWidgets('failed settings save reloads the persisted settings', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..onUpdate = (_) async => throw PlatformException(code: 'rejected');
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.advanced);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(control.settingsReads, 2);
    expect(find.textContaining('Setting could not be applied'), findsOneWidget);
    // Publishing the failure must keep the settings panel open.
    expect(
      tester
          .widget<ElarniSwitchTile>(
            find.widgetWithText(ElarniSwitchTile, 'Enable fragmentation'),
          )
          .value,
      isFalse,
    );
  });

  testWidgets('a known save failure tells the user what to do', (tester) async {
    final control = FakeTunnelControl()
      ..onUpdate = (_) async =>
          throw PlatformException(code: 'busy', message: 'native text');
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.advanced);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Setting could not be applied. Another operation is in progress. Wait for it to finish, then retry.',
      ),
      findsOneWidget,
    );
  });

  // A chained server as an app's target: the refusal names Per-app routing,
  // not the server's profile.
  testWidgets('a save refused for a chained per-app server says so', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..onUpdate = (_) async => throw PlatformException(
        code: 'per_app_target_chained',
        message: 'native text',
      );
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.advanced);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Setting could not be applied. An app in Per-app routing is routed '
        'through a server that connects through another server. Such a '
        'server cannot be an app\'s target. Choose another server for that '
        'app in Per-app routing.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('native text'), findsNothing);
  });

  testWidgets('an occupied port is worded by its code', (tester) async {
    final control = FakeTunnelControl()
      ..onUpdate = (_) async => throw PlatformException(
        code: 'listener_unavailable',
        message: 'native text',
      );
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.advanced);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'A local proxy port is occupied or unavailable. Close the conflicting app or change the listener port in Connection settings.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('native text'), findsNothing);
    // The port the platform names is said in the interface's own words.
    const named =
        'Port 10808 is occupied or unavailable. Close the program that uses '
        'it, or choose another port in Settings › Connection, under Local '
        'proxy.';
    control.onUpdate = (_) async => throw PlatformException(
      code: 'listener_unavailable',
      message: 'native text',
      details: 10808,
    );
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(find.text(named), findsOneWidget);
    // Windows and Linux send the port and why it cannot be used.
    control.onUpdate = (_) async => throw PlatformException(
      code: 'listener_unavailable',
      message: 'taken',
      details: 10808,
    );
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(find.text(named), findsOneWidget);
    control.onUpdate = (_) async => throw PlatformException(
      code: 'listener_unavailable',
      message: 'reserved',
      details: 10890,
    );
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(find.text(reservedPort10890), findsOneWidget);
  });

  // A refused per-app save said "Setting could not be applied" over the page
  // and "The operation failed. Try again" in the editor, although trying again
  // could not help.
  testWidgets('a refused per-app save says why in the editor alone', (
    tester,
  ) async {
    const desktop = MethodChannel('com.elarni/desktop');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      desktop,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(() => messenger.setMockMethodCallHandler(desktop, null));
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['curl'],
      );
    await pumpApp(tester, control);
    await openPerAppRouting(tester);
    await tester.tap(find.byKey(const Key('per-app-routing-mode')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Only selected'));
    await tester.pumpAndSettle();
    for (final (error, text) in [
      (
        PlatformException(code: 'invalid_settings', message: 'native text'),
        'Not saved. The selected configuration cannot be used. Review its '
            'settings or refresh the affected subscription. Your draft is kept.',
      ),
      // The port the platform names, as the app-wide text names it.
      (
        PlatformException(
          code: 'listener_unavailable',
          message: 'native text',
          details: 10808,
        ),
        'Not saved. Port 10808 is occupied or unavailable. Close the program '
            'that uses it, or choose another port in Settings › Connection, '
            'under Local proxy. Your draft is kept.',
      ),
      // Without a known cause, the editor's own text.
      (
        PlatformException(code: 'rejected', message: 'native text'),
        'The operation failed. Try again; your draft is kept.',
      ),
    ]) {
      control.onUpdate = (_) async => throw error;
      await reveal(tester, find.text('Save changes'));
      await tester.tap(find.text('Save changes'));
      await tester.pumpAndSettle();
      expect(find.text(text), findsOneWidget, reason: error.code);
      expect(
        find.textContaining('Setting could not be applied'),
        findsNothing,
        reason: error.code,
      );
      expect(find.byTooltip('Dismiss message'), findsNothing);
      expect(find.textContaining('native text'), findsNothing);
      expect(control.settings.perAppMode, 'bypass');
    }
    // Other settings still say it over the page.
    control.onUpdate = (_) async =>
        throw PlatformException(code: 'busy', message: 'native text');
    await reveal(tester, find.widgetWithText(TextButton, 'Discard all'));
    await tester.tap(find.widgetWithText(TextButton, 'Discard all'));
    await tester.pumpAndSettle();
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.advanced);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Enable fragmentation'));
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Setting could not be applied. Another operation is in progress. Wait for it to finish, then retry.',
      ),
      findsOneWidget,
    );
  });

  // F-26: Windows had reserved the default ports for Hyper-V, WSL or Docker;
  // Connect failed with a text that named no port.
  testWidgets('a failed Connect names the local port it could not use', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..onConnect = () => Future.error(
        PlatformException(
          code: 'listener_unavailable',
          message: 'reserved',
          details: 10890,
        ),
      );
    await pumpApp(tester, control);
    await tester.tap(find.text('Connect'));
    await tester.pumpAndSettle();
    expect(control.connectCalls, 1);
    expect(find.text(reservedPort10890), findsOneWidget);
    await openTroubleshoot(tester);
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text(reservedPort10890),
      ),
      findsOneWidget,
    );
  });

  // A saved connection that starts with the app fails the same way, and only
  // recovery's status says which port. Recovery retries it, so the window
  // says so once for each port and reason, not at every retry.
  testWidgets('recovery names a local port it cannot use once per port', (
    tester,
  ) async {
    // The window polls the connection state, as on a desktop whose host
    // answers.
    answerDesktopHost(tester);
    final control = FakeTunnelControl()
      ..phase = 'failed'
      ..automation = {
        'enabled': false,
        'policySupported': true,
        'status': 'listener_unavailable',
        'attempts': 1,
        'pendingRetry': true,
        'listener': {'port': 10890, 'reason': 'reserved'},
      };
    Future<void> poll(Map<String, Object?> changes) async {
      control.automation = {...control.automation, ...changes};
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
    }

    Finder inDialog(String text) => find.descendant(
      of: find.byType(AlertDialog),
      matching: find.text(text),
    );
    const port10891 =
        'Port 10891 is occupied or unavailable. Close the program that uses '
        'it, or choose another port in Settings › Connection, under Local '
        'proxy.';
    const port10892 =
        'Port 10892 is occupied or unavailable. Close the program that uses '
        'it, or choose another port in Settings › Connection, under Local '
        'proxy.';
    const connectionFailed =
        'The selected server could not establish working access. Retry this '
        'server and check its configuration or subscription.';
    final dismiss = find.byTooltip('Dismiss message');

    await pumpApp(tester, control);
    expect(find.text(reservedPort10890), findsOneWidget);
    await openTroubleshoot(tester);
    expect(inDialog(reservedPort10890), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();
    await closeSettings(tester);

    // Dismissed, it stays away while retries fail on the same port, whatever
    // recovery's status says.
    await tester.tap(dismiss);
    await tester.pumpAndSettle();
    for (final (attempts, status) in [
      (2, 'listener_unavailable'),
      (7, 'exhausted'),
      (8, 'exhausted'),
    ]) {
      await poll({'attempts': attempts, 'status': status});
      expect(dismiss, findsNothing, reason: '$attempts');
    }

    // Replaced by another issue, it does not come back either.
    control.onConnect = () =>
        Future.error(PlatformException(code: 'connection_failed'));
    await tester.tap(find.text('Connect'));
    await tester.pumpAndSettle();
    expect(control.connectCalls, 1);
    expect(find.text(connectionFailed), findsOneWidget);
    await poll({'attempts': 9});
    expect(find.text(connectionFailed), findsOneWidget);
    expect(find.text(reservedPort10890), findsNothing);

    // Another port, or another reason, is said again; Troubleshoot
    // connection names the port that fails now.
    await poll({
      'listener': {'port': 10891, 'reason': 'taken'},
    });
    expect(find.text(port10891), findsOneWidget);
    await poll({
      'listener': {'port': 10892, 'reason': 'taken'},
    });
    expect(find.text(port10892), findsOneWidget);
    await openTroubleshoot(tester);
    expect(inDialog(port10892), findsOneWidget);
    expect(inDialog(port10891), findsNothing);
    expect(inDialog(connectionFailed), findsOneWidget);
    expect(inDialog(reservedPort10890), findsOneWidget);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();
    await closeSettings(tester);

    // Every start clears the port from the status until it fails on it
    // again, so a status without it does not end the streak.
    await tester.tap(dismiss);
    await tester.pumpAndSettle();
    control.automation = {
      ...control.automation,
      'status': 'connection_failed',
      'attempts': 10,
    }..remove('listener');
    await poll({});
    expect(dismiss, findsNothing);
    await poll({
      'status': 'listener_unavailable',
      'attempts': 11,
      'listener': {'port': 10892, 'reason': 'taken'},
    });
    expect(dismiss, findsNothing);

    // A connection that comes up ends it without a word; the port failing
    // again later is said again.
    control.phase = 'connected';
    control.automation = {
      ...control.automation,
      'status': 'selected',
      'attempts': 0,
    }..remove('listener');
    await poll({});
    expect(dismiss, findsNothing);
    control.phase = 'failed';
    await poll({
      'status': 'listener_unavailable',
      'attempts': 1,
      'listener': {'port': 10892, 'reason': 'taken'},
    });
    expect(find.text(port10892), findsOneWidget);
  });

  // The window's own Connect said the port, and the next recovery poll said
  // it again: a dismissed message came back, replacing any shown since.
  testWidgets('a port the window\'s Connect named is not said again by '
      'recovery', (tester) async {
    final control = FakeTunnelControl()
      ..phase = 'failed'
      ..onConnect = () => Future.error(
        PlatformException(
          code: 'listener_unavailable',
          message: 'reserved',
          details: 10890,
        ),
      );
    await pumpApp(tester, control);
    await tester.tap(find.text('Connect'));
    await tester.pumpAndSettle();
    expect(find.text(reservedPort10890), findsOneWidget);
    await tester.tap(find.byTooltip('Dismiss message'));
    await tester.pumpAndSettle();
    // Recovery's next attempt fails on the same port.
    control.automation = {
      ...control.automation,
      'status': 'listener_unavailable',
      'attempts': 1,
      'listener': {'port': 10890, 'reason': 'reserved'},
    };
    for (var i = 0; i < 3; i++) {
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      expect(find.byTooltip('Dismiss message'), findsNothing, reason: '$i');
    }
    // Nor after a status without the port, as while the next start runs.
    final status = control.automation;
    control.automation = {};
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    control.automation = status;
    await tester.pump(const Duration(seconds: 5));
    await tester.pumpAndSettle();
    expect(find.byTooltip('Dismiss message'), findsNothing);
  });

  testWidgets('Advanced settings choose the TLS fingerprint', (tester) async {
    final control = FakeTunnelControl();
    await tester.binding.setSurfaceSize(const Size(1200, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.advanced);
    final setting = find.byKey(const ValueKey('setting:TLS fingerprint'));
    expect(tester.widget<ElarniSelect<String>>(setting).value, 'server');
    expect(
      tester.widget<ElarniSelect<String>>(setting).items.map((i) => i.value),
      TunnelSettings.tlsFingerprints,
    );
    await tester.tap(setting);
    await tester.pumpAndSettle();
    final option = find.widgetWithText(MenuItemButton, 'Firefox');
    await tester.ensureVisible(option);
    await tester.tap(option);
    await tester.pumpAndSettle();
    expect(control.settings.tlsFingerprint, 'firefox');
    expect(tester.widget<ElarniSelect<String>>(setting).value, 'firefox');
    expect(tester.takeException(), isNull);
  });

  testWidgets(
    'a change after a failed settings load keeps the stored settings',
    (tester) async {
      final updates = <TunnelSettings>[];
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(
          fragmentationEnabled: true,
          socksPort: 21080,
        )
        ..onUpdate = (value) async {
          updates.add(value);
          return value;
        };
      var loads = 0;
      control.onSettings = () async {
        if (loads++ == 0) throw PlatformException(code: 'storage_busy');
        return control.settings;
      };
      await pumpApp(tester, control);
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.advanced);
      final fragmentation = find.widgetWithText(
        ElarniSwitchTile,
        'Enable fragmentation',
      );
      await tester.tap(find.text('Enable fragmentation'));
      await tester.pumpAndSettle();
      // The defaults shown after the failed load must not replace the store.
      expect(updates, isEmpty);
      expect(tester.widget<ElarniSwitchTile>(fragmentation).value, isTrue);
      await tester.tap(find.text('Enable fragmentation'));
      await tester.pumpAndSettle();
      expect(updates.single.fragmentationEnabled, isFalse);
      expect(updates.single.socksPort, 21080);
    },
  );

  // The desktop core's four storage failures need different steps: another
  // copy holds the data, the data cannot be read again, or the disk or
  // keyring failed. Only data that cannot be read again offers Reset.
  group('storage failures', () {
    const busy =
        'Elarni’s data is in use by another copy of Elarni. Close the other '
        'copy or stop its background service. Elarni tries again by itself.';
    const corrupt =
        'Elarni cannot read its saved data on this computer. Reset Elarni in '
        'Settings › Backup and repair, then restore a backup or add your '
        'subscriptions again.';
    const unavailableWindows =
        'Elarni could not read or save its data. Restart Elarni and check '
        'the free disk space.';
    const unavailableLinux =
        'Elarni could not read or save its data. Unlock your keyring and '
        'check that secret-tool is installed, then restart Elarni.';
    Finder toastReset() => find.widgetWithText(TextButton, 'Reset');
    Finder resetTile() => find.text('Reset Elarni');

    // macOS reports its own catalog with the same codes (TunnelMethodChannel).
    for (final (code, platform, text) in [
      ('storage_busy', 'Windows', busy),
      ('storage_corrupt', 'Windows', corrupt),
      ('storage_corrupt', 'Linux', corrupt),
      ('storage_corrupt', 'macOS', corrupt),
      ('storage_unavailable', 'Windows', unavailableWindows),
      ('storage_unavailable', 'Linux', unavailableLinux),
      ('storage_unavailable', 'macOS', unavailableWindows),
      ('storage_conflict', 'Linux', unavailableLinux),
    ]) {
      testWidgets('$code says what it is on $platform', (tester) async {
        final control = _UnreadableStore(code);
        await pumpApp(
          tester,
          control,
          windows: platform == 'Windows',
          linux: platform == 'Linux',
        );
        expect(find.text(text), findsOneWidget);
        expect(
          find.textContaining('restore an encrypted backup'),
          findsNothing,
        );
        final resettable = code == 'storage_corrupt';
        expect(toastReset(), resettable ? findsOneWidget : findsNothing);
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.backup);
        expect(resetTile(), resettable ? findsOneWidget : findsNothing);
        if (resettable)
          expect(
            find.text(
              'Saved data cannot be read. Reset sets it aside and starts empty.',
            ),
            findsOneWidget,
          );
        expect(control.resetStorageCalls, 0);
      });
    }

    for (final windows in [true, false]) {
      final platform = windows ? '' : ' on macOS';
      testWidgets('Reset asks first, then starts empty$platform', (
        tester,
      ) async {
        final control = _UnreadableStore('storage_corrupt');
        await pumpApp(tester, control, windows: windows);
        Finder dialogButton(String label) => find.descendant(
          of: find.byType(AlertDialog),
          matching: find.ancestor(
            of: find.text(label),
            matching: find.byWidgetPredicate(
              (widget) => widget is ButtonStyleButton,
            ),
          ),
        );
        await tester.tap(toastReset());
        await tester.pumpAndSettle();
        expect(find.text('Reset Elarni?'), findsOneWidget);
        expect(
          find.text(
            'Elarni’s saved data on this computer cannot be read. Reset keeps '
            'the unreadable file and starts with an empty list: subscriptions, '
            'servers and settings must be restored from a backup or added '
            'again. Providers that count devices will see this computer as a '
            'new device.',
          ),
          findsOneWidget,
        );
        await tester.tap(dialogButton('Cancel'));
        await tester.pumpAndSettle();
        expect(control.resetStorageCalls, 0);
        expect(find.byType(AlertDialog), findsNothing);

        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.backup);
        await tester.tap(find.widgetWithText(OutlinedButton, 'Reset'));
        await tester.pumpAndSettle();
        final reads = control.subscriptionReads;
        await tester.tap(dialogButton('Reset'));
        await tester.pumpAndSettle();
        expect(control.resetStorageCalls, 1);
        expect(control.subscriptionReads, greaterThan(reads));
        expect(
          find.text('Elarni was reset. Restore a backup or add a subscription.'),
          findsOneWidget,
        );
        expect(resetTile(), findsNothing);
        expect(toastReset(), findsNothing);
        expect(find.text(corrupt), findsNothing);
        expect(tester.takeException(), isNull);
      });
    }

    testWidgets('a failed Reset shows its own storage text', (tester) async {
      final control = _UnreadableStore('storage_corrupt')
        ..resetStorageError = PlatformException(code: 'storage_unavailable');
      await pumpApp(tester, control, linux: true);
      await tester.tap(toastReset());
      await tester.pumpAndSettle();
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.widgetWithText(FilledButton, 'Reset'),
        ),
      );
      await tester.pumpAndSettle();
      expect(control.resetStorageCalls, 1);
      expect(find.text(unavailableLinux), findsOneWidget);
    });

    // A restore needs a catalog that loads: the storage failure is said
    // first, not after a password that could not have helped.
    testWidgets('a restore in a storage failure says why it cannot work', (
      tester,
    ) async {
      final control = _UnreadableStore('storage_busy');
      await pumpApp(tester, control, windows: true);
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.backup);
      await tester.tap(find.widgetWithText(OutlinedButton, 'Restore'));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(find.text(busy), findsOneWidget);
      expect(control.restoredPasswords, isEmpty);

      // The catalog loaded, but the restore's own save failed.
      control.code = null;
      control.restoreError = PlatformException(code: 'storage_unavailable');
      await tester.tap(find.widgetWithText(OutlinedButton, 'Restore'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(TextField),
        ),
        'synthetic backup password',
      );
      await tester.tap(find.text('Choose backup and restore'));
      await tester.pumpAndSettle();
      expect(control.restoredPasswords, ['synthetic backup password']);
      expect(find.text(unavailableWindows), findsOneWidget);
      expect(
        find.text('Restore failed. Check the password and backup file.'),
        findsNothing,
      );
    });
  });

  // A restore gives the routing target to an app whose server the backup does
  // not have; the message names it, so the user knows which rule changed.
  testWidgets('a restore names the apps whose per-app server it did not bring '
      'back', (tester) async {
    const restored =
        'Backup restored. Refresh subscription and routing data before '
        'connecting.';
    final control = _RestoringControl()
      ..settings = const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: [
          'C:/Apps/Telegram/telegram.exe',
          'children:game.exe',
          'steam.exe',
          'C:/Apps/Mail/mail.exe',
        ],
        perAppTargets: {
          'C:/Apps/Telegram/telegram.exe': 'node:a',
          'children:game.exe': 'node:b',
          'steam.exe': 'node:c',
          'C:/Apps/Mail/mail.exe': 'direct',
        },
      );
    control.restored = control.settings.copyWith(
      perAppTargets: {
        'C:/Apps/Telegram/telegram.exe': 'node:restored-a',
        'children:game.exe': 'routing',
        'steam.exe': 'routing',
        'C:/Apps/Mail/mail.exe': 'direct',
      },
    );
    await pumpApp(tester, control, windows: true);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.backup);
    Future<void> restore() async {
      final button = find.widgetWithText(OutlinedButton, 'Restore');
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pumpAndSettle();
      await tester.enterText(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(TextField),
        ),
        'synthetic backup password',
      );
      await tester.tap(find.text('Choose backup and restore'));
      await tester.pumpAndSettle();
    }

    await restore();
    expect(
      find.text(
        '$restored These apps were routed through servers the backup does not '
        'have: game.exe, steam.exe. They follow the routing rules now.',
      ),
      findsOneWidget,
    );
    // The window holds the restored targets: a restore that changes nothing
    // names no app, where the targets from before the first one would.
    await restore();
    expect(control.restoredPasswords, hasLength(2));
    expect(find.text(restored), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

  // With Per-app routing off, targets left from before routed no app through
  // a server, but the message said they had been.
  testWidgets('a restore names no app while Per-app routing is off', (
    tester,
  ) async {
    final control = _RestoringControl()
      ..settings = const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'off',
        perAppProcesses: ['children:game.exe'],
        perAppTargets: {'children:game.exe': 'node:b'},
      );
    control.restored = control.settings.copyWith(
      perAppTargets: {'children:game.exe': 'routing'},
    );
    await pumpApp(tester, control, windows: true);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.backup);
    final button = find.widgetWithText(OutlinedButton, 'Restore');
    await tester.ensureVisible(button);
    await tester.tap(button);
    await tester.pumpAndSettle();
    await tester.enterText(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.byType(TextField),
      ),
      'synthetic backup password',
    );
    await tester.tap(find.text('Choose backup and restore'));
    await tester.pumpAndSettle();
    expect(control.restoredPasswords, hasLength(1));
    expect(
      find.text(
        'Backup restored. Refresh subscription and routing data before '
        'connecting.',
      ),
      findsOneWidget,
    );
    expect(find.textContaining('game.exe'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('the Import button says Importing only while importing', (
    tester,
  ) async {
    final connecting = Completer<String>();
    final control = FakeTunnelControl()..onConnect = () => connecting.future;
    await pumpApp(tester, control);
    await tester.tap(find.text('Connect'));
    await tester.pump();
    final button = find.byKey(const Key('import-toggle'));
    expect(tester.widget<OutlinedButton>(button).onPressed, isNull);
    expect(
      find.descendant(of: button, matching: find.text('Import')),
      findsOneWidget,
    );
    connecting.complete('connected');
    await tester.pumpAndSettle();
  });

  testWidgets(
    'connection recording: the switch enables marks on Home and explains an empty export',
    (tester) async {
      if (!recordingBuild) {
        // Absent even for a setting saved by a recording build.
        final control = FakeTunnelControl()
          ..settings = const TunnelSettings(recordDiagnostics: true);
        await pumpApp(tester, control);
        expect(find.text('Mark problem'), findsNothing);
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.advanced);
        // The Diagnostics section would follow Monitoring, inside the built extent.
        await reveal(tester, find.text('Show monitoring on main screen'));
        expect(find.text('Record connection diagnostics'), findsNothing);
        expect(find.text('Save recording as ZIP'), findsNothing);
        return;
      }
      final control = FakeTunnelControl()
        ..recordingExportError = PlatformException(code: 'recording_empty');
      await pumpApp(tester, control);
      expect(find.text('Mark problem'), findsNothing);
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.advanced);
      final mark = find.widgetWithText(OutlinedButton, 'Mark');
      await reveal(tester, mark);
      expect(tester.widget<OutlinedButton>(mark).onPressed, isNull);
      await tester.tap(find.text('Record connection diagnostics'));
      await tester.pumpAndSettle();
      expect(control.settings.recordDiagnostics, isTrue);
      await tester.tap(mark);
      await tester.pumpAndSettle();
      expect(control.recordingMarks, 1);
      expect(find.textContaining('Problem marked at'), findsOneWidget);
      await tester.tap(find.byTooltip('Dismiss message'));
      await tester.pumpAndSettle();
      final export = find.widgetWithText(OutlinedButton, 'Export');
      await reveal(tester, export);
      await tester.tap(export);
      await tester.pumpAndSettle();
      expect(control.recordingExports, 1);
      expect(find.textContaining('Nothing is recorded yet'), findsOneWidget);
      await closeSettings(tester);
      await tester.tap(find.text('Mark problem'));
      await tester.pumpAndSettle();
      expect(control.recordingMarks, 2);
    },
  );

  testWidgets(
    'disposing the app cancels monitoring and ignores late connection results',
    (tester) async {
      final pending = Completer<String>();
      final control = FakeTunnelControl()
        ..settings = const TunnelSettings(monitoringEnabled: true)
        ..onConnect = () => pending.future;
      await pumpApp(tester, control);
      await tester.tap(find.text('Connect'));
      await tester.pump();
      final metricsReads = control.metricsReads;
      await tester.pumpWidget(const SizedBox());
      pending.complete('connecting');
      await tester.pump(const Duration(seconds: 10));
      expect(tester.takeException(), isNull);
      expect(control.metricsReads, metricsReads);
    },
  );

  // A tray Connect can start while a confirmation dialog is open. Confirming
  // must not take Connect's busy flag, or Connect's result is dropped.
  for (final (action, confirm) in [
    ('delete', 'Delete'),
    ('backup', 'Save backup'),
    ('repair', 'Repair'),
  ]) {
    testWidgets('a confirmed $action waits for a tray Connect', (tester) async {
      final connecting = Completer<String>();
      final deleted = <String>[];
      final control = _DeletingControl(deleted)
        ..onConnect = () => connecting.future;
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      if (action == 'delete') {
        await openSubscriptions(tester);
        await tester.tap(
          find.byKey(const ValueKey('subscription-actions:group')),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.text('Delete').last);
      } else {
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.backup);
        final title = action == 'backup'
            ? 'Create encrypted backup'
            : 'Repair VPN setup';
        await reveal(tester, find.text(title));
        await tester.tap(find.text(title));
      }
      await tester.pumpAndSettle();
      final dialog = find.byType(AlertDialog);
      if (action == 'backup') {
        final fields = find.descendant(
          of: dialog,
          matching: find.byType(TextField),
        );
        await tester.enterText(fields.first, 'synthetic backup password');
        await tester.enterText(fields.last, 'synthetic backup password');
      }
      const channel = DesktopIntegration.channel;
      await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
        channel.name,
        channel.codec.encodeMethodCall(const MethodCall('action', 'connect')),
        null,
      );
      await tester.pump();
      expect(control.connectCalls, 1);
      await tester.tap(
        find.descendant(of: dialog, matching: find.text(confirm)),
      );
      // Let the dialog finish closing while Connect is still running.
      await tester.pump();
      await tester.pump(const Duration(seconds: 1));
      connecting.completeError(PlatformException(code: 'elevation_denied'));
      await tester.pumpAndSettle();
      expect(find.textContaining('VPN permission was denied'), findsOneWidget);
      expect(
        [deleted, control.exportedPasswords, control.repairCalls],
        [isEmpty, isEmpty, 0],
      );
    });
  }

  // An open menu keeps the enabled flags it was built with, so its items
  // stay tappable after a tray Connect starts.
  for (final item in ['Share subscription', 'Share links', 'Rename']) {
    testWidgets('$item picked from an open menu waits for a tray Connect', (
      tester,
    ) async {
      final connecting = Completer<String>();
      final control = FakeTunnelControl()
        ..onConnect = (() => connecting.future)
        ..snapshot = SubscriptionSnapshot(
          selectedNodeId: 'a',
          subscriptions: [
            SubscriptionGroup(
              id: 'group',
              name: 'Fixture',
              status: 'ready',
              actions: const ['raw'],
              nodes: fixtureSubscriptions.subscriptions.first.nodes,
            ),
          ],
        );
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      await openSubscriptions(tester);
      await tester.tap(
        find.byKey(const ValueKey('subscription-actions:group')),
      );
      await tester.pumpAndSettle();
      const channel = DesktopIntegration.channel;
      await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
        channel.name,
        channel.codec.encodeMethodCall(const MethodCall('action', 'connect')),
        null,
      );
      await tester.pump();
      expect(control.connectCalls, 1);
      await tester.tap(find.text(item).last);
      await tester.pump();
      await tester.pump(const Duration(seconds: 1));
      connecting.completeError(PlatformException(code: 'elevation_denied'));
      await tester.pumpAndSettle();
      expect(find.textContaining('VPN permission was denied'), findsOneWidget);
      expect(
        [
          control.sharedIDs,
          control.challenges,
          find.text('Rename subscription'),
        ],
        [isEmpty, isEmpty, findsNothing],
      );
    });
  }

  testWidgets(
    'a server row leaves its last connection and probe to the latency tooltip',
    (tester) async {
      final control = FakeTunnelControl()
        ..snapshot = const SubscriptionSnapshot(
          selectedNodeId: 'a',
          subscriptions: [
            SubscriptionGroup(
              id: 'group',
              name: 'Fixture',
              status: 'ready',
              nodes: [
                SubscriptionNode(
                  id: 'a',
                  name: 'Node A',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: true,
                  lastSuccessAt: 1700000000,
                  lastSuccessCurrent: true,
                ),
              ],
            ),
          ],
        )
        ..onPing = (id) async => PingResult(
          nodeId: id,
          status: 'success',
          latencyMs: 36,
          timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          protocol: 'tcp',
        );
      await pumpApp(tester, control);
      await tester.tap(find.byKey(const ValueKey('ping:a')));
      await tester.pumpAndSettle();
      final row = find.byKey(const ValueKey('node:a'));
      expect(find.descendant(of: row, matching: find.text('36 ms')), findsOne);
      for (final text in ['Connected', 'TCP endpoint']) {
        expect(
          find.descendant(of: row, matching: find.textContaining(text)),
          findsNothing,
        );
      }
      final tooltip = tester.widget<Tooltip>(
        find
            .ancestor(
              of: find.byKey(const ValueKey('ping:a')),
              matching: find.byType(Tooltip),
            )
            .first,
      );
      expect(
        tooltip.message,
        allOf(contains('Connected'), contains('TCP endpoint · ')),
      );
    },
  );

  testWidgets(
    'Routing opens on the path, with each step on a page of its own',
    (tester) async {
      const desktop = MethodChannel('com.elarni/desktop');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        desktop,
        (call) async => call.method == 'routingApplications' ? [] : null,
      );
      addTearDown(() => messenger.setMockMethodCallHandler(desktop, null));
      await pumpApp(tester, FakeTunnelControl());
      await openRouting(tester);
      // The checks a connection passes, in their order, and no editor yet.
      final steps = [
        'routing-step-network',
        'routing-step-apps',
        'routing-step-rules',
        'routing-step-other',
      ];
      for (final (index, step) in steps.indexed.skip(1)) {
        expect(
          tester.getTopLeft(find.byKey(Key(step))).dy,
          greaterThan(tester.getTopLeft(find.byKey(Key(steps[index - 1]))).dy),
          reason: step,
        );
      }
      // The profiles are on the path: none yet says where they come from.
      expect(find.text('No routing profiles'), findsOneWidget);
      expect(find.byTooltip('Refresh profiles'), findsOneWidget);
      expect(find.byKey(const Key('routing-profile-picker')), findsNothing);
      expect(find.byKey(const Key('per-app-routing-mode')), findsNothing);
      expect(find.text('Enforce tunnel routes'), findsNothing);
      expect(find.byKey(const Key('routing-back')), findsNothing);

      await openPerAppRouting(tester);
      expect(find.byKey(const Key('per-app-routing-mode')), findsOneWidget);
      // What an app's target can be is in the heading's help, not on the page.
      const targetsHelp =
          'Each app can connect directly, follow your routing rules, be '
          'blocked, use a server from any subscription, or use a local SOCKS5 '
          'or HTTP proxy such as ByeByeDPI. VPN traffic only; DNS and local '
          'proxy rules are unchanged.';
      expect(
        find.byWidgetPredicate(
          (widget) =>
              widget is Tooltip &&
              widget.message ==
                  'All apps follow your routing rules. Your app selections '
                      'are kept.\n\n$targetsHelp',
        ),
        findsOneWidget,
      );
      expect(
        find.textContaining('Each app can connect directly'),
        findsNothing,
      );
      expect(find.text('No routing profiles'), findsNothing);
      // The network routes, which act on every app, are a step of their own.
      expect(find.text('Included routes'), findsNothing);
      expect(find.text('Enforce tunnel routes'), findsNothing);

      await openNetworkRoutes(tester);
      expect(find.text('Included routes'), findsOneWidget);
      expect(find.text('Enforce tunnel routes'), findsOneWidget);
      expect(find.byKey(const Key('per-app-routing-mode')), findsNothing);
      expect(find.text('Save changes'), findsNothing);
      // The page comes back on the view it was left on; Routing again goes
      // back to the path.
      await openSubscriptions(tester);
      await openRouting(tester);
      expect(find.text('Enforce tunnel routes'), findsOneWidget);
      await openRouting(tester);
      expect(find.text('Enforce tunnel routes'), findsNothing);
      expect(find.byKey(const Key('routing-step-network')), findsOneWidget);
    },
  );

  testWidgets('a narrow window has its navigation at the bottom', (
    tester,
  ) async {
    await pumpApp(tester, FakeTunnelControl(), windows: true);
    const pages = ['home', 'subscriptions', 'routing', 'settings'];
    Offset center(String page) =>
        tester.getCenter(find.byKey(Key('nav-$page')));

    await tester.binding.setSurfaceSize(const Size(420, 760));
    await tester.pumpAndSettle();
    for (final (index, page) in pages.indexed) {
      // One row along the bottom edge, a quarter of the width each.
      expect(center(page).dy, greaterThan(760 - 56), reason: page);
      expect(center(page).dy, center('home').dy, reason: page);
      expect(center(page).dx, closeTo(420 / 4 * (index + .5), 1), reason: page);
    }
    await openSubscriptions(tester);
    // The page ends where the bar starts, and nothing sends the reader back.
    expect(
      tester.getRect(find.byKey(const ValueKey('subscriptions-list'))).bottom,
      lessThanOrEqualTo(tester.getRect(find.byKey(const Key('nav-home'))).top),
    );
    expect(find.byKey(const Key('settings-back')), findsNothing);
    await tester.tap(find.byKey(const Key('nav-settings')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('settings-category')), findsOneWidget);
    expect(find.byKey(const Key('settings-back')), findsNothing);
    await tester.tap(find.byKey(const Key('nav-home')));
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('home-list')), findsOneWidget);

    // A wide window keeps the sidebar.
    await tester.binding.setSurfaceSize(const Size(1200, 900));
    await tester.pumpAndSettle();
    for (final page in pages) {
      expect(center(page).dx, lessThan(176), reason: page);
    }
    expect(center('home').dy, lessThan(200));
    expect(center('settings').dy, greaterThan(800));
  });

  testWidgets('the per-app save bar stays under a list taller than the window', (
    tester,
  ) async {
    desktopPreferences(tester);
    final control = FakeTunnelControl()
      ..phase = 'connected'
      ..settings = TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: [for (var i = 0; i < 40; i++) 'app$i.exe'],
      );
    await pumpApp(tester, control, windows: true);
    await openPerAppRouting(tester);
    final bar = find.byKey(const Key('per-app-save-bar'));
    expect(bar, findsNothing);
    await tester.tap(find.byKey(const Key('per-app-routing-mode')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Only selected'));
    await tester.pumpAndSettle();
    final list = find.byKey(const ValueKey('routing-list'));
    final scrollable = find
        .descendant(of: list, matching: find.byType(Scrollable))
        .first;
    expect(
      tester.state<ScrollableState>(scrollable).position.maxScrollExtent,
      greaterThan(900),
    );
    // On screen under the list, at either end of it.
    final pinned = tester.getRect(bar);
    expect(pinned.top, greaterThanOrEqualTo(tester.getRect(list).bottom));
    expect(pinned.bottom, lessThanOrEqualTo(900));
    await tester.drag(list, const Offset(0, -3000));
    await tester.pumpAndSettle();
    expect(
      tester.state<ScrollableState>(scrollable).position.pixels,
      greaterThan(900),
    );
    expect(tester.getRect(bar), pinned);
    // Connected in VPN mode on Windows, saving reconnects only some apps.
    expect(
      find.text(
        'Saving reconnects the apps whose route changes. Other apps keep '
        'their connections.',
      ),
      findsOneWidget,
    );
    await tester.tap(find.byKey(const Key('per-app-save')));
    await tester.pumpAndSettle();
    expect(control.settings.perAppMode, 'proxyOnly');
    expect(bar, findsNothing);
    expect(find.byKey(const Key('per-app-saved')), findsOneWidget);
  });

  testWidgets('long unsaved app names leave the save bar and the leave '
      'question their buttons in a narrow window', (tester) async {
    desktopPreferences(tester);
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(xrayTunEnabled: true);
    await pumpApp(tester, control, windows: true);
    await tester.binding.setSurfaceSize(const Size(400, 1400));
    await tester.pumpAndSettle();
    await openPerAppRouting(tester);
    await tester.tap(find.byKey(const Key('per-app-routing-mode')));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(MenuItemButton, 'Bypass selected'));
    await tester.pumpAndSettle();
    final names = [for (var i = 1; i <= 3; i++) '${'a' * 990}$i.exe'];
    for (final label in [
      'Add apps',
      'Profile & executable tools',
      'Edit executable rules',
    ]) {
      await tester.ensureVisible(find.text(label));
      await tester.tap(find.text(label));
      await tester.pumpAndSettle();
    }
    await tester.enterText(
      fieldLabeled('Executable names or full paths'),
      names.join('\n'),
    );
    for (final label in ['Update draft', 'Back to apps']) {
      await tester.ensureVisible(find.text(label));
      await tester.tap(find.text(label));
      await tester.pumpAndSettle();
    }
    await tester.binding.setSurfaceSize(const Size(400, 700));
    await tester.pumpAndSettle();
    final screen = Offset.zero & const Size(400, 700);
    void onScreen(List<String> keys) {
      for (final key in keys) {
        final button = find.byKey(Key(key));
        expect(button.hitTestable(), findsOneWidget, reason: key);
        expect(screen.contains(tester.getRect(button).bottomRight), isTrue);
      }
    }

    // The full summary is in a tooltip and the semantics, the bar shows less.
    final summary = find.byKey(const Key('per-app-unsaved-summary'));
    final full = tester.widget<Text>(summary).textSpan!.toPlainText();
    expect(full, contains(names.last));
    expect(
      tester
          .widget<Tooltip>(
            find.ancestor(of: summary, matching: find.byType(Tooltip)),
          )
          .message,
      full,
    );
    final semantics = tester.ensureSemantics();
    expect(tester.getSemantics(summary).label, contains(names.last));
    semantics.dispose();
    onScreen(['per-app-revert', 'per-app-save']);
    await tester.tap(find.byKey(const Key('nav-home')));
    await tester.pumpAndSettle();
    onScreen([
      'per-app-leave-stay',
      'per-app-leave-discard',
      'per-app-leave-save',
    ]);
    // The question's summary scrolls to its end rather than being cut off.
    final asked = find.descendant(
      of: find.byType(AlertDialog),
      matching: find.byType(Scrollable),
    );
    expect(asked, findsOneWidget);
    expect(
      tester.state<ScrollableState>(asked).position.maxScrollExtent,
      greaterThan(0),
    );
    await tester.tap(find.byKey(const Key('per-app-leave-stay')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const Key('per-app-revert')));
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('per-app-save-bar')), findsNothing);
  });

  // An edit in the per-app list of a 1280×800 window, in [locale].
  Future<void> editPerAppWide(WidgetTester tester, String locale) async {
    tester.platformDispatcher.localesTestValue = [Locale(locale)];
    addTearDown(tester.platformDispatcher.clearLocalesTestValue);
    addTearDown(() => appLocale = const Locale('en'));
    desktopPreferences(tester);
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['app.exe'],
      );
    await pumpApp(tester, control, windows: true);
    await tester.binding.setSurfaceSize(const Size(1280, 800));
    await tester.pumpAndSettle();
    await openPerAppRouting(tester);
    await tester.tap(find.byKey(const Key('per-app-routing-mode')));
    await tester.pumpAndSettle();
    await tester.tap(find.byType(MenuItemButton).last);
    await tester.pumpAndSettle();
  }

  for (final locale in ['en', 'ru']) {
    testWidgets('the leave question keeps its buttons in one row ($locale)', (
      tester,
    ) async {
      await editPerAppWide(tester, locale);
      await tester.tap(find.byKey(const Key('nav-home')));
      await tester.pumpAndSettle();
      final [stay, discard, save] = [
        for (final key in ['stay', 'discard', 'save'])
          tester.getRect(find.byKey(Key('per-app-leave-$key'))),
      ];
      expect(discard.center.dy, closeTo(stay.center.dy, 0.01));
      expect(save.center.dy, closeTo(stay.center.dy, 0.01));
      expect(stay.right, lessThan(discard.left));
      expect(discard.right, lessThan(save.left));
    });
  }

  testWidgets('the pinned per-app save bar runs across the pane', (
    tester,
  ) async {
    await editPerAppWide(tester, 'en');
    final bar = tester.getRect(find.byKey(const Key('per-app-save-bar')));
    final pane = tester.getRect(
      find
          .ancestor(
            of: find.byKey(const ValueKey('routing-list')),
            matching: find.byType(Material),
          )
          .first,
    );
    expect(pane.right, 1280);
    expect(bar.left, closeTo(pane.left, 0.01));
    expect(bar.right, closeTo(pane.right, 0.01));
    // Its text and buttons stay in the list's column.
    final column = tester.getRect(find.byKey(const Key('per-app-routing-mode')));
    expect(column.width, lessThan(pane.width - 100));
    final summary = find.byKey(const Key('per-app-unsaved-summary'));
    expect(tester.getRect(summary).left, closeTo(column.left, 0.01));
    final saveButton = find.byKey(const Key('per-app-save'));
    expect(tester.getRect(saveButton).right, closeTo(column.right, 0.01));
  });

  testWidgets('a narrow window gives the per-app editor the page width', (
    tester,
  ) async {
    const desktop = MethodChannel('com.elarni/desktop');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      desktop,
      (call) async => call.method == 'routingApplications' ? [] : null,
    );
    addTearDown(() => messenger.setMockMethodCallHandler(desktop, null));
    await pumpApp(tester, FakeTunnelControl(), windows: true);
    for (final (width, editor) in [(400.0, 368.0), (1200.0, 832.0)]) {
      await tester.binding.setSurfaceSize(Size(width, 900));
      await tester.pumpAndSettle();
      await openPerAppRouting(tester);
      expect(
        tester.getSize(find.byKey(const Key('per-app-routing-mode'))).width,
        editor,
        reason: '$width',
      );
    }
  });

  // The tag beside the name once took the row, leaving the name a letter a line.
  testWidgets('a narrow picker keeps a tagged app name on one line', (
    tester,
  ) async {
    const desktop = MethodChannel('com.elarni/desktop');
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(desktop, (call) async {
      if (call.method != 'routingApplications') return null;
      return [
        {'name': 'Discord', 'process': 'discord.exe'},
        {'name': 'Steam', 'process': 'steam.exe'},
      ];
    });
    addTearDown(() => messenger.setMockMethodCallHandler(desktop, null));
    final control = FakeTunnelControl()
      ..settings = const TunnelSettings(
        xrayTunEnabled: true,
        perAppMode: 'bypass',
        perAppProcesses: ['discord.exe'],
      );
    await pumpApp(tester, control, windows: true);
    await tester.binding.setSurfaceSize(const Size(400, 900));
    await tester.pumpAndSettle();
    await openPerAppRouting(tester);
    await tester.tap(find.byTooltip('Remove Discord'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Add apps'));
    await tester.pumpAndSettle();
    expect(find.text('Will be removed on save'), findsOneWidget);
    final rows = find.byType(CheckboxListTile);
    double nameHeight(String app) => tester
        .getSize(find.descendant(of: rows, matching: find.text(app)))
        .height;
    expect(nameHeight('Discord'), nameHeight('Steam'));
  });

  // "No matching servers" offered a Clear search that did nothing.
  for (final status in ['pending', 'failed']) {
    testWidgets('Home says an empty $status subscription has no servers yet', (
      tester,
    ) async {
      final control = FakeTunnelControl()
        ..snapshot = SubscriptionSnapshot(
          selectedNodeId: null,
          subscriptions: [
            SubscriptionGroup(
              id: 'empty',
              name: 'Empty',
              status: status,
              nodes: const [],
            ),
          ],
        );
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control));
      await tester.pumpAndSettle();
      expect(find.text('No servers yet'), findsOneWidget);
      expect(find.text('No matching servers'), findsNothing);
      expect(find.text('Clear search'), findsNothing);
    });
  }

  testWidgets(
    'Home shows the traffic rates while connected and in front, without monitoring',
    (tester) async {
      var now = DateTime.utc(2026, 11, 16);
      Map<String, Object?> metrics = {
        'backend': 'xrayTun',
        'counters': {'downlinkBytes': 0, 'uplinkBytes': 0},
      };
      final control = FakeTunnelControl()
        ..phase = 'connected'
        ..onMetrics = () => metrics;
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ElarniApp(tunnelControl: control, clock: () => now),
      );
      await tester.pumpAndSettle();
      expect(control.settings.monitoringEnabled, isFalse);
      final rates = find.byKey(const Key('traffic-rates'));
      // One read has nothing to compare with.
      expect(control.metricsReads, greaterThan(0));
      expect(rates, findsNothing);
      // The next read is 2 s later on the poll and on the clock.
      Future<void> read(
        Map<String, Object?> next, {
        Duration elapsed = const Duration(seconds: 2),
      }) async {
        now = now.add(elapsed);
        metrics = next;
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
      }

      Map<String, Object?> counters(int down, int up) => {
        'backend': 'xrayTun',
        'counters': {'downlinkBytes': down, 'uplinkBytes': up},
      };
      String? shown() =>
          rates.evaluate().isEmpty ? null : tester.widget<Text>(rates).data;
      await read(counters(4096, 1024));
      expect(shown(), '↓ 2.0 KB/s · ↑ 512 B/s');
      await read(counters(4096 + 3 * 1024 * 1024, 1024 + 4 * 1024));
      expect(shown(), '↓ 1.5 MB/s · ↑ 2.0 KB/s');
      // A counter that went down, as after a restart of the core.
      await read(counters(100, 1024 + 8 * 1024));
      expect(shown(), isNull);
      await read(counters(100 + 6 * 1024 * 1024 * 1024, 1024 + 8 * 1024));
      expect(shown(), '↓ 3.0 GB/s · ↑ 0 B/s');
      // No time between two reads.
      await read(
        counters(200 + 6 * 1024 * 1024 * 1024, 2048 + 8 * 1024),
        elapsed: Duration.zero,
      );
      expect(shown(), isNull);
      // A backend without byte counters.
      await read({
        'backend': 'nativeTun2Proxy',
        'counters': {'packetsIn': 4, 'packetsOut': 2},
      });
      expect(shown(), isNull);
      await read(counters(10, 10));
      await read(counters(10 + 2048, 10));
      expect(shown(), '↓ 1.0 KB/s · ↑ 0 B/s');

      // A shown window that lost the focus still reads.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      await read(counters(10 + 4096, 10));
      expect(shown(), '↓ 1.0 KB/s · ↑ 0 B/s');
      // A hidden one, which draws no frames, reads nothing and shows no rate
      // when it returns.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump();
      final hiddenReads = control.metricsReads;
      await tester.pump(const Duration(seconds: 10));
      expect(control.metricsReads, hiddenReads);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      await tester.pump();
      expect(control.metricsReads, greaterThan(hiddenReads));
      expect(shown(), isNull);
      await read(counters(10 + 4096 + 2048, 10 + 4096));
      expect(shown(), '↓ 1.0 KB/s · ↑ 2.0 KB/s');

      // Disconnecting clears the rate and, with monitoring off, the reads.
      await tester.tap(find.byKey(const Key('connection-toggle')));
      await tester.pumpAndSettle();
      expect(control.disconnectCalls, 1);
      expect(shown(), isNull);
      final disconnectedReads = control.metricsReads;
      await tester.pump(const Duration(seconds: 10));
      expect(control.metricsReads, disconnectedReads);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'Home rates the macOS packet tunnel counters, its bytes out as the download',
    (tester) async {
      var now = DateTime.utc(2026, 11, 16);
      Map<String, Object?> counters(int bytesIn, int bytesOut) => {
        'backend': 'nativeTun2Proxy',
        'counters': {
          'packetsIn': 1,
          'bytesIn': bytesIn,
          'packetsOut': 1,
          'bytesOut': bytesOut,
        },
      };
      var metrics = counters(0, 0);
      final control = FakeTunnelControl()
        ..phase = 'connected'
        ..onMetrics = () => metrics;
      await tester.binding.setSurfaceSize(const Size(1200, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ElarniApp(tunnelControl: control, clock: () => now),
      );
      await tester.pumpAndSettle();
      final rates = find.byKey(const Key('traffic-rates'));
      expect(rates, findsNothing);
      now = now.add(const Duration(seconds: 2));
      // Into the TUN device is the upload, out of it the download.
      metrics = counters(1024, 8192);
      await tester.pump(const Duration(seconds: 2));
      await tester.pump();
      expect(tester.widget<Text>(rates).data, '↓ 4.0 KB/s · ↑ 512 B/s');
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('a disconnected Home without monitoring reads no counters', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..onMetrics = () => {
        'backend': 'xrayTun',
        'counters': {'downlinkBytes': 1, 'uplinkBytes': 1},
      };
    await pumpApp(tester, control);
    await tester.pump(const Duration(seconds: 10));
    expect(control.metricsReads, 0);
    expect(find.byKey(const Key('traffic-rates')), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'server test settings come back from the desktop preferences and are saved after a change',
    (tester) async {
      var stored = jsonEncode({
        'pingProtocol': 'proxy',
        'pingMethod': 'HEAD',
        'pingMode': 'double',
        'pingTimeout': 12,
        'pingURL': 'https://probe.example/generate_204',
        'pingExpectedStatus': 200,
        'pingExpectedBody': 'ok',
      });
      var writes = 0;
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        if (call.method == 'getPreferences') return stored;
        if (call.method == 'setPreferences') {
          writes++;
          stored = (call.arguments as Map)['json'] as String;
        }
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = FakeTunnelControl()
        ..onPing = (id) async => PingResult(
          nodeId: id,
          status: 'success',
          latencyMs: 20,
          timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
        );
      await pumpApp(tester, control);
      expect(writes, 0);
      await reveal(tester, find.byKey(const ValueKey('ping:a')));
      control.pingCalls.clear();
      await tester.tap(find.byKey(const ValueKey('ping:a')));
      await tester.pumpAndSettle();
      expect(control.pingCalls.single.protocol, 'proxy');
      expect(
        control.pingCalls.single.url,
        'https://probe.example/generate_204',
      );
      expect(control.pingCalls.single.expectedStatus, 200);
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.ping);
      for (final label in ['Proxy', 'Proxy HEAD', 'Double', '12 s']) {
        expect(find.text(label), findsOneWidget);
      }
      await tester.tap(find.text('12 s'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, '5 s'));
      await tester.pumpAndSettle();
      await tester.pump(settingsAutoApplyDelay);
      await tester.pumpAndSettle();
      expect(writes, 1);
      expect(jsonDecode(stored)['pingTimeout'], 5);
      final url = find.byKey(const Key('ping-url'));
      await reveal(tester, url);
      // Typing saves once, a second after the last change.
      await tester.enterText(url, 'https://probe.example/a');
      await tester.pump(const Duration(milliseconds: 500));
      await tester.enterText(url, 'https://probe.example/ab');
      await tester.pump(const Duration(milliseconds: 500));
      expect(writes, 1);
      await tester.pump(settingsAutoApplyDelay);
      await tester.pumpAndSettle();
      expect(writes, 2);
      final saved = jsonDecode(stored) as Map;
      expect(saved['pingTimeout'], 5);
      expect(saved['pingURL'], 'https://probe.example/ab');
      expect(saved['pingProtocol'], 'proxy');
      expect(saved['pingMethod'], 'HEAD');
      expect(saved['pingMode'], 'double');
      expect(saved['pingExpectedStatus'], 200);
      expect(saved['pingExpectedBody'], 'ok');
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'a saved "active tunnel" test type is Proxy: Test all tests every server',
    (tester) async {
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
        call,
      ) async {
        if (call.method == 'getPreferences')
          return jsonEncode({'pingProtocol': 'activeProxy'});
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = FakeTunnelControl()
        ..onPing = (id) async => PingResult(
          nodeId: id,
          status: 'success',
          latencyMs: 41,
          timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
        );
      await pumpApp(tester, control, windows: true);
      control.pingCalls.clear();
      await reveal(tester, find.byKey(const Key('ping-all')));
      await tester.tap(find.byKey(const Key('ping-all')));
      await tester.pumpAndSettle();
      expect(control.pingCalls.length, greaterThan(1));
      expect({for (final call in control.pingCalls) call.protocol}, {'proxy'});
      expect(
        find.textContaining(
          'Tested ${control.pingCalls.length} of ${control.pingCalls.length}',
        ),
        findsOneWidget,
      );
      expect(find.text('Unavailable'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('Licenses opens the license page with the shipped notices', (
    tester,
  ) async {
    // Tests bundle no engine notices, whose loader would never finish; the
    // page then lists only what the app adds.
    LicenseRegistry.reset();
    await pumpApp(tester, FakeTunnelControl());
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.system);
    final row = find.byKey(const Key('licenses'));
    await reveal(tester, row);
    expect(find.text('Licenses and notices'), findsOneWidget);
    await tester.tap(row);
    await tester.pumpAndSettle();
    expect(find.byType(LicensePage), findsOneWidget);
    // One package, shown beside the list in a wide window.
    final package = find.text('1 license');
    expect(package, findsWidgets);
    await tester.tap(package.first);
    await tester.pumpAndSettle();
    // The file desktop packages ship beside the app, read from the assets.
    expect(find.textContaining('Third-Party Notices'), findsWidgets);
    expect(find.textContaining('country_flags'), findsWidgets);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'listener ports dialog renders labels above 40px text fields',
    (tester) async {
      await pumpApp(tester, FakeTunnelControl());
      await openSettings(tester);
      await selectCategory(tester, SettingsCategory.connection);
      await tester.pumpAndSettle();
      await reveal(tester, find.text('SOCKS5 and HTTP ports'));
      await tester.tap(find.text('SOCKS5 and HTTP ports'));
      await tester.pumpAndSettle();
      final dialog = find.byType(AlertDialog);
      expect(dialog, findsOneWidget);
      for (final label in const ['SOCKS5 port', 'HTTP port']) {
        final labelRect = tester.getRect(
          find.descendant(of: dialog, matching: find.text(label)),
        );
        final fieldRect = tester.getRect(fieldLabeled(label));
        expect(labelRect.bottom, lessThanOrEqualTo(fieldRect.top));
        expect(fieldRect.height, 40);
      }
      for (final element
          in find
              .descendant(of: dialog, matching: find.byType(TextField))
              .evaluate()) {
        expect(
          tester.getSize(find.byElementPredicate((e) => e == element)).height,
          40,
        );
      }
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('port editor and HTTP inbound toggle display per_app_proxy_own_port with app name', (tester) async {
    final control = FakeTunnelControl()
      ..onUpdate = (_) => Future.error(
        PlatformException(code: 'per_app_proxy_own_port', details: ['C:/Apps/Telegram/telegram.exe']),
      );
    await pumpApp(tester, control);
    await openSettings(tester);
    await selectCategory(tester, SettingsCategory.connection);
    await tester.pumpAndSettle();
    const expected = "Setting could not be applied. telegram.exe: the proxy address is Elarni's own proxy port. Use the other app's port.";
    await reveal(tester, find.text('HTTP inbound'));
    await tester.tap(find.text('HTTP inbound'));
    await tester.pumpAndSettle();
    expect(find.text(expected), findsOneWidget);
    await reveal(tester, find.text('SOCKS5 and HTTP ports'));
    await tester.tap(find.text('SOCKS5 and HTTP ports'));
    await tester.pumpAndSettle();
    await tester.tap(find.descendant(of: find.byType(AlertDialog), matching: find.widgetWithText(FilledButton, 'Save')));
    await tester.pumpAndSettle();
    expect(find.descendant(of: find.byType(AlertDialog), matching: find.text(expected)), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  test('Defect #5a: pingFailureFor classifies Phase 1 ProbeScheduler and policy codes as non-unreachable', () {
    final now = DateTime.utc(2026, 12, 18, 12);
    for (final code in const [
      'busy',
      'cancelled',
      'operation_cancelled',
      'probe_cancelled',
      'probe_network_changed',
      'probe_scheduler_closed',
      'policy_session_changed',
    ]) {
      expect(
        pingFailureFor(PlatformException(code: code), now),
        isNull,
        reason: code,
      );
    }
    for (final code in const [
      'probe_busy',
      'probe_rate_limited',
      'probe_queue_timeout',
      'probe_budget_exhausted',
      'policy_invalid',
      'policy_runtime_unsupported',
      'policy_reference_missing',
    ]) {
      expect(
        pingFailureFor(PlatformException(code: code), now),
        (at: now, unreachable: false),
        reason: code,
      );
    }
    expect(
      pingFailureFor(PlatformException(code: 'ping_failed'), now),
      (at: now, unreachable: true),
    );
  });

  testWidgets('Defect #5b: _obsoleteProbe ignores Phase 1 ProbeScheduler codes during health checks without marking tunnel health failed', (tester) async {
    Object? nextError;
    final control = FakeTunnelControl()
      ..phase = 'connected'
      ..onPing = (_) async => throw nextError!;
    await pumpApp(tester, control, windows: true);

    for (final code in const [
      'probe_cancelled',
      'probe_network_changed',
      'probe_scheduler_closed',
      'probe_busy',
      'probe_rate_limited',
      'probe_queue_timeout',
      'probe_budget_exhausted',
      'policy_session_changed',
    ]) {
      nextError = PlatformException(code: code);
      await tester.tap(find.text('Check connection'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Health check failed'),
        findsNothing,
        reason: code,
      );
      expect(
        find.textContaining('Connection check failed'),
        findsNothing,
        reason: code,
      );
    }

    // Sanity check: a genuine ping failure still reports a failed connection check.
    nextError = PlatformException(code: 'ping_failed');
    await tester.tap(find.text('Check connection'));
    await tester.pumpAndSettle();
    expect(find.textContaining('failed'), findsWidgets);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Defect #8: Home policy alert banners Routing button navigates to Routing page', (tester) async {
    // 1) "Traffic is blocked" banner
    final blockedControl = _HomePolicyBannerControl(
      liveGroups: LivePolicyGroupsSnapshot.decode({
        'version': 1,
        'active': true,
        'session': 'sess-banner-1',
        'revision': 2,
        'policySequence': 1,
        'groups': [
          {
            'id': 'g-blocked',
            'generation': 1,
            'strategy': 'select',
            'state': 'blocked',
            'members': const <Object?>[],
          },
        ],
      }),
      repairState: const {
        'revision': 2,
        'runningSnapshotDiverged': false,
        'pending': <Object?>[],
        'items': <Object?>[],
      },
    );
    await pumpApp(tester, blockedControl, windows: true);
    expect(find.text('Traffic is blocked'), findsOneWidget);
    final blockedRoutingBtn = find.descendant(
      of: find.ancestor(
        of: find.text('Traffic is blocked'),
        matching: find.byType(Container),
      ).first,
      matching: find.widgetWithText(TextButton, 'Routing'),
    );
    expect(blockedRoutingBtn, findsOneWidget);
    await tester.tap(blockedRoutingBtn);
    await tester.pumpAndSettle();
    expect(find.text('Traffic is blocked'), findsNothing);
    expect(find.byKey(const Key('routing-edit-rules')), findsOneWidget);
    await tester.pumpWidget(const SizedBox());

    // 2) "Using previous configuration" banner
    final divergedControl = _HomePolicyBannerControl(
      liveGroups: LivePolicyGroupsSnapshot.decode({
        'version': 1,
        'active': true,
        'session': 'sess-banner-2',
        'revision': 2,
        'policySequence': 1,
        'groups': const <Object?>[],
      }),
      repairState: const {
        'revision': 2,
        'runningSnapshotDiverged': true,
        'pending': <Object?>[],
        'items': <Object?>[],
      },
    );
    await pumpApp(tester, divergedControl, windows: true);
    expect(find.text('Using previous configuration'), findsOneWidget);
    final divergedRoutingBtn = find.descendant(
      of: find.ancestor(
        of: find.text('Using previous configuration'),
        matching: find.byType(Container),
      ).first,
      matching: find.widgetWithText(TextButton, 'Routing'),
    );
    expect(divergedRoutingBtn, findsOneWidget);
    await tester.tap(divergedRoutingBtn);
    await tester.pumpAndSettle();
    expect(find.text('Using previous configuration'), findsNothing);
    expect(find.byKey(const Key('routing-edit-rules')), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });
}

final class _HomePolicyBannerControl extends FakeTunnelControl
    implements RoutingPolicyControl {
  _HomePolicyBannerControl({
    required this.liveGroups,
    required this.repairState,
  }) {
    phase = 'connected';
    routingSnapshot = const RoutingSnapshot(
      catalogVersion: 2,
      revision: 2,
      policyGroups: [
        PolicyGroup(
          id: 'g-blocked',
          name: 'Blocked Group',
          strategy: 'select',
          members: [],
          blockedReason: 'missing',
        ),
      ],
      profiles: [
        RoutingProfile(
          id: 'route-1',
          name: 'Default',
          source: 'local',
          edited: false,
          enabled: true,
          geofileStatus: 'ready',
          json: '{"Name":"Default"}',
        ),
      ],
      assignments: {'sub-1': 'route-1'},
    );
  }

  final LivePolicyGroupsSnapshot liveGroups;
  final Map<String, Object?> repairState;

  @override
  Future<({int revision, List<PolicyGroup> groups})> policyGroups() async => (
    revision: routingSnapshot.revision,
    groups: routingSnapshot.policyGroups,
  );

  @override
  Future<LivePolicyGroupsSnapshot> policyGroupStatus() async => liveGroups;

  @override
  Future<Map<String, Object?>> policyRepairState() async => repairState;
}

// A desktop core whose catalog does not load: every read fails with [code]
// until a reset, and storageStatus says why.
final class _UnreadableStore extends FakeTunnelControl {
  _UnreadableStore(this.code);
  String? code;
  Object? restoreError;

  Future<T> _read<T>(Future<T> Function() read) {
    if (code case final code?) throw PlatformException(code: code);
    return read();
  }

  @override
  Future<String> state() => _read(super.state);
  @override
  Future<SubscriptionSnapshot> subscriptions() async {
    subscriptionReads++;
    if (code case final code?) throw PlatformException(code: code);
    return snapshot;
  }

  @override
  Future<RoutingSnapshot> routingProfiles() => _read(super.routingProfiles);
  @override
  Future<TunnelSettings> tunnelSettings() => _read(super.tunnelSettings);
  @override
  Future<Map<String, Object?>> systemInfo() => _read(super.systemInfo);

  @override
  Future<Map<String, Object?>> storageStatus() async {
    storageStatusCalls++;
    return {'code': code, 'resettable': code == 'storage_corrupt'};
  }

  @override
  Future<Map<String, Object?>> resetStorage() async {
    final Map<String, Object?> result;
    try {
      result = await super.resetStorage();
    } on PlatformException catch (error) {
      // As the desktop core: a failed reset is the latest reason.
      code = error.code;
      rethrow;
    }
    code = null;
    snapshot = const SubscriptionSnapshot(subscriptions: []);
    return result;
  }

  @override
  Future<SubscriptionSnapshot> restoreCatalogBackup(String password) async {
    await super.restoreCatalogBackup(password);
    if (restoreError case final error?) throw error;
    return snapshot;
  }
}

/// A restore that renumbers servers as the platforms do: it leaves the
/// settings [restored].
final class _RestoringControl extends FakeTunnelControl {
  TunnelSettings? restored;

  @override
  Future<SubscriptionSnapshot> restoreCatalogBackup(String password) async {
    await super.restoreCatalogBackup(password);
    if (restored case final value?) settings = value;
    return snapshot;
  }
}

final class _DeletingControl extends FakeTunnelControl {
  _DeletingControl(this.deleted);
  final List<String> deleted;

  @override
  Future<SubscriptionSnapshot> deleteSubscription(String id) async {
    deleted.add(id);
    return snapshot;
  }
}

/// Emits equivalent subscription and automation maps with alternating key order,
/// matching Swift's per-instance Dictionary hashing on macOS/iOS.
final class _ReorderingPollControl extends FakeTunnelControl {
  _ReorderingPollControl(this.nextFlip);
  final bool Function() nextFlip;
  String nodeName = 'Frankfurt';

  @override
  Future<SubscriptionSnapshot> subscriptions() async {
    subscriptionReads++;
    final reversed = nextFlip();
    final node = reversed
        ? <String, Object?>{
            'security': 'tls',
            'transport': 'tcp',
            'protocol': 'VLESS',
            'name': nodeName,
            'id': 'a',
            'selected': true,
          }
        : <String, Object?>{
            'id': 'a',
            'name': nodeName,
            'protocol': 'VLESS',
            'transport': 'tcp',
            'security': 'tls',
            'selected': true,
          };
    final group = reversed
        ? <String, Object?>{
            'nodes': [node],
            'status': 'ready',
            'name': 'Provider',
            'id': 'sub-1',
            'nextRefreshAt': null,
          }
        : <String, Object?>{
            'id': 'sub-1',
            'name': 'Provider',
            'status': 'ready',
            'nextRefreshAt': null,
            'nodes': [node],
          };
    final map = reversed
        ? <String, Object?>{'subscriptions': [group], 'selectedNodeId': 'a'}
        : <String, Object?>{'selectedNodeId': 'a', 'subscriptions': [group]};
    return SubscriptionSnapshot.fromMap(map);
  }

  @override
  Future<Map<String, Object?>> automationStatus() async {
    automationReads++;
    final reversed = nextFlip();
    return reversed
        ? <String, Object?>{
            'healthAgeSeconds': 5.0,
            'healthNodeID': 'a',
            'status': 'healthy',
            'policySupported': true,
            'enabled': true,
          }
        : <String, Object?>{
            'enabled': true,
            'policySupported': true,
            'status': 'healthy',
            'healthNodeID': 'a',
            'healthAgeSeconds': 5.0,
          };
  }
}
