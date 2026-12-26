import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/connection_support.dart';
import 'package:elarni/connection_recovery.dart';
import 'package:elarni/desktop_catalog.dart' show desktopError;
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/desktop_proxy.dart'
    show desktopFailureCode, listenerFailureReason;
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/strings.dart' show appLocale;
import 'package:elarni/tunnel_channel.dart';

import 'elarni_app_test.dart'
    show closeSettings, openRecovery, openTroubleshoot;
import 'support/fake_tunnel_control.dart';
import 'support/subscriptions_page.dart' show serverMenu, showSubscription;

Future<void> start(
  WidgetTester tester,
  FakeTunnelControl control,
  bool windows,
) async {
  await tester.binding.setSurfaceSize(const Size(1200, 900));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: windows));
  await tester.pumpAndSettle();
}

Future<List<AutomationConfiguration>> _openRecoveryDialog(
  WidgetTester tester, {
  List<SubscriptionGroup>? groups,
  String selectedId = 'a',
  Map<String, Object?> snapshot = const {},
  Size size = const Size(1200, 900),
  double textScale = 1.0,
}) async {
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final saves = <AutomationConfiguration>[];
  await tester.pumpWidget(
    MaterialApp(
      home: Builder(
        builder: (c) => TextButton(
          onPressed: () => showDialog<void>(
            context: c,
            builder: (c) => MediaQuery(
              data: MediaQuery.of(
                c,
              ).copyWith(textScaler: TextScaler.linear(textScale)),
              child: ConnectionRecoveryDialog(
                groups: groups ?? fixtureSubscriptions.subscriptions,
                selectedId: selectedId,
                snapshot: snapshot,
                save: (cfg) async => saves.add(cfg),
              ),
            ),
          ),
          child: const Text('Open'),
        ),
      ),
    ),
  );
  await _tap(tester, find.text('Open'));
  return saves;
}

void _expectCfg(
  AutomationConfiguration c,
  AutomationSelectionPolicy p,
  List<String> ids, {
  bool enabled = true,
}) => expect([c.enabled, c.policy, c.nodeIds], [enabled, p, ids]);

List<(String, String, int, String)> _targetTuples(List<AutomationTarget> l) => [
  for (final t in l) (t.id, t.url, t.expectedStatus, t.expectedBody),
];

SubscriptionNode _vpnNode(
  String id,
  String name, {
  ParsedServerLocation? location,
}) => SubscriptionNode(
  id: id,
  name: name,
  protocol: 'VLESS',
  transport: 'tcp',
  security: 'tls',
  selected: false,
  location: location,
);

SubscriptionGroup _groupWith(SubscriptionNode extra) {
  final g = fixtureSubscriptions.subscriptions.single;
  return SubscriptionGroup(
    id: g.id,
    name: g.name,
    status: g.status,
    nodes: [...g.nodes, extra],
  );
}

T _widget<T extends Widget>(WidgetTester t, String k) =>
    t.widget<T>(find.byKey(ValueKey(k)));

Future<void> _tap(WidgetTester t, Finder f) async {
  await t.ensureVisible(f);
  await t.tap(f);
  await t.pumpAndSettle();
}

Future<void> _tapKey(WidgetTester t, String k) =>
    _tap(t, find.byKey(ValueKey(k)));

Future<void> _tapText(WidgetTester t, String s) => _tap(t, find.text(s));

Future<void> _enterKey(WidgetTester t, String k, String v) async {
  final f = find.byKey(ValueKey(k));
  await t.ensureVisible(f);
  await t.enterText(f, v);
  await t.pumpAndSettle();
}

Map<String, Object?> _recoverySnapshot({
  bool enabled = true,
  String policy = 'orderedFallback',
  List<String> nodes = const ['a', 'b'],
  List<Map<String, Object?>>? targets,
  bool? policySupported,
}) => {
  'policySupported': ?policySupported,
  'configuration': {
    'enabled': enabled,
    'policy': policy,
    'nodeIDs': nodes,
    'targets': ?targets,
  },
};

Future<void> _addBackupsInDialog(WidgetTester t, List<String> ids) async {
  await _tapKey(t, 'recovery-add-backup');
  for (final id in ids) await _tapKey(t, 'backup:$id');
  await _tapText(t, 'Done');
}

void main() {
  testWidgets('retry discards the previous group exit without a stop event', (
    tester,
  ) async {
    final control = FakeTunnelControl()..phase = 'connected';
    control.automation['core'] = {'activeNodeID': 'b', 'switches': 1};
    control.onPing = (id) async => PingResult(
      nodeId: id,
      status: 'success',
      latencyMs: 40,
      timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
      exitIP: '203.0.113.7',
      exitCountry: 'DE',
    );
    await start(tester, control, true);
    Future<void> servers() async {
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      await showSubscription(tester, 'Fixture');
    }

    await servers();
    await serverMenu(tester, 'b', 'Check exit');
    final previous = find.textContaining('203.0.113.7');
    expect(previous, findsOneWidget);
    await closeSettings(tester);
    await openTroubleshoot(tester);
    final selection = Completer<NodeSelectionResult>();
    control.onSelect = () => selection.future;
    await tester.tap(find.text('Retry selected server'));
    await tester.pump();
    expect(control.selectedIDs, ['a']);
    expect(control.disconnectCalls, 1);
    selection.complete(
      NodeSelectionResult(state: control.phase, subscriptions: control.snapshot),
    );
    await tester.pumpAndSettle();
    expect(control.connectCalls, 1);
    await tester.tap(find.text('Close'));
    await tester.pumpAndSettle();
    await servers();
    expect(find.byKey(const ValueKey('node:b')), findsOneWidget);
    expect(previous, findsNothing);
    await tester.pumpWidget(const SizedBox());
  });

  test('diagnostics preserve Linux platform identity', () {
    final report = connectionDiagnostics(
      platform: 'linux',
      state: 'disconnected',
      provider: const {},
      automation: const {},
    );
    expect(report['platform'], 'linux');
  });

  test('diagnostics and error copy retain cause without native secrets', () {
    const secret = 'https://private-secret.example/token';
    final report = connectionDiagnostics(
      platform: 'windows',
      state: secret,
      provider: {
        'endpoint': secret,
        'generation': 3,
        'memoryBytes': secret,
        'counters': {'uplinkBytes': 12, 'destination': secret},
      },
      automation: {
        'policy': secret,
        'status': secret,
        'configuration': {
          'targets': [secret],
        },
        'attempts': 2,
      },
      issueCodes: ['permission_denied', secret],
    );
    expect(jsonEncode(report), isNot(contains(secret)));
    expect(report['state'], 'unavailable');
    expect((report['provider']! as Map)['generation'], 3);
    expect(report['recentIssues'], ['permission_denied', 'operation_failed']);
    final denied = ConnectionIssue.from(
      PlatformException(code: 'elevation_denied', message: secret),
    );
    expect(denied.description, contains('permission was denied'));
    expect(denied.description, isNot(contains(secret)));
    final dns = ConnectionIssue.from(
      PlatformException(
        code: 'operation_failed',
        details: {
          'diagnostics': {'code': 'target_dns_failed', 'host': secret},
        },
      ),
    );
    expect(dns.remedy, contains('DNS'));
    expect(dns.description, isNot(contains(secret)));
    final missing = ConnectionIssue.from(
      PlatformException(code: 'per_app_target_missing'),
    );
    expect(missing.description, contains('Per-app routing'));
  });

  // These used to read as "The connection operation failed", which names
  // neither the cause nor what to do.
  test('routing data and route failures name their cause and remedy', () {
    final generic = ConnectionIssue.forCode('operation_failed').description;
    final descriptions = <String>{};
    for (final (code, cause, remedy) in [
      ('assets_missing', 'geofiles are missing', 'Refresh routing data'),
      ('missing_geodata', 'lack codes', 'Refresh routing data'),
      (
        'invalid_route_enforcement',
        'Enforce tunnel routes needs specific included routes',
        'turn enforcement off',
      ),
      ('route_model_too_large', 'exceed 8 MB', 'Remove some rules'),
    ]) {
      final issue = ConnectionIssue.from(
        PlatformException(code: code, message: 'secret'),
      );
      expect(issue.description, isNot(generic), reason: code);
      expect(issue.message, contains(cause), reason: code);
      expect(issue.remedy, contains(remedy), reason: code);
      expect(issue.description, isNot(contains('secret')), reason: code);
      descriptions.add(issue.description);
    }
    expect(descriptions, hasLength(4));
  });

  // The Windows and Linux evidence export used to name these "operation
  // failed", while the window said what failed.
  test('each worded issue keeps its code in the evidence export', () {
    const worded = [
      'per_app_target_missing',
      'assets_missing',
      'missing_geodata',
      'route_model_too_large',
      'invalid_route_enforcement',
    ];
    for (final code in worded) {
      expect(ConnectionIssue.forCode(code).code, code, reason: code);
    }
    for (final code in {...supportIssueCodes, ...worded}) {
      expect(
        connectionDiagnostics(
          platform: 'windows',
          state: 'disconnected',
          provider: const {},
          automation: const {},
          issueCodes: [code],
        )['recentIssues'],
        [code],
        reason: code,
      );
    }
  });

  // N3-58: antivirus removed the helper's wintun.dll and the app blamed the server.
  // An adapter Wintun could not create (N6-03) sends the same code with its Windows
  // error, a 32-bit number of up to 10 digits.
  test('a Wintun failure names the driver and keeps its Windows error', () {
    final generic = ConnectionIssue.forCode('connection_failed').description;
    for (final code in [
      'vpn_wintun_failed_126',
      'vpn_wintun_failed',
      'vpn_wintun_failed_4294967295',
    ]) {
      for (final runtime in [true, false]) {
        expect(desktopFailureCode(code, runtime: runtime), code, reason: code);
      }
      final issue = ConnectionIssue.from(
        desktopError(desktopFailureCode(code, runtime: true)),
      );
      expect(issue.code, code);
      expect(issue.description, isNot(generic));
      expect(issue.message, contains('Wintun'));
      expect(issue.remedy, contains('Antivirus'));
      expect(issue.remedy, contains('Reinstall Elarni'));
      expect(issue.remedy, contains('System proxy mode'));
      expect(failureText(code), issue.description);
      expect(desktopError(code).message, issue.description);
      // The number reaches the evidence export.
      expect(
        connectionDiagnostics(
          platform: 'windows',
          state: 'disconnected',
          provider: const {},
          automation: const {},
          issueCodes: [issue.code],
        )['recentIssues'],
        [code],
      );
    }
    // Other helper failures, and anything that only starts like one, stay generic.
    for (final (code, runtime, expected) in [
      ('vpn_core_failed', true, 'connection_failed'),
      ('vpn_adapter_failed_5', true, 'connection_failed'),
      ('vpn_wintun_failed_', true, 'connection_failed'),
      ('vpn_wintun_failed_x', false, 'operation_failed'),
      (
        'vpn_wintun_failed_126 https://secret.example',
        true,
        'connection_failed',
      ),
      (null, true, 'connection_failed'),
    ]) {
      expect(
        desktopFailureCode(code, runtime: runtime),
        expected,
        reason: code,
      );
    }
    expect(
      connectionDiagnostics(
        platform: 'windows',
        state: 'disconnected',
        provider: const {},
        automation: const {},
        issueCodes: ['vpn_wintun_failed_126 https://secret.example'],
      )['recentIssues'],
      ['operation_failed'],
    );
    appLocale = const Locale('ru');
    addTearDown(() => appLocale = const Locale('en'));
    final russian = ConnectionIssue.forCode('vpn_wintun_failed_126');
    expect(russian.message, contains('Wintun'));
    expect(
      russian.description,
      isNot(ConnectionIssue.forCode('operation_failed').description),
    );
  });

  // F-26: Windows had reserved the default ports for Hyper-V, WSL or Docker,
  // and the failure said neither which port nor why.
  test('a local port bind error names why the port cannot be used', () {
    // WSAEACCES: an excluded port range.
    expect(listenerFailureReason(10013), 'reserved');
    // WSAEADDRINUSE, then Linux and macOS EADDRINUSE.
    for (final code in [10048, 98, 48])
      expect(listenerFailureReason(code), 'taken', reason: '$code');
    // No OS error (the Dart VM's own refusal), a low port, a missing address.
    for (final code in [null, -1, 13, 10049, 49])
      expect(listenerFailureReason(code), 'unavailable', reason: '$code');
    final error = desktopError(
      'listener_unavailable',
      listener: (port: 10890, reason: 'reserved'),
    );
    expect(error.code, 'listener_unavailable');
    expect(error.details, 10890);
    expect(error.message, 'reserved');
  });

  for (final windows in [false, true]) {
    testWidgets(
      'initial status failure does not invent a last-known state ($windows)',
      (tester) async {
        final control = FakeTunnelControl()
          ..onState = () async =>
              throw PlatformException(code: 'operation_failed');
        await start(tester, control, windows);
        expect(find.text('Connection status unavailable'), findsOneWidget);
        expect(find.textContaining('Last known state:'), findsNothing);
        expect(find.text('Disconnected'), findsNothing);
      },
    );

    testWidgets('status read failure preserves last-known state ($windows)', (
      tester,
    ) async {
      final control = FakeTunnelControl()..phase = 'connected';
      await start(tester, control, windows);
      expect(find.text('Connected'), findsOneWidget);
      await openTroubleshoot(tester);
      control.onState = () async =>
          throw PlatformException(code: 'operation_failed');
      await tester.tap(find.text('Refresh status'));
      await tester.pumpAndSettle();
      expect(find.text('Connection status unavailable'), findsWidgets);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      await closeSettings(tester);
      expect(find.text('Last known state: connected'), findsOneWidget);
      expect(find.text('Disconnected'), findsNothing);
      expect(control.disconnectCalls, 0);
    });

    testWidgets(
      'permission errors explain the remedy and permit same-server retry ($windows)',
      (tester) async {
        final control = FakeTunnelControl()
          ..onConnect = () async => throw PlatformException(
            code: 'elevation_denied',
            message: 'secret-password',
          );
        await start(tester, control, windows);
        await tester.tap(find.byKey(const Key('connection-toggle')));
        await tester.pumpAndSettle();
        expect(
          find.textContaining('VPN permission was denied.'),
          findsOneWidget,
        );
        expect(find.textContaining('secret-password'), findsNothing);
        expect(control.selectedIDs, isEmpty);
        await openTroubleshoot(tester);
        expect(
          tester
              .widget<OutlinedButton>(
                find.widgetWithText(OutlinedButton, 'Retry selected server'),
              )
              .onPressed,
          isNotNull,
        );
        // The dialog's button, above the Settings tile of the same name.
        await tester.tap(find.text('Export diagnostics').last);
        await tester.pumpAndSettle();
        expect(control.diagnosticExports, 1);
        expect(control.exportedIssueCodes, ['permission_denied']);
      },
    );

    testWidgets(
      'Stop owns the final state after a late connect reply ($windows)',
      (tester) async {
        final reply = Completer<String>();
        final control = FakeTunnelControl()..onConnect = () => reply.future;
        await start(tester, control, windows);
        await tester.tap(find.byKey(const Key('connection-toggle')));
        await tester.pump();
        await tester.tap(find.byKey(const Key('connection-toggle')));
        await tester.pumpAndSettle();
        expect(control.disconnectCalls, 1);
        reply.complete('connected');
        await tester.pumpAndSettle();
        expect(find.text('Disconnected'), findsOneWidget);
        expect(find.text('Connected'), findsNothing);
      },
    );

    testWidgets('a live reserve owns the health check ($windows)', (tester) async {
      final control = FakeTunnelControl()..phase = 'connected';
      control.automation['core'] = {'activeNodeID': 'b', 'switches': 1};
      await start(tester, control, windows);
      control.onPing = (id) async => PingResult(
        nodeId: id,
        status: 'success',
        latencyMs: 10,
        timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
      );
      await openTroubleshoot(tester);
      await tester.tap(find.text('Check connection'));
      await tester.pumpAndSettle();
      expect(control.pingCalls.last.nodeId, 'b');
      expect(find.textContaining('Connection check passed'), findsWidgets);
      expect(control.snapshot.selectedNodeId, 'a');
    });

    testWidgets(
      'retry restarts the selected server after a failed check ($windows)',
      (tester) async {
        final control = FakeTunnelControl()..phase = 'connected';
        await start(tester, control, windows);
        control.onPing = (_) async =>
            throw PlatformException(code: 'automation_healthFailure');
        await openTroubleshoot(tester);
        await tester.tap(find.text('Check connection'));
        await tester.pumpAndSettle();
        expect(find.textContaining('Connection check failed'), findsWidgets);
        await tester.tap(find.text('Retry selected server'));
        await tester.pumpAndSettle();
        expect(control.disconnectCalls, 1);
        expect(control.selectedIDs, ['a']);
        expect(control.connectCalls, 1);
        expect(find.text('Connection: Connected'), findsOneWidget);
      },
    );

    testWidgets(
      'checks are explicit and late success cannot survive Stop ($windows)',
      (tester) async {
        final control = FakeTunnelControl()..phase = 'connected';
        await start(tester, control, windows);
        expect(find.text('Connection has not been checked'), findsOneWidget);
        final reply = Completer<PingResult>();
        control.onPing = (_) => reply.future;
        await openTroubleshoot(tester);
        await tester.tap(find.text('Check connection'));
        await tester.pump();
        expect(control.pingCalls.last.protocol, 'activeProxy');
        await tester.tap(find.text('Close'));
        await tester.pumpAndSettle();
        await closeSettings(tester);
        await tester.tap(find.byKey(const Key('connection-toggle')));
        await tester.pumpAndSettle();
        reply.complete(
          const PingResult(
            nodeId: 'a',
            status: 'ok',
            latencyMs: 10,
            timestamp: 1,
          ),
        );
        await tester.pumpAndSettle();
        expect(find.textContaining('Connection check passed'), findsNothing);
        expect(control.disconnectCalls, 1);
      },
    );

    testWidgets(
      'switch on saves same-server default, adding backup saves default pair ($windows)',
      (tester) async {
        final control = FakeTunnelControl();
        await start(tester, control, windows);
        await openRecovery(tester);
        await _tapKey(tester, 'recovery-enabled');
        await _tapText(tester, 'Save');
        final first = control.recoverySaves.single;
        _expectCfg(first, AutomationSelectionPolicy.fixed, ['a']);
        expect(_targetTuples(first.targets), [
          ('target1', defaultRecoveryPrimaryTarget.url, 204, ''),
        ]);
        expect(control.connectCalls, 0);

        await openRecovery(tester);
        await _addBackupsInDialog(tester, ['b']);
        await _tapText(tester, 'Save');
        final second = control.recoverySaves.last;
        _expectCfg(second, AutomationSelectionPolicy.orderedFallback, [
          'a',
          'b',
        ]);
        expect(_targetTuples(second.targets), [
          ('target1', defaultRecoveryPrimaryTarget.url, 204, ''),
          ('target2', defaultRecoverySecondTarget.url, 204, ''),
        ]);
        expect(tester.takeException(), isNull);
      },
    );
  }

  test('resolveRecoveryTargets follows every SPEC rule', () {
    AutomationTarget t(String url, [int s = 204, String b = '']) =>
        AutomationTarget(id: 'x', url: url, expectedStatus: s, expectedBody: b);
    const p1 = defaultRecoveryPrimaryTarget, p2 = defaultRecoverySecondTarget;
    final custom = t('https://fixture.example/check', 200, 'ok');
    final saved2 = t('https://two.example/health', 201, 'alive');
    final cfOwn = t('https://CP.CLOUDFLARE.COM./ping');
    final sameHost = t('https://TWO.EXAMPLE./other');

    expect(recoveryTargetsAreAutomatic(const []), isTrue);
    expect(recoveryTargetsAreAutomatic(const [p1]), isTrue);
    expect(recoveryTargetsAreAutomatic(const [p1, p2]), isTrue);
    expect(recoveryTargetsAreAutomatic([t(p1.url, 200)]), isFalse);
    expect(recoveryTargetsAreAutomatic([p1, saved2]), isFalse);

    void check(
      bool own,
      AutomationTarget? typed,
      List<AutomationTarget> saved,
      bool backups,
      List<AutomationTarget> want,
    ) {
      final got = resolveRecoveryTargets(
        ownAddress: own,
        typedTarget: typed,
        savedTargets: saved,
        hasBackups: backups,
      );
      expect(_targetTuples(got), [
        for (final (i, w) in want.indexed)
          ('target${i + 1}', w.url, w.expectedStatus, w.expectedBody),
      ]);
    }

    check(false, null, const [], false, [p1]);
    check(false, null, const [], true, [p1, p2]);
    check(true, custom, const [p1, p2], false, [custom]);
    check(true, custom, const [], true, [custom, p2]);
    check(true, cfOwn, const [], true, [cfOwn, p1]);
    check(true, custom, [custom, saved2], false, [custom, saved2]);
    check(true, custom, [custom, saved2], true, [custom, saved2]);
    check(true, sameHost, [custom, saved2], false, [sameHost]);
    check(true, sameHost, [custom, saved2], true, [sameHost, p2]);
  });

  testWidgets('fastest backup saves and reloads lowestLatency', (tester) async {
    const lowest = AutomationSelectionPolicy.lowestLatency;
    final saves = await _openRecoveryDialog(tester);
    await _tapKey(tester, 'recovery-enabled');
    expect(find.byKey(const Key('recovery-fastest')), findsNothing);
    await _addBackupsInDialog(tester, ['b']);
    await _tapKey(tester, 'recovery-fastest');
    await _tapText(tester, 'Save');
    _expectCfg(saves.single, lowest, ['a', 'b']);

    final reloaded = await _openRecoveryDialog(
      tester,
      snapshot: _recoverySnapshot(policy: 'lowestLatency'),
    );
    expect(_widget<ElarniSwitchTile>(tester, 'recovery-fastest').value, isTrue);
    await _tapText(tester, 'Save');
    _expectCfg(reloaded.single, lowest, ['a', 'b']);
  });

  testWidgets('own address adds Cloudflare or gstatic second target', (
    tester,
  ) async {
    const p1 = defaultRecoveryPrimaryTarget, p2 = defaultRecoverySecondTarget;
    for (final (url, host, second) in [
      ('https://fixture.example/check', 'cp.cloudflare.com', p2.url),
      ('https://cp.cloudflare.com/ping', 'www.gstatic.com', p1.url),
    ]) {
      final saves = await _openRecoveryDialog(tester);
      await _tapKey(tester, 'recovery-enabled');
      await _addBackupsInDialog(tester, ['b']);
      await _tapKey(tester, 'recovery-checks');
      await _tapKey(tester, 'recovery-check-own');
      await _enterKey(tester, 'recovery-url:0', url);
      expect(
        find.text('Second check, added automatically: $host'),
        findsOneWidget,
      );
      await _tapText(tester, 'Save');
      expect(saves.single.targets.map((t) => (t.id, t.url)), [
        ('target1', url),
        ('target2', second),
      ]);
    }
  });

  testWidgets('saved custom targets stay until Automatic is chosen', (
    tester,
  ) async {
    Map<String, Object?> tMap(String u, int s, String b) => {
      'url': u,
      'expectedStatus': s,
      'expectedBody': b,
    };
    final snapshot = _recoverySnapshot(
      targets: [
        tMap('https://one.example/check', 200, 'one'),
        tMap('https://two.example/check', 201, 'two'),
      ],
    );
    final saves = await _openRecoveryDialog(tester, snapshot: snapshot);
    expect(find.text('My own address'), findsOneWidget);
    expect(find.byKey(const ValueKey('recovery-url:0')), findsNothing);
    await _tapKey(tester, 'recovery-checks');
    expect(find.text('Second check: two.example'), findsOneWidget);
    await _tapText(tester, 'Save');
    expect(_targetTuples(saves.single.targets), [
      ('target1', 'https://one.example/check', 200, 'one'),
      ('target2', 'https://two.example/check', 201, 'two'),
    ]);

    final autoSaves = await _openRecoveryDialog(tester, snapshot: snapshot);
    await _tapKey(tester, 'recovery-checks');
    await _tapKey(tester, 'recovery-check-auto');
    await _tapText(tester, 'Save');
    expect(_targetTuples(autoSaves.single.targets), [
      ('target1', defaultRecoveryPrimaryTarget.url, 204, ''),
      ('target2', defaultRecoverySecondTarget.url, 204, ''),
    ]);
  });

  testWidgets('move up and remove update backup nodeIds', (tester) async {
    final saves = await _openRecoveryDialog(
      tester,
      groups: [_groupWith(_vpnNode('c', 'Node C'))],
      snapshot: _recoverySnapshot(nodes: const ['a', 'b', 'c']),
    );
    expect(_widget<IconButton>(tester, 'backup-up:b').onPressed, isNull);
    expect(_widget<IconButton>(tester, 'backup-down:c').onPressed, isNull);
    await _tapKey(tester, 'backup-up:c');
    await _tapKey(tester, 'backup-remove:b');
    await _tapText(tester, 'Save');
    expect(saves.single.nodeIds, ['a', 'c']);
  });

  testWidgets('unsupported routing allows same-server save at 1.5x text', (
    tester,
  ) async {
    final saves = await _openRecoveryDialog(
      tester,
      size: const Size(800, 700),
      textScale: 1.5,
      snapshot: _recoverySnapshot(policySupported: false),
    );
    expect(
      find.textContaining('Automatic traffic checks do not support'),
      findsOneWidget,
    );
    // On macOS recovery needs Include all networks: the Strict level.
    expect(
      find.textContaining('the kill switch set to Strict'),
      findsOneWidget,
    );
    expect(_widget<ListTile>(tester, 'recovery-add-backup').enabled, isFalse);
    final saveBtn = find.widgetWithText(FilledButton, 'Save');
    expect(tester.widget<FilledButton>(saveBtn).onPressed, isNull);
    await _tapKey(tester, 'backup-remove:b');
    await _tapText(tester, 'Save');
    _expectCfg(saves.single, AutomationSelectionPolicy.fixed, ['a']);
    expect(tester.takeException(), isNull);
  });

  // The dialog is its own route; a Connect from the tray must still disable its Retry.
  testWidgets('Troubleshoot follows a Connect started from the tray', (
    tester,
  ) async {
    final reply = Completer<String>();
    final control = FakeTunnelControl()
      ..phase = 'prepared'
      ..onConnect = () => reply.future;
    await start(tester, control, true);
    await openTroubleshoot(tester);
    const channel = DesktopIntegration.channel;
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      channel.name,
      channel.codec.encodeMethodCall(const MethodCall('action', 'connect')),
      null,
    );
    await tester.pump();
    expect(control.connectCalls, 1);
    expect(
      tester
          .widget<OutlinedButton>(
            find.widgetWithText(OutlinedButton, 'Retry selected server'),
          )
          .onPressed,
      isNull,
    );
    reply.complete('connected');
    await tester.pumpAndSettle();
    expect(control.connectCalls, 1);
  });

  testWidgets(
    'backup picker skips Telegram proxies, groups subscriptions and tracks Russian entries',
    (tester) async {
      final saves = await _openRecoveryDialog(
        tester,
        size: const Size(1200, 1400),
        groups: [
          _groupWith(
            const SubscriptionNode(
              id: 'telegram',
              name: 'Telegram proxy',
              protocol: 'MTProto',
              transport: 'Telegram',
              security: 'MTProto',
              selected: false,
              format: 'telegram',
            ),
          ),
          SubscriptionGroup(
            id: 'second',
            name: 'Second provider',
            status: 'ready',
            nodes: [
              _vpnNode(
                'relay',
                '🇷🇺 Moscow relay',
                location: const ParsedServerLocation(
                  code: 'RU',
                  russianEntry: true,
                  displayName: 'Moscow relay',
                ),
              ),
              _vpnNode(
                'chain',
                'RU → NL',
                location: const ParsedServerLocation(
                  code: 'RU',
                  russianEntry: true,
                  displayName: 'RU → NL',
                ),
              ),
              _vpnNode(
                'us',
                'US New York',
                location: const ParsedServerLocation(
                  code: 'US',
                  displayName: 'US New York',
                ),
              ),
            ],
          ),
        ],
      );
      await _tapKey(tester, 'recovery-enabled');
      await _tapKey(tester, 'recovery-add-backup');
      expect(find.byKey(const ValueKey('backup:b')), findsOneWidget);
      expect(find.byKey(const ValueKey('backup:telegram')), findsNothing);
      expect(find.text('Second provider'), findsOneWidget);
      await _enterKey(tester, 'recovery-backup-search', 'moscow');
      expect(find.byKey(const ValueKey('backup:relay')), findsOneWidget);
      expect(find.byKey(const ValueKey('backup:us')), findsNothing);
      await _enterKey(tester, 'recovery-backup-search', '');
      for (final id in ['relay', 'b', 'chain', 'us']) {
        await _tapKey(tester, 'backup:$id');
      }
      await _tapText(tester, 'Done');
      expect(find.textContaining('TCP 443 backups go first'), findsOneWidget);
      await _tapText(tester, 'Save');
      expect(saves.single.subscriptionId, 'group');
      expect(saves.single.nodeIds, ['a', 'relay', 'b', 'chain', 'us']);
      expect(saves.single.russianEntryNodeIds, ['relay', 'chain']);
      expect(saves.single.toMap()['russianEntryNodeIDs'], ['relay', 'chain']);
    },
  );

  // macOS: under routing rules the app checks no server itself, but the tunnel's
  // core still moves between the servers that share the rules. The dialog saves
  // backups then, and says which part does not work.
  testWidgets('routing rules leave backups to the tunnel and say so', (
    tester,
  ) async {
    final saves = await _openRecoveryDialog(
      tester,
      size: const Size(800, 900),
      snapshot: const {'policySupported': true, 'checksSupported': false},
    );
    expect(
      find.text(
        'With routing rules the app does not check traffic itself. The tunnel '
        'still moves to a backup server that has the same rules.',
      ),
      findsOneWidget,
    );
    await _tapKey(tester, 'recovery-enabled');
    await _addBackupsInDialog(tester, ['b']);
    await _tapText(tester, 'Save');
    _expectCfg(saves.single, AutomationSelectionPolicy.orderedFallback, [
      'a',
      'b',
    ]);
  });

  testWidgets('invalid own address shows error and does not save', (
    tester,
  ) async {
    final saves = await _openRecoveryDialog(tester);
    await _tapKey(tester, 'recovery-enabled');
    await _tapKey(tester, 'recovery-checks');
    await _tapKey(tester, 'recovery-check-own');
    const err =
        'Enter a valid check URL and a successful HTTP status for target 1.';
    for (final (url, status) in [
      ('ftp://invalid.example', '204'),
      ('https://valid.example/check', '404'),
    ]) {
      await _enterKey(tester, 'recovery-url:0', url);
      await _enterKey(tester, 'recovery-status:0', status);
      await _tapText(tester, 'Save');
      expect(find.text(err), findsOneWidget);
      expect(saves, isEmpty);
    }
  });

  testWidgets('switching recovery off preserves saved plan', (tester) async {
    const custom = {
      'id': 'custom_health',
      'url': 'https://one.example/check',
      'expectedStatus': 200,
      'expectedBody': 'ok',
    };
    for (final (name, policy, targets, want) in [
      (
        'orderedFallback',
        AutomationSelectionPolicy.orderedFallback,
        const [
          {
            'id': 'gstatic',
            'url': 'https://www.gstatic.com/generate_204',
            'expectedStatus': 204,
          },
          {
            'id': 'cloudflare',
            'url': 'https://cp.cloudflare.com/generate_204',
            'expectedStatus': 204,
          },
        ],
        const [
          ('gstatic', 'https://www.gstatic.com/generate_204', 204, ''),
          ('cloudflare', 'https://cp.cloudflare.com/generate_204', 204, ''),
        ],
      ),
      (
        'lowestLatency',
        AutomationSelectionPolicy.lowestLatency,
        const [custom],
        const [('custom_health', 'https://one.example/check', 200, 'ok')],
      ),
    ]) {
      final saves = await _openRecoveryDialog(
        tester,
        snapshot: _recoverySnapshot(policy: name, targets: targets),
      );
      await _tapKey(tester, 'recovery-enabled');
      expect(find.byKey(const Key('recovery-add-backup')), findsNothing);
      await _tapText(tester, 'Save');
      _expectCfg(saves.single, policy, ['a', 'b'], enabled: false);
      expect(_targetTuples(saves.single.targets), want);
    }
  });

  testWidgets('editing plan before switching off saves edits', (tester) async {
    final saves = await _openRecoveryDialog(
      tester,
      groups: [_groupWith(_vpnNode('c', 'Node C'))],
      snapshot: _recoverySnapshot(
        targets: const [
          {
            'url': 'https://one.example/check',
            'expectedStatus': 200,
            'expectedBody': 'one',
          },
        ],
      ),
    );
    await _addBackupsInDialog(tester, ['c']);
    await _tapKey(tester, 'recovery-fastest');
    await _tapKey(tester, 'recovery-checks');
    await _enterKey(tester, 'recovery-url:0', 'https://edited.example/health');
    await _tapKey(tester, 'recovery-enabled');
    await _tapText(tester, 'Save');
    _expectCfg(saves.single, AutomationSelectionPolicy.lowestLatency, [
      'a',
      'b',
      'c',
    ], enabled: false);
    expect(_targetTuples(saves.single.targets), [
      ('target1', 'https://edited.example/health', 200, 'one'),
      ('target2', defaultRecoverySecondTarget.url, 204, ''),
    ]);
  });

  testWidgets('switching off with invalid custom url keeps saved targets', (
    tester,
  ) async {
    const saved = {
      'id': 'custom_saved',
      'url': 'https://one.example/check',
      'expectedStatus': 200,
      'expectedBody': 'one',
    };
    final longUrl = 'https://one.example/${'a' * 4100}';
    final longBody = 'b' * 4100;
    for (final (badUrl, badBody) in [
      ('', 'one'),
      ('ftp://bad.example', 'one'),
      (longUrl, 'one'),
      ('https://one.example:999999999999999999999999/check', 'one'),
      ('https://one.example/check', longBody),
    ]) {
      final saves = await _openRecoveryDialog(
        tester,
        snapshot: _recoverySnapshot(targets: const [saved]),
      );
      await _tapKey(tester, 'recovery-checks');
      await _enterKey(tester, 'recovery-url:0', badUrl);
      final bodyField = find.byType(TextField).last;
      await tester.ensureVisible(bodyField);
      await tester.enterText(bodyField, badBody);
      await tester.pump();
      await _tapKey(tester, 'recovery-enabled');
      await _tapText(tester, 'Save');
      _expectCfg(saves.single, AutomationSelectionPolicy.orderedFallback, [
        'a',
        'b',
      ], enabled: false);
      expect(_targetTuples(saves.single.targets), [
        ('custom_saved', 'https://one.example/check', 200, 'one'),
      ]);
    }
  });

  testWidgets('switching off prunes deleted and telegram servers', (
    tester,
  ) async {
    const tg = SubscriptionNode(
      id: 'telegram',
      name: 'Telegram',
      protocol: 'MTProto',
      transport: 'Telegram',
      security: 'MTProto',
      selected: false,
      format: 'telegram',
    );
    final saves = await _openRecoveryDialog(
      tester,
      groups: [_groupWith(tg)],
      snapshot: _recoverySnapshot(
        policy: 'lowestLatency',
        nodes: const ['a', 'deleted', 'telegram', 'b'],
        targets: const [
          {'url': 'https://one.example/check', 'expectedStatus': 200},
        ],
      ),
    );
    await _tapKey(tester, 'recovery-enabled');
    await _tapText(tester, 'Save');
    _expectCfg(saves.single, AutomationSelectionPolicy.lowestLatency, [
      'a',
      'b',
    ], enabled: false);
    expect(_targetTuples(saves.single.targets), [
      ('target1', 'https://one.example/check', 200, ''),
    ]);
  });

  testWidgets('a saved fixed plan does not treat its old server as a backup', (
    tester,
  ) async {
    final saves = await _openRecoveryDialog(
      tester,
      selectedId: 'b',
      snapshot: _recoverySnapshot(
        enabled: false,
        policy: 'fixed',
        nodes: const ['a'],
      ),
    );
    await _tapKey(tester, 'recovery-enabled');
    expect(find.byKey(const ValueKey('backup-remove:a')), findsNothing);
    await _tapText(tester, 'Save');
    _expectCfg(saves.single, AutomationSelectionPolicy.fixed, ['b']);
  });

  testWidgets('a connection the app cannot check under routing rules says so', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..phase = 'connected'
      ..automation = {
        'enabled': true,
        'policy': 'orderedFallback',
        'policySupported': true,
        'checksSupported': false,
        'status': 'connectedUnchecked',
      };
    await start(tester, control, false);
    expect(
      find.text('Automatic traffic checks unavailable for this routing setup'),
      findsOneWidget,
    );
  });

  testWidgets('whitelist mode shows under the automatic check', (tester) async {
    final control = FakeTunnelControl()
      ..phase = 'connected'
      ..automation = {
        'enabled': true,
        'policy': 'orderedFallback',
        'policySupported': true,
        'status': 'healthy',
        'healthNodeID': 'a',
        'healthAgeSeconds': 5,
        'whitelistMode': true,
      };
    await start(tester, control, false);
    expect(
      find.text(
        'Latest automatic check passed\nWhitelist mode: Russian-entry servers first',
      ),
      findsOneWidget,
    );
  });
}
