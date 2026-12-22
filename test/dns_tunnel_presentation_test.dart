import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/connection_support.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/tunnel_channel.dart';
import 'elarni_app_test.dart'
    show closeSettings, openSettings, openTroubleshoot, reveal, selectCategory;
import 'support/fake_tunnel_control.dart';
import 'support/subscriptions_page.dart' show serverMenu;

// Windows and Linux learn that a server is a DNS tunnel (XDNS) from the domain's
// xdnsResolver endpoints (probe_lanes_test.dart); macOS's subscription store
// sends the same dnsTunnel key. The window adds that to the server's transport
// summary, and a check that names no outbound, which is every check the window
// runs, claims nothing for such a server.

const _desktops = [
  TargetPlatform.windows,
  TargetPlatform.linux,
  TargetPlatform.macOS,
];

// No city in it: a located server would be listed under its country.
const _longName =
    'Provider server with the very long name its provider chose for it';

SubscriptionSnapshot _fixture({String selected = 'x'}) => SubscriptionSnapshot(
  selectedNodeId: selected,
  subscriptions: [
    SubscriptionGroup(
      id: 'provider',
      name: 'Provider',
      status: 'ready',
      nodes: [
        SubscriptionNode(
          id: 'x',
          name: _longName,
          protocol: 'VLESS',
          transport: 'kcp',
          security: 'tls',
          dnsTunnel: true,
          selected: selected == 'x',
          configurationRevision: 'rx',
        ),
        // The same transport without XDNS.
        SubscriptionNode(
          id: 'k',
          name: 'Plain mKCP server',
          protocol: 'VLESS',
          transport: 'kcp',
          security: 'tls',
          selected: selected == 'k',
          configurationRevision: 'rk',
        ),
      ],
    ),
  ],
);

const _unverified = 'Checks can’t verify this DNS tunnel connection';
// Any test the backend refuses for it: none suggests another, which could not
// verify it either.
const _refused = 'Skipped: this test can’t verify a DNS tunnel server.';
const _ordinaryRefused =
    'Skipped: Direct TCP is not supported by this endpoint’s transport. '
    'Use Proxy testing.';

PingResult _check(String id, {String status = 'success'}) => PingResult(
  nodeId: id,
  status: status,
  latencyMs: 40,
  timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
  configurationRevision: 'r$id',
  protocol: 'activeProxy',
);

Future<FakeTunnelControl> _pump(
  WidgetTester tester,
  TargetPlatform platform, {
  String selected = 'x',
  String phase = 'connected',
  String? liveness,
  Map<String, Object?>? automation,
  Size size = const Size(1280, 900),
}) async {
  final control = FakeTunnelControl()
    ..snapshot = _fixture(selected: selected)
    ..phase = phase
    ..liveness = liveness;
  if (automation != null) control.automation = automation;
  await tester.binding.setSurfaceSize(size);
  addTearDown(() => tester.binding.setSurfaceSize(null));
  await tester.pumpWidget(
    ElarniApp(
      tunnelControl: control,
      windows: platform == TargetPlatform.windows,
      linux: platform == TargetPlatform.linux,
    ),
  );
  await tester.pumpAndSettle();
  return control;
}

String _health(WidgetTester tester) =>
    tester.widget<Text>(find.byKey(const Key('connection-health'))).data!;

void main() {
  for (final platform in _desktops) {
    testWidgets(
      'the transport summary names the DNS tunnel for its own server on ${platform.name}',
      (tester) async {
        final semantics = tester.ensureSemantics();
        await _pump(tester, platform, phase: 'disconnected');
        String tooltip(String id) => tester
            .widget<Tooltip>(
              find
                  .ancestor(
                    of: find.byKey(ValueKey('ping:$id')),
                    matching: find.byType(Tooltip),
                  )
                  .first,
            )
            .message!;
        expect(find.text('kcp · tls · DNS tunnel'), findsOneWidget);
        // Ordinary mKCP keeps its summary.
        await reveal(tester, find.byKey(const ValueKey('node:k')));
        expect(find.text('kcp · tls'), findsOneWidget);
        expect(
          tooltip('x').split('\n').first,
          'VLESS · kcp · tls · DNS tunnel',
        );
        expect(tooltip('k').split('\n').first, 'VLESS · kcp · tls');
        // A screen reader hears it with the row.
        expect(
          find.bySemanticsLabel(RegExp('kcp · tls · DNS tunnel')),
          findsWidgets,
        );
        // A long name and the qualifier fit a phone-sized window.
        await tester.binding.setSurfaceSize(const Size(390, 844));
        await tester.pumpAndSettle();
        await reveal(tester, find.text('kcp · tls · DNS tunnel'));
        expect(find.text('kcp · tls · DNS tunnel'), findsOneWidget);
        expect(tester.takeException(), isNull);
        semantics.dispose();
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'core selection alone cannot verify a DNS tunnel on ${platform.name}',
      (tester) async {
        for (final selected in ['x', 'k']) {
          await _pump(
            tester,
            platform,
            selected: selected,
            automation: {
              'enabled': true,
              'status': 'selected',
              'healthNodeID': selected,
              'healthAgeSeconds': 1,
            },
          );
          expect(
            _health(tester),
            selected == 'x' ? _unverified : 'Latest automatic check passed',
          );
          await tester.pumpWidget(const SizedBox());
        }
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'a provider group qualifies the check of the server the core runs, not the selected entry, on ${platform.name}',
      (tester) async {
        for (final (selected, active) in [('x', 'k'), ('k', 'x')]) {
          final core = {'activeNodeID': active, 'switches': 1};
          await _pump(
            tester,
            platform,
            selected: selected,
            automation: {
              'enabled': true,
              'status': 'selected',
              'healthNodeID': active,
              'healthAgeSeconds': 1,
              'core': core,
            },
          );
          expect(
            _health(tester),
            active == 'x' ? _unverified : 'Latest automatic check passed',
          );
          await tester.pumpWidget(const SizedBox());
          await _pump(
            tester,
            platform,
            selected: selected,
            liveness: 'ok',
            automation: {'core': core},
          );
          expect(
            _health(tester),
            active == 'x' ? _unverified : 'Traffic passes through the server',
          );
          await tester.pumpWidget(const SizedBox());
        }
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'Home keeps the VPN status and claims no passed check for a DNS tunnel on ${platform.name}',
      (tester) async {
        for (final selected in ['x', 'k']) {
          final tunnel = selected == 'x';
          final control = await _pump(
            tester,
            platform,
            selected: selected,
            liveness: 'ok',
            // What these platforms report for a DNS tunnel after a passing
            // check, which names no outbound: healthy, but no healthNodeID
            // (desktop_proxy_reconnect_test.dart).
            automation: {
              'enabled': true,
              'policySupported': true,
              'status': 'healthy',
            },
          );
          expect(
            tester.widget<Text>(find.byKey(const Key('connection-state'))).data,
            'Connected',
          );
          expect(
            _health(tester),
            tunnel ? _unverified : 'Traffic passes through the server',
          );
          expect(find.text('Latest automatic check passed'), findsNothing);

          // A check through the running tunnel: checking, then the result.
          final pending = Completer<PingResult>();
          control.onPing = (_) => pending.future;
          await openTroubleshoot(tester);
          await tester.tap(find.text('Check connection'));
          await tester.pump();
          expect(
            find.descendant(
              of: find.byType(AlertDialog),
              matching: find.text('Checking connection…'),
            ),
            findsOneWidget,
          );
          pending.complete(_check(selected));
          await tester.pumpAndSettle();
          expect(
            find.descendant(
              of: find.byType(AlertDialog),
              matching: tunnel
                  ? find.text(_unverified)
                  : find.textContaining('Connection check passed at'),
            ),
            findsOneWidget,
          );
          if (tunnel) {
            expect(
              find.textContaining('Connection check passed'),
              findsNothing,
            );
            expect(find.textContaining('Stale HTTP check'), findsNothing);
            for (final (status, label) in [
              ('healthFailure', 'Automatic connection check failed'),
              ('replacing', 'Recovery in progress…'),
            ]) {
              control.automation = {'enabled': true, 'status': status};
              await tester.pump(const Duration(seconds: 5));
              await tester.pumpAndSettle();
              expect(
                find.descendant(
                  of: find.byType(AlertDialog),
                  matching: find.text(label),
                ),
                findsOneWidget,
              );
            }
          }
          // A failed one is said as before.
          control.onPing = (id) async => _check(id, status: 'failed');
          await tester.tap(find.text('Check connection'));
          await tester.pumpAndSettle();
          expect(
            find.descendant(
              of: find.byType(AlertDialog),
              matching: find.textContaining('Connection check failed at'),
            ),
            findsOneWidget,
          );
          expect(tester.takeException(), isNull);
          await tester.pumpWidget(const SizedBox());
        }
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'a DNS tunnel shows degraded, recovering and failed states as other servers do on ${platform.name}',
      (tester) async {
        final macOS = platform == TargetPlatform.macOS;
        for (final (selected, phase, liveness, automation, state, health) in [
          // No liveness yet. Windows and Linux check it, by routing: not
          // checked. macOS checks a DNS tunnel through its own outbound or
          // not at all, and the window cannot tell which: unverified.
          (
            'x',
            'connected',
            null,
            null,
            'Connected',
            macOS ? _unverified : 'Connection has not been checked',
          ),
          // An ordinary server, even over mKCP, is not checked.
          (
            'k',
            'connected',
            null,
            null,
            'Connected',
            'Connection has not been checked',
          ),
          ('x', 'connected', 'noTraffic', null, 'Connected · no traffic', null),
          (
            'x',
            'connected',
            'stalled',
            null,
            'Connected · transfers cut off',
            'Connected, but this server’s network cuts transfers off. Pages '
                'will not load; choose another server.',
          ),
          (
            'x',
            'connected',
            'ok',
            <String, Object?>{'enabled': true, 'status': 'replacing'},
            'Connected',
            'Recovery in progress…',
          ),
          (
            'x',
            'connected',
            null,
            <String, Object?>{'enabled': true, 'status': 'healthFailure'},
            'Connected',
            'Automatic connection check failed',
          ),
          (
            'x',
            'connected',
            null,
            <String, Object?>{'enabled': true, 'policySupported': false},
            'Connected',
            'Automatic traffic checks unavailable for this routing setup',
          ),
          ('x', 'reconnecting', null, null, 'Reconnecting…', null),
          ('x', 'failed', null, null, 'Connection failed', null),
        ]) {
          await _pump(
            tester,
            platform,
            selected: selected,
            phase: phase,
            liveness: liveness,
            automation: automation,
          );
          final reason = '$selected $phase $liveness $automation';
          expect(
            tester.widget<Text>(find.byKey(const Key('connection-state'))).data,
            state,
            reason: reason,
          );
          if (health != null) expect(_health(tester), health, reason: reason);
          expect(find.text('Traffic passes through the server'), findsNothing);
          if (health != _unverified)
            expect(find.text(_unverified), findsNothing, reason: reason);
          await tester.pumpWidget(const SizedBox());
        }
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'obsolete desktop checks leave no failure on ${platform.name}',
      (tester) async {
        var control = await _pump(tester, platform, phase: 'disconnected');
        control.onPing = (_) async => throw PlatformException(code: 'stale_probe');
        await serverMenu(tester, 'x', 'Check exit');
        expect(find.text('Exit check failed'), findsNothing);
        final ping = find.byKey(const ValueKey('ping:x'));
        await reveal(tester, ping);
        await tester.tap(ping);
        await tester.pumpAndSettle();
        expect(find.descendant(of: ping, matching: find.text('Unavailable')), findsNothing);
        expect(find.text('Ping failed for this node.'), findsNothing);
        await tester.pumpWidget(const SizedBox());
        control = await _pump(tester, platform, selected: 'k');
        control.onPing = (_) async => throw PlatformException(code: 'stale_probe');
        await openTroubleshoot(tester);
        await tester.tap(find.text('Check connection'));
        await tester.pumpAndSettle();
        expect(find.textContaining('Connection check failed at'), findsNothing);
        expect(find.text('Checking connection…'), findsNothing);
        expect(find.text('Connection has not been checked'), findsWidgets);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'a refused DNS tunnel exit trace is distinct from failure on ${platform.name}',
      (tester) async {
        final control = await _pump(tester, platform, phase: 'disconnected');
        control.onPing = (_) async =>
            throw PlatformException(code: 'unsupported_ping_method');
        await serverMenu(tester, 'x', 'Check exit');
        expect(control.pingCalls.last.trace, isTrue);
        expect(find.text(_refused), findsOneWidget);
        expect(find.text('Exit check failed'), findsNothing);
        control.onPing = (_) async =>
            throw PlatformException(code: 'ping_failed');
        await serverMenu(tester, 'x', 'Check exit');
        expect(find.text(_refused), findsNothing);
        expect(find.text('Exit check failed'), findsOneWidget);
        control.onPing = (id) async => PingResult(
          nodeId: id,
          status: 'success',
          latencyMs: 40,
          timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          configurationRevision: 'old',
          exitIP: '203.0.113.7',
          exitCountry: 'DE',
        );
        await serverMenu(tester, 'x', 'Check exit');
        expect(find.textContaining('203.0.113.7'), findsNothing);
        expect(find.text('Exit check failed'), findsNothing);
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'every test refused for a DNS tunnel says why and suggests no other on ${platform.name}',
      (tester) async {
        final control = await _pump(tester, platform, phase: 'disconnected');
        // The backends refuse direct tests before they dial a resolver; plain
        // mKCP has no TCP handshake to time. A Proxy test can be refused too.
        control.onPing = (_) async =>
            throw PlatformException(code: 'unsupported_ping_method');
        Future<String> ping(
          String id, {
          bool icmp = false,
          String row = 'Skipped',
        }) async {
          final button = find.byKey(ValueKey('ping:$id'));
          await reveal(tester, button);
          await tester.tap(button);
          await tester.pumpAndSettle();
          if (icmp) {
            await tester.tap(
              find.widgetWithText(ElarniDangerButton, 'Continue'),
            );
            await tester.pumpAndSettle();
          }
          expect(
            find.descendant(of: button, matching: find.text(row)),
            findsOneWidget,
          );
          await tester.drag(
            find.byType(Scrollable).first,
            const Offset(0, 5000),
          );
          await tester.pumpAndSettle();
          return find
              .textContaining(RegExp('^(Skipped: |Ping failed)'))
              .evaluate()
              .map((element) => (element.widget as Text).data!)
              .single;
        }

        Future<void> choose(String from, String to) async {
          await openSettings(tester);
          await selectCategory(tester, SettingsCategory.ping);
          await reveal(tester, find.text(from));
          await tester.tap(find.text(from));
          await tester.pumpAndSettle();
          await tester.tap(find.text(to).last);
          await tester.pumpAndSettle();
          await closeSettings(tester);
        }

        expect(await ping('x'), _refused);
        expect(await ping('k'), _ordinaryRefused);
        await choose('Direct TCP', 'Direct ICMP');
        expect(await ping('x', icmp: true), _refused);
        expect(
          (control.pingCalls.last.nodeId, control.pingCalls.last.protocol),
          ('x', 'icmp'),
        );
        await choose('Direct ICMP', 'Proxy');
        expect(await ping('x'), _refused);
        expect(
          (control.pingCalls.last.nodeId, control.pingCalls.last.protocol),
          ('x', 'proxy'),
        );
        // A Proxy test that ran and failed is a failure, as before.
        control.onPing = (_) async =>
            throw PlatformException(code: 'ping_failed');
        expect(
          await ping('x', row: 'Unavailable'),
          'Ping failed for this node.',
        );
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'a connection check refused for a DNS tunnel is unverified, not failed, on ${platform.name}',
      (tester) async {
        for (final selected in ['x', 'k']) {
          final tunnel = selected == 'x';
          final control = await _pump(
            tester,
            platform,
            selected: selected,
            liveness: 'ok',
          );
          // The backend refuses a check through the running tunnel that
          // could not name the server's outbound.
          control.onPing = (_) async =>
              throw PlatformException(code: 'unsupported_ping_method');
          await openTroubleshoot(tester);
          final dialog = find.byType(AlertDialog);
          await tester.tap(find.text('Check connection'));
          await tester.pumpAndSettle();
          expect(control.pingCalls.last.protocol, 'activeProxy');
          if (tunnel) {
            expect(
              find.descendant(of: dialog, matching: find.text(_unverified)),
              findsOneWidget,
            );
            expect(
              find.textContaining('Connection check failed'),
              findsNothing,
            );
            expect(find.textContaining('operation failed'), findsNothing);
            await tester.tap(find.text('Close'));
            await tester.pumpAndSettle();
            await closeSettings(tester);
            expect(_health(tester), _unverified);
            expect(find.textContaining('operation failed'), findsNothing);
            await openTroubleshoot(tester);
          } else {
            // Another server's refusal is said as before.
            expect(
              find.descendant(
                of: dialog,
                matching: find.textContaining('Connection check failed at'),
              ),
              findsOneWidget,
            );
          }
          // A check that ran and failed is a failure.
          control.onPing = (_) async =>
              throw PlatformException(code: 'ping_failed');
          await tester.tap(find.text('Check connection'));
          await tester.pumpAndSettle();
          expect(
            find.descendant(
              of: dialog,
              matching: find.textContaining('Connection check failed at'),
            ),
            findsOneWidget,
          );
          expect(find.text(_unverified), findsNothing);
          await tester.pumpWidget(const SizedBox());
        }
      },
      variant: TargetPlatformVariant.only(platform),
    );

    testWidgets(
      'the DNS tunnel words are Russian in Russian on ${platform.name}',
      (tester) async {
        tester.platformDispatcher.localesTestValue = const [Locale('ru', 'RU')];
        addTearDown(tester.platformDispatcher.clearLocalesTestValue);
        await _pump(tester, platform, liveness: 'ok');
        expect(find.text('kcp · tls · DNS-туннель'), findsOneWidget);
        expect(
          _health(tester),
          'Проверки не могут подтвердить подключение через DNS-туннель',
        );
        await tester.pumpWidget(const SizedBox());
        final disconnected = await _pump(
          tester,
          platform,
          phase: 'disconnected',
        );
        disconnected.onPing = (_) async =>
            throw PlatformException(code: 'unsupported_ping_method');
        final button = find.byKey(const ValueKey('ping:x'));
        await reveal(tester, button);
        await tester.tap(button);
        await tester.pumpAndSettle();
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(
          find.text(
            'Пропущено: эта проверка не может подтвердить работу сервера '
            'DNS-туннеля.',
          ),
          findsOneWidget,
        );
        expect(find.textContaining('проверку через прокси'), findsNothing);
        await openSettings(tester);
        await selectCategory(tester, SettingsCategory.ping);
        await reveal(tester, find.text('Прямой TCP'));
        await tester.tap(find.text('Прямой TCP'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Прямой ICMP').last);
        await tester.pumpAndSettle();
        await closeSettings(tester);
        await reveal(tester, button);
        await tester.tap(button);
        await tester.pumpAndSettle();
        await tester.tap(find.widgetWithText(ElarniDangerButton, 'Продолжить'));
        await tester.pumpAndSettle();
        expect(disconnected.pingCalls.last.protocol, 'icmp');
        await tester.drag(find.byType(Scrollable).first, const Offset(0, 5000));
        await tester.pumpAndSettle();
        expect(
          find.text(
            'Пропущено: эта проверка не может подтвердить работу сервера DNS-туннеля.',
          ),
          findsOneWidget,
        );
        await tester.pumpWidget(const SizedBox());
      },
      variant: TargetPlatformVariant.only(platform),
    );
  }

  // Its own words, under the support code the iPhone exports it with.
  test('the Strict refusal keeps a known support code', () {
    final issue = ConnectionIssue.from(
      PlatformException(code: 'unsupported_protection'),
    );
    expect(issue.code, 'invalid_configuration');
    expect(
      issue.description,
      isNot(ConnectionIssue.forCode('invalid_configuration').description),
    );
  });

  // macOS refuses a user's Connect, or switch, to a DNS tunnel server under
  // the Strict kill switch before anything starts; Strict stays on.
  testWidgets(
    'macOS says why a DNS tunnel server cannot start under Strict',
    (tester) async {
      for (final (locale, refusal) in [
        (
          const Locale('en', 'US'),
          'This server cannot run while the Strict kill switch is on. The '
              'kill switch stays on; choose another server.',
        ),
        (
          const Locale('ru', 'RU'),
          'Этот сервер не работает при включённом Kill switch «Строгий». '
              'Kill switch остаётся включённым; выберите другой сервер.',
        ),
      ]) {
        tester.platformDispatcher.localesTestValue = [locale];
        addTearDown(tester.platformDispatcher.clearLocalesTestValue);
        PlatformException refused() => PlatformException(
          code: 'unsupported_protection',
          message: 'Elarni operation failed.',
        );
        // Connect.
        final control = await _pump(
          tester,
          TargetPlatform.macOS,
          phase: 'disconnected',
        );
        control.onConnect = () async => throw refused();
        await tester.tap(
          find.text(locale.languageCode == 'ru' ? 'Подключить' : 'Connect'),
        );
        await tester.pumpAndSettle();
        expect(control.connectCalls, 1);
        expect(find.text(refusal), findsOneWidget, reason: '$locale');
        expect(find.textContaining('Elarni operation failed'), findsNothing);
        await tester.pumpWidget(const SizedBox());

        // A switch to it while connected.
        final connected = await _pump(
          tester,
          TargetPlatform.macOS,
          selected: 'k',
        );
        connected.onSelect = () async => throw refused();
        final node = find.descendant(
          of: find.byKey(const ValueKey('node:x')),
          matching: find.text(_longName),
        );
        await reveal(tester, node);
        await tester.tap(node);
        await tester.pumpAndSettle();
        expect(connected.selectedIDs, ['x']);
        expect(find.text(refusal), findsOneWidget, reason: '$locale');
        expect(
          tester.widget<Text>(find.byKey(const Key('connection-state'))).data,
          locale.languageCode == 'ru' ? 'Подключено' : 'Connected',
        );
        await tester.pumpWidget(const SizedBox());
      }
    },
    variant: TargetPlatformVariant.only(TargetPlatform.macOS),
  );
}
