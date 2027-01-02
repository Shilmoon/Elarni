import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_integration.dart' show DesktopIntegration;
import 'package:elarni/desktop_proxy.dart'
    show desktopFailureCode, domainFailureCode;
import 'package:elarni/domain_ffi.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart' show ElarniSwitch;
import 'package:elarni/tunnel_channel.dart';
import 'support/fake_tunnel_control.dart';

const _node = SubscriptionNode(
  id: 'a',
  name: 'NL-4',
  protocol: 'VLESS',
  transport: 'tcp',
  security: 'tls',
  selected: true,
);

SubscriptionSnapshot _subscriptions({
  Map<String, String> options = const {},
  String format = 'source',
  double? fetched,
  List<String> fallbackHosts = const [],
}) => SubscriptionSnapshot(
  selectedNodeId: 'a',
  subscriptions: [
    SubscriptionGroup(
      id: 'acme',
      name: 'Acme VPN',
      status: 'ready',
      nodes: const [_node],
      fallbackHosts: fallbackHosts,
      fetchOptions: options,
      format: format,
      lastSuccessfulFetch: fetched,
      metadata: const {
        'deviceRegistered': true,
        'updateIntervalHours': 12,
        'hideSettings': true,
      },
    ),
  ],
);

Future<void> _openSubscription(
  WidgetTester tester,
  FakeTunnelControl control,
) async {
  await tester.pumpWidget(ElarniApp(tunnelControl: control));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('nav-subscriptions')));
  await tester.pumpAndSettle();
}

Future<void> _openDetails(WidgetTester tester) async {
  await tester.tap(find.byKey(const ValueKey('subscription-details:acme')));
  await tester.pumpAndSettle();
}

SubscriptionSnapshot _group({
  List<SubscriptionNode> nodes = const [_node],
  Map<String, Object?> metadata = const {},
  double? fetched,
}) => SubscriptionSnapshot(
  selectedNodeId: nodes.isEmpty ? null : 'a',
  subscriptions: [
    SubscriptionGroup(
      id: 'acme',
      name: 'Acme VPN',
      status: 'ready',
      nodes: nodes,
      metadata: metadata,
      lastSuccessfulFetch: fetched,
    ),
  ],
);

void main() {
  // Android stores the count as text, Windows, Linux and macOS as a number.
  for (final count in [3, '3']) {
    testWidgets(
      'subscription details name the servers Elarni did not add (${count.runtimeType})',
      (tester) async {
        final control = FakeTunnelControl()
          ..snapshot = _group(
            metadata: {'skippedServers': count, 'skippedKinds': 'ssh, naive'},
          );
        await _openSubscription(tester, control);
        await _openDetails(tester);
        expect(find.text('Servers not added'), findsOneWidget);
        expect(
          find.text(
            '3 (ssh, naive). Elarni does not support these servers; the rest were added.',
          ),
          findsOneWidget,
        );
      },
    );
  }

  testWidgets('a subscription with every server added has no such row', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..snapshot = _group(metadata: {'skippedServers': 0, 'skippedKinds': ''});
    await _openSubscription(tester, control);
    await _openDetails(tester);
    expect(find.text('Servers not added'), findsNothing);
  });

  // A provider sending what Elarni cannot read is not a network problem, and
  // a subscription that never downloaded has no servers to keep.
  for (final (code, nodes, label, message) in [
    (
      'unsupported_profile',
      [_node],
      'Unsupported content',
      'Acme VPN sent nothing Elarni can read: the format or one of its '
          'settings is not supported. The last working servers were kept.',
    ),
    (
      'unsupported_profile',
      <SubscriptionNode>[],
      'Unsupported content',
      'Acme VPN sent nothing Elarni can read: the format or one of its '
          'settings is not supported.',
    ),
    (
      'unencrypted_server',
      <SubscriptionNode>[],
      'Servers without encryption',
      'Acme VPN sent only servers without TLS, REALITY or VLESS encryption. '
          'Elarni accepts such a server only on a private network.',
    ),
    (
      'hwid_limit',
      [_node],
      'Provider device limit reached',
      'Acme VPN reached this subscription’s device limit. Remove a device '
          'in your account with the provider, or contact the provider. '
          'The last working servers were kept.',
    ),
    (
      'operation_failed',
      <SubscriptionNode>[],
      'Refresh failed',
      'Refresh failed.',
    ),
    (
      'fetch_failed',
      <SubscriptionNode>[],
      'Download failed',
      'The download failed. Check this device’s network, then retry.',
    ),
  ]) {
    testWidgets('a $code refresh of ${nodes.length} servers names its cause', (
      tester,
    ) async {
      final control = FakeTunnelControl()
        ..snapshot = _group(nodes: nodes)
        ..onRefresh = (_) async =>
            throw PlatformException(code: code, message: 'secret');
      await _openSubscription(tester, control);
      await tester.tap(find.byKey(const ValueKey('refresh-subscription:acme')));
      await tester.pumpAndSettle();
      expect(find.text(message), findsOneWidget);
      expect(
        find.textContaining('kept'),
        nodes.isEmpty ? findsNothing : findsOneWidget,
      );
      expect(find.textContaining('· $label'), findsOneWidget);
      expect(find.textContaining('secret'), findsNothing);
    });
  }

  testWidgets(
    'subscription details label what the provider set and reset only that device ID',
    (tester) async {
      // Room for the whole panel.
      await tester.binding.setSurfaceSize(const Size(900, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final copied = <String>[];
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async {
          if (call.method == 'Clipboard.setData') {
            copied.add((call.arguments as Map)['text'] as String);
          }
          return null;
        },
      );
      // The provider knows this device by its ID, so the copy is marked.
      final marked = <String>[];
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async {
          if (call.method != 'copySecret') return null;
          marked.add((call.arguments as Map)['text'] as String);
          return true;
        },
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = FakeTunnelControl()
        ..snapshot = _subscriptions()
        ..routingSnapshot = const RoutingSnapshot(
          profiles: [
            RoutingProfile(
              id: 'acme-rules',
              name: 'Acme rules',
              source: 'provider',
              edited: false,
              enabled: true,
              geofileStatus: 'ready',
              json: '{}',
              providerSubscriptionId: 'acme',
            ),
          ],
          assignments: {'acme': 'acme-rules'},
        );
      await _openSubscription(tester, control);
      await _openDetails(tester);

      expect(find.text('Every 12 h'), findsOneWidget);
      // The refresh interval and the routing profile both came from the provider.
      expect(find.text('Set by your provider'), findsNWidgets(2));
      expect(find.text('Device ID'), findsOneWidget);
      expect(find.text('3f9a12c8…c21e'), findsOneWidget);
      expect(find.text('Registered · set by your provider'), findsOneWidget);
      expect(
        find.text(
          'Your provider asks you to keep its settings. You can still change them.',
        ),
        findsOneWidget,
      );
      const deviceHelp =
          'Elarni sends each provider a different device ID, made from a random key on this device. '
          "Providers can't link your IDs to each other. A renamed subscription, a changed refresh "
          'interval and your routing choice stay after a refresh.';
      expect(find.text(deviceHelp), findsNothing);
      expect(find.byTooltip(deviceHelp), findsOneWidget);

      await tester.tap(find.byKey(const ValueKey('copy-device-id:acme')));
      await tester.pumpAndSettle();
      expect(marked, [control.deviceID]);
      expect(copied, isEmpty);

      await tester.tap(find.byKey(const ValueKey('reset-device-id:acme')));
      await tester.pumpAndSettle();
      expect(find.text('Reset device ID for Acme VPN?'), findsOneWidget);
      expect(
        find.text(
          'Acme VPN will see this device as new. If it limits devices, the new ID needs a free slot, '
          'and the old one may hold a slot until Acme VPN removes it. Your other subscriptions keep their IDs.',
        ),
        findsOneWidget,
      );
      await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
      await tester.pumpAndSettle();
      expect(control.resetDeviceIDs, isEmpty);
      await tester.tap(find.byKey(const ValueKey('reset-device-id:acme')));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, 'Reset'));
      await tester.pumpAndSettle();
      expect(control.resetDeviceIDs, ['acme']);
      expect(find.text('00000000…0001'), findsOneWidget);

      // Edit opens the download settings, where the user's override wins.
      await tester.tap(find.byKey(const ValueKey('change-refresh:acme')));
      await tester.pumpAndSettle();
      expect(find.text('Download options'), findsOneWidget);
      await tester.tap(find.widgetWithText(TextButton, 'Cancel').last);
      await tester.pumpAndSettle();
      control.snapshot = _subscriptions(options: const {'refreshHours': '3'});
      // The panel is modal: the page's refresh button is under its scrim.
      await tester.tap(find.byKey(const Key('subscription-details-close')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('refresh-subscription:acme')));
      await tester.pumpAndSettle();
      await _openDetails(tester);
      expect(find.text('Every 3 h'), findsOneWidget);
      expect(find.text('Your override'), findsOneWidget);
      expect(find.text('Set by your provider'), findsOneWidget);
    },
  );

  testWidgets('the device data switch saves at once and hides the device ID', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(900, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    SubscriptionSnapshot saved(Map<String, String> options) =>
        _subscriptions(options: options, fallbackHosts: ['mirror.example']);
    const others = {'refreshHours': '3', 'userAgent': 'Custom/1.0'};
    final control = FakeTunnelControl()..snapshot = saved(others);
    await _openSubscription(tester, control);
    await _openDetails(tester);
    final toggle = find.byKey(const ValueKey('send-device-data:acme'));
    bool on() => tester.widget<ElarniSwitch>(toggle).value;
    Future<void> tap(Finder target) async {
      await tester.tap(target);
      await tester.pumpAndSettle();
    }

    expect(on(), isTrue);
    expect(find.text('Device ID'), findsOneWidget);
    expect(
      find.byTooltip(
        "Some providers refuse a subscription without them. The app's name, version and system are still sent.",
      ),
      findsOneWidget,
    );

    control.snapshot = saved({...others, 'deviceData': 'off'});
    await tap(toggle);
    expect(control.savedFetchOptions.single, {
      'id': 'acme',
      'fallbackHosts': ['mirror.example'],
      ...others,
      'deviceData': 'off',
    });
    expect(control.challenges, isEmpty);
    expect(on(), isFalse);
    expect(find.text('Device ID'), findsNothing);
    expect(find.byKey(const ValueKey('copy-device-id:acme')), findsNothing);
    expect(find.byKey(const ValueKey('reset-device-id:acme')), findsNothing);

    // The download options keep the choice they do not show.
    await tap(find.byKey(const ValueKey('change-refresh:acme')));
    await tap(find.widgetWithText(FilledButton, 'Save'));
    expect(
      control.savedFetchOptions.last,
      allOf(
        containsPair('deviceData', 'off'),
        containsPair('userAgent', 'Custom/1.0'),
      ),
    );

    control.snapshot = saved(others);
    await tap(toggle);
    expect(control.savedFetchOptions.last, {
      'id': 'acme',
      'fallbackHosts': ['mirror.example'],
      ...others,
    });
    expect(on(), isTrue);
    expect(find.text('Device ID'), findsOneWidget);
  });

  // The ID belongs to the origin the downloads go to. A refresh can move the
  // subscription there (a new URL from the provider), and so can another format.
  testWidgets(
    'the device ID shown is the one the next download sends, and a failed lookup is asked again',
    (tester) async {
      // Room for the whole panel.
      await tester.binding.setSurfaceSize(const Size(900, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final copied = <String>[];
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async {
          if (call.method == 'Clipboard.setData') {
            copied.add((call.arguments as Map)['text'] as String);
          }
          return null;
        },
      );
      // A host that cannot mark a secret: the ID is copied as text.
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (_) async => null,
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = FakeTunnelControl()
        ..snapshot = _subscriptions(fetched: 1000)
        ..deviceIDFails = true;
      await _openSubscription(tester, control);
      await _openDetails(tester);
      // The panel is modal: close it, refresh from the page, open it again.
      Future<void> refresh() async {
        await tester.tap(find.byKey(const Key('subscription-details-close')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('refresh-subscription:acme')),
        );
        await tester.pumpAndSettle();
        await _openDetails(tester);
      }

      expect(find.text('3f9a12c8…c21e'), findsNothing);
      expect(
        tester
            .widget<OutlinedButton>(
              find.byKey(const ValueKey('copy-device-id:acme')),
            )
            .onPressed,
        isNull,
      );
      control.deviceIDFails = false;
      await refresh();
      expect(find.text('3f9a12c8…c21e'), findsOneWidget);
      // A page that is drawn again does not ask again.
      final lookups = control.deviceIDLookups;
      await refresh();
      expect(control.deviceIDLookups, lookups);

      const moved =
          'aaaaaaaa00000000000000000000000000000000000000000000000000001111';
      const other =
          'bbbbbbbb00000000000000000000000000000000000000000000000000002222';
      control
        ..deviceID = moved
        ..snapshot = _subscriptions(fetched: 2000);
      await refresh();
      expect(find.text('aaaaaaaa…1111'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('copy-device-id:acme')));
      await tester.pumpAndSettle();
      control
        ..deviceID = other
        ..snapshot = _subscriptions(fetched: 2000, format: 'json');
      await refresh();
      expect(find.text('bbbbbbbb…2222'), findsOneWidget);
      await tester.tap(find.byKey(const ValueKey('copy-device-id:acme')));
      await tester.pumpAndSettle();
      expect(copied, [moved, other]);
    },
  );

  // Whether the account is on or online changes by the minute: the details
  // ask the account page each time they open, and a refresh stores neither.
  testWidgets('the account status is asked live when the details open (D-4)', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(900, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final control = FakeTunnelControl()
      ..snapshot = SubscriptionSnapshot(
        selectedNodeId: 'a',
        subscriptions: [
          SubscriptionGroup(
            id: 'acme',
            name: 'Acme VPN',
            status: 'ready',
            nodes: const [_node],
            lastSuccessfulFetch: 1000,
            // What an older version stored at refresh time is not shown.
            metadata: const {
              'enabled': false,
              'online': true,
              'updateIntervalHours': 12,
            },
          ),
        ],
      );
    await _openSubscription(tester, control);
    // Neither the picker summary nor the strip reads stored enabled/online or
    // asks the provider before Details opens.
    expect(control.accountInfoLookups, isEmpty);
    expect(find.text('Online'), findsNothing);
    expect(find.text('Account disabled'), findsNothing);
    expect(find.text('Account disabled by provider'), findsNothing);

    Future<void> close() async {
      await tester.tap(find.byKey(const Key('subscription-details-close')));
      await tester.pumpAndSettle();
    }

    await _openDetails(tester);
    expect(control.accountInfoLookups, ['acme']);
    expect(find.text('Provider status'), findsNothing);
    expect(find.text('Account disabled by provider'), findsNothing);
    expect(find.text('Online'), findsNothing);

    // Closing and reopening asks again and shows the live disabled/offline reply.
    await close();
    control.accountInfo = {'enabled': false, 'online': false};
    await _openDetails(tester);
    expect(control.accountInfoLookups, hasLength(2));
    expect(
      find.descendant(
        of: _panel,
        matching: find.text('Account disabled by provider'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(of: _panel, matching: find.text('Provider status')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: _panel, matching: find.text('Offline')),
      findsOneWidget,
    );

    // An online, enabled account shows Online and no disabled notice.
    await close();
    control.accountInfo = {'enabled': true, 'online': true};
    await _openDetails(tester);
    expect(control.accountInfoLookups, hasLength(3));
    expect(find.text('Account disabled by provider'), findsNothing);
    expect(
      find.descendant(of: _panel, matching: find.text('Online')),
      findsOneWidget,
    );

    // A failed lookup shows nothing and leaves no error behind.
    await close();
    control.accountInfoFails = true;
    await _openDetails(tester);
    expect(control.accountInfoLookups, hasLength(4));
    expect(find.text('Provider status'), findsNothing);
    expect(find.text('Account disabled by provider'), findsNothing);
  });

  testWidgets('a local subscription never asks for live account info', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..snapshot = const SubscriptionSnapshot(
        selectedNodeId: 'a',
        subscriptions: [
          SubscriptionGroup(
            id: 'local',
            name: 'Local servers',
            status: 'ready',
            nodes: [_node],
            isLocal: true,
            metadata: {'skippedServers': 1, 'skippedKinds': 'ssh'},
          ),
        ],
      )
      ..accountInfo = {'enabled': false, 'online': true};
    await _openSubscription(tester, control);
    await tester.tap(find.byKey(const ValueKey('subscription-details:local')));
    await tester.pumpAndSettle();
    expect(control.accountInfoLookups, isEmpty);
    expect(find.text('Provider status'), findsNothing);
    expect(find.text('Account disabled by provider'), findsNothing);
    expect(find.text('Servers not added'), findsOneWidget);
  });

  test('hwid_required names device registration in the app language', () {
    expect(
      subscriptionFailureText('hwid_required', 'Acme VPN'),
      (
        'Provider requires device registration',
        'Acme VPN requires device registration. Open your account with the '
            'provider, or contact the provider.',
      ),
    );
  });

  // When a 3x-ui feed omits Subscription-Userinfo traffic counters, Details
  // displays live account-page usage as a display-only fallback, while stored
  // feed counters still take precedence when present.
  testWidgets(
    'details show live account-page usage when feed metadata omits traffic counters',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(900, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final control = FakeTunnelControl()
        ..snapshot = _group(metadata: const {'updateIntervalHours': 12})
        ..accountInfo = {
          'enabled': true,
          'online': true,
          'usage': {
            'upload': 10 * _gib,
            'download': 20 * _gib,
            'total': 100 * _gib,
            'expire': 0,
          },
        };
      await _openSubscription(tester, control);
      // Before opening Details, no usage is shown on the strip.
      expect(find.text('30 GiB of 100 GiB'), findsNothing);

      await _openDetails(tester);
      for (final text in ['30 GiB', 'of 100 GiB', '70 GiB left', 'No expiry']) {
        expect(
          find.descendant(of: _panel, matching: find.text(text)),
          findsOneWidget,
          reason: text,
        );
      }

      // Stored feed counters win over live account-page usage when present.
      await tester.tap(find.byKey(const Key('subscription-details-close')));
      await tester.pumpAndSettle();
      control.snapshot = _group(
        metadata: {
          'upload': 5 * _gib,
          'download': 5 * _gib,
          'total': 50 * _gib,
          'expire': 0,
        },
      );
      await tester.tap(find.byKey(const ValueKey('refresh-subscription:acme')));
      await tester.pumpAndSettle();
      await _openDetails(tester);
      expect(
        find.descendant(of: _panel, matching: find.text('10 GiB')),
        findsOneWidget,
      );
      expect(
        find.descendant(of: _panel, matching: find.text('of 50 GiB')),
        findsOneWidget,
      );
      expect(
        find.descendant(of: _panel, matching: find.text('30 GiB')),
        findsNothing,
      );
    },
  );

  // A provider without a 3x-ui account page answers `?format=info` with its
  // feed: the core says invalid_feed, which the details read as "no account
  // status" (review #17). Other operations still read it as a failure.
  test('an answer that is no account page reaches the details', () {
    expect(
      desktopFailureCode(
        'invalid_feed',
        runtime: false,
        method: 'subscriptionAccountInfo',
      ),
      'invalid_feed',
    );
    for (final method in [null, 'fetchSubscription']) {
      expect(
        desktopFailureCode('invalid_feed', runtime: false, method: method),
        'operation_failed',
        reason: method,
      );
    }
    expect(
      desktopFailureCode(
        'fetch_failed',
        runtime: false,
        method: 'subscriptionAccountInfo',
      ),
      'fetch_failed',
    );
  });

  // Review #18: a merge the shared code refuses as invalid (status 1) is a
  // request this app built wrong; only every server refused (status 7) is the
  // provider's answer, which waits the regular interval (D-3).
  test('a merge request the shared code refuses is not the provider\'s', () {
    expect(
      domainFailureCode(
        'subscriptionMerge',
        const ElarniDomainFailure(7, 'every server refused'),
      ),
      'unsupported_profile',
    );
    for (final error in [
      const ElarniDomainFailure(1, 'duplicate previous id'),
      const ElarniDomainFailure(255, 'panic'),
      const FormatException('Native request exceeds 64 MiB.'),
    ]) {
      expect(
        domainFailureCode('subscriptionMerge', error),
        'invalid_profile',
        reason: '$error',
      );
    }
    expect(
      domainFailureCode('compileProfile', const ElarniDomainFailure(7, '')),
      'unsupported_profile',
    );
    expect(
      domainFailureCode(
        'subscriptionSchedule',
        const ElarniDomainFailure(1, ''),
      ),
      'invalid_profile',
    );
  });

  // Review #23 (H-10): a stored notice says which notice it is; the details
  // word it in the app's language, whatever text an older version stored.
  testWidgets('provider notices are worded in the app\'s language', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(900, 1400));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final control = FakeTunnelControl()
      ..snapshot = _group(
        metadata: {
          'directiveNotice': 'unsupported_directives',
          'dnsNotice': 'system_resolver_dns',
        },
      );
    await _openSubscription(tester, control);
    await _openDetails(tester);
    expect(find.text('Unsupported provider directives'), findsOneWidget);
    expect(
      find.text(
        "The provider's DNS asks this device's resolver, outside the tunnel. "
        'Elarni uses its own DNS for these servers.',
      ),
      findsOneWidget,
    );
    expect(find.text('unsupported_directives'), findsNothing);
    expect(find.text('system_resolver_dns'), findsNothing);
  });

  // What a provider reports is at the top of the page, above a server table
  // that can be long; the panel holds the rest.
  testWidgets(
    'the strip under the picker shows the provider figures before Details opens',
    (tester) async {
      final now = DateTime.now().millisecondsSinceEpoch / 1000;
      final control = FakeTunnelControl()
        ..snapshot = _group(
          metadata: {
            'total': 100 * _gib,
            'upload': 10 * _gib,
            'download': 27.4 * _gib,
            'expire': now + 44 * Duration.secondsPerDay - 600,
          },
          fetched: now - 2 * Duration.secondsPerHour - 60,
        );
      await _openSubscription(tester, control);
      final strip = find.byKey(const ValueKey('subscription-strip:acme'));
      Finder inStrip(String text) =>
          find.descendant(of: strip, matching: find.text(text));
      expect(inStrip('37.4 GiB of 100 GiB'), findsOneWidget);
      expect(inStrip('44 days left'), findsOneWidget);
      expect(inStrip('Updated 2h ago'), findsOneWidget);
      expect(
        tester
            .widget<LinearProgressIndicator>(
              find.byKey(const Key('subscription-strip-progress')),
            )
            .value,
        closeTo(.374, .001),
      );
      expect(_panel, findsNothing);
    },
  );

  testWidgets('the strip marks a used-up, expired subscription', (
    tester,
  ) async {
    final now = DateTime.now();
    final expired = now.subtract(const Duration(days: 4));
    const months = [
      'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', //
      'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
    ];
    final day =
        '${expired.day} ${months[expired.month - 1]}'
        '${expired.year == now.year ? '' : ' ${expired.year}'}';
    final control = FakeTunnelControl()
      ..snapshot = _group(
        metadata: {
          'total': 100 * _gib,
          'upload': 60 * _gib,
          'download': 41 * _gib,
          'expire': expired.millisecondsSinceEpoch / 1000,
        },
      );
    await _openSubscription(tester, control);
    final strip = find.byKey(const ValueKey('subscription-strip:acme'));
    final error = Theme.of(tester.element(strip)).colorScheme.error;
    for (final text in ['Data exhausted', 'Expired $day']) {
      final label = find.descendant(of: strip, matching: find.text(text));
      expect(label, findsOneWidget, reason: text);
      expect(tester.widget<Text>(label).style?.color, error, reason: text);
    }
  });

  testWidgets('a subscription expired hours ago shows hours rather than 0d ago', (
    tester,
  ) async {
    final expired = DateTime.now().subtract(
      const Duration(hours: 2, minutes: 5),
    );
    final control = FakeTunnelControl()
      ..snapshot = _group(
        metadata: {'expire': expired.millisecondsSinceEpoch / 1000},
      );
    await _openSubscription(tester, control);
    await _openDetails(tester);
    expect(
      find.descendant(of: _panel, matching: find.text('2h ago')),
      findsOneWidget,
    );
    expect(find.text('0d ago'), findsNothing);
  });

  testWidgets('a local subscription with nothing reported has no strip', (
    tester,
  ) async {
    final control = FakeTunnelControl()
      ..snapshot = const SubscriptionSnapshot(
        selectedNodeId: 'a',
        subscriptions: [
          SubscriptionGroup(
            id: 'acme',
            name: 'My servers',
            status: 'ready',
            nodes: [_node],
            isLocal: true,
          ),
        ],
      );
    await _openSubscription(tester, control);
    expect(find.byKey(const ValueKey('subscription-strip:acme')), findsNothing);
    expect(
      find.byKey(const ValueKey('subscription-details:acme')),
      findsNothing,
    );
  });

  testWidgets(
    'Details opens a side panel that the close button, Escape and the scrim close',
    (tester) async {
      final control = FakeTunnelControl()
        ..snapshot = _group(
          metadata: {'skippedServers': 2, 'skippedKinds': 'ssh'},
        );
      await _openSubscription(tester, control);
      Future<void> open() async {
        await _openDetails(tester);
        expect(_panel, findsOneWidget);
        expect(
          find.descendant(of: _panel, matching: find.text('Refreshes')),
          findsOneWidget,
        );
      }

      // The button counts what the panel has to say.
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('subscription-details:acme')),
          matching: find.text('1'),
        ),
        findsOneWidget,
      );
      await open();
      await tester.tap(find.byKey(const Key('subscription-details-close')));
      await tester.pumpAndSettle();
      expect(_panel, findsNothing);

      // The panel is modal: Tab moves among its own controls only.
      await open();
      for (var press = 0; press < 8; press++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
        final focused = FocusManager.instance.primaryFocus!.context!;
        expect(
          find
              .descendant(of: _panel, matching: find.byWidget(focused.widget))
              .evaluate()
              .isNotEmpty,
          isTrue,
          reason: 'Tab $press left the panel for ${focused.widget}',
        );
      }
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await tester.pumpAndSettle();
      expect(_panel, findsNothing);

      // A click beside the panel closes it and reaches nothing under it.
      await open();
      await tester.tapAt(
        tester.getCenter(find.byKey(const Key('subscription-picker'))),
      );
      await tester.pumpAndSettle();
      expect(_panel, findsNothing);
      expect(find.byType(MenuItemButton), findsNothing);

      // The subscription menu opens it too.
      await tester.tap(find.byKey(const ValueKey('subscription-actions:acme')));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(PopupMenuItem<String>, 'Details'));
      await tester.pumpAndSettle();
      expect(_panel, findsOneWidget);

      // Another page does not keep it open.
      await tester.tap(find.byKey(const Key('nav-home')));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      expect(_panel, findsNothing);
    },
  );

  // Seen in the app: the Details label, the provider message, the routing row
  // and the latency heading stood off the edges of the table, and the panel's
  // values floated between its labels and its edge.
  testWidgets('the page and the panel line up with their edges', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1400, 1000));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final control = FakeTunnelControl()
      ..snapshot = _group(
        metadata: {
          'upload': 0,
          'download': 5 * _gib,
          'total': 0,
          'expire': 0,
          'updateIntervalHours': 12,
          'announcement': 'Maintenance tonight.',
        },
        fetched: DateTime.now().millisecondsSinceEpoch / 1000 - 3600,
      )
      ..accountInfo = {'enabled': true, 'online': true};
    await _openSubscription(tester, control);
    // The column heads are as wide as the table.
    final table = tester.getRect(
      find.byKey(const ValueKey('subscription-columns:acme')),
    );
    Rect text(String label, {Finder? within}) => tester.getRect(
      within == null
          ? find.text(label)
          : find.descendant(of: within, matching: find.text(label)),
    );

    expect(
      text(
        'Details',
        within: find.byKey(const ValueKey('subscription-details:acme')),
      ).right,
      moreOrLessEquals(table.right),
    );
    final notice = find.byKey(const ValueKey('provider-notice:acme'));
    expect(tester.getRect(notice).left, moreOrLessEquals(table.left));
    expect(tester.getRect(notice).right, moreOrLessEquals(table.right));
    expect(
      tester
          // The leading icon; the chevron comes after it.
          .getRect(
            find.descendant(of: notice, matching: find.byType(Icon)).first,
          )
          .left,
      moreOrLessEquals(text('Server').left),
    );
    expect(text('Routing profile').left, moreOrLessEquals(table.left));
    // With no routing profiles yet, New profile stands where the picker would.
    expect(
      tester
          .getRect(find.byKey(const ValueKey('subscription-new-routing:acme')))
          .right,
      moreOrLessEquals(table.right),
    );
    expect(
      text('Latency').right,
      moreOrLessEquals(
        tester
            .getRect(
              find.descendant(
                of: find.byKey(const ValueKey('ping:a')),
                matching: find.byType(Text),
              ),
            )
            .right,
      ),
    );

    await _openDetails(tester);
    final edge = tester.getRect(_panel).right - 20;
    for (final (label, within) in [
      ('No expiry', null),
      ('1h ago', null),
      ('Edit', find.byKey(const ValueKey('change-refresh:acme'))),
      ('Reset', find.byKey(const ValueKey('reset-device-id:acme'))),
    ]) {
      expect(
        text(label, within: within ?? _panel).right,
        moreOrLessEquals(edge),
        reason: label,
      );
    }
    for (final label in [
      'Expires',
      'Provider status',
      'Updated',
      'Refreshes',
      'Device ID',
    ]) {
      expect(
        text(label, within: _panel).left,
        moreOrLessEquals(text('Data', within: _panel).left),
        reason: label,
      );
    }
  });
}

const _gib = 1073741824;
final _panel = find.byKey(const ValueKey('subscription-details-panel:acme'));
