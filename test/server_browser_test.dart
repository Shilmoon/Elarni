import 'dart:async';
import 'dart:convert';
import 'package:country_flags/country_flags.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/elarni_app.dart';
import 'package:elarni/desktop_integration.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/server_locations.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'support/fake_tunnel_control.dart';
import 'elarni_app_test.dart' show reveal;
import 'support/subscriptions_page.dart';

const providerMessage =
    'ВПН не работает? Нажмите «Обновить подписку», '
    'чтобы восстановить доступ. 🔄\n'
    'Если не работает сервер — попробуйте все доступные сервера.';

SubscriptionNode server(
  String id,
  String name,
  String protocol, {
  bool selected = false,
  ParsedServerLocation? location,
}) => SubscriptionNode(
  id: id,
  name: name,
  protocol: protocol,
  transport: 'tcp',
  security: 'tls',
  selected: selected,
  location: location,
);

SubscriptionSnapshot countryFixture() => SubscriptionSnapshot(
  selectedNodeId: 'de',
  subscriptions: [
    SubscriptionGroup(
      id: 'daily',
      name: 'boVPN',
      status: 'ready',
      metadata: const {
        'announcement': providerMessage,
        'bannerText': 'Provider maintenance details',
        'bannerButtonText': 'Provider page',
      },
      actions: const ['banner'],
      nodes: [
        server('nl-vless', '🇳🇱 Amsterdam 01', 'VLESS', location: const ParsedServerLocation(code: 'NL', displayName: 'Amsterdam 01')),
        server('nl-trojan', 'Netherlands • Amsterdam 02', 'Trojan', location: const ParsedServerLocation(code: 'NL', displayName: 'Netherlands • Amsterdam 02')),
        server('de', '🇩🇪 Frankfurt', 'VLESS', selected: true, location: const ParsedServerLocation(code: 'DE', displayName: 'Frankfurt')),
        server('unknown', 'Private server', 'Shadowsocks'),
      ],
    ),
    SubscriptionGroup(
      id: 'travel',
      name: 'Travel',
      status: 'ready',
      nodes: [server('nl-vmess', 'NL Rotterdam', 'VMess', location: const ParsedServerLocation(code: 'NL', displayName: 'NL Rotterdam'))],
    ),
  ],
);

/// A start that remembers [groups] as closed: every other group of Home is
/// open. Returns what the app stored last.
String Function() closedGroups(WidgetTester tester, List<String> groups) {
  var stored = jsonEncode({'closedGroups': groups});
  final messenger = tester.binding.defaultBinaryMessenger;
  messenger.setMockMethodCallHandler(DesktopIntegration.channel, (call) async {
    if (call.method == 'getPreferences') return stored;
    if (call.method == 'setPreferences')
      stored = (call.arguments as Map)['json'] as String;
    return null;
  });
  addTearDown(
    () => messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
  );
  return () => stored;
}

class NoticeControl extends FakeTunnelControl {
  final links = <String>[];
  final refreshes = <String>[];
  @override
  Future<RoutingSnapshot> assignRoutingProfile(
    String subscriptionId,
    String? profileId, {
    bool enable = false,
  }) async {
    routingActions.add(
      'assign:$subscriptionId:$profileId${enable ? ':enable' : ''}',
    );
    routingSnapshot = RoutingSnapshot(
      profiles: routingSnapshot.profiles,
      assignments: {
        ...routingSnapshot.assignments,
        subscriptionId: profileId ?? '',
      },
    );
    return routingSnapshot;
  }

  @override
  Future<void> openProviderLink(String id, String action) async =>
      links.add('$id:$action');
  @override
  Future<SubscriptionOperationResult> refreshSubscription(
    String id, {
    String? challenge,
    String? format,
  }) async {
    refreshes.add(id);
    return super.refreshSubscription(id, challenge: challenge, format: format);
  }
}

class FailedRefreshControl extends NoticeControl {
  @override
  Future<SubscriptionOperationResult> refreshSubscription(
    String id, {
    String? challenge,
    String? format,
  }) async {
    refreshes.add(id);
    throw PlatformException(
      code: 'provider_error',
      message: 'Elarni operation failed.',
    );
  }
}

/// Holds each refresh until the test completes its gate.
class GatedRefreshControl extends NoticeControl {
  final gates = <Completer<void>>[];
  @override
  Future<SubscriptionOperationResult> refreshSubscription(
    String id, {
    String? challenge,
    String? format,
  }) async {
    final gate = Completer<void>();
    gates.add(gate);
    await gate.future;
    return super.refreshSubscription(id, challenge: challenge, format: format);
  }
}

class MetricsControl extends NoticeControl {
  int packets = 0;
  int stateReads = 0;
  @override
  Future<String> state() async {
    stateReads++;
    return phase;
  }

  @override
  Future<Map<String, Object?>> runtimeMetrics() async {
    metricsReads++;
    return {
      'backend': 'nativeTun2Proxy',
      'state': 'disconnected',
      'counters': {'packetsIn': packets},
    };
  }
}

void main() {
  for (final brightness in Brightness.values) {
    testWidgets(
      'ping badge thresholds and readable colors in ${brightness.name}',
      (tester) async {
        const values = [0, 99, 100, 299, 300, 410];
        final backgrounds = brightness == Brightness.dark
            ? const [Color(0xff173b29), Color(0xff453810), Color(0xff492326)]
            : const [Color(0xffdcfce7), Color(0xfffef9c3), Color(0xfffee2e2)];
        await tester.pumpWidget(
          MaterialApp(
            theme: ThemeData(brightness: brightness),
            home: Scaffold(
              body: Column(
                children: [for (final value in values) LatencyBadge(value)],
              ),
            ),
          ),
        );
        for (var i = 0; i < values.length; i++) {
          final badge = find.widgetWithText(LatencyBadge, '${values[i]} ms');
          final box = tester.widget<DecoratedBox>(
            find.descendant(of: badge, matching: find.byType(DecoratedBox)),
          );
          final background = (box.decoration as ShapeDecoration).color!;
          final foreground = tester
              .widget<Text>(
                find.descendant(of: badge, matching: find.byType(Text)),
              )
              .style!
              .color!;
          expect(background, backgrounds[i ~/ 2]);
          final luminances = [
            foreground.computeLuminance(),
            background.computeLuminance(),
          ]..sort();
          expect(
            (luminances.last + .05) / (luminances.first + .05),
            greaterThanOrEqualTo(4.5),
          );
        }
        expect(tester.takeException(), isNull);
      },
    );
  }

  test(
    'location reads Rust snapshot metadata and cache without re-parsing in Dart',
    () {
      addTearDown(() {
        ServerLocation.clearCache();
        appLocale = const Locale('en');
      });
      ServerLocation.clearCache();
      // Nodes without domain-parsed location metadata never invoke a Dart fallback parser.
      final unparsedNl = server('nl', '🇳🇱 Amsterdam 01', 'VLESS');
      final unparsedRu = server('ru', '🇷🇺 Moscow relay', 'VLESS');
      expect(ServerLocation.of(unparsedNl), isNull);
      expect(ServerLocation.displayNameOf(unparsedNl), '🇳🇱 Amsterdam 01');
      expect(ServerLocation.isRussianEntry(unparsedNl), isFalse);
      expect(ServerLocation.of(unparsedRu), isNull);
      expect(ServerLocation.isRussianEntry(unparsedRu), isFalse);
      expect(ServerLocation.isRussianEntry(server('ru-de', '🇷🇺 → 🇩🇪', 'VLESS')), isFalse);

      // Direct node metadata and cached parses resolve localized country names and flags.
      final parsedNl = server('nl2', '🇳🇱 Amsterdam 01', 'VLESS', location: const ParsedServerLocation(code: 'NL', displayName: 'Amsterdam 01'));
      final flagOnlyEu = server('eu', '🇪🇺', 'VLESS', location: const ParsedServerLocation(code: 'EU'));
      final ruChain = server('chain', '🇷🇺 → 🇩🇪', 'VLESS', location: const ParsedServerLocation(russianEntry: true, displayName: '🇷🇺 → 🇩🇪'));
      expect(ServerLocation.of(parsedNl)?.code, 'NL');
      expect(ServerLocation.of(parsedNl)?.name, 'Netherlands');
      expect(ServerLocation.displayNameOf(parsedNl), 'Amsterdam 01');
      expect(ServerLocation.isRussianEntry(parsedNl), isFalse);
      expect(ServerLocation.of(flagOnlyEu)?.code, 'EU');
      expect(ServerLocation.displayNameOf(flagOnlyEu), 'European Union');
      expect(ServerLocation.of(ruChain), isNull);
      expect(ServerLocation.displayNameOf(ruChain), '🇷🇺 → 🇩🇪');
      expect(ServerLocation.isRussianEntry(ruChain), isTrue);

      // Remembered parses back nodes omitting inline location.
      ParsedServerLocation.remember('🇺🇸 New York', const ParsedServerLocation(code: 'US', displayName: 'New York'));
      final rememberedUs = server('us', '🇺🇸 New York', 'VLESS');
      expect(ServerLocation.of(rememberedUs)?.code, 'US');
      expect(ServerLocation.of(rememberedUs)?.name, 'United States');
      expect(ServerLocation.displayNameOf(rememberedUs), 'New York');
      expect(ServerLocation.fromCode('EU')?.name, 'European Union');
      appLocale = const Locale('ru');
      expect(ServerLocation.of(parsedNl)?.name, 'Нидерланды');
      expect(ServerLocation.displayNameOf(flagOnlyEu), 'Европейский союз');
      expect(ServerLocation.fromCode('XX'), isNull);
    },
  );

  test(
    'desktop snapshots batch serverLocation through domain and populate ServerLocation',
    () {
      addTearDown(() {
        ServerLocation.clearCache();
        appLocale = const Locale('en');
      });
      ServerLocation.clearCache();
      final calls = <List<Object?>>[];
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async => throw StateError(method),
        (operation, payload) => switch (operation) {
          'serverLocation' => () {
            final names = List<Object?>.from(payload['names']! as List);
            calls.add(names);
            return {
              'schemaVersion': 1,
              'locations': [
                for (final name in names)
                  switch (name) {
                    'Custom label' => {
                      'code': 'JP',
                      'russianEntry': true,
                      'displayName': 'Tokyo edge',
                    },
                    '🇪🇺' => {
                      'code': 'EU',
                      'russianEntry': false,
                      'displayName': null,
                    },
                    _ => {
                      'code': null,
                      'russianEntry': false,
                      'displayName': name,
                    },
                  },
              ],
            };
          }(),
          _ => throw StateError(operation),
        },
      );
      Map<String, Object?> node(String id, String name) => {
        'id': id,
        'name': name,
        'format': 'telegram',
        'config': {'url': 'https://t.me/proxy?server=127.0.0.1&port=443&secret=00'},
      };
      catalog.putSource({
        'id': 's1',
        'name': 'One',
        'format': 'source',
        'status': 'ready',
        'nodes': [node('n1', 'Custom label'), node('n2', '🇪🇺')],
      });
      catalog.putSource({
        'id': 's2',
        'name': 'Two',
        'format': 'source',
        'status': 'ready',
        'nodes': [node('n3', 'Custom label')],
      });
      final snap = SubscriptionSnapshot.fromMap(catalog.snapshot());
      // Distinct names across subscriptions are batched in one domain call.
      expect(calls, hasLength(1));
      expect(calls.single, unorderedEquals(['Custom label', '🇪🇺']));
      // A repeated snapshot hits the catalog cache and makes no further calls.
      catalog.snapshot();
      expect(calls, hasLength(1));
      // UI lookups read the domain-parsed metadata instead of re-parsing in Dart.
      expect(snap.subscriptions.first.nodes.first.location?.code, 'JP');
      // A node of the same name without its own metadata reads the remembered parse.
      final custom = server('custom', 'Custom label', 'VLESS');
      final flagOnly = server('flag', '🇪🇺', 'VLESS');
      expect(ServerLocation.of(custom)?.code, 'JP');
      expect(ServerLocation.isRussianEntry(custom), isTrue);
      expect(ServerLocation.displayNameOf(custom), 'Tokyo edge');
      // Flag-only display names localize dynamically with appLocale.
      appLocale = const Locale('en');
      expect(ServerLocation.displayNameOf(flagOnly), 'European Union');
      appLocale = const Locale('ru');
      expect(ServerLocation.displayNameOf(flagOnly), 'Европейский союз');
    },
  );

  testWidgets(
    'snapshots past the 8192-name cache cap keep the first server location in catalog and UI grouping',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() {
        tester.binding.setSurfaceSize(null);
        ServerLocation.clearCache();
        appLocale = const Locale('en');
      });
      ServerLocation.clearCache();
      // Confirm uncached names return null until snapshot metadata arrives.
      expect(ServerLocation.of(server('tr', 'Türkiye Istanbul', 'VLESS')), isNull);
      ServerLocation.clearCache();
      final batchSizes = <int>[];
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async => throw StateError(method),
        (operation, payload) => switch (operation) {
          'serverLocation' => () {
            final names = List<String>.from(payload['names']! as List);
            batchSizes.add(names.length);
            return {
              'schemaVersion': 1,
              'locations': [
                for (final name in names)
                  name == 'Türkiye Istanbul'
                      ? {
                          'code': 'TR',
                          'russianEntry': false,
                          'displayName': name,
                        }
                      : {
                          'code': null,
                          'russianEntry': false,
                          'displayName': name,
                        },
              ],
            };
          }(),
          _ => throw StateError(operation),
        },
      );
      catalog.putSource({
        'id': 's1',
        'name': 'Large',
        'format': 'source',
        'status': 'ready',
        'nodes': [
          for (var i = 0; i < 8193; i++)
            {
              'id': 'n$i',
              'name': i == 0 ? 'Türkiye Istanbul' : 'Server $i',
              'format': 'telegram',
              'config': {
                'url': 'https://t.me/proxy?server=127.0.0.1&port=443&secret=00',
              },
            },
        ],
      });
      final snapshot = SubscriptionSnapshot.fromMap(catalog.snapshot());
      expect(batchSizes, [4096, 4096, 1]);
      final first = snapshot.subscriptions.single.nodes.first;
      final last = snapshot.subscriptions.single.nodes.last;
      expect(first.location?.code, 'TR');
      expect(last.location, isNotNull);
      expect(ServerLocation.of(first)?.code, 'TR');
      expect(ServerLocation.displayNameOf(first), 'Türkiye Istanbul');
      // Group the snapshot in Home UI even after the global name cache evicted node #0.
      final control = NoticeControl()..snapshot = snapshot;
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('country:s1:TR::all')), findsOneWidget);
      expect(find.text('Türkiye Istanbul'), findsOneWidget);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  for (final windows in [false, true]) {
    testWidgets(
      'a failed refresh names the provider, the cause and its support link on ${windows ? 'Windows' : 'macOS'}',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 1000));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final fixture = countryFixture();
        final daily = fixture.subscriptions.first;
        final control = FailedRefreshControl()
          ..snapshot = SubscriptionSnapshot(
            selectedNodeId: fixture.selectedNodeId,
            subscriptions: [
              SubscriptionGroup(
                id: daily.id,
                name: daily.name,
                status: daily.status,
                metadata: {...daily.metadata, 'expire': 2000000000},
                nodes: daily.nodes,
                actions: const ['support'],
              ),
              fixture.subscriptions.last,
            ],
          );
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('nav-subscriptions')));
        await tester.pumpAndSettle();
        await tester.tap(
          find.byKey(const ValueKey('refresh-subscription:daily')),
        );
        await tester.pumpAndSettle();
        expect(control.refreshes, ['daily']);
        final notice = find.text(
          'boVPN’s server reported an error. Nothing is wrong with Elarni or this device; retry later. '
          'The last working servers were kept.',
        );
        expect(notice, findsOneWidget);
        final toast = find
            .ancestor(of: notice, matching: find.byType(Material))
            .first;
        await tester.tap(
          find.descendant(of: toast, matching: find.text('Contact provider')),
        );
        await tester.pumpAndSettle();
        expect(control.links, ['daily:support']);
        await tester.tap(find.byTooltip('Dismiss message'));
        await tester.pumpAndSettle();
        final expires = DateTime.fromMillisecondsSinceEpoch(2000000000000);
        expect(
          find.text(
            '4 servers · Provider error · expires ${expires.toLocal().day} May 2033',
          ),
          findsOneWidget,
        );
        final rowSupport = find.byKey(
          const ValueKey('subscription-support:daily'),
        );
        expect(
          find.descendant(
            of: rowSupport,
            matching: find.text('Contact provider'),
          ),
          findsOneWidget,
        );
        await tester.tap(rowSupport);
        await tester.pumpAndSettle();
        expect(control.links, ['daily:support', 'daily:support']);
        // The other subscription did not fail and says nothing.
        await tester.tap(find.byKey(const Key('subscription-picker')));
        await tester.pumpAndSettle();
        expect(
          find.descendant(
            of: find.widgetWithText(MenuItemButton, 'Travel'),
            matching: find.text('1 server'),
          ),
          findsOneWidget,
        );
        await dismissMenu(tester);
      },
    );
  }

  testWidgets('EU location renders the EU flag', (tester) async {
    await tester.pumpWidget(
      LocationFlag(location: ServerLocation.fromCode('EU')),
    );
    expect(tester.widget<CountryFlag>(find.byType(CountryFlag)).flagCode, 'eu');
  });

  for (final windows in [false, true]) {
    testWidgets(
      'the shown subscription discloses its data and servers on ${windows ? 'Windows' : 'macOS'}',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 1400));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final fixture = countryFixture();
        final control = NoticeControl()
          ..phase = 'connected'
          ..routingSnapshot = const RoutingSnapshot(
            profiles: [
              RoutingProfile(
                id: 'routing',
                name: 'RoscomVPN',
                source: 'manual',
                enabled: true,
                edited: false,
                geofileStatus: 'ready',
                reductionStatus: 'ready',
                json: '{}',
              ),
            ],
            assignments: {},
          )
          ..snapshot = SubscriptionSnapshot(
            selectedNodeId: fixture.selectedNodeId,
            subscriptions: [
              for (final group in fixture.subscriptions)
                SubscriptionGroup(
                  id: group.id,
                  name: group.name,
                  status: group.status,
                  metadata: {
                    ...group.metadata,
                    'total': 100 * 1073741824,
                    'upload': 10 * 1073741824,
                    'download': 20 * 1073741824,
                    'expire': 0,
                    'dnsNotice': 'Provider DNS fixture notice',
                    'updateIntervalHours': 6,
                  },
                  nodes: group.nodes,
                  actions: group.actions,
                ),
            ],
          )
          ..onPing = (id) async => PingResult(
            nodeId: id,
            status: 'success',
            latencyMs: 71,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          );
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<LinearProgressIndicator>(
                find.byKey(const Key('subscription-data-progress')),
              )
              .value,
          .7,
        );
        await tester.enterText(
          find.byKey(const Key('node-search')),
          'Netherlands',
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('nav-subscriptions')));
        await tester.pumpAndSettle();
        final subscription = find.byKey(const ValueKey('subscription:daily'));
        expect(find.textContaining(RegExp(r'^Ready(?: ·|$)')), findsNothing);
        expect(find.byTooltip('Share server'), findsNothing);
        expect(find.text(providerMessage), findsNothing);
        expect(
          find.descendant(
            of: subscription,
            matching: find.byType(LinearProgressIndicator),
          ),
          findsNothing,
        );
        // The strip under the picker carries the figures; the panel the rest.
        final strip = find.byKey(const ValueKey('subscription-strip:daily'));
        for (final text in ['30 GiB of 100 GiB', 'No expiry']) {
          expect(
            find.descendant(of: strip, matching: find.text(text)),
            findsOneWidget,
            reason: text,
          );
        }
        expect(find.text('Provider DNS fixture notice'), findsNothing);
        await tester.tap(
          find.byKey(const ValueKey('subscription-details:daily')),
        );
        await tester.pumpAndSettle();
        final panel = find.byKey(
          const ValueKey('subscription-details-panel:daily'),
        );
        // The stored notice is worded in the app's language (H-10).
        expect(find.text('Provider DNS fixture notice'), findsNothing);
        for (final text in [
          '30 GiB',
          'of 100 GiB',
          '70 GiB left',
          'Expires',
          'No expiry',
          'DNS',
          "The provider's DNS asks this device's resolver, outside the "
              'tunnel. Elarni uses its own DNS for these servers.',
          'Refreshes',
          'Every 6 h',
          'Set by your provider',
        ]) {
          expect(
            find.descendant(of: panel, matching: find.text(text)),
            findsOneWidget,
            reason: text,
          );
        }
        await tester.tap(find.byKey(const Key('subscription-details-close')));
        await tester.pumpAndSettle();
        await tester.tap(find.text('No custom routing'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('RoscomVPN').last);
        await tester.pumpAndSettle();
        expect(control.routingActions, ['assign:daily:routing']);
        expect(find.text('RoscomVPN'), findsOneWidget);
        // The servers are in the subscription's table.
        final row = find.descendant(
          of: subscription,
          matching: find.byKey(const ValueKey('node:nl-vless')),
        );
        expect(row, findsOneWidget);
        final flag = find.descendant(
          of: row,
          matching: find.byType(LocationFlag),
        );
        expect(tester.widget<LocationFlag>(flag).location?.code, 'NL');
        expect(
          find.descendant(
            of: row,
            matching: find.widgetWithText(LatencyBadge, '71 ms'),
          ),
          findsOneWidget,
        );
        expect(find.byKey(const ValueKey('node:de')), findsOneWidget);
        await tester.tap(find.byKey(const ValueKey('provider-notice:daily')));
        await tester.pumpAndSettle();
        expect(find.text(providerMessage), findsOneWidget);
        // An opened notice stays open after a look at another subscription.
        await showSubscription(tester, 'Travel');
        expect(find.text(providerMessage), findsNothing);
        await showSubscription(tester, 'boVPN');
        expect(find.text(providerMessage), findsOneWidget);
        await tester.tap(find.byKey(const ValueKey('provider-notice:daily')));
        await tester.pumpAndSettle();
        final search = find.byKey(
          const PageStorageKey('subscription-search:daily'),
        );
        await tester.enterText(search, 'Trojan');
        await tester.pumpAndSettle();
        expect(find.byKey(const ValueKey('node:nl-trojan')), findsOneWidget);
        expect(row, findsNothing);
        await tester.enterText(search, 'not-present');
        await tester.pumpAndSettle();
        expect(find.text('No matching servers'), findsOneWidget);
        await tester.enterText(search, '');
        await tester.pumpAndSettle();
        control.pingCalls.clear();
        await tester.tap(
          find.byKey(const ValueKey('subscription-ping-all:daily')),
        );
        await tester.pumpAndSettle();
        expect(control.pingCalls.map((call) => call.nodeId), [
          'nl-vless',
          'nl-trojan',
          'de',
          'unknown',
        ]);
        await tester.tap(find.byKey(const ValueKey('ping:nl-vless')));
        await tester.pumpAndSettle();
        expect(control.pingCalls.last.nodeId, 'nl-vless');
        // A row selects its server, as on Home.
        await tester.tap(row);
        await tester.pumpAndSettle();
        expect(control.selectedIDs, ['nl-vless']);
        expect(control.phase, 'connected');
        expect(control.disconnectCalls, 0);
        await tester.tap(
          find.byKey(const ValueKey('subscription-actions:daily')),
        );
        await tester.pumpAndSettle();
        expect(find.text('Share subscription'), findsOneWidget);
        expect(find.text('Share server'), findsNothing);
        await tester.tap(find.text('Download options'));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('subscription-fallback-hosts')),
          findsOneWidget,
        );
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('nav-home')));
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<TextField>(find.byKey(const Key('node-search')))
              .controller!
              .text,
          'Netherlands',
        );
        expect(find.byKey(const ValueKey('node:de')), findsNothing);
        expect(
          find.byKey(const ValueKey('country-ping:travel:NL')),
          findsOneWidget,
        );
        expect(control.connectCalls, 0);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'unchanged state and nested metrics preserve the server list on ${windows ? 'Windows' : 'macOS'}',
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
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final fixture = countryFixture();
        final control = MetricsControl()
          ..snapshot = SubscriptionSnapshot(
            selectedNodeId: fixture.selectedNodeId,
            subscriptions: fixture.subscriptions,
            signature: 'country-fixture',
          );
        control.settings = control.settings.copyWith(monitoringEnabled: true);
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        final country = find.byKey(const ValueKey('country:daily:DE::all'));
        final initial = tester.widget(country);
        final reads = control.metricsReads;
        final stateReads = control.stateReads;
        await tester.pump(const Duration(seconds: 5));
        await tester.pumpAndSettle();
        expect(control.metricsReads, greaterThan(reads));
        expect(control.stateReads, greaterThan(stateReads));
        expect(tester.widget(country), same(initial));
        control.packets = 1;
        await tester.pump(const Duration(seconds: 2));
        await tester.pumpAndSettle();
        expect(tester.widget(country), isNot(same(initial)));
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'an unchanged unavailable state does not rebuild the server list on ${windows ? 'Windows' : 'macOS'}',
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
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final control = MetricsControl()
          ..snapshot = countryFixture()
          ..phase = 'unavailable';
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        expect(find.text('Connection status unavailable'), findsWidgets);
        final country = find.byKey(const ValueKey('country:daily:DE::all'));
        final initial = tester.widget(country);
        final stateReads = control.stateReads;
        await tester.pump(const Duration(seconds: 4));
        await tester.pumpAndSettle();
        expect(control.stateReads, greaterThan(stateReads));
        expect(tester.widget(country), same(initial));
        control.phase = 'disconnected';
        await tester.pump(const Duration(seconds: 2));
        await tester.pumpAndSettle();
        expect(find.text('Connection status unavailable'), findsNothing);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'state polling continues when desktop preferences are unreadable on ${windows ? 'Windows' : 'macOS'}',
      (tester) async {
        final messenger = tester.binding.defaultBinaryMessenger;
        final icons = <Object?>[];
        messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
          call,
        ) async {
          if (call.method == 'setStatus')
            icons.add((call.arguments as Map)['icon']);
          // An unknown accent fails validation; the native host still answers.
          return call.method == 'getPreferences'
              ? '{"accent":"unknown"}'
              : null;
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final fixture = countryFixture();
        final control = MetricsControl()
          ..snapshot = SubscriptionSnapshot(
            selectedNodeId: fixture.selectedNodeId,
            subscriptions: fixture.subscriptions,
            signature: 'country-fixture',
          );
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        final stateReads = control.stateReads;
        await tester.pump(const Duration(seconds: 5));
        await tester.pumpAndSettle();
        expect(control.stateReads, greaterThan(stateReads));
        // The tray icon follows the connection without the preferences: it
        // must not stay on the look the host starts with.
        expect(icons.last, 'off');
        control.phase = 'connected';
        await tester.pump(const Duration(seconds: 10));
        await tester.pumpAndSettle();
        expect(icons.last, 'on');
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'startup TCP shows only successful country minimums on ${windows ? 'Windows' : 'macOS'}',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final pending = <String, Completer<PingResult>>{};
        final control = NoticeControl()..snapshot = countryFixture();
        control.onPing = (id) => (pending[id] = Completer<PingResult>()).future;
        closedGroups(tester, ['daily:NL', 'travel:NL']);
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        // Launch tests the open groups, not the two closed before.
        expect(pending.keys, ['de', 'unknown']);
        expect(
          find.byKey(const ValueKey('country-ping:daily:NL')),
          findsNothing,
        );
        // While the launch test runs, the button cancels it instead of starting one.
        expect(find.byKey(const Key('ping-all')), findsNothing);
        expect(find.byKey(const Key('ping-cancel')), findsOneWidget);
        expect(
          tester
              .widget<FilledButton>(find.byKey(const Key('connection-toggle')))
              .onPressed,
          isNotNull,
        );
        // A group opened during the launch test is tested after it.
        await tester.tap(find.byKey(const ValueKey('country:daily:NL::all')));
        await tester.pumpAndSettle();
        expect(pending.keys, ['de', 'unknown']);
        for (final id in ['de', 'unknown']) {
          if (id == 'unknown') {
            pending[id]!.completeError(PlatformException(code: 'ping_failed'));
            continue;
          }
          pending[id]!.complete(
            PingResult(
              nodeId: id,
              status: 'success',
              latencyMs: 0,
              timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
            ),
          );
        }
        await tester.pumpAndSettle();
        expect(pending.keys, ['de', 'unknown', 'nl-vless', 'nl-trojan']);
        expect(
          find.byKey(const ValueKey('country-ping:daily:NL')),
          findsNothing,
        );
        pending['nl-trojan']!.complete(
          PingResult(
            nodeId: 'nl-trojan',
            status: 'success',
            latencyMs: 80,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          ),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<Text>(find.byKey(const ValueKey('country-ping:daily:NL')))
              .data,
          '80 ms',
        );
        pending['nl-vless']!.completeError(
          PlatformException(code: 'ping_failed'),
        );
        await tester.pumpAndSettle();
        expect(
          tester
              .widget<Text>(find.byKey(const ValueKey('country-ping:daily:NL')))
              .data,
          '80 ms',
        );
        expect(
          tester
              .widget<Text>(find.byKey(const ValueKey('country-ping:daily:DE')))
              .data,
          '0 ms',
        );
        expect(
          find.byKey(const ValueKey('country-ping:daily:other')),
          findsNothing,
        );
        expect(find.textContaining('Tested '), findsNothing);
        expect(control.connectCalls, 0);
        expect(control.disconnectCalls, 0);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'countries disclose every provider and protocol on ${windows ? 'Windows' : 'macOS'}',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 900));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final control = NoticeControl()..snapshot = countryFixture();
        final pinged = <String>[];
        control.onPing = (id) async {
          pinged.add(id);
          return PingResult(
            nodeId: id,
            status: 'success',
            latencyMs: 24,
            timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
          );
        };
        closedGroups(tester, ['daily:NL', 'travel:NL']);
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        expect(pinged, ['de', 'unknown']);
        expect(
          control.pingCalls.every((call) => call.protocol == 'tcp'),
          isTrue,
        );
        expect(find.textContaining('Tested '), findsNothing);
        pinged.clear();
        control.importListener!(null);
        await tester.pumpAndSettle();
        expect(
          pinged,
          isEmpty,
          reason: 'Reloads must not repeat startup probes',
        );
        expect(find.text('Netherlands'), findsOneWidget);
        expect(find.text('2 servers'), findsOneWidget);
        expect(find.textContaining('Selected'), findsNothing);
        Color? countryColor(String id) => tester
            .widget<Material>(find.byKey(ValueKey('country:$id::all')))
            .color;
        final selectedColor = countryColor('daily:DE');
        expect(selectedColor, isNot(Colors.transparent));
        // The selected country keeps its color closed and open.
        for (var i = 0; i < 2; i++) {
          await tester.tap(find.byKey(const ValueKey('country:daily:DE::all')));
          await tester.pumpAndSettle();
          expect(countryColor('daily:DE'), selectedColor);
        }
        expect(countryColor('daily:NL'), Colors.transparent);
        expect(find.byKey(const ValueKey('node:nl-vless')), findsNothing);
        expect(find.byKey(const ValueKey('node:de')), findsOneWidget);
        expect(find.text('Other locations'), findsOneWidget);
        await tester.tap(find.text('Netherlands'));
        await tester.pumpAndSettle();
        for (final id in ['nl-vless', 'nl-trojan']) {
          expect(find.byKey(ValueKey('node:$id')), findsOneWidget);
        }
        // Opening a group tests its servers.
        expect(pinged, ['nl-vless', 'nl-trojan']);
        expect(find.widgetWithText(ProtocolTag, 'Trojan'), findsOneWidget);
        await reveal(
          tester,
          find.byKey(const ValueKey('country:travel:NL::all')),
        );
        await tester.tap(find.byKey(const ValueKey('country:travel:NL::all')));
        await tester.pumpAndSettle();
        expect(pinged, ['nl-vless', 'nl-trojan', 'nl-vmess']);
        pinged.clear();
        expect(find.widgetWithText(ProtocolTag, 'VMess'), findsOneWidget);
        final foreignNode = find.byKey(const ValueKey('node:nl-vmess'));
        // Its subscription is the header above it; the row says how it connects.
        expect(
          find.descendant(of: foreignNode, matching: find.text('Travel')),
          findsNothing,
        );
        expect(
          find.descendant(of: foreignNode, matching: find.text('tcp · tls')),
          findsOneWidget,
        );
        await tester.ensureVisible(find.byKey(const ValueKey('ping:nl-vmess')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const ValueKey('ping:nl-vmess')));
        await tester.pumpAndSettle();
        expect(pinged, ['nl-vmess']);
        await tester.tap(foreignNode);
        await tester.pumpAndSettle();
        expect(control.selectedIDs, ['nl-vmess']);
        expect(control.connectCalls, 0);
        expect(control.disconnectCalls, 0);
        await tester.tap(
          find.descendant(
            of: find.byKey(const ValueKey('country:travel:NL::all')),
            matching: find.text('Netherlands'),
          ),
        );
        await tester.pumpAndSettle();
        expect(foreignNode, findsNothing);
        await tester.enterText(
          find.byKey(const Key('node-search')),
          'Netherlands',
        );
        await tester.pumpAndSettle();
        expect(foreignNode, findsOneWidget);
        expect(find.byKey(const ValueKey('node:nl-vless')), findsOneWidget);
        expect(find.byKey(const ValueKey('node:de')), findsNothing);
        await tester.enterText(find.byKey(const Key('node-search')), 'Trojan');
        await tester.pumpAndSettle();
        expect(find.byKey(const ValueKey('node:nl-trojan')), findsOneWidget);
        expect(find.byKey(const ValueKey('node:nl-vless')), findsNothing);
        await tester.enterText(
          find.byKey(const Key('node-search')),
          'not-present',
        );
        await tester.pumpAndSettle();
        expect(find.text('No matching servers'), findsOneWidget);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );

    testWidgets(
      'provider notice preview, full copy and actions on ${windows ? 'Windows' : 'macOS'}',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 1000));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final control = NoticeControl()..snapshot = countryFixture();
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        expect(find.text('Message from boVPN'), findsOneWidget);
        expect(find.byType(SelectableText), findsNothing);
        final refresh = find.byKey(
          const ValueKey('refresh-subscription:daily'),
        );
        final notice = find.byKey(const ValueKey('provider-notice:daily'));
        expect(refresh.hitTestable(), findsOneWidget);
        expect(find.descendant(of: notice, matching: refresh), findsNothing);
        expect(
          tester.getCenter(refresh).dx,
          greaterThan(tester.getCenter(find.text('Servers')).dx),
        );
        expect(
          (tester.getCenter(refresh).dy -
                  tester
                      .getCenter(
                        find.byKey(const ValueKey('server-subscription:daily')),
                      )
                      .dy)
              .abs(),
          lessThan(16),
        );
        expect(
          find.byKey(const ValueKey('notice-refresh:daily')),
          findsNothing,
        );
        await tester.tap(refresh);
        await tester.pumpAndSettle();
        expect(control.refreshes, ['daily']);
        await tester.tap(find.text('Message from boVPN'));
        await tester.pumpAndSettle();
        expect(find.text(providerMessage), findsOneWidget);
        expect(find.text('Provider maintenance details'), findsOneWidget);
        await tester.ensureVisible(find.text('Provider page'));
        await tester.tap(find.text('Provider page'));
        await tester.pumpAndSettle();
        expect(control.links, ['daily:banner']);
        await tester.tap(refresh);
        await tester.pumpAndSettle();
        expect(control.refreshes, ['daily', 'daily']);
        expect(control.connectCalls, 0);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );
  }

  testWidgets(
    'latency order stays within subscriptions and keeps invalid results last',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(
        DesktopIntegration.channel,
        (call) async => call.method == 'getPreferences'
            ? jsonEncode({'sort': 'latency'})
            : null,
      );
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          DesktopIntegration.channel,
          null,
        ),
      );
      final control = NoticeControl()..snapshot = countryFixture();
      control.onPing = (id) async => id == 'nl-vless'
          ? throw PlatformException(code: 'ping_failed')
          : PingResult(
              nodeId: id,
              status: 'success',
              latencyMs: {'nl-trojan': 80, 'nl-vmess': 24}[id] ?? 100,
              timestamp: DateTime.now().millisecondsSinceEpoch / 1000,
            );
      await tester.pumpWidget(ElarniApp(tunnelControl: control));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const Key('node-search')),
        'Netherlands',
      );
      await tester.tap(find.byKey(const Key('ping-all')));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<Text>(find.byKey(const ValueKey('country-ping:daily:NL')))
            .data,
        '80 ms',
      );
      // Rows just past the viewport are built but offstage.
      double top(String id) => tester
          .getTopLeft(find.byKey(ValueKey('node:$id'), skipOffstage: false))
          .dy;
      expect(top('nl-vmess'), greaterThan(top('nl-vless')));
      expect(top('nl-trojan'), lessThan(top('nl-vless')));
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('country and notice controls wrap at enlarged desktop text', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(420, 760));
    tester.platformDispatcher.textScaleFactorTestValue = 1.6;
    addTearDown(() async {
      tester.platformDispatcher.clearTextScaleFactorTestValue();
      await tester.binding.setSurfaceSize(null);
    });
    await tester.pumpWidget(
      ElarniApp(tunnelControl: NoticeControl()..snapshot = countryFixture()),
    );
    await tester.pumpAndSettle();
    await reveal(tester, find.text('Message from boVPN'));
    expect(find.text('Message from boVPN').hitTestable(), findsOneWidget);
    await tester.tap(find.text('Message from boVPN'));
    await tester.pumpAndSettle();
    expect(find.text(providerMessage), findsOneWidget);
    await reveal(tester, find.byKey(const ValueKey('country:daily:NL::all')));
    await reveal(tester, find.byKey(const ValueKey('node:nl-trojan')));
    expect(tester.takeException(), isNull);
    // A phone switches to the countries of every subscription as a desktop does.
    final byCountry = find.byKey(const ValueKey('server-filter:country'));
    // The chips are above the rows the list has scrolled to.
    await tester.scrollUntilVisible(
      byCountry,
      -400,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.pumpAndSettle();
    await tester.tap(byCountry);
    await tester.pumpAndSettle();
    await reveal(tester, find.byKey(const ValueKey('country::NL::country')));
    await reveal(tester, find.byKey(const ValueKey('node:nl-vmess')));
    expect(
      find.byKey(const ValueKey('server-subscription:daily')),
      findsNothing,
    );
    expect(tester.takeException(), isNull);
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a subscription header opens and closes its countries', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final control = NoticeControl()..snapshot = countryFixture();
    await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
    await tester.pumpAndSettle();
    Finder country(String id) => find.byKey(ValueKey('country:$id::all'));
    final header = find.byKey(const ValueKey('server-subscription:daily'));
    final selected = find.byKey(const ValueKey('node:de'));
    expect(country('daily:NL'), findsOneWidget);
    expect(selected, findsOneWidget);
    await tester.tap(header);
    await tester.pumpAndSettle();
    expect(country('daily:NL'), findsNothing);
    expect(selected, findsNothing);
    expect(country('travel:NL'), findsOneWidget);
    // Refreshing a closed subscription leaves it closed.
    await tester.tap(find.byKey(const ValueKey('refresh-subscription:daily')));
    await tester.pumpAndSettle();
    expect(control.refreshes, ['daily']);
    expect(selected, findsNothing);
    // A search shows every match, then the subscription closes again.
    await tester.enterText(find.byKey(const Key('node-search')), 'Frankfurt');
    await tester.pumpAndSettle();
    expect(selected, findsOneWidget);
    await tester.enterText(find.byKey(const Key('node-search')), '');
    await tester.pumpAndSettle();
    expect(selected, findsNothing);
    await tester.tap(header);
    await tester.pumpAndSettle();
    expect(selected, findsOneWidget);
    expect(control.selectedIDs, isEmpty);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });

  for (final windows in [true, false]) {
    testWidgets(
      'server config shows, rejects and saves edits on ${windows ? 'Windows' : 'macOS'}',
      (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 1000));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final fixture = countryFixture();
        final control = NoticeControl()
          ..nodeConfigText = '{\n  "outbounds": [{"protocol": "vless"}]\n}'
          ..snapshot = SubscriptionSnapshot(
            selectedNodeId: fixture.selectedNodeId,
            subscriptions: [
              fixture.subscriptions.first,
              SubscriptionGroup(
                id: 'travel',
                name: 'Travel',
                status: 'ready',
                metadata: const {'hideURL': true},
                nodes: [server('nl-vmess', 'NL Rotterdam', 'VMess', location: const ParsedServerLocation(code: 'NL', displayName: 'NL Rotterdam'))],
              ),
            ],
          );
        await tester.pumpWidget(
          ElarniApp(tunnelControl: control, windows: windows),
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('nav-subscriptions')));
        await tester.pumpAndSettle();
        // A provider that hides its configs gets no menu item.
        await showSubscription(tester, 'Travel');
        await openServerMenu(tester, 'nl-vmess');
        expect(find.text('Rename server'), findsOneWidget);
        expect(
          find.byKey(const ValueKey('node-config:nl-vmess')),
          findsNothing,
        );
        await dismissMenu(tester);
        // macOS shows and replaces a config as Windows and Linux do.
        await showSubscription(tester, 'boVPN');
        await openServerMenu(tester, 'de');
        await tester.tap(find.byKey(const ValueKey('node-config:de')));
        await tester.pumpAndSettle();
        final field = find.byKey(const Key('node-config-json'));
        expect(
          tester.widget<TextField>(field).controller!.text,
          control.nodeConfigText,
        );
        expect(
          find.text('boVPN’s next refresh replaces your edits.'),
          findsOneWidget,
        );
        const edit = '{"outbounds": [{"protocol": "trojan"}]}';
        await tester.enterText(field, edit);
        final secrets = <Object?>[];
        final messenger = tester.binding.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
          call,
        ) async {
          if (call.method != 'copySecret') return null;
          secrets.add((call.arguments as Map)['text']);
          return true;
        });
        addTearDown(
          () => messenger.setMockMethodCallHandler(
            DesktopIntegration.channel,
            null,
          ),
        );
        await tester.tap(find.text('Copy'));
        await tester.pumpAndSettle();
        expect(secrets, [edit]);
        control.nodeConfigError = PlatformException(code: 'invalid_profile');
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        // A refused edit keeps the dialog and its text.
        expect(field, findsOneWidget);
        expect(tester.widget<TextField>(field).controller!.text, edit);
        expect(
          find.text(
            'Config not saved. It must be valid Xray JSON for one server.',
          ),
          findsOneWidget,
        );
        control.nodeConfigError = null;
        await tester.tap(find.text('Validate and save'));
        await tester.pumpAndSettle();
        expect(control.nodeConfigEdits, [('de', edit), ('de', edit)]);
        expect(field, findsNothing);
        expect(control.selectedIDs, isEmpty);
        expect(tester.takeException(), isNull);
        await tester.pumpWidget(const SizedBox());
      },
    );
  }

  testWidgets(
    'Refresh all refreshes each subscription in turn and goes on past a failure',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final failing = FailedRefreshControl()..snapshot = countryFixture();
      await tester.pumpWidget(ElarniApp(tunnelControl: failing));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      final button = find.byKey(const Key('refresh-all-subscriptions'));
      expect(find.byTooltip('Refresh all subscriptions'), findsOneWidget);
      await tester.tap(button);
      await tester.pumpAndSettle();
      // boVPN's failure does not keep Travel from refreshing.
      expect(failing.refreshes, ['daily', 'travel']);
      expect(tester.widget<IconButton>(button).onPressed, isNotNull);
      await tester.pumpWidget(const SizedBox());

      final control = GatedRefreshControl()..snapshot = countryFixture();
      await tester.pumpWidget(ElarniApp(tunnelControl: control));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      await tester.tap(button);
      await tester.pump();
      expect(control.gates, hasLength(1));
      expect(tester.widget<IconButton>(button).onPressed, isNull);
      control.gates.single.complete();
      await tester.pump();
      await tester.pump();
      // The next one starts only after the first has finished.
      expect(control.refreshes, ['daily']);
      expect(control.gates, hasLength(2));
      expect(tester.widget<IconButton>(button).onPressed, isNull);
      control.gates.last.complete();
      await tester.pumpAndSettle();
      expect(control.refreshes, ['daily', 'travel']);
      expect(tester.widget<IconButton>(button).onPressed, isNotNull);
      await tester.pumpWidget(const SizedBox());

      // Subscriptions without a link have nothing to refresh.
      final local = NoticeControl()
        ..snapshot = SubscriptionSnapshot(
          selectedNodeId: 'de',
          subscriptions: [
            SubscriptionGroup(
              id: 'local',
              name: 'My servers',
              status: 'ready',
              isLocal: true,
              nodes: [server('de', '🇩🇪 Frankfurt', 'VLESS', selected: true, location: const ParsedServerLocation(code: 'DE', displayName: 'Frankfurt'))],
            ),
          ],
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: local));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      expect(button, findsNothing);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'Home refreshes all subscriptions from the Servers header, one at a time',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final control = GatedRefreshControl()..snapshot = countryFixture();
      await tester.pumpWidget(ElarniApp(tunnelControl: control));
      await tester.pumpAndSettle();
      // Home is the first page.
      final button = find.byKey(const Key('home-refresh-all-subscriptions'));
      expect(button, findsOneWidget);
      expect(find.byTooltip('Refresh all subscriptions'), findsOneWidget);
      // It sits beside the sort and location menus, in their color (the sort
      // menu needs the desktop preferences, which a test has none of).
      Color? iconColor(Finder control) => tester
          .widget<RichText>(
            find.descendant(of: control, matching: find.byType(RichText)),
          )
          .text
          .style
          ?.color;
      final menuColor = iconColor(find.byKey(const Key('server-location')));
      expect(menuColor, isNotNull);
      expect(iconColor(button), menuColor);
      await tester.tap(button);
      await tester.pump();
      expect(control.gates, hasLength(1));
      expect(tester.widget<IconButton>(button).onPressed, isNull);
      // Turned off, it dims as the other icon buttons do, once the color
      // change has played.
      await tester.pump(kThemeChangeDuration);
      final scheme = Theme.of(tester.element(button)).colorScheme;
      expect(iconColor(button), scheme.onSurface.withValues(alpha: 0.38));
      control.gates.single.complete();
      await tester.pump();
      await tester.pump();
      // Pressed again between two subscriptions: no second pass starts.
      await tester.tap(button, warnIfMissed: false);
      await tester.pump();
      expect(control.refreshes, ['daily']);
      expect(control.gates, hasLength(2));
      expect(tester.widget<IconButton>(button).onPressed, isNull);
      control.gates.last.complete();
      await tester.pumpAndSettle();
      expect(control.refreshes, ['daily', 'travel']);
      expect(tester.widget<IconButton>(button).onPressed, isNotNull);
      await tester.pumpWidget(const SizedBox());

      // Subscriptions without a link have nothing to refresh.
      final local = NoticeControl()
        ..snapshot = SubscriptionSnapshot(
          selectedNodeId: 'de',
          subscriptions: [
            SubscriptionGroup(
              id: 'local',
              name: 'My servers',
              status: 'ready',
              isLocal: true,
              nodes: [server('de', '🇩🇪 Frankfurt', 'VLESS', selected: true, location: const ParsedServerLocation(code: 'DE', displayName: 'Frankfurt'))],
            ),
          ],
        );
      await tester.pumpWidget(ElarniApp(tunnelControl: local));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('server-location')), findsOneWidget);
      expect(button, findsNothing);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'a chosen location narrows Home until it is removed or its servers are gone',
    (tester) async {
      // Tall enough to build every open group at once.
      await tester.binding.setSurfaceSize(const Size(1280, 2000));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final control = NoticeControl()..snapshot = countryFixture();
      await tester.pumpWidget(ElarniApp(tunnelControl: control));
      await tester.pumpAndSettle();
      Finder country(String id) => find.byKey(ValueKey('country:$id::all'));
      final chip = find.byKey(const Key('server-location-chip'));
      const all = ['daily:DE', 'daily:NL', 'daily:other', 'travel:NL'];
      for (final id in all) {
        expect(country(id), findsOneWidget);
      }
      Future<void> choose(String code) async {
        await tester.tap(find.byKey(const Key('server-location')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(ValueKey('server-location:$code')));
        await tester.pumpAndSettle();
      }

      await tester.tap(find.byKey(const Key('server-location')));
      await tester.pumpAndSettle();
      // Every server's country by name, then the servers without one.
      double top(String code) =>
          tester.getTopLeft(find.byKey(ValueKey('server-location:$code'))).dy;
      expect(find.text('All locations'), findsOneWidget);
      expect(top('DE'), lessThan(top('NL')));
      expect(top('NL'), lessThan(top('other')));
      expect(
        find.descendant(
          of: find.byKey(const ValueKey('server-location:other')),
          matching: find.text('Other locations'),
        ),
        findsOneWidget,
      );
      await tester.tapAt(Offset.zero);
      await tester.pumpAndSettle();

      await choose('NL');
      expect(chip, findsOneWidget);
      expect(
        find.descendant(of: chip, matching: find.text('Netherlands')),
        findsOneWidget,
      );
      expect(country('daily:NL'), findsOneWidget);
      expect(country('travel:NL'), findsOneWidget);
      expect(country('daily:DE'), findsNothing);
      expect(country('daily:other'), findsNothing);
      await tester.tap(
        find.descendant(of: chip, matching: find.byTooltip('Delete')),
      );
      await tester.pumpAndSettle();
      expect(chip, findsNothing);
      for (final id in all) {
        expect(country(id), findsOneWidget);
      }

      // A subscription without servers there is left out.
      await choose('DE');
      expect(country('daily:DE'), findsOneWidget);
      expect(
        find.byKey(const ValueKey('server-subscription:travel')),
        findsNothing,
      );
      expect(country('daily:NL'), findsNothing);
      // The country's servers go away, and so does the choice.
      final fixture = countryFixture();
      control.snapshot = SubscriptionSnapshot(
        selectedNodeId: 'nl-vless',
        subscriptions: [
          SubscriptionGroup(
            id: 'daily',
            name: 'boVPN',
            status: 'ready',
            nodes: [
              for (final node in fixture.subscriptions.first.nodes)
                if (node.id != 'de') node,
            ],
          ),
          fixture.subscriptions.last,
        ],
      );
      control.importListener!(null);
      await tester.pumpAndSettle();
      expect(chip, findsNothing);
      expect(country('daily:NL'), findsOneWidget);
      expect(country('travel:NL'), findsOneWidget);
      expect(control.selectedIDs, isEmpty);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('the sort menu saves the server order and favorites first', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(1280, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final sort = find.byKey(const Key('server-sort'));
    // Without the desktop preferences there is nowhere to keep the order.
    await tester.pumpWidget(
      ElarniApp(tunnelControl: NoticeControl()..snapshot = countryFixture()),
    );
    await tester.pumpAndSettle();
    expect(sort, findsNothing);
    await tester.pumpWidget(const SizedBox());

    var stored = '{}';
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(DesktopIntegration.channel, (
      call,
    ) async {
      if (call.method == 'getPreferences') return stored;
      if (call.method == 'setPreferences') {
        stored = (call.arguments as Map)['json'] as String;
      }
      return null;
    });
    addTearDown(
      () =>
          messenger.setMockMethodCallHandler(DesktopIntegration.channel, null),
    );
    await tester.pumpWidget(
      ElarniApp(tunnelControl: NoticeControl()..snapshot = countryFixture()),
    );
    await tester.pumpAndSettle();
    expect(find.byTooltip('Sort'), findsOneWidget);
    await tester.tap(sort);
    await tester.pumpAndSettle();
    Finder item(String label) =>
        find.widgetWithText(CheckedPopupMenuItem<String>, label);
    bool checked(String label) =>
        tester.widget<CheckedPopupMenuItem<String>>(item(label)).checked;
    expect(checked('Provider order'), isTrue);
    expect(checked('Alphabetical'), isFalse);
    expect(checked('Favorites first'), isTrue);
    await tester.tap(item('Alphabetical'));
    await tester.pumpAndSettle();
    expect(jsonDecode(stored)['sort'], 'alphabet');
    await tester.tap(sort);
    await tester.pumpAndSettle();
    expect(checked('Alphabetical'), isTrue);
    await tester.tap(item('Favorites first'));
    await tester.pumpAndSettle();
    expect(jsonDecode(stored)['favoritesFirst'], isFalse);
    expect(jsonDecode(stored)['sort'], 'alphabet');
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox());
  });
}
