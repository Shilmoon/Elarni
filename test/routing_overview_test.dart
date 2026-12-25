import 'dart:async';
import 'dart:convert';

import 'package:elarni/elarni_app.dart';
import 'package:elarni/elarni_widgets.dart';
import 'package:elarni/per_app_routing.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_overview.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/routing_rule_text.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart' show RenderParagraph;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/live_domain.dart';
import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

String _fixtureProfile(String name) => explainCases
    .singleWhere((e) => e.name == name)
    .payload['profile']! as String;

Map<String, Object?> _fixtureResponse(String name) => jsonDecode(
  jsonEncode(
    explainCases.singleWhere((e) => e.name == name).response,
  ),
) as Map<String, Object?>;

// The profile a user sent: roscomvpn lists, block first, the rest to the VPN.
final _roscom = _fixtureProfile('overview: roscom with lists');

RoutingProfile _profile({
  String json = '',
  bool enabled = true,
  String id = 'roscom',
  String name = 'roscomVPN + NL',
  String source = 'subscription',
  String? owner,
  bool edited = false,
  String? geofileError,
  String? managedError,
}) => RoutingProfile(
  id: id,
  name: name,
  source: source,
  providerSubscriptionId: owner,
  edited: edited,
  enabled: enabled,
  geofileStatus: 'ready',
  geofileError: geofileError,
  managedError: managedError,
  json: json.isEmpty ? _roscom : json,
);

const _vpn = TunnelSettings(xrayTunEnabled: true);

Map<String, Object?> _rule(
  String text, {String field = 'sites', String kind = 'raw', String? label, String? list, String? code, int? count}
) => {
  'text': text, 'field': field, 'label': {'kind': kind, 'value': label ?? text},
  'list': list == null ? null : {'kind': list, 'code': code ?? text, 'count': count},
  'inverted': false, 'plain': false,
};

Map<String, Object?> _res(
  String type, String address, {
  String? host, String? route, bool forced = false, String answers = 'all',
  List<Map<String, Object?>> sites = const [], List<String> lists = const [],
}) => {
  'type': type, 'address': address, 'host': host ?? address, 'route': route, 'forced': forced,
  'answers': answers, 'sites': sites, 'lists': lists,
};

Map<String, Object?> _overview({
  List<Map<String, Object?>> groups = const [], bool proxyFallback = true, String? networkNote,
  List<Map<String, Object?>> resolvers = const [], List<String>? system,
  List<Map<String, Object?>> hosts = const [],
  bool fakeDns = false, List<Map<String, Object?>>? overlaps = const [],
}) => {
  'schemaVersion': 1, 'groups': groups, 'managed': const [], 'proxyFallback': proxyFallback,
  'domainStrategy': 'IPIfNonMatch', 'networkNote': networkNote, 'overlaps': overlaps,
  'dns': {
    'resolvers': resolvers, 'system': system == null ? null : {'names': system}, 'hosts': hosts, 'fakeDns': fakeDns,
  },
};

Map<String, Object?> _check({
  Map<String, Object?>? target, bool outsideVpn = false, String? action,
  Map<String, Object?>? hit, List<String> unchecked = const [], String? note, bool uncertain = false,
}) => {
  'schemaVersion': 1, 'target': target, 'outsideVpn': outsideVpn, 'action': action,
  'hit': hit, 'alsoMatch': const [], 'unchecked': unchecked, 'note': note, 'uncertain': uncertain,
};

RuleView _view(
  String text, RuleLabelKind kind, String value, {RuleField field = RuleField.sites, RuleListView? list, bool inverted = false}
) => (text: text, field: field, label: (kind: kind, value: value), list: list, inverted: inverted, plain: false);

void main() {
  Future<({StandaloneFakeRoutingExplain fake, RoutingExplainClient client})> pump(
    WidgetTester tester, {
    TunnelSettings settings = _vpn,
    List<RoutingProfile>? profiles,
    String? assignedId = 'roscom',
    String? subscriptionName = 'My provider',
    GeoFilePaths files = routingExplainFixtureFiles,
    StandaloneFakeRoutingExplain? fake,
    RoutingExplainClient? client,
    RoutingExplainHandler? explainHandler,
    Future<void> Function(String operation, Map<String, Object?> payload)? explainGate,
    Duration checkSettle = Duration.zero,
    bool settle = true,
    bool desktopCore = true,
    bool linux = false,
    String? systemDnsNotice,
    bool serverCarriesUdp = true,
    bool serverRouting = false,
    bool serverRestDirect = false,
    double textScale = 1,
    Size size = const Size(1300, 1400),
    ValueChanged<String?>? onAssign,
    String? viewedId,
    ValueChanged<String?>? onView,
    Map<String, List<String>> usedBy = const {},
    Map<String, String> subscriptions = const {},
    void Function(RoutingProfile, ProfileAction)? onProfileAction,
    String serverName = 'DE-1',
    void Function(RoutingProfile profile, {int section})? onEditProfile,
    VoidCallback? onCustomDns,
  }) async {
    final explainFake = fake ?? StandaloneFakeRoutingExplain(
      handler: explainHandler, gate: explainGate,
    );
    final explainClient = client ?? RoutingExplainClient(explainFake);
    await tester.binding.setSurfaceSize(size);
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(
      MaterialApp(
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        builder: (context, child) => MediaQuery(
          data: MediaQuery.of(
            context,
          ).copyWith(textScaler: TextScaler.linear(textScale)),
          child: child!,
        ),
        home: Scaffold(
          body: SingleChildScrollView(
            child: RoutingOverview(
              explain: explainClient,
              files: files,
              checkSettle: checkSettle,
              settings: settings,
              desktopCore: desktopCore,
              linux: linux,
              systemDnsNotice: systemDnsNotice,
              profiles: profiles ?? [_profile()],
              assignedId: assignedId,
              subscriptionName: subscriptionName,
              servers: [('de', serverName, 'My provider', 'vless')],
              enabled: true,
              onEditNetworkRoutes: () {},
              onEditApps: () {},
              onEditProfile: onEditProfile ?? (_, {section = 0}) {},
              onCustomDns: onCustomDns,
              onAssign: onAssign ?? (_) {},
              viewedId: viewedId,
              onView: onView ?? (_) {},
              usedBy: usedBy,
              subscriptions: subscriptions,
              onProfileAction: onProfileAction ?? (_, _) {},
              serverCarriesUdp: serverCarriesUdp,
              serverRouting: serverRouting,
              serverRestDirect: serverRestDirect,
            ),
          ),
        ),
      ),
    );
    await (settle ? tester.pumpAndSettle() : tester.pump());
    return (fake: explainFake, client: explainClient);
  }

  Finder lane(String action) => find.byKey(Key('routing-lane-$action'));
  Finder chip(String rule) =>
      find.byKey(ValueKey('routing-overview-chip:$rule'));

  Finder inLane(String action, String text) =>
      find.descendant(of: lane(action), matching: find.textContaining(text));

  testWidgets('rule groups run in the profile order, each list by name', (
    tester,
  ) async {
    final partial = _fixtureResponse('overview: roscom with lists');
    for (final g in partial['groups']! as List<Object?>) {
      for (final raw in (g! as Map)['rules']! as List<Object?>) {
        final r = raw! as Map;
        if (r['list'] case final Map list) {
          list['count'] = const {'geosite:whitelist': 465, 'geoip:direct': 36529}[r['text']];
        }
      }
    }
    await pump(tester, explainHandler: (op, _) => op == 'routingOverview' ? partial : null);
    final top = [
      for (final action in ['block', 'direct', 'proxy'])
        tester.getTopLeft(lane(action)).dy,
    ];
    expect(top, orderedEquals([...top]..sort()));
    // A list shows its own name, what it holds and its size when known; only
    // the rule's form, the local network and service names are worded.
    expect(inLane('block', 'win-spy · sites'), findsOneWidget);
    expect(inLane('block', 'torrent · sites'), findsOneWidget);
    expect(inLane('block', 'category-ads · sites'), findsOneWidget);
    expect(inLane('direct', 'All .ru sites'), findsOneWidget);
    expect(inLane('direct', 'whitelist · 465 sites'), findsOneWidget);
    expect(inLane('direct', 'category-ru · sites'), findsOneWidget);
    expect(inLane('direct', 'Local network · sites'), findsOneWidget);
    expect(inLane('direct', 'Local network · networks'), findsOneWidget);
    expect(inLane('direct', 'direct · 36,529 networks'), findsOneWidget);
    expect(inLane('proxy', 'YouTube · sites'), findsOneWidget);
    expect(inLane('proxy', 'Telegram · sites'), findsOneWidget);
    // Up to three single sites each show; more share one chip.
    expect(inLane('direct', 'lkfl2.nalog.ru'), findsOneWidget);
    expect(inLane('direct', 'lknpd.nalog.ru'), findsOneWidget);
    expect(inLane('direct', '203.0.113.7'), findsOneWidget);
    expect(inLane('proxy', 'tiktok.com and 3 more'), findsOneWidget);
    expect(inLane('proxy', 'musical.ly'), findsNothing);
    // Unmatched traffic goes to the server.
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-step-other')),
        matching: find.text('Proxy'),
      ),
      findsOneWidget,
    );
    // Network lists here match only connections made to an address.
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-step-rules')),
        matching: find.text(
          'Network lists match only connections made to an address',
        ),
      ),
      findsOneWidget,
    );
    // The profile's DNS, in the order it is asked, and where each resolver's
    // lookups go under the rules: 8.8.8.8 is in no list, 77.88.8.8 is in
    // geoip:direct.
    final dns = find.byKey(const Key('routing-dns-panel'));
    Finder server(int index, String text) => find.descendant(
      of: find.byKey(Key('routing-dns-server-$index')),
      matching: find.text(text),
    );
    expect(server(0, '8.8.8.8 · DoH'), findsOneWidget);
    expect(server(0, 'Proxy'), findsOneWidget);
    expect(server(1, '77.88.8.8 · DoH'), findsOneWidget);
    expect(server(1, 'Direct'), findsOneWidget);
    expect(
      tester.getTopLeft(server(0, '8.8.8.8 · DoH')).dy,
      lessThan(tester.getTopLeft(server(1, '77.88.8.8 · DoH')).dy),
    );
    expect(
      find.descendant(
        of: dns,
        matching: find.text('Used when the first fails or takes over 2 s'),
      ),
      findsOneWidget,
    );
    // The fixed addresses open from their count.
    expect(find.text('198.51.100.5'), findsNothing);
    await tester.tap(find.byKey(const Key('routing-dns-hosts')));
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: dns, matching: find.text('lkfl2.nalog.ru')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: dns, matching: find.text('198.51.100.5')),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-dns-fake')),
        matching: find.text('On'),
      ),
      findsOneWidget,
    );
  });

  testWidgets('step numbers and group tags line up with their rows', (
    tester,
  ) async {
    // Small text, so a tag stretched to its column would show: the test font
    // draws each letter a full square wide.
    await pump(tester, textScale: 0.5);
    for (final (step, number, title) in [
      ('network', '1', 'Network routes'),
      ('apps', '2', 'Apps'),
      ('rules', '3', 'Rules'),
      ('other', '4', 'Everything else'),
    ]) {
      Finder inStep(String text) => find.descendant(
        of: find.byKey(Key('routing-step-$step')),
        matching: find.text(text),
      );
      expect(
        tester.getCenter(inStep(number)).dy,
        moreOrLessEquals(tester.getCenter(inStep(title)).dy, epsilon: 1.5),
        reason: step,
      );
    }
    // A tag is as wide as its word, centred on the first row of lists.
    for (final (action, first) in [
      ('block', 'win-spy'),
      ('direct', 'All .ru sites'),
      ('proxy', 'YouTube'),
    ]) {
      final tag = find.descendant(
        of: lane(action),
        matching: find.byType(RuleOutcome),
      );
      final word = find.descendant(of: tag, matching: find.byType(Row));
      // Its word and icon, and the padding around them (7 + 8).
      expect(
        tester.getSize(tag).width,
        moreOrLessEquals(tester.getSize(word).width + 15, epsilon: 0.5),
        reason: action,
      );
      expect(
        tester.getCenter(tag).dy,
        moreOrLessEquals(
          tester.getCenter(inLane(action, first)).dy,
          epsilon: 1,
        ),
        reason: action,
      );
    }
  });

  testWidgets('the DNS card says where each resolver’s lookups go', (
    tester,
  ) async {
    Future<void> show(Map<String, Object?> response, {String tag = 'dns', bool udp = true}) async {
      final seenUdp = <bool>[];
      await pump(
        tester, serverCarriesUdp: udp, linux: true,
        profiles: [_profile(json: jsonEncode({'Name': tag}))],
        explainHandler: (op, p) {
          if (op != 'routingOverview') return null;
          seenUdp.add(p['serverCarriesUdp'] as bool? ?? true);
          return response;
        },
      );
      expect(seenUdp, [udp]);
    }
    String? route(int index) {
      final tag = find.descendant(
        of: find.byKey(Key('routing-dns-server-$index')),
        matching: find.byType(RuleOutcome),
      );
      return tag.evaluate().isEmpty
          ? null
          : tester.widget<RuleOutcome>(tag).action.name;
    }

    // A first resolver over UDP always takes the server; the second follows
    // the rules, and here no rule takes 8.8.4.4 and the rest goes direct.
    await show(_overview(
      proxyFallback: false, networkNote: 'IPIfNonMatch',
      resolvers: [_res('DoU', '1.1.1.1', route: 'proxy', forced: true), _res('DoU', '8.8.4.4', route: 'direct')],
    ), tag: 'udp-both');
    expect(find.text('1.1.1.1 · UDP'), findsOneWidget);
    expect((route(0), route(1)), ('proxy', 'direct'));
    // An HTTP server carries no UDP: the first follows the rules too.
    await show(_overview(
      proxyFallback: false, networkNote: 'IPIfNonMatch',
      resolvers: [_res('DoU', '1.1.1.1', route: 'direct')],
    ), tag: 'http-no-udp', udp: false);
    expect(route(0), 'direct');
    // A resolver named by its host is reached through the server.
    await show(_overview(
      proxyFallback: false, networkNote: 'IPIfNonMatch',
      resolvers: [
        _res('DoH', 'https://dns.google/dns-query', host: 'dns.google', route: 'proxy', forced: true),
        _res('DoH', 'https://77.88.8.8/dns-query', host: '77.88.8.8', route: 'direct',
            answers: 'sites', sites: [_rule('domain:ru', kind: 'tld', label: 'ru')]),
      ],
    ), tag: 'doh-sites');
    expect(find.text('dns.google · DoH'), findsOneWidget);
    expect((route(0), route(1)), ('proxy', 'direct'));
    // The second answers its own names instead of standing in for the first.
    expect(find.text('For All .ru sites'), findsOneWidget);
    expect(
      find.text('Used when the first fails or takes over 2 s'),
      findsNothing,
    );
    // A site list set but empty leaves the second no site at all.
    await show(_overview(
      proxyFallback: false, networkNote: 'IPIfNonMatch',
      resolvers: [_res('DoU', '1.1.1.1', route: 'proxy', forced: true), _res('DoU', '77.88.8.8', route: 'direct', answers: 'none')],
    ), tag: 'empty-second');
    expect(
      find.text('Used for no site: its site list is empty'),
      findsOneWidget,
    );
    expect(
      find.text('Used when the first fails or takes over 2 s'),
      findsNothing,
    );
    // Ordered resolvers: a scoped one first, then the ones every other name
    // goes to in turn; System DNS before them all; "*." fixed addresses.
    await show(_overview(
      proxyFallback: false, networkNote: 'IPIfNonMatch',
      system: ['*.corp.lan', 'nas.home.arpa'],
      hosts: [
        {'name': '*.internal.lan', 'address': '192.0.2.11', 'wildcard': true},
        {'name': 'db.internal.lan', 'address': '192.0.2.10', 'wildcard': false},
      ],
      resolvers: [
        _res('DoU', '198.51.100.53', route: 'direct', answers: 'sites',
            sites: [_rule('domain:corp.example', kind: 'site', label: 'corp.example')],
            lists: ['https://lists.example/corp.txt']),
        _res('DoU', '1.1.1.1', route: 'proxy', forced: true),
        _res('DoU', '8.8.8.8', route: 'proxy'),
        _res('DoU', '9.9.9.9', route: 'proxy'),
      ],
    ), tag: 'ordered');
    Finder caption(int index, String text) => find.descendant(
      of: find.byKey(Key('routing-dns-caption-$index')),
      matching: find.text(text),
      matchRoot: true,
    );
    expect(find.byKey(const Key('routing-dns-caption-1')), findsNothing);
    expect(caption(2, 'Used when the first fails or takes over 2 s'), findsOneWidget);
    expect(caption(3, 'Used when the ones before fail or take over 2 s'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-dns-caption-0')),
        matching: find.textContaining('For '),
        matchRoot: true,
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-dns-system')),
        matching: find.text('*.corp.lan, nas.home.arpa'),
      ),
      findsOneWidget,
    );
    expect(find.text('Only these domains · DNS goes directly to your network'), findsOneWidget);
    await tester.tap(find.byKey(const Key('routing-dns-hosts')));
    await tester.pumpAndSettle();
    expect(find.text('*.internal.lan'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-dns-fake')),
        matching: find.text('Off'),
      ),
      findsOneWidget,
    );
    // Without network rules, how names meet them is not said.
    expect(find.byKey(const Key('routing-network-matching')), findsOneWidget);
    await show(_overview(
      proxyFallback: false,
      groups: [{'action': 'direct', 'rules': [_rule('domain:ru', kind: 'tld', label: 'ru')]}],
    ), tag: 'sites-only');
    expect(find.byKey(const Key('routing-network-matching')), findsNothing);
  });

  testWidgets('Windows VPN asks System DNS first while the tunnel can', (tester) async {
    await pump(tester, settings: const TunnelSettings(xrayTunEnabled: true),
      explainHandler: (op, payload) => op == 'routingOverview'
          ? _overview(resolvers: [_res('DoU', '127.0.0.1')], system: ['*.internal.lan'])
          : null);
    expect(find.text('Only these domains · DNS goes directly to your network'), findsOneWidget);
  });

  test('each reason the Windows VPN worker gives has its own text', () {
    final texts = [
      systemDnsUnavailableText('encrypted_protected'),
      systemDnsUnavailableText('encrypted_no_native'),
      systemDnsUnavailableText('no_network'),
    ];
    expect(texts, [l10n.dnsSystemEncryptedProtected, l10n.dnsSystemEncryptedNoNative, l10n.dnsSystemNoNetwork]);
    expect(texts.toSet(), hasLength(3));
    // Available, or no tunnel: nothing to say.
    expect(systemDnsUnavailableText(''), isNull);
    expect(systemDnsUnavailableText(null), isNull);
  });

  testWidgets('the running tunnel\'s System DNS notice replaces it in the summary and site check', (tester) async {
    const notice = 'Windows encrypts DNS on this network.';
    await pump(
      tester,
      settings: const TunnelSettings(xrayTunEnabled: true),
      systemDnsNotice: notice,
      explainHandler: (operation, payload) async {
        if (operation == 'routingOverview') {
          return _overview(resolvers: [_res('DoU', '192.0.2.53')], system: ['*.internal.lan']);
        }
        if (operation == 'routingCheck') {
          return _check(target: {'name': 'db.internal.lan'}, action: 'proxy')
            ..['dns'] = {
              'system': '*.internal.lan', 'fake': false, 'resolvers': [0], 'uncertain': false,
            };
        }
        return null;
      },
    );
    expect(find.text(notice), findsOneWidget);
    expect(find.text(l10n.dnsSystemOnly), findsNothing);
    await tester.enterText(find.byKey(const Key('routing-check')), 'db.internal.lan');
    await tester.pumpAndSettle();
    expect(find.text(l10n.checkDnsResolvers('192.0.2.53')), findsOneWidget);
  });

  testWidgets('macOS Strict skips System DNS in the summary and site check', (tester) async {
    await pump(
      tester,
      desktopCore: false,
      settings: const TunnelSettings(includeAllNetworks: true),
      explainHandler: (operation, payload) async {
        if (operation == 'routingOverview') {
          return _overview(
            resolvers: [_res('DoU', '192.0.2.53')],
            system: ['*.internal.lan'],
          );
        }
        if (operation == 'routingCheck') {
          return _check(target: {'name': 'db.internal.lan'}, action: 'proxy')
            ..['dns'] = {
              'system': '*.internal.lan', 'fake': false, 'resolvers': [0], 'uncertain': false,
            };
        }
        return null;
      },
    );
    expect(find.text('*.internal.lan'), findsOneWidget);
    expect(find.text(l10n.dnsSystemStrict), findsOneWidget);
    expect(find.text(l10n.dnsSystemOnly), findsNothing);
    await tester.enterText(find.byKey(const Key('routing-check')), 'db.internal.lan');
    await tester.pumpAndSettle();
    expect(find.text(l10n.checkDnsResolvers('192.0.2.53')), findsOneWidget);
  });

  testWidgets('country codes name their country, other lists their code', (
    tester,
  ) async {
    final other = jsonEncode({
      'DirectSites': ['geosite:twitch', 'geosite:my-list'],
      'DirectIp': ['geoip:ng', 'geoip:RU', 'geoip:direct', 'geoip:zz'],
      'GlobalProxy': 'false',
    });
    final ov = _overview(proxyFallback: false, groups: [{
      'action': 'direct',
      'rules': [
        _rule('geosite:twitch', kind: 'brand', label: 'Twitch', list: 'sites', code: 'twitch'),
        _rule('geosite:my-list', kind: 'list', label: 'my-list', list: 'sites', code: 'my-list'),
        _rule('geoip:ng', field: 'ips', kind: 'country', label: 'NG', list: 'networks', code: 'ng'),
        _rule('geoip:RU', field: 'ips', kind: 'country', label: 'RU', list: 'networks', code: 'ru'),
        _rule('geoip:direct', field: 'ips', kind: 'list', label: 'direct', list: 'networks', code: 'direct'),
        _rule('geoip:zz', field: 'ips', kind: 'list', label: 'zz', list: 'networks', code: 'zz'),
      ],
    }]);
    await pump(tester, profiles: [_profile(json: other)], explainHandler: (op, _) => op == 'routingOverview' ? ov : null);
    expect(inLane('direct', 'Twitch · sites'), findsOneWidget);
    expect(inLane('direct', 'my-list · sites'), findsOneWidget);
    expect(inLane('direct', 'Nigeria · networks'), findsOneWidget);
    expect(inLane('direct', 'Russia · networks'), findsOneWidget);
    expect(inLane('direct', 'direct · networks'), findsOneWidget);
    // Two letters that are no country stay as written.
    expect(inLane('direct', 'zz · networks'), findsOneWidget);
    // Without GlobalProxy unmatched traffic connects directly.
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-step-other')),
        matching: find.text('Direct'),
      ),
      findsOneWidget,
    );
  });

  test('list sizes and country names follow the app language', () {
    addTearDown(() => appLocale = const Locale('en'));
    final one = _view('geosite:one', RuleLabelKind.list, 'one', list: (kind: ListKind.sites, code: 'one', count: 1));
    final few = _view('geosite:few', RuleLabelKind.list, 'few', list: (kind: ListKind.sites, code: 'few', count: 2));
    final many = _view('geoip:many', RuleLabelKind.list, 'many', field: RuleField.ips, list: (kind: ListKind.networks, code: 'many', count: 5));
    final ng = _view('geoip:ng', RuleLabelKind.country, 'NG', field: RuleField.ips, list: (kind: ListKind.networks, code: 'ng', count: null));
    final ru = _view('domain:ru', RuleLabelKind.tld, 'ru');
    expect(ruleViewText(one), (name: 'one', size: '1 site'));
    appLocale = const Locale('ru');
    expect(ruleViewText(one).size, '1 сайт');
    expect(ruleViewText(few).size, '2 сайта');
    expect(ruleViewText(many).size, '5 сетей');
    expect(ruleViewText(ng), (name: 'Нигерия', size: 'сети'));
    expect(ruleViewText(ru), (name: 'Все сайты .ru', size: null));
  });

  testWidgets('the rules step says when no rules apply', (tester) async {
    await pump(tester, subscriptionName: null, assignedId: null);
    expect(
      find.text('Choose a server to see the rules it uses.'),
      findsOneWidget,
    );
    // Without a server a profile can still be looked at; none is in use.
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-profile-picker')),
        matching: find.text('Choose a profile to see its rules'),
      ),
      findsOneWidget,
    );

    await pump(tester, assignedId: null);
    expect(find.textContaining('No routing profile'), findsOneWidget);
    expect(lane('block'), findsNothing);
    expect(find.byKey(const Key('routing-edit-rules')), findsNothing);

    // An assigned profile that is off does nothing for the server.
    await pump(tester, profiles: [_profile(enabled: false)]);
    expect(
      find.text('roscomVPN + NL is turned off, so its rules don’t apply.'),
      findsOneWidget,
    );
    expect(lane('block'), findsNothing);
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-dns-panel')),
        matching: find.text('From the server’s configuration, else 1.1.1.1.'),
      ),
      findsOneWidget,
    );
  });

  testWidgets('a narrow page gives the profile picker its own row', (
    tester,
  ) async {
    final picker = find.byKey(const Key('routing-profile-picker'));
    final toggle = find.byKey(const Key('routing-profile-enabled'));
    await pump(tester, size: const Size(600, 1400), textScale: 1.5);
    expect(
      tester.getBottomLeft(picker).dy,
      lessThanOrEqualTo(tester.getTopLeft(toggle).dy),
    );
    // The name is shown whole.
    final name = find
        .descendant(of: picker, matching: find.text('roscomVPN + NL'))
        .first;
    expect(
      tester.renderObject<RenderParagraph>(name).didExceedMaxLines,
      isFalse,
    );
    expect(tester.takeException(), isNull);
    // Wide, they share one row.
    await pump(tester);
    expect(
      tester.getTopLeft(toggle).dy,
      lessThan(tester.getBottomLeft(picker).dy),
    );
  });

  testWidgets(
    'a full server configuration decides step 4 when no profile runs',
    (tester) async {
      final step4 = find.byKey(const Key('routing-step-other'));
      Finder inStep4(Finder finder) =>
          find.descendant(of: step4, matching: finder);
      await pump(
        tester,
        assignedId: null,
        serverRouting: true,
        explainHandler: (op, p) =>
            op == 'routingCheck' && p['profile'] == null && p['target'] == 'example.org'
            ? _check(target: {'name': 'example.org'}, action: 'proxy')
            : null,
      );
      expect(
        inStep4(find.text("By the server configuration's rules")),
        findsOneWidget,
      );
      expect(inStep4(find.byType(RuleOutcome)), findsNothing);
      await tester.enterText(
        find.byKey(const Key('routing-check')),
        'example.org',
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('Stops at step 4:'), findsOneWidget);
      expect(
        find.descendant(
          of: find.byKey(const Key('routing-check-box')),
          matching: find.text("By the server configuration's rules"),
        ),
        findsOneWidget,
      );
      // A turned-off profile runs for no one either.
      await pump(
        tester,
        profiles: [_profile(enabled: false)],
        serverRouting: true,
      );
      expect(
        inStep4(find.byKey(const Key('routing-server-rules'))),
        findsOneWidget,
      );
      // A profile whose fallback is Proxy still hands that traffic to the
      // server configuration's routing graph; a Direct fallback stays Direct.
      await pump(tester, serverRouting: true);
      expect(
        inStep4(find.byKey(const Key('routing-server-rules'))),
        findsOneWidget,
      );
      final directFallback = _profile(
        json: jsonEncode({
          'Name': 'Direct rest',
          'RouteOrder': 'block-direct-proxy',
          'GlobalProxy': 'false',
        }),
      );
      await pump(
        tester,
        profiles: [directFallback],
        serverRouting: true,
        explainHandler: (op, _) =>
            op == 'routingOverview' ? _overview(proxyFallback: false) : null,
      );
      expect(
        inStep4(find.byKey(const Key('routing-server-rules'))),
        findsNothing,
      );
      expect(inStep4(find.byType(RuleOutcome)), findsOneWidget);
    },
  );

  testWidgets(
    'step 4 says Direct when the server configuration sends the rest there',
    (tester) async {
      final step4 = find.byKey(const Key('routing-step-other'));
      Finder inStep4(Finder finder) =>
          find.descendant(of: step4, matching: finder);
      final rules = find.byKey(const Key('routing-server-rules'));
      void isDirect() {
        final tag = inStep4(find.byType(RuleOutcome));
        expect(tester.widget<RuleOutcome>(tag).action, RuleAction.direct);
        expect(
          tester.widget<Text>(inStep4(rules)).data,
          "By the server configuration's rules",
        );
        expect(
          tester.getTopLeft(inStep4(rules)).dy,
          greaterThan(tester.getBottomLeft(tag).dy),
        );
      }

      // With no profile, and with one whose rest goes to the server.
      await pump(
        tester,
        assignedId: null,
        serverRouting: true,
        serverRestDirect: true,
      );
      isDirect();
      await pump(tester, serverRouting: true, serverRestDirect: true);
      isDirect();
      // A profile that sends the rest Direct itself is why.
      await pump(
        tester,
        serverRouting: true,
        serverRestDirect: true,
        explainHandler: (op, _) =>
            op == 'routingOverview' ? _overview(proxyFallback: false) : null,
      );
      expect(inStep4(rules), findsNothing);
      expect(inStep4(find.byType(RuleOutcome)), findsOneWidget);
    },
  );

  testWidgets('the picker shows a profile; Use gives it to the subscription', (
    tester,
  ) async {
    final assigned = <String?>[];
    final viewed = <String?>[];
    final profiles = [
      _profile(),
      _profile(
        id: 'ru',
        name: 'Russian sites direct',
        source: 'custom',
        json: jsonEncode({
          'DirectSites': ['domain:ru'],
        }),
      ),
    ];
    final ruJson = profiles[1].json;
    final ruOv = _overview(groups: [{'action': 'direct', 'rules': [_rule('domain:ru', kind: 'tld', label: 'ru')]}]);
    Map<String, Object?>? custom(String op, Map<String, Object?> p) =>
        op != 'routingOverview' ? null : p['profile'] == ruJson ? ruOv : p['profile'] == '{}' ? _overview() : null;
    const usedBy = {
      'roscom': ['My provider'],
    };
    final picker = find.byKey(const Key('routing-profile-picker'));
    Finder inPicker(String text) =>
        find.descendant(of: picker, matching: find.text(text));
    await pump(
      tester,
      profiles: profiles,
      usedBy: usedBy,
      onAssign: assigned.add,
      onView: viewed.add,
      explainHandler: custom,
    );
    // The profile the subscription runs: where it is from, its rules and
    // where it is used, marked In use.
    expect(inPicker('roscomVPN + NL'), findsOneWidget);
    // In use stands for the subscription's name.
    expect(inPicker('Subscription · 18 rules'), findsOneWidget);
    expect(inPicker('In use'), findsOneWidget);
    expect(find.byKey(const Key('routing-viewing')), findsNothing);
    expect(find.text('For My provider'), findsOneWidget);

    // Picking another one only shows it: nothing is assigned.
    await tester.tap(picker);
    await tester.pumpAndSettle();
    expect(
      find.widgetWithText(MenuItemButton, 'No custom routing'),
      findsNothing,
    );
    expect(find.text('Custom · 1 rule · not used'), findsOneWidget);
    await tester.tap(
      find.widgetWithText(MenuItemButton, 'Russian sites direct'),
    );
    await tester.pumpAndSettle();
    expect(viewed, ['ru']);
    expect(assigned, isEmpty);

    // The page shows its rules, and says which profile runs.
    await pump(
      tester,
      profiles: profiles,
      usedBy: usedBy,
      viewedId: 'ru',
      onAssign: assigned.add,
      explainHandler: custom,
    );
    expect(inPicker('Russian sites direct'), findsOneWidget);
    expect(inPicker('In use'), findsNothing);
    expect(
      find.text(
        'You are looking at “Russian sites direct”. My provider runs '
        '“roscomVPN + NL” now.',
      ),
      findsOneWidget,
    );
    expect(lane('direct'), findsOneWidget);
    expect(lane('proxy'), findsNothing);
    expect(find.text('For My provider'), findsNothing);
    expect(
      find.text('No rules: every connection goes on to step 4.'),
      findsNothing,
    );
    await tester.tap(find.byKey(const Key('routing-use-profile')));
    expect(assigned, ['ru']);
    // Back to current shows what the subscription runs again.
    await pump(tester, profiles: profiles, viewedId: 'ru', onView: viewed.add, explainHandler: custom);
    await tester.tap(find.byKey(const Key('routing-view-current')));
    expect(viewed, ['ru', null]);

    // A turned-off profile runs for no one: the assigned one is tagged Off,
    // not In use, and using another off one turns it on.
    final off = [
      _profile(enabled: false),
      _profile(
        id: 'old',
        name: 'Old rules',
        source: 'custom',
        json: '{}',
        enabled: false,
      ),
    ];
    await pump(tester, profiles: off, explainHandler: custom);
    expect(inPicker('In use'), findsNothing);
    expect(
      find.descendant(
        of: picker,
        matching: find.byKey(const Key('routing-profile-off-tag')),
      ),
      findsOneWidget,
    );
    expect(inPicker('Off'), findsOneWidget);
    expect(inPicker('Subscription · 18 rules'), findsOneWidget);
    await pump(tester, profiles: off, viewedId: 'old', explainHandler: custom);
    expect(
      find.text(
        'You are looking at “Old rules”. My provider has “roscomVPN + NL”, '
        'which is turned off.',
      ),
      findsOneWidget,
    );
    expect(find.text('Turn on and use for My provider'), findsOneWidget);
    expect(find.text('Use for My provider'), findsNothing);

    // A profile read before is read again when its JSON changes.
    await pump(tester, profiles: profiles, explainHandler: custom);
    expect(inPicker('Subscription · 18 rules'), findsOneWidget);
    await pump(
      tester,
      profiles: [
        _profile(
          json: jsonEncode({
            'DirectSites': ['domain:ru'],
          }),
        ),
      ],
      explainHandler: custom,
    );
    expect(inPicker('Subscription · 1 rule'), findsOneWidget);

    // A profile without rules says so.
    await pump(
      tester,
      profiles: [
        ...profiles,
        _profile(id: 'empty', name: 'Empty', json: '{}'),
      ],
      viewedId: 'empty',
      explainHandler: custom,
    );
    expect(
      find.text('No rules: every connection goes on to step 4.'),
      findsOneWidget,
    );

    // A subscription with no profile.
    await pump(tester, profiles: profiles, assignedId: null, viewedId: 'ru', explainHandler: custom);
    expect(
      find.text(
        'You are looking at “Russian sites direct”. My provider has no '
        'routing profile now.',
      ),
      findsOneWidget,
    );

    // Without a server a profile is shown, and none is in use.
    await pump(
      tester,
      profiles: profiles,
      subscriptionName: null,
      assignedId: null,
      viewedId: 'ru',
      explainHandler: custom,
    );
    expect(lane('direct'), findsOneWidget);
    expect(find.byKey(const Key('routing-viewing')), findsNothing);
    expect(find.text('In use'), findsNothing);
  });

  testWidgets('the profile menu and refresh act on the profile shown', (
    tester,
  ) async {
    final acted = <String>[];
    Future<void> show(List<RoutingProfile> profiles, {String? viewedId}) =>
        pump(
          tester,
          profiles: profiles,
          viewedId: viewedId,
          onProfileAction: (profile, action) =>
              acted.add('${action.name}:${profile.id}'),
        );
    final custom = _profile(id: 'ru', name: 'Russian sites', source: 'custom');
    await show([_profile(), custom]);
    await tester.tap(find.byKey(const Key('routing-refresh-profile')));
    await tester.pumpAndSettle();
    // Turning off is a switch of its own, not in the menu.
    final toggle = find.byKey(const Key('routing-profile-enabled'));
    expect(
      tester
          .widget<ElarniSwitch>(
            find.descendant(of: toggle, matching: find.byType(ElarniSwitch)),
          )
          .value,
      isTrue,
    );
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    final labels = {
      'Edit routing and DNS': 'edit',
      'Edit JSON': 'json',
      'Profile details': 'details',
      'Share routing profile': 'share',
      'Export JSON…': 'export',
      'Duplicate': 'duplicate',
      'Reset to subscription version': 'reset',
      'Delete': 'delete',
    };
    for (final label in labels.keys) {
      await tester.tap(find.byKey(const ValueKey('routing-actions:roscom')));
      await tester.pumpAndSettle();
      await tester.tap(find.text(label));
      await tester.pumpAndSettle();
    }
    expect(acted, [
      'refresh:roscom',
      'disable:roscom',
      for (final action in labels.values) '$action:roscom',
    ]);

    // The menu is the shown profile's: a custom one has no subscription
    // version; the switch turns a turned-off one on.
    await show([
      _profile(),
      _profile(
        id: 'ru',
        name: 'Russian sites',
        source: 'custom',
        enabled: false,
      ),
    ], viewedId: 'ru');
    expect(find.byKey(const ValueKey('routing-actions:roscom')), findsNothing);
    await tester.tap(find.byKey(const ValueKey('routing-actions:ru')));
    await tester.pumpAndSettle();
    expect(find.text('Reset to subscription version'), findsNothing);
    expect(find.text('Turn off profile'), findsNothing);
    expect(find.text('Turn on profile'), findsNothing);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(
      tester
          .widget<ElarniSwitch>(
            find.descendant(of: toggle, matching: find.byType(ElarniSwitch)),
          )
          .value,
      isFalse,
    );
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(acted.last, 'enable:ru');
  });

  testWidgets('a profile whose lists failed says so under the picker', (
    tester,
  ) async {
    final acted = <String>[];
    await pump(
      tester,
      profiles: [
        _profile(geofileError: 'HTTP 404'),
        _profile(id: 'ru', name: 'Russian sites', managedError: 'refused'),
      ],
      onProfileAction: (profile, action) =>
          acted.add('${action.name}:${profile.id}'),
    );
    final note = find.byKey(const Key('routing-profile-problem'));
    // Said once: the closed picker keeps the profile's own line.
    expect(find.text('Download needs attention'), findsOneWidget);
    expect(
      find.descendant(
        of: note,
        matching: find.text('Download needs attention'),
      ),
      findsOneWidget,
    );
    for (final label in ['Refresh routing data', 'Profile details']) {
      await tester.tap(find.descendant(of: note, matching: find.text(label)));
      await tester.pumpAndSettle();
    }
    expect(acted, ['refresh:roscom', 'details:roscom']);
    // The menu says it of every profile.
    await tester.tap(find.byKey(const Key('routing-profile-picker')));
    await tester.pumpAndSettle();
    expect(find.text('Managed lists need attention'), findsOneWidget);
    await tester.tap(find.text('Russian sites'));
    await tester.pumpAndSettle();

    // Managed lists can be refreshed directly from the problem note too.
    acted.clear();
    await pump(
      tester,
      profiles: [_profile(managedError: 'refused')],
      onProfileAction: (profile, action) => acted.add(action.name),
    );
    expect(
      find.descendant(of: note, matching: find.text('Refresh routing data')),
      findsOneWidget,
    );
    expect(
      find.descendant(of: note, matching: find.text('Profile details')),
      findsOneWidget,
    );
    await tester.tap(
      find.descendant(of: note, matching: find.text('Refresh routing data')),
    );
    await tester.pumpAndSettle();
    expect(acted, ['refresh']);

    await pump(tester);
    expect(note, findsNothing);
  });

  testWidgets('the picker groups profiles by subscription, then the others', (
    tester,
  ) async {
    final profiles = [
      _profile(id: 'mine', name: 'Mine', source: 'custom'),
      _profile(owner: 'one', edited: true),
      _profile(id: 'gone', name: 'From a deleted one', owner: 'deleted'),
    ];
    await pump(
      tester,
      profiles: profiles,
      subscriptions: const {'one': 'My provider', 'two': 'Second'},
    );
    await tester.tap(find.byKey(const Key('routing-profile-picker')));
    await tester.pumpAndSettle();
    double top(String text) => tester.getTopLeft(find.text(text).last).dy;
    expect(find.text('Second'), findsNothing);
    expect(top('My provider'), lessThan(top('roscomVPN + NL')));
    expect(top('roscomVPN + NL'), lessThan(top('Other profiles')));
    expect(top('Other profiles'), lessThan(top('Mine')));
    expect(top('Mine'), lessThan(top('From a deleted one')));
    expect(find.textContaining('Subscription · Edited · '), findsWidgets);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();

    // One list needs no heading.
    await pump(tester, profiles: [profiles[1]], subscriptions: const {});
    await tester.tap(find.byKey(const Key('routing-profile-picker')));
    await tester.pumpAndSettle();
    expect(find.text('Other profiles'), findsNothing);
  });

  testWidgets('without profiles the page says where they come from', (
    tester,
  ) async {
    await pump(tester, profiles: const []);
    expect(find.text('No routing profiles'), findsOneWidget);
    expect(
      find.text(
        'Create one with New profile, or use Import to add a routing file, '
        'link, or QR code.',
      ),
      findsOneWidget,
    );
    expect(find.byKey(const Key('routing-profile-picker')), findsNothing);
    expect(find.byKey(const Key('routing-refresh-profile')), findsNothing);
  });

  testWidgets('DNS always offers a way on: the profile’s DNS while it '
      'supplies it, even turned off, and Custom DNS without any profile', (
    tester,
  ) async {
    final edited = <(String, int)>[];
    var custom = 0;
    Future<void> show({
      TunnelSettings settings = _vpn,
      List<RoutingProfile>? profiles,
      String? assignedId = 'roscom',
    }) => pump(
      tester,
      settings: settings,
      profiles: profiles,
      assignedId: assignedId,
      onEditProfile: (profile, {section = 0}) =>
          edited.add((profile.id, section)),
      onCustomDns: () => custom++,
    );
    final editProfile = find.byKey(const Key('routing-dns-edit-profile'));
    final customDns = find.byKey(const Key('routing-dns-custom'));

    await show();
    await tester.tap(editProfile);
    await tester.tap(customDns);
    expect(edited, [('roscom', 1)]);
    expect(custom, 1);
    // A turned-off profile's DNS is edited without turning it on.
    await show(profiles: [_profile(enabled: false)]);
    await tester.tap(editProfile);
    expect(edited, [('roscom', 1), ('roscom', 1)]);
    // No profile at all: Custom DNS opens directly.
    await show(profiles: const [], assignedId: null);
    expect(editProfile, findsNothing);
    await tester.tap(customDns);
    expect(custom, 2);
    // Under 1.1.1.1 the profile's DNS is not in force, so only Custom DNS.
    await show(settings: _vpn.copyWith(useDNSFromJSON: false));
    expect(editProfile, findsNothing);
    expect(customDns, findsOneWidget);
  });

  testWidgets('Custom DNS in force names itself and its resolvers', (
    tester,
  ) async {
    await pump(
      tester,
      settings: _vpn.copyWith(
        profileDNSMode: 'custom',
        customDNS: {
          'RemoteDNSType': 'DoH',
          'RemoteDNSDomain': 'https://dns.example/dns-query',
          'RemoteDNSIP': '192.0.2.53',
          'DomesticDNSType': 'DoU',
          'DomesticDNSIP': '192.0.2.54',
        },
      ),
      onCustomDns: () {},
    );
    final dns = find.byKey(const Key('routing-dns-panel'));
    expect(
      find.descendant(
        of: dns,
        matching: find.text('Custom DNS, chosen in Settings → DNS.'),
      ),
      findsOneWidget,
    );
    expect(
      find.text('dns.example · DoH, 192.0.2.54 · UDP'),
      findsOneWidget,
    );
    // The profile's resolvers are not in force, nor is its DNS editor offered.
    expect(
      find.descendant(of: dns, matching: find.textContaining('8.8.8.8')),
      findsNothing,
    );
    expect(find.byKey(const Key('routing-dns-edit-profile')), findsNothing);
    expect(find.byKey(const Key('routing-dns-custom')), findsOneWidget);
  });

  testWidgets('DNS chosen in Settings replaces the profile’s', (tester) async {
    await pump(tester, settings: _vpn.copyWith(useDNSFromJSON: false));
    final dns = find.byKey(const Key('routing-dns-panel'));
    expect(
      find.descendant(
        of: dns,
        matching: find.text('1.1.1.1, chosen in Settings → DNS.'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(of: dns, matching: find.textContaining('8.8.8.8')),
      findsNothing,
    );
  });

  testWidgets('the apps step lists each app with where it goes', (
    tester,
  ) async {
    await pump(
      tester,
      settings: _vpn.copyWith(
        perAppMode: 'bypass',
        perAppProcesses: [r'C:\Games\Steam\steam.exe', 'discord.exe'],
        perAppTargets: {'discord.exe': 'node:de'},
      ),
    );
    final apps = find.byKey(const Key('routing-step-apps'));
    Finder inAppLane(String target, String text) => find.descendant(
      of: find.descendant(
        of: apps,
        matching: find.byKey(ValueKey('routing-apps-lane:$target')),
      ),
      matching: find.text(text, findRichText: true),
    );
    // The mode is a tag by the title; each app a chip in the row of where it
    // goes.
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-apps-mode')),
        matching: find.text('Bypass selected · 2'),
      ),
      findsOneWidget,
    );
    expect(inAppLane('direct', 'Direct'), findsOneWidget);
    expect(inAppLane('direct', 'steam.exe'), findsOneWidget);
    expect(inAppLane('node:de', 'DE-1'), findsOneWidget);
    expect(inAppLane('node:de', 'discord.exe'), findsOneWidget);
    expect(inAppLane('routing', 'By the rules'), findsOneWidget);
    expect(inAppLane('routing', 'All other apps'), findsOneWidget);

    await pump(tester, settings: _vpn);
    expect(find.text('All apps follow the rules below.'), findsOneWidget);

    // Outside VPN mode neither apps nor network routes apply.
    await pump(tester, settings: const TunnelSettings());
    expect(
      find.textContaining('Per-app routing works only in'),
      findsOneWidget,
    );
    expect(
      find.textContaining('Used only in the System-wide VPN'),
      findsOneWidget,
    );
  });

  test('the apps step groups the listed apps by where they go', () {
    List<String> lanes(
      String mode,
      List<String> apps, [
      Map<String, String> targets = const {},
    ]) => [
      for (final lane in appLanes(
        mode,
        apps,
        (app) => targets[app] ?? (mode == 'bypass' ? 'direct' : 'routing'),
      ))
        '${lane.target}: ${lane.apps.join(', ')}${lane.others ? ' +others' : ''}',
    ];
    // The list's own default first, the others by their first app, and the
    // apps outside the list last, with what the list sends that way.
    expect(
      lanes('proxyOnly', ['a', 'b', 'c', 'd', 'e'], {
        'b': 'node:de',
        'c': 'direct',
        'd': 'block',
        'e': 'node:de',
      }),
      ['routing: a', 'node:de: b, e', 'block: d', 'direct: c +others'],
    );
    expect(
      lanes('bypass', ['a', 'b', 'c'], {
        'b': 'routing',
        'c': 'proxy:socks5://127.0.0.1:1080',
      }),
      ['direct: a', 'proxy:socks5://127.0.0.1:1080: c', 'routing: b +others'],
    );
    // An empty default row is left out; the last row always stays.
    expect(lanes('proxyOnly', ['a'], {'a': 'node:de'}), [
      'node:de: a',
      'direct:  +others',
    ]);
    expect(lanes('bypass', ['a'], {'a': 'block'}), [
      'block: a',
      'routing:  +others',
    ]);
  });

  test('the fork after the apps step says which apps go on', () {
    String fork(
      String mode, {
      List<String> followers = const [],
      List<String> leavers = const [],
    }) {
      final (:lead, :rest) = appForkText(
        mode,
        followers: followers,
        leavers: leavers,
      );
      return rest == null ? lead : '$lead | $rest';
    }

    expect(
      fork('proxyOnly', followers: ['A', 'B', 'C'], leavers: ['D']),
      'Only A, B, C go on. | Other apps do not reach the rules.',
    );
    // One app: the verb agrees with it.
    expect(
      fork('proxyOnly', followers: ['A']),
      'Only A goes on. | Other apps do not reach the rules.',
    );
    expect(
      fork('proxyOnly', followers: ['A', 'B', 'C', 'D']),
      'Only 4 apps from the list go on. | Other apps do not reach the rules.',
    );
    expect(
      fork('proxyOnly', leavers: ['A']),
      'No app goes on: every selected app has its own target.',
    );
    expect(
      fork('bypass', followers: ['D'], leavers: ['A', 'B', 'C']),
      'All apps go on, except A, B, C.',
    );
    expect(
      fork('bypass', leavers: ['A', 'B', 'C', 'D']),
      'All apps go on, except 4 selected.',
    );
    expect(fork('bypass', followers: ['A']), 'All apps go on.');
  });

  testWidgets('only the listed apps that follow the rules go on to them', (
    tester,
  ) async {
    await pump(
      tester,
      settings: _vpn.copyWith(
        perAppMode: 'proxyOnly',
        perAppProcesses: ['A', 'B', 'C'],
        perAppTargets: {'B': 'node:de', 'C': 'direct'},
      ),
    );
    Finder appLane(String target) =>
        find.byKey(ValueKey('routing-apps-lane:$target'));
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-apps-mode')),
        matching: find.text('Only selected · 3'),
      ),
      findsOneWidget,
    );
    final top = [
      for (final target in ['routing', 'node:de', 'direct'])
        tester.getTopLeft(appLane(target)).dy,
    ];
    expect(top, orderedEquals([...top]..sort()));
    expect(
      find.descendant(
        of: appLane('routing'),
        matching: find.byKey(const ValueKey('routing-overview-app:A')),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: appLane('direct'),
        matching: find.byKey(const Key('routing-overview-other-apps')),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(of: appLane('direct'), matching: find.text('All other apps')),
      findsOneWidget,
    );
    // The fork sits on the path between the Apps and Rules steps.
    final fork = find.byKey(const Key('routing-apps-fork'));
    expect(
      find.descendant(of: fork, matching: find.textContaining('Only A goes on.')),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: fork,
        matching: find.textContaining('Other apps do not reach the rules.'),
      ),
      findsOneWidget,
    );
    expect(
      tester.getTopLeft(fork).dy,
      greaterThanOrEqualTo(
        tester.getBottomLeft(find.byKey(const Key('routing-step-apps'))).dy,
      ),
    );
    expect(
      tester.getBottomLeft(fork).dy,
      lessThanOrEqualTo(
        tester.getTopLeft(find.byKey(const Key('routing-step-rules'))).dy,
      ),
    );
  });

  testWidgets('a long row of apps folds after six', (tester) async {
    final apps = [for (var i = 1; i <= 8; i++) 'app$i.exe'];
    await pump(
      tester,
      settings: _vpn.copyWith(perAppMode: 'proxyOnly', perAppProcesses: apps),
    );
    final routing = find.byKey(const ValueKey('routing-apps-lane:routing'));
    for (final (index, app) in apps.indexed) {
      expect(
        find.descendant(
          of: routing,
          matching: find.byKey(ValueKey('routing-overview-app:$app')),
        ),
        index < 6 ? findsOneWidget : findsNothing,
        reason: app,
      );
    }
    final more = find.descendant(
      of: routing,
      matching: find.byKey(const ValueKey('routing-apps-more:routing')),
    );
    expect(
      find.descendant(of: more, matching: find.text('2 more apps')),
      findsOneWidget,
    );
    expect(
      tester
          .widget<Tooltip>(find.descendant(of: more, matching: find.byType(Tooltip)))
          .message,
      'app7.exe\napp8.exe',
    );
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-apps-fork')),
        matching: find.textContaining('Only 8 apps from the list go on.'),
      ),
      findsOneWidget,
    );
  });

  testWidgets('a server with a long name is cut short in its row', (
    tester,
  ) async {
    final name = List.filled(12, 'Frankfurt').join(' ');
    await pump(
      tester,
      size: const Size(700, 1400),
      serverName: name,
      settings: _vpn.copyWith(
        perAppMode: 'proxyOnly',
        perAppProcesses: ['A', 'B'],
        perAppTargets: {'B': 'node:de'},
      ),
    );
    expect(tester.takeException(), isNull);
    final row = find.byKey(const ValueKey('routing-apps-lane:node:de'));
    // The whole name is in the tag's tooltip.
    expect(
      tester
          .widget<Tooltip>(
            find.descendant(of: row, matching: find.byType(Tooltip)).first,
          )
          .message,
      name,
    );
    // The name takes no more than its column: the row's app starts at most
    // 220 px in, and stays inside the card.
    final app = find.byKey(const ValueKey('routing-overview-app:B'));
    expect(
      tester.getTopLeft(app).dx - tester.getTopLeft(row).dx,
      lessThanOrEqualTo(220),
    );
    expect(tester.getTopRight(app).dx, lessThan(tester.getTopRight(row).dx));
    // The tag itself is cut, not pushed out of its column.
    expect(
      tester.getSize(find.descendant(of: row, matching: find.byType(Tooltip)).first).width,
      lessThanOrEqualTo(220),
    );
  });

  testWidgets('without an Apps list in use the path does not fork', (
    tester,
  ) async {
    for (final settings in [
      _vpn.copyWith(perAppMode: 'off', perAppProcesses: ['A']),
      const TunnelSettings(perAppMode: 'proxyOnly', perAppProcesses: ['A']),
      _vpn.copyWith(perAppMode: 'proxyOnly'),
    ]) {
      await pump(tester, settings: settings);
      expect(find.byKey(const Key('routing-apps-mode')), findsNothing);
      expect(find.byKey(const Key('routing-apps-fork')), findsNothing);
      expect(
        find.byWidgetPredicate(
          (widget) =>
              widget.key is ValueKey<String> &&
              (widget.key! as ValueKey<String>).value.startsWith(
                'routing-apps-lane:',
              ),
        ),
        findsNothing,
      );
    }
  });

  testWidgets('the network routes step names what stays outside', (
    tester,
  ) async {
    await pump(tester);
    expect(find.text('All addresses go into the VPN.'), findsOneWidget);
    await pump(
      tester,
      settings: _vpn.copyWith(excludedRoutes: ['192.168.0.0/16']),
    );
    expect(find.text('Included routes: All addresses'), findsOneWidget);
    expect(find.text('Excluded routes: 192.168.0.0/16'), findsOneWidget);
  });

  testWidgets('a list whose sites a group above takes is marked', (
    tester,
  ) async {
    await pump(tester);
    // Direct is checked before Proxy: All .ru sites takes youtube.ru.
    final youtube = chip('geosite:youtube');
    expect(
      find.descendant(of: youtube, matching: find.byType(OverlapBadge)),
      findsOneWidget,
    );
    expect(find.byType(OverlapBadge), findsOneWidget);
    final tooltip = tester.widget<Tooltip>(
      find.descendant(of: youtube, matching: find.byType(Tooltip)),
    );
    expect(
      tooltip.message,
      'geosite:youtube\n\n1 site goes elsewhere first:\n'
      'youtube.ru → Direct, by All .ru sites',
    );
  });

  testWidgets('a checked site lights up where the path stops', (tester) async {
    await pump(
      tester,
      settings: _vpn.copyWith(
        perAppMode: 'bypass',
        perAppProcesses: ['steam.exe', 'discord.exe'],
        perAppTargets: {'discord.exe': 'routing'},
      ),
    );
    double faded(String step) => tester
        .widget<AnimatedOpacity>(
          find
              .descendant(
                of: find.byKey(Key('routing-step-$step')),
                matching: find.byType(AnimatedOpacity),
              )
              .first,
        )
        .opacity;
    double laneFaded(String action) => tester
        .widget<AnimatedOpacity>(
          find.descendant(
            of: lane(action),
            matching: find.byType(AnimatedOpacity),
          ),
        )
        .opacity;
    double border(String rule) =>
        ((tester
                            .widget<Container>(
                              find
                                  .descendant(
                                    of: chip(rule),
                                    matching: find.byType(Container),
                                  )
                                  .first,
                            )
                            .decoration!
                        as BoxDecoration)
                    .border!
                as Border)
            .top
            .width;
    Finder result(String text) => find.descendant(
      of: find.byKey(const Key('routing-check-result')),
      matching: find.textContaining(text),
      matchRoot: true,
    );

    await tester.enterText(
      find.byKey(const Key('routing-check')),
      'youtube.ru',
    );
    await tester.pumpAndSettle();
    expect(result('Stops at step 3:'), findsOneWidget);
    expect(result('by All .ru sites.'), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-check-result')),
        matching: find.byType(RuleOutcome),
      ),
      findsOneWidget,
    );
    // One answer with one tag: neither the group checked later nor the apps
    // with a route of their own are named under it.
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-check-box')),
        matching: find.byType(RuleOutcome),
      ),
      findsOneWidget,
    );
    expect(find.textContaining('also has it'), findsNothing);
    expect(find.textContaining('skip the rules'), findsNothing);
    expect(border('domain:ru'), 2);
    expect(border('geosite:youtube'), 1);
    expect(faded('network'), lessThan(1));
    expect(faded('apps'), lessThan(1));
    expect(faded('rules'), 1);
    expect(faded('other'), lessThan(1));
    expect(laneFaded('direct'), 1);
    expect(laneFaded('proxy'), lessThan(1));
    // A faded step's Edit still works and stays readable.
    final edit = find.byKey(const Key('routing-edit-apps'));
    expect(
      tester
          .widgetList<AnimatedOpacity>(
            find.ancestor(of: edit, matching: find.byType(AnimatedOpacity)),
          )
          .map((fade) => fade.opacity),
      everyElement(1),
    );
    expect(tester.widget<OutlinedButton>(edit).onPressed, isNotNull);

    // A name no rule takes goes where everything else goes (_roscom uses AsIs).
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      'example.org',
    );
    await tester.pumpAndSettle();
    expect(result('Stops at step 4:'), findsOneWidget);
    expect(result('no rule takes it.'), findsOneWidget);
    expect(faded('rules'), lessThan(1));
    expect(faded('other'), 1);

    // Esc puts the path back as it was.
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('routing-check-result')), findsNothing);
    expect(faded('network'), 1);
    expect(faded('other'), 1);
  });

  testWidgets('a checked single site keeps its own chip out of the fold', (
    tester,
  ) async {
    await pump(tester);
    double border(Finder finder) =>
        ((tester
                            .widget<Container>(
                              find
                                  .descendant(
                                    of: finder,
                                    matching: find.byType(Container),
                                  )
                                  .first,
                            )
                            .decoration!
                        as BoxDecoration)
                    .border!
                as Border)
            .top
            .width;
    expect(chip('musical.ly'), findsNothing);
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      'musical.ly',
    );
    await tester.pumpAndSettle();
    // The ring is on the rule the answer names, and the rest stay folded.
    expect(border(chip('musical.ly')), 2);
    expect(inLane('proxy', 'tiktok.com and 2 more'), findsOneWidget);
    expect(
      border(find.byKey(const ValueKey('routing-overview-more:proxy'))),
      1,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('an address the network routes leave out stops at step 1', (
    tester,
  ) async {
    await pump(
      tester,
      settings: _vpn.copyWith(excludedRoutes: ['192.168.0.0/16']),
      explainHandler: (op, p) {
        if (op != 'routingCheck') return null;
        expectSync((p['routes']! as Map)['excluded'], contains('192.168.0.0/16'));
        return switch (p['target']) {
          '192.168.1.10' => _fixtureResponse('check: roscom excluded address is outside vpn'),
          '[::ffff:192.168.1.10]' => _fixtureResponse('check: roscom ipv4-mapped address is outside vpn'),
          '77.88.8.8' => _fixtureResponse('check: roscom address inside vpn hits network list'),
          'bad site.com' => _fixtureResponse('check: roscom invalid target'),
          _ => null,
        };
      },
    );
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      '192.168.1.10',
    );
    await tester.pumpAndSettle();
    expect(
      find.textContaining(
        'Stops at step 1: this address does not go into the VPN.',
      ),
      findsOneWidget,
    );
    // The same address written as IPv4-mapped IPv6 travels as IPv4.
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      '[::ffff:192.168.1.10]',
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('Stops at step 1:'), findsOneWidget);
    // An address inside the VPN goes on to the rules: geoip:direct has it.
    await tester.enterText(find.byKey(const Key('routing-check')), '77.88.8.8');
    await tester.pumpAndSettle();
    expect(find.textContaining('Stops at step 3:'), findsOneWidget);
    await tester.tap(find.byKey(const Key('routing-check-clear')));
    await tester.pumpAndSettle();
    expect(find.textContaining('Stops at step 3:'), findsNothing);
    // Text that names no site or address says so.
    await tester.enterText(
      find.byKey(const Key('routing-check')),
      'bad site.com',
    );
    await tester.pumpAndSettle();
    expect(find.text('Enter a site name or an address.'), findsOneWidget);
  });

  testWidgets('a checked app shows where the Apps list sends it', (
    tester,
  ) async {
    const apps = _vpn;
    final settings = apps.copyWith(
      perAppMode: 'bypass',
      perAppProcesses: [
        '/Applications/iTerm.app/',
        '/Applications/Telegram.app/',
        'Discord.exe',
      ],
      perAppTargets: {
        '/Applications/Telegram.app/': 'routing',
        'Discord.exe': 'node:de',
      },
    );
    await pump(
      tester,
      settings: settings,
      explainHandler: (op, p) =>
          op == 'routingCheck' && p['target'] == 'bad site.com'
          ? _fixtureResponse('check: roscom invalid target')
          : null,
    );
    double faded(String step) => tester
        .widget<AnimatedOpacity>(
          find
              .descendant(
                of: find.byKey(Key('routing-step-$step')),
                matching: find.byType(AnimatedOpacity),
              )
              .first,
        )
        .opacity;
    double border(String rule) =>
        ((tester
                            .widget<Container>(
                              find
                                  .descendant(
                                    of: find.byKey(
                                      ValueKey('routing-overview-app:$rule'),
                                    ),
                                    matching: find.byType(Container),
                                  )
                                  .first,
                            )
                            .decoration!
                        as BoxDecoration)
                    .border!
                as Border)
            .top
            .width;
    Finder answer(String text) => find.descendant(
      of: find.byKey(const Key('routing-check-result')),
      matching: find.textContaining(text),
      matchRoot: true,
    );
    Finder inBox(Finder finder) => find.descendant(
      of: find.byKey(const Key('routing-check-box')),
      matching: finder,
    );
    Future<void> check(String text) async {
      await tester.enterText(find.byKey(const Key('routing-check')), text);
      await tester.pumpAndSettle();
    }

    expect(find.text('Check a site, an address or an app'), findsOneWidget);
    // An app with a route of its own stops the path at step 2; the word is
    // not checked as a site.
    await check('iterm');
    expect(answer('Stops at step 2:'), findsOneWidget);
    expect(answer('iTerm is in the Apps list.'), findsOneWidget);
    expect(
      tester.widget<RuleOutcome>(inBox(find.byType(RuleOutcome))).action,
      RuleAction.direct,
    );
    expect(find.textContaining('The rules do not see'), findsNothing);
    expect(border('/Applications/iTerm.app/'), 2);
    expect(border('/Applications/Telegram.app/'), 1);
    expect(faded('apps'), 1);
    for (final step in ['network', 'rules', 'other']) {
      expect(faded(step), lessThan(1), reason: step);
    }

    // Several listed apps match: the first one answers, with one tag.
    await check('r');
    expect(answer('iTerm is in the Apps list.'), findsOneWidget);
    expect(inBox(find.byType(RuleOutcome)), findsOneWidget);
    expect(inBox(find.textContaining('Telegram')), findsNothing);
    expect(inBox(find.textContaining('Discord')), findsNothing);

    // An app that follows the rules surfaces the rule named like it.
    await check('TELEGRAM');
    expect(answer('Matching rule in step 3:'), findsOneWidget);
    expect(answer('Telegram · 2 sites.'), findsOneWidget);
    expect(find.textContaining('follows the rules'), findsNothing);
    expect(find.text('Type a site to see where it goes.'), findsNothing);
    expect(border('/Applications/Telegram.app/'), 2);
    expect(faded('apps'), 1);
    expect(faded('rules'), 1);
    expect(faded('network'), lessThan(1));

    // A name with a dot is an app and a site: the app's own route comes
    // first, so the site is not checked.
    await check('discord.exe');
    expect(answer('Stops at step 2:'), findsOneWidget);
    expect(answer('DE-1'), findsOneWidget);
    expect(answer('Discord.exe is in the Apps list.'), findsOneWidget);
    expect(inBox(find.byType(RuleOutcome)), findsNothing);
    expect(find.textContaining('Stops at step 4:'), findsNothing);
    expect(faded('apps'), 1);
    expect(faded('other'), lessThan(1));

    // A path finds the app it holds.
    await check('/Applications/iTerm');
    expect(answer('iTerm is in the Apps list.'), findsOneWidget);

    // A word neither the Apps list nor a rule has gets no tag: which sites
    // the app opens is not known.
    await check('zoom');
    expect(
      answer('Neither the Apps list nor the rules have “zoom”.'),
      findsOneWidget,
    );
    expect(find.text('Type a site to see where it goes.'), findsOneWidget);
    expect(inBox(find.byType(RuleOutcome)), findsNothing);
    for (final step in ['network', 'apps', 'rules', 'other']) {
      expect(faded(step), 1, reason: step);
    }
    await check('bad site.com');
    expect(
      find.text('Enter a site, an address or an app from the Apps list.'),
      findsOneWidget,
    );

    // Outside the VPN mode the list does not apply.
    await pump(tester, settings: settings.copyWith(xrayTunEnabled: false));
    await check('iterm');
    expect(
      find.text(
        'iTerm is in the Apps list, but per-app routing works only in the '
        'System-wide VPN connection mode.',
      ),
      findsOneWidget,
    );
    expect(faded('apps'), 1);
    expect(faded('rules'), 1);
  });

  // A user typed "telegram" and read "Direct, by Local network": the word
  // was checked as a host, which the private list's dotless names take.
  testWidgets('an app missing from the Apps list is not checked as a host', (
    tester,
  ) async {
    final settings = _vpn.copyWith(
      perAppMode: 'bypass',
      perAppProcesses: ['/Applications/iTerm.app/'],
    );
    await pump(tester, settings: settings);
    double laneFaded(String action) => tester
        .widget<AnimatedOpacity>(
          find.descendant(
            of: lane(action),
            matching: find.byType(AnimatedOpacity),
          ),
        )
        .opacity;
    double border(Finder chip) =>
        ((tester
                            .widget<Container>(
                              find
                                  .descendant(
                                    of: chip,
                                    matching: find.byType(Container),
                                  )
                                  .first,
                            )
                            .decoration!
                        as BoxDecoration)
                    .border!
                as Border)
            .top
            .width;
    await tester.enterText(find.byKey(const Key('routing-check')), 'telegram');
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-check-box')),
        matching: find.textContaining('Local network'),
      ),
      findsNothing,
    );
    Finder answer(Finder finder) => find.descendant(
      of: find.byKey(const Key('routing-check-result')),
      matching: finder,
      matchRoot: true,
    );
    Finder inBox(Finder finder) => find.descendant(
      of: find.byKey(const Key('routing-check-box')),
      matching: finder,
    );
    // A rule is named like it: presented as a matching rule, not a definitive
    // stop, without "not in the Apps list" or where what no rule takes goes.
    expect(answer(find.textContaining('Matching rule in step 3:')), findsOneWidget);
    expect(
      answer(find.textContaining('Telegram · 2 sites.')),
      findsOneWidget,
    );
    expect(
      tester.widget<RuleOutcome>(inBox(find.byType(RuleOutcome))).action,
      RuleAction.proxy,
    );
    expect(find.textContaining('is not in the Apps list'), findsNothing);
    expect(find.textContaining('What no rule takes'), findsNothing);
    expect(border(chip('geosite:telegram')), 2);
    expect(border(find.byKey(const Key('routing-overview-other-apps'))), 1);
    expect(laneFaded('proxy'), 1);
    expect(laneFaded('direct'), lessThan(1));
    expect(laneFaded('block'), lessThan(1));

    // With only listed apps in the VPN, a word named by a rule is still the
    // rule's answer, with what the mode does to other apps under it.
    await pump(tester, settings: settings.copyWith(perAppMode: 'proxyOnly'));
    await tester.enterText(find.byKey(const Key('routing-check')), 'telegram');
    await tester.pumpAndSettle();
    expect(find.textContaining('Matching rule in step 3:'), findsOneWidget);
    expect(answer(find.textContaining('Telegram')), findsOneWidget);
    expect(find.textContaining('is not in the Apps list'), findsNothing);
    expect(
      find.text(
        'Only the apps in the list reach the rules; other apps go directly.',
      ),
      findsOneWidget,
    );
    expect(inBox(find.byType(RuleOutcome)), findsOneWidget);
    expect(border(chip('geosite:telegram')), 2);
    // A word no rule names is an app the list leaves out: direct at step 2.
    await tester.enterText(find.byKey(const Key('routing-check')), 'zzqx');
    await tester.pumpAndSettle();
    expect(find.textContaining('Stops at step 2:'), findsOneWidget);
    expect(
      find.textContaining(
        '“zzqx” is not in the Apps list, and other apps go this way.',
      ),
      findsOneWidget,
    );
    expect(inBox(find.byType(RuleOutcome)), findsOneWidget);
    expect(border(find.byKey(const Key('routing-overview-other-apps'))), 2);

    // Without an Apps list, the word still finds the rule named like it.
    await pump(tester);
    await tester.enterText(find.byKey(const Key('routing-check')), 'tiktok');
    await tester.pumpAndSettle();
    expect(find.textContaining('is not in the Apps list'), findsNothing);
    expect(answer(find.textContaining('tiktok.com')), findsOneWidget);

    // Rules in two groups are named like it: the group checked first
    // answers (Block, by the torrent list), and the other is not named.
    await tester.enterText(find.byKey(const Key('routing-check')), 'to');
    await tester.pumpAndSettle();
    expect(
      tester.widget<RuleOutcome>(inBox(find.byType(RuleOutcome))).action,
      RuleAction.block,
    );
    expect(border(chip('geosite:torrent')), 2);
    expect(laneFaded('proxy'), lessThan(1));
  });

  test('inverted geoip selectors keep country names, local network and counts', () {
    addTearDown(() => appLocale = const Locale('en'));
    final invRu = _view('geoip:!ru', RuleLabelKind.country, 'RU', field: RuleField.ips, list: (kind: ListKind.networks, code: 'ru', count: 100), inverted: true);
    final invPriv = _view('geoip:!private', RuleLabelKind.private, 'private', field: RuleField.ips, list: (kind: ListKind.networks, code: 'private', count: 14), inverted: true);
    final posRu = _view('!geoip:!ru', RuleLabelKind.country, 'RU', field: RuleField.ips, list: (kind: ListKind.networks, code: 'ru', count: 100));
    expect(ruleViewLabel(invRu), 'Not Russia');
    expect(ruleViewName(invRu), 'Not Russia · 100 networks');
    expect(ruleViewName(invPriv), 'Not Local network · 14 networks');
    expect(ruleViewLabel(posRu), 'Russia');
    appLocale = const Locale('ru');
    expect(ruleViewLabel(invRu), 'Кроме: Россия');
    expect(ruleViewLabel(invPriv), 'Кроме: Локальная сеть');
  });

  testWidgets('an unread earlier rule with another action qualifies the check answer', (
    tester,
  ) async {
    final unreadEarlier = _profile(
      json: jsonEncode({
        'Name': 'Unread earlier',
        'RouteOrder': 'block-direct-proxy',
        'BlockSites': ['ext:custom.dat:ads'],
        'DirectSites': ['domain:ru'],
      }),
    );
    await pump(
      tester,
      profiles: [unreadEarlier],
      explainHandler: (op, _) => op == 'routingOverview'
          ? _overview(groups: [
              {'action': 'block', 'rules': [_rule('ext:custom.dat:ads')]},
              {'action': 'direct', 'rules': [_rule('domain:ru', kind: 'tld', label: 'ru')]},
            ])
          : op == 'routingCheck'
          ? _check(
              target: {'name': 'bob.ru'}, action: 'direct',
              hit: {'action': 'direct', 'rule': 'domain:ru'},
              unchecked: ['ext:custom.dat:ads'], uncertain: true,
            )
          : null,
    );
    await tester.enterText(find.byKey(const Key('routing-check')), 'bob.ru');
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-check-result')),
        matching: find.textContaining('May stop at step 3:'),
        matchRoot: true,
      ),
      findsOneWidget,
    );
    expect(find.textContaining('Stops at step 3:'), findsNothing);

    // Unread rule in the same matching group does not qualify the answer.
    final unreadSame = _profile(
      json: jsonEncode({
        'Name': 'Unread same',
        'RouteOrder': 'block-direct-proxy',
        'BlockSites': ['ext:custom.dat:ads', 'domain:ru'],
      }),
    );
    await pump(
      tester,
      profiles: [unreadSame],
      explainHandler: (op, _) => op == 'routingOverview'
          ? _overview(groups: [
              {'action': 'block', 'rules': [_rule('ext:custom.dat:ads'), _rule('domain:ru', kind: 'tld', label: 'ru')]},
            ])
          : op == 'routingCheck'
          ? _check(
              target: {'name': 'bob.ru'}, action: 'block',
              hit: {'action': 'block', 'rule': 'domain:ru'},
            )
          : null,
    );
    await tester.enterText(find.byKey(const Key('routing-check')), 'bob.ru');
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const Key('routing-check-result')),
        matching: find.textContaining('Stops at step 3:'),
        matchRoot: true,
      ),
      findsOneWidget,
    );
    expect(find.textContaining('Not checked'), findsNothing);
  });

  testWidgets(
    'a full Xray profile shows provider routing for Proxy outcomes while keeping Direct and Block',
    (tester) async {
      await pump(
        tester,
        serverRouting: true,
        explainHandler: (op, p) =>
            op == 'routingCheck' && p['target'] == 'youtube.com'
            ? _check(target: {'name': 'youtube.com'}, action: 'proxy', hit: {'action': 'proxy', 'rule': 'geosite:youtube'})
            : null,
      );
      Finder inResult(String text) => find.descendant(
        of: find.byKey(const Key('routing-check-result')),
        matching: find.textContaining(text),
        matchRoot: true,
      );
      // Step 4 fallback shows provider-controlled routing instead of plain Proxy.
      expect(
        find.descendant(
          of: find.byKey(const Key('routing-step-other')),
          matching: find.textContaining('server configuration'),
        ),
        findsOneWidget,
      );
      // A Proxy rule hit hands traffic to the provider's graph.
      await tester.enterText(
        find.byKey(const Key('routing-check')),
        'youtube.com',
      );
      await tester.pumpAndSettle();
      expect(inResult('server configuration'), findsOneWidget);
      // Direct and Block hits still show Direct and Block.
      await tester.enterText(
        find.byKey(const Key('routing-check')),
        'youtube.ru',
      );
      await tester.pumpAndSettle();
      expect(inResult('server configuration'), findsNothing);
      expect(
        tester
            .widget<RuleOutcome>(
              find.descendant(
                of: find.byKey(const Key('routing-check-result')),
                matching: find.byType(RuleOutcome),
              ),
            )
            .action,
        RuleAction.direct,
      );
    },
  );

  testWidgets(
    'step 1 checks effective tunnel routes including discovery exclusions and FakeDNS pools',
    (tester) async {
      Map<String, Object?>? lastRoutes;
      Future<void> runCase(TunnelSettings s, String target, {required bool out}) async {
        lastRoutes = null;
        await pump(
          tester, desktopCore: true, settings: s,
          explainHandler: (op, p) {
            if (op != 'routingCheck') return null;
            lastRoutes = Map<String, Object?>.from(p['routes']! as Map);
            return out
                ? _check(target: {'address': target}, outsideVpn: true)
                : _check(target: {'address': target}, action: 'proxy');
          },
        );
        await tester.enterText(find.byKey(const Key('routing-check')), target);
        await tester.pumpAndSettle();
      }
      // Default Windows/Linux routes exclude discovery multicast unless kill switch is on.
      await runCase(_vpn.copyWith(blockWithoutVPN: false), '224.0.0.251', out: true);
      expect(lastRoutes!['excluded'], contains('224.0.0.0/4'));
      expect(find.textContaining('Stops at step 1:'), findsOneWidget);

      await runCase(_vpn.copyWith(blockWithoutVPN: true), '224.0.0.251', out: false);
      expect(lastRoutes!['excluded'], isNot(contains('224.0.0.0/4')));
      expect(lastRoutes!['includeAll'], isTrue);
      expect(find.textContaining('Stops at step 1:'), findsNothing);

      // Narrow included routes still carry the required FakeDNS pool inside the VPN.
      await runCase(_vpn.copyWith(includedRoutes: ['10.0.0.0/8']), '198.18.0.5', out: false);
      expect(lastRoutes!['included'], containsAll(['10.0.0.0/8', '198.18.0.0/15']));
      expect(lastRoutes!['includeAll'], isFalse);
      expect(find.textContaining('Stops at step 1:'), findsNothing);
    },
  );

  testWidgets(
    'rule-name search warns when earlier rules override the matched rule',
    (tester) async {
      final overridden = _profile(
        json: jsonEncode({
          'Name': 'Overridden',
          'RouteOrder': 'block-direct-proxy',
          'BlockSites': ['domain:com'],
          'DirectSites': ['domain:youtube.com'],
        }),
      );
      await pump(
        tester,
        profiles: [overridden],
        explainHandler: (op, _) => op == 'routingOverview'
            ? _overview(
                groups: [
                  {'action': 'block', 'rules': [_rule('domain:com', kind: 'tld', label: 'com')]},
                  {'action': 'direct', 'rules': [_rule('domain:youtube.com', kind: 'site', label: 'youtube.com')]},
                ],
                overlaps: [
                  {
                    'action': 'direct', 'rule': 'domain:youtube.com', 'sites': true,
                    'taken': 1, 'whole': 1, 'checked': 1, 'complete': true, 'never': true,
                    'examples': [{'item': 'youtube.com', 'action': 'block', 'rule': 'domain:com'}],
                  },
                ],
              )
            : null,
      );
      await tester.enterText(
        find.byKey(const Key('routing-check')),
        'youtube',
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('Matching rule in step 3:'), findsOneWidget);
      expect(find.textContaining('Stops at step 3:'), findsNothing);
      expect(find.text('Earlier rules take all of it.'), findsOneWidget);
    },
  );

  testWidgets(
    'IPIfNonMatch fallback qualifies step 4 when a network rule has another action',
    (tester) async {
      final ipNext = _profile(
        json: jsonEncode({
          'Name': 'IP next',
          'RouteOrder': 'block-direct-proxy',
          'DomainStrategy': 'IPIfNonMatch',
          'GlobalProxy': 'true',
          'BlockIp': ['192.0.2.0/24'],
        }),
      );
      await pump(
        tester,
        profiles: [ipNext],
        explainHandler: (op, _) => op == 'routingOverview'
            ? _overview(
                networkNote: 'IPIfNonMatch',
                groups: [{'action': 'block', 'rules': [_rule('192.0.2.0/24', field: 'ips')]}],
              )
            : op == 'routingCheck'
            ? _check(target: {'name': 'example.org'}, action: 'proxy', note: 'addressNext', uncertain: true)
            : null,
      );
      await tester.enterText(
        find.byKey(const Key('routing-check')),
        'example.org',
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('May stop at step 4:'), findsOneWidget);
      expect(find.textContaining('Stops at step 4:'), findsNothing);
    },
  );

  testWidgets('pending site check shows Reading lists with no step marked and drops stale answers', (tester) async {
    double stepOp(String s) => tester.widget<AnimatedOpacity>(
      find.descendant(of: find.byKey(Key('routing-step-$s')), matching: find.byType(AnimatedOpacity)).first,
    ).opacity;
    final gates = <String, Completer<void>>{};
    await pump(
      tester,
      explainGate: (op, p) => op != 'routingCheck'
          ? Future.value()
          : (gates[p['target']! as String] ??= Completer<void>()).future,
    );
    final checkBox = find.byKey(const Key('routing-check-box'));
    await tester.enterText(find.byKey(const Key('routing-check')), 'youtube.ru');
    await tester.pump();
    expect(find.descendant(of: checkBox, matching: find.text('Reading lists…')), findsOneWidget);
    expect(find.byKey(const Key('routing-check-result')), findsNothing);
    for (final s in ['network', 'apps', 'rules', 'other']) {
      expect(stepOp(s), 1, reason: s);
    }
    // Typing a newer site supersedes the first; completing the stale flight must not render.
    await tester.enterText(find.byKey(const Key('routing-check')), 'example.org');
    await tester.pump();
    gates['youtube.ru']!.complete();
    await tester.pump();
    await tester.pump();
    expect(find.textContaining('Stops at step 3:'), findsNothing);
    expect(find.byKey(const Key('routing-check-result')), findsNothing);
    expect(find.descendant(of: checkBox, matching: find.text('Reading lists…')), findsOneWidget);
    gates['example.org']!.complete();
    await tester.pumpAndSettle();
    expect(find.textContaining('Stops at step 4:'), findsOneWidget);
    expect((stepOp('other'), stepOp('rules') < 1), (1, true));
  });

  testWidgets('an app that follows the rules has no answer before they are read', (tester) async {
    final gate = Completer<void>();
    await pump(
      tester,
      settle: false,
      settings: _vpn.copyWith(
        perAppMode: 'proxyOnly',
        perAppProcesses: ['/Applications/Telegram.app/'],
        perAppTargets: {'/Applications/Telegram.app/': 'routing'},
      ),
      explainGate: (op, _) => op == 'routingOverview' ? gate.future : Future.value(),
    );
    await tester.enterText(find.byKey(const Key('routing-check')), 'telegram');
    await tester.pump();
    expect(find.descendant(of: find.byKey(const Key('routing-check-box')), matching: find.text(l10n.checkReading)), findsOneWidget);
    expect(find.textContaining('Stops at step'), findsNothing);
    gate.complete();
    await tester.pumpAndSettle();
    expect(find.textContaining('Matching rule in step 3:'), findsOneWidget);
  });

  testWidgets('unreadable or unavailable explain degrades gracefully while steps 1-2 and picker render', (tester) async {
    final step4 = find.byKey(const Key('routing-step-other'));
    for (final code in ['invalid_routing', 'native_unavailable']) {
      final gate = Completer<void>();
      await pump(
        tester,
        settle: false,
        settings: _vpn.copyWith(perAppMode: 'bypass', perAppProcesses: ['/Applications/iTerm.app/']),
        profiles: [_profile(json: jsonEncode({'GlobalProxy': 'false'}))],
        explainGate: (op, _) => op == 'routingOverview' ? gate.future : Future.value(),
        explainHandler: (_, _) => throw PlatformException(code: code),
      );
      expect(find.descendant(of: step4, matching: find.text(l10n.checkReading)), findsOneWidget);
      expect(find.descendant(of: step4, matching: find.text('Proxy')), findsNothing);
      gate.complete();
      await tester.pumpAndSettle();
      expect(find.descendant(of: step4, matching: find.text(l10n.checkUnreadable)), findsOneWidget);
      expect(find.descendant(of: step4, matching: find.text('Proxy')), findsNothing);
      expect(find.descendant(of: find.byKey(const Key('routing-profile-picker')), matching: find.text('roscomVPN + NL')), findsOneWidget);
      expect(find.text('All addresses go into the VPN.'), findsOneWidget);
      expect(find.descendant(of: find.byKey(const Key('routing-step-rules')), matching: find.text(l10n.checkUnreadable)), findsOneWidget);
      expect(find.descendant(of: find.byKey(const Key('routing-dns-panel')), matching: find.text(l10n.checkUnreadable)), findsOneWidget);
      await tester.enterText(find.byKey(const Key('routing-check')), 'iterm');
      await tester.pumpAndSettle();
      expect(find.textContaining('Stops at step 2:'), findsOneWidget);
      await tester.enterText(find.byKey(const Key('routing-check')), 'youtube.ru');
      await tester.pumpAndSettle();
      expect(find.descendant(of: find.byKey(const Key('routing-check-box')), matching: find.text(l10n.checkUnreadable)), findsOneWidget);
      expect(find.byKey(const Key('routing-check-result')), findsNothing);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox());
    }
  });

  testWidgets('revisiting the overview paints synchronously from client cache', (tester) async {
    final fake = StandaloneFakeRoutingExplain(), client = RoutingExplainClient(fake);
    await pump(tester, fake: fake, client: client);
    expect(inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
    expect(fake.explainCalls.length, 1);
    await tester.pumpWidget(const SizedBox());
    await pump(tester, fake: fake, client: client, settle: false);
    expect(inLane('proxy', 'YouTube · 5 sites'), findsOneWidget);
    expect(find.text('8.8.8.8 · DoH'), findsOneWidget);
    expect(find.text('Subscription · 18 rules'), findsOneWidget);
    expect(fake.explainCalls.length, 1);
  });

  testWidgets('routePlan skips proxy mode, caches repeat checks, and degrades safely on ok=false', (tester) async {
    // 1. Outside VPN mode (desktopCore with TUN off), skip routePlan and pass routes: null.
    final proxyRun = await pump(
      tester,
      desktopCore: true,
      settings: const TunnelSettings(xrayTunEnabled: false),
      explainHandler: (op, p) {
        if (op == 'routePlan') throw AssertionError('routePlan must not run outside VPN mode');
        if (op == 'routingCheck') {
          expectSync(p.containsKey('routes'), isFalse);
          return _check(target: {'address': '224.0.0.251'}, action: 'proxy');
        }
        return null;
      },
    );
    await tester.enterText(find.byKey(const Key('routing-check')), '224.0.0.251');
    await tester.pumpAndSettle();
    expect(proxyRun.fake.explainCalls.where((c) => c.operation == 'routePlan'), isEmpty);

    // 2. Inside VPN mode, routePlan runs once and repeat checks reuse the cached plan.
    await tester.pumpWidget(const SizedBox());
    var checkCalls = 0;
    final vpnRun = await pump(
      tester,
      desktopCore: true,
      settings: _vpn,
      explainHandler: (op, p) {
        if (op != 'routingCheck') return null;
        checkCalls++;
        expectSync((p['routes']! as Map)['excluded'], contains('224.0.0.0/4'));
        return _check(target: {'address': p['target']}, action: 'proxy');
      },
    );
    await tester.enterText(find.byKey(const Key('routing-check')), '8.8.8.8');
    await tester.pumpAndSettle();
    await tester.enterText(find.byKey(const Key('routing-check')), '1.1.1.1');
    await tester.pumpAndSettle();
    expect(vpnRun.fake.explainCalls.where((c) => c.operation == 'routePlan').length, 1);
    expect(checkCalls, 2);

    // 3. If routePlan returns ok=false (e.g. unsaved invalid routes), check runs with routes: null safely.
    await tester.pumpWidget(const SizedBox());
    await pump(
      tester,
      desktopCore: true,
      settings: _vpn.copyWith(includedRoutes: const ['10.0.0.0/8'], excludedRoutes: const ['10.0.0.0/8']),
      explainHandler: (op, p) {
        if (op != 'routingCheck') return null;
        expectSync(p.containsKey('routes'), isFalse);
        return _check(target: {'address': '8.8.8.8'}, action: 'proxy');
      },
    );
    await tester.enterText(find.byKey(const Key('routing-check')), '8.8.8.8');
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.textContaining('Stops at step 4:'), findsOneWidget);
  });

  group('PR 34B live policy routes, checks, warnings, reconciliation, and history', () {
    const mediaGroup = PolicyGroup(
      id: 'g-media',
      name: 'Media',
      strategy: 'select',
      selectedMemberId: 'm1',
      members: [
        PolicyGroupMember(id: 'm1', server: ServerRef(subscriptionId: 's1', nodeId: 'n1')),
        PolicyGroupMember(id: 'm2', server: ServerRef(subscriptionId: 's1', nodeId: 'n2')),
      ],
    );
    const autoGroup = PolicyGroup(
      id: 'g-auto',
      name: 'Fast Auto',
      strategy: 'url-test',
      members: [
        PolicyGroupMember(id: 'm3', server: ServerRef(subscriptionId: 's1', nodeId: 'n1')),
        PolicyGroupMember(id: 'm4', server: ServerRef(subscriptionId: 's1', nodeId: 'n2')),
      ],
    );
    const servers = [
      ('n1', 'DE-1', 'My provider', 'vless'),
      ('n2', 'NL-1', 'My provider', 'vless'),
    ];
    final policyProfile = RoutingProfile(
      id: 'p-policy',
      name: 'Policy profile',
      source: 'custom',
      edited: true,
      enabled: true,
      geofileStatus: 'ready',
      json: jsonEncode({'Name': 'Policy profile', 'GlobalProxy': 'true'}),
      policy: const RoutingPolicy(
        version: 1,
        rules: [
          PolicyRule(
            kind: 'custom',
            id: 'r1',
            domains: ['geosite:youtube'],
            ips: [],
            target: PolicyTarget(kind: 'group', groupId: 'g-media'),
          ),
          PolicyRule(kind: 'builtin', action: 'direct'),
        ],
      ),
    );
    final previewProfile = RoutingProfile(
      id: 'p-preview',
      name: 'Preview profile',
      source: 'custom',
      edited: true,
      enabled: true,
      geofileStatus: 'ready',
      json: jsonEncode({'Name': 'Preview profile', 'GlobalProxy': 'false'}),
      policy: const RoutingPolicy(
        version: 1,
        rules: [PolicyRule(kind: 'builtin', action: 'direct')],
      ),
    );

    LivePolicyGroupsSnapshot freshLive({
      String activeMemberId = 'm1',
      int activeSlot = 0,
      int gen = 3,
      String autoState = 'ready',
      String? autoReason,
    }) => LivePolicyGroupsSnapshot.decode({
      'active': true,
      'session': 'sess-9',
      'revision': 42,
      'policySequence': 7,
      'groups': [
        {
          'groupId': 'g-media',
          'slot': 0,
          'generation': gen,
          'strategy': 'select',
          'state': 'ready',
          'active': activeSlot,
          'activeMemberId': activeMemberId,
          'members': [
            {
              'memberId': 'm1',
              'slot': 0,
              'state': activeSlot == 0 ? 'active' : 'available',
              'latencyMs': 35,
            },
            {
              'memberId': 'm2',
              'slot': 1,
              'state': activeSlot == 1 ? 'active' : 'available',
              'latencyMs': 52,
            },
          ],
        },
        {
          'groupId': 'g-auto',
          'slot': 1,
          'generation': 5,
          'strategy': 'url-test',
          'state': autoState,
          if (autoState == 'ready') 'active': 0,
          if (autoState == 'ready') 'activeMemberId': 'm3',
          if (autoState == 'degraded') 'active': 1,
          if (autoState == 'degraded') 'activeMemberId': 'm4',
          if (autoReason ?? (autoState == 'blocked' ? 'no_available_members' : null)
              case final reason?)
            'reason': reason,
          'members': [
            {
              'memberId': 'm3',
              'slot': 0,
              'state': autoState == 'ready' ? 'active' : 'unavailable',
              if (autoState == 'ready') 'latencyMs': 24,
            },
            {
              'memberId': 'm4',
              'slot': 1,
              'state': switch (autoState) {
                'ready' => 'available',
                'degraded' => 'active',
                _ => 'unavailable',
              },
            },
          ],
        },
      ],
    });

    String? blockedBy;
    Map<String, Object?> mediaTarget() => {
      'kind': 'group',
      'groupId': 'g-media',
      'name': 'Media',
      'strategy': 'select',
      'state': blockedBy == null ? 'ready' : 'blocked',
      'blocked': blockedBy != null,
      'reason': ?blockedBy,
      if (blockedBy == null)
        'activeMember': {'memberId': 'm1', 'slot': 0, 'label': 'DE-1', 'state': 'active'},
      'members': const [],
    };

    Map<String, Object?> samplePolicyOverview({bool usingPrev = false}) => {
      'schemaVersion': 1,
      'policyVersion': 1,
      'rules': [
        {
          'id': 'r1',
          'origin': {'kind': 'custom', 'index': 0},
          'target': mediaTarget(),
          'matchers': [
            {
              'text': 'geosite:youtube',
              'normalized': 'geosite:youtube',
              'field': 'sites',
              'label': {'kind': 'brand', 'value': 'YouTube'},
              'list': {'kind': 'sites', 'code': 'youtube', 'state': 'read', 'count': 5},
              'inverted': false,
              'plain': false,
            },
          ],
          'matcherCount': 1,
        },
        {
          'id': 'r2',
          'origin': {'kind': 'builtin', 'action': 'direct', 'index': 1},
          'target': {'kind': 'direct'},
          'matchers': [
            {
              'text': 'domain:local.test',
              'normalized': 'domain:local.test',
              'field': 'sites',
              'label': {'kind': 'site', 'value': 'local.test'},
              'list': null,
              'inverted': false,
              'plain': false,
            },
          ],
          'matcherCount': 1,
        },
      ],
      'fallback': {'kind': 'proxy', 'defaultProxyKind': 'node', 'label': 'DE-1'},
      'domainStrategy': 'IPIfNonMatch',
      'networkNote': 'IPIfNonMatch',
      'dns': {
        'resolvers': [
          {
            'type': 'Tcp',
            'address': '1.1.1.1',
            'host': '1.1.1.1',
            'route': {'kind': 'group', 'groupId': 'g-media', 'name': 'Media', 'state': 'ready', 'blocked': false, 'memberCount': 2},
            'forced': false,
            'answers': 'all',
            'sites': const [],
            'lists': const [],
          },
        ],
        'system': {'names': ['corp.lan']},
        'systemSuppressed': [{'code': 'system_suppressed'}],
        'systemDisabledByStrict': false,
        'hosts': const [],
        'fakeDns': false,
        'preliminaryLookupPossible': true,
      },
      'overlaps': const [],
      'overlapsComplete': true,
      'warnings': const [],
      'runtime': {'revision': 42, 'policySequence': 7, 'usingPreviousConfig': usingPrev},
      'cacheKey': 'ov-1',
    };

    Map<String, Object?> samplePolicyCheck() => {
      'schemaVersion': 1,
      'policyVersion': 1,
      'target': {'name': 'youtube.com'},
      'outsideVpn': false,
      'decision': {
        'target': mediaTarget(),
        'blocked': blockedBy != null,
        'blockedReason': ?blockedBy,
        'origin': {'kind': 'custom', 'index': 0},
        'actualChoice': blockedBy != null
            ? {'kind': 'blocked', 'reason': blockedBy, 'groupId': 'g-media', 'groupName': 'Media'}
            : {
                'kind': 'groupMember',
                'groupId': 'g-media',
                'groupName': 'Media',
                'member': {'memberId': 'm1', 'slot': 0, 'label': 'DE-1', 'state': 'active'},
              },
        'possibleChoices': const [],
      },
      'hit': {
        'ruleId': 'r1',
        'origin': {'kind': 'custom', 'index': 0},
        'target': {'kind': 'group', 'groupId': 'g-media', 'name': 'Media', 'state': 'ready', 'blocked': false, 'members': const []},
        'field': 'sites',
        'matcher': 'geosite:youtube',
        'normalizedMatcher': 'geosite:youtube',
      },
      'alsoMatch': [
        {
          'ruleId': 'r2',
          'origin': {'kind': 'builtin', 'action': 'direct', 'index': 1},
          'target': {'kind': 'direct'},
          'field': 'sites',
          'matcher': 'domain:youtube.com',
          'normalizedMatcher': 'domain:youtube.com',
          'kind': 'shadowed',
          'identicalMatcher': false,
        },
      ],
      'unchecked': const [],
      'note': null,
      'uncertain': false,
      'uncertaintyReasons': const [],
      'dns': {
        'fixed': null,
        'system': null,
        'systemSuppressed': false,
        'systemDisabledByStrict': false,
        'fake': false,
        'resolvers': [0],
        'path': 'pinnedToTarget',
        'preliminaryLookup': false,
        'pinnedTarget': {'kind': 'group', 'groupId': 'g-media', 'name': 'Media', 'state': 'ready', 'blocked': false, 'members': const []},
        'uncertain': false,
        'warnings': const [],
      },
      'runtime': {'revision': 42, 'policySequence': 7, 'usingPreviousConfig': false},
      'cacheKey': 'chk-1',
    };

    testWidgets('a word finds the custom rule that has it in its name', (tester) async {
      await tester.binding.setSurfaceSize(const Size(1300, 1600));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      blockedBy = null;
      final explainControl = NativeTunnelControl(
        invoke: (method, args) async => switch (method) {
          'routePlan' => liveDomain('routePlan', args ?? const {}),
          'routingOverview' => samplePolicyOverview(),
          'routingCheck' => samplePolicyCheck(),
          _ => throw MissingPluginException(method),
        },
      );
      await tester.pumpWidget(
        MaterialApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: SingleChildScrollView(
              child: RoutingOverview(
                explain: RoutingExplainClient(explainControl),
                checkSettle: Duration.zero,
                settings: _vpn,
                desktopCore: true,
                profiles: [policyProfile],
                assignedId: policyProfile.id,
                subscriptionName: 'My provider',
                servers: servers,
                enabled: true,
                connected: true,
                policyGroups: const [mediaGroup, autoGroup],
                policyRevision: 45,
                livePolicyGroups: freshLive(),
                onEditNetworkRoutes: () {},
                onEditApps: () {},
                onEditProfile: (_, {section = 0}) {},
                onAssign: (_) {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      // The rule is on the page, by its list's name.
      expect(find.byKey(const ValueKey('routing-policy-rule:r1')), findsOneWidget);
      expect(find.textContaining('YouTube'), findsWidgets);
      await tester.enterText(find.byKey(const Key('routing-check')), 'youtube');
      await tester.pumpAndSettle();
      expect(
        find.descendant(
          of: find.byKey(const Key('routing-check-box')),
          matching: find.textContaining('Matching rule in step 3:'),
        ),
        findsOneWidget,
      );
      // The other rule steps back, as for a site.
      double opacity(String id) => tester
          .widget<AnimatedOpacity>(
            find.ancestor(
              of: find.byKey(ValueKey('routing-policy-rule:$id')),
              matching: find.byType(AnimatedOpacity),
            ).first,
          )
          .opacity;
      expect(opacity('r1'), 1);
      expect(opacity('r2'), lessThan(1));
      await tester.enterText(find.byKey(const Key('routing-check')), 'absent');
      await tester.pumpAndSettle();
      expect(find.text('No rule has “absent” in its name.'), findsOneWidget);
    });

    testWidgets('policy overview, check a site, overlaps, DNS, and live manual/check controls work without reconnect', (tester) async {
      final seenExplainPayloads = <Map<String, Object?>>[];
      final selectCalls = <Map<String, Object?>>[];
      final checkCalls = <Map<String, Object?>>[];
      final explainControl = NativeTunnelControl(
        invoke: (method, args) async {
          if (method == 'routePlan') {
            return liveDomain('routePlan', args ?? const {});
          }
          if (args != null) seenExplainPayloads.add(Map<String, Object?>.from(args));
          if (method == 'routingOverview') return samplePolicyOverview();
          if (method == 'routingCheck') return samplePolicyCheck();
          throw MissingPluginException(method);
        },
      );
      final client = RoutingExplainClient(explainControl);
      var live = freshLive();
      // The group the rule and the check name, blocked for this reason.
      blockedBy = null;
      addTearDown(() => blockedBy = null);

      Future<void> pumpPolicy({
        String? viewedId,
        bool connected = true,
        bool diverged = false,
        LivePolicyGroupsSnapshot? liveSnap,
        List<DirectSource>? directSources,
        TunnelSettings? settings,
        VoidCallback? onSwitchToStandard,
      }) async {
        await tester.binding.setSurfaceSize(const Size(1300, 1600));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: SingleChildScrollView(
                child: RoutingOverview(
                  explain: client,
                  checkSettle: Duration.zero,
                  settings: settings ??
                      _vpn.copyWith(
                        perAppMode: 'bypass',
                        perAppProcesses: ['Discord.exe'],
                        perAppTargets: const {'Discord.exe': 'direct'},
                      ),
                  desktopCore: true,
                  profiles: [policyProfile, previewProfile],
                  assignedId: policyProfile.id,
                  viewedId: viewedId,
                  subscriptionName: 'My provider',
                  servers: servers,
                  enabled: true,
                  connected: connected,
                  policyGroups: const [mediaGroup, autoGroup],
                  policyRevision: 45,
                  livePolicyGroups: liveSnap ?? live,
                  runningSnapshotDiverged: diverged,
                  directSources: directSources,
                  onSwitchToStandard: onSwitchToStandard,
                  onSelectPolicyMember: (groupId, memberId, {
                    required session,
                    required expectedRevision,
                    int? expectedLiveRevision,
                    required expectedGroupGeneration,
                    required requestId,
                  }) async {
                    selectCalls.add({
                      'groupId': groupId,
                      'memberId': memberId,
                      'session': session,
                      'expectedRevision': expectedRevision,
                      'expectedLiveRevision': expectedLiveRevision,
                      'expectedGroupGeneration': expectedGroupGeneration,
                      'requestId': requestId,
                    });
                    live = freshLive(activeMemberId: memberId, activeSlot: 1, gen: expectedGroupGeneration + 1);
                  },
                  onCheckPolicyGroup: (groupId, {
                    required session,
                    required expectedRevision,
                    required expectedGroupGeneration,
                  }) async {
                    checkCalls.add({
                      'groupId': groupId,
                      'session': session,
                      'expectedRevision': expectedRevision,
                      'expectedGroupGeneration': expectedGroupGeneration,
                    });
                  },
                  onEditNetworkRoutes: () {},
                  onEditApps: () {},
                  onEditProfile: (_, {section = 0}) {},
                  onAssign: (_) {},
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();
      }

      await pumpPolicy();
      expect(find.byKey(const Key('routing-live-groups')), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-policy-rule:r1')), findsOneWidget);
      expect(find.byKey(const Key('routing-dns-suppressed')), findsOneWidget);
      expect(find.byKey(const Key('routing-dns-preliminary')), findsOneWidget);
      expect(find.text('1.1.1.1 · TCP'), findsOneWidget);

      // Check a site renders policy decision, overlaps, pinned DNS path, and Per-App overlap.
      await tester.enterText(find.byKey(const Key('routing-check')), 'youtube.com');
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('routing-check-active-member')), findsOneWidget);
      expect(find.byKey(const Key('routing-check-overlaps')), findsOneWidget);
      expect(find.byKey(const Key('routing-check-dns')), findsOneWidget);
      expect(find.byKey(const Key('routing-check-per-app-overlap')), findsOneWidget);

      // Manual selection passes session, expectedRevision, expectedGroupGeneration, and requestId.
      await tester.tap(find.byKey(const ValueKey('routing-live-select:g-media:m2')));
      await tester.pumpAndSettle();
      expect(selectCalls, hasLength(1));
      expect(selectCalls.single['groupId'], 'g-media');
      expect(selectCalls.single['memberId'], 'm2');
      expect(selectCalls.single['session'], 'sess-9');
      expect(selectCalls.single['expectedRevision'], 45);
      expect(selectCalls.single['expectedLiveRevision'], 42);
      expect(selectCalls.single['expectedGroupGeneration'], 3);
      expect(selectCalls.single['requestId'], isA<String>().having((s) => s.isNotEmpty, 'nonEmpty', true));

      // Coalesced group check passes session, expectedRevision, expectedGroupGeneration.
      await tester.tap(find.byKey(const ValueKey('routing-live-check:g-auto')));
      await tester.pumpAndSettle();
      expect(checkCalls, hasLength(1));
      expect(checkCalls.single, {
        'groupId': 'g-auto',
        'session': 'sess-9',
        'expectedRevision': 42,
        'expectedGroupGeneration': 5,
      });

      // Previewing another profile disables live controls and omits runtimeSnapshot.
      seenExplainPayloads.clear();
      await pumpPolicy(viewedId: previewProfile.id);
      expect(find.byKey(const Key('routing-live-preview-note')), findsOneWidget);
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m1'))).onSelected,
        isNull,
      );
      expect(
        tester.widget<OutlinedButton>(find.byKey(const ValueKey('routing-live-check:g-auto'))).onPressed,
        isNull,
      );
      expect(seenExplainPayloads.every((p) => !p.containsKey('runtimeSnapshot')), isTrue);

      // Unknown / stale / diverged / blocked states disable live controls and never fabricate active members.
      await pumpPolicy(liveSnap: const LivePolicyGroupsSnapshot.unknown('malformed'));
      expect(find.byKey(const Key('routing-live-status-banner')), findsOneWidget);
      expect(find.textContaining('Unknown'), findsWidgets);
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m1'))).onSelected,
        isNull,
      );

      await pumpPolicy(liveSnap: freshLive().markStale());
      expect(find.byKey(const Key('routing-live-status-banner')), findsOneWidget);
      expect(
        tester.widget<OutlinedButton>(find.byKey(const ValueKey('routing-live-check:g-auto'))).onPressed,
        isNull,
      );

      seenExplainPayloads.clear();
      await pumpPolicy(diverged: true, liveSnap: freshLive(autoState: 'blocked'));
      expect((seenExplainPayloads.last['runtimeSnapshot'] as Map)['usingPreviousConfig'], isTrue);
      expect(find.byKey(const Key('routing-running-diverged')), findsOneWidget);
      expect(find.byKey(const ValueKey('routing-live-blocked:g-auto')), findsOneWidget);
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m2'))).onSelected,
        isNull,
      );

      // The group's card, its rule and the check each say why the group is blocked.
      String text(Finder finder) => tester.widget<Text>(finder).data!;
      for (final (reason, words) in const [
        ('all_members_failed', 'All servers failed health checks'),
        ('member_unavailable', 'Selected server unavailable'),
        ('unselected', 'No server is selected'),
        ('empty_group', 'Group has no servers'),
        ('no_available_members', 'No available servers'),
        ('identityChanged', 'Server identity changed'),
        ('of_a_newer_core', 'No available servers'),
      ]) {
        blockedBy = reason;
        client.clearCache();
        await pumpPolicy(liveSnap: freshLive(autoState: 'blocked', autoReason: reason));
        expect(text(find.byKey(const ValueKey('routing-live-blocked:g-auto'))), words);
        expect(
          find.descendant(
            of: find.byKey(const ValueKey('routing-policy-rule:r1')),
            matching: find.text(words),
          ),
          findsOneWidget,
          reason: reason,
        );
        expect(text(find.byKey(const Key('routing-check-blocked-reason'))), words);
      }
      blockedBy = null;
      client.clearCache();

      // A group on a lower server says why too, and stays in use.
      await pumpPolicy(
        liveSnap: freshLive(autoState: 'degraded', autoReason: 'higher_priority_unavailable'),
      );
      expect(
        text(find.byKey(const ValueKey('routing-live-degraded:g-auto'))),
        'Higher-priority server is unavailable',
      );
      expect(find.byKey(const ValueKey('routing-live-active:g-auto')), findsOneWidget);

      // Direct-source warnings: Strict vs Standard distinguishing user rules, profile-owned, and possible loopback re-entry.
      var switched = false;
      const directFindings = [
        DirectSource(DirectSourceId.rules, DirectCertainty.certain),
        DirectSource(DirectSourceId.profileOwn, DirectCertainty.possible),
      ];
      await pumpPolicy(
        settings: const TunnelSettings(xrayTunEnabled: true, includeAllNetworks: true),
        directSources: directFindings,
        onSwitchToStandard: () => switched = true,
      );
      expect(find.byKey(const Key('routing-direct-sources-strict')), findsOneWidget);
      expect(find.byKey(const Key('direct-sources-user')), findsOneWidget);
      expect(find.byKey(const Key('direct-sources-profile-own')), findsOneWidget);
      expect(find.byKey(const Key('direct-sources-possible-note')), findsOneWidget);
      await tester.tap(find.byKey(const Key('routing-direct-switch-standard')));
      expect(switched, isTrue);

      await pumpPolicy(
        settings: const TunnelSettings(xrayTunEnabled: true, protectOnFailure: true),
        directSources: directFindings,
      );
      expect(find.byKey(const Key('routing-direct-sources-standard')), findsOneWidget);
      expect(find.byKey(const Key('direct-sources-user')), findsOneWidget);
      expect(find.byKey(const Key('direct-sources-profile-own')), findsOneWidget);
      expect(find.byKey(const Key('direct-sources-possible-note')), findsOneWidget);
    });

    testWidgets('Step-2 Per-App verdict is prioritized over site-overview error while keeping site error visible', (tester) async {
      await pump(
        tester,
        settings: _vpn.copyWith(
          perAppMode: 'proxyOnly',
          perAppProcesses: ['/Applications/Discord.app/', '/Applications/iTerm.app/'],
          perAppTargets: const {'/Applications/iTerm.app/': 'direct'},
        ),
        explainHandler: (_, _) => throw PlatformException(code: 'invalid_routing'),
      );
      // Listed app with explicit Step-2 target wins while site-overview error stays visible.
      await tester.enterText(find.byKey(const Key('routing-check')), 'iterm');
      await tester.pumpAndSettle();
      expect(find.textContaining('Stops at step 2:'), findsOneWidget);
      expect(find.byKey(const Key('routing-check-site-error')), findsOneWidget);

      // Listed app set to Follow routing rules still shows its Step-2 verdict alongside site error.
      await tester.enterText(find.byKey(const Key('routing-check')), 'discord');
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('routing-check-result')), findsOneWidget);
      expect(find.byKey(const Key('routing-check-site-error')), findsOneWidget);

      // Unlisted app in proxyOnly mode still gives its Step-2 Direct verdict alongside site error.
      await tester.enterText(find.byKey(const Key('routing-check')), 'safari');
      await tester.pumpAndSettle();
      expect(find.textContaining('Stops at step 2:'), findsOneWidget);
      expect(find.byKey(const Key('routing-check-site-error')), findsOneWidget);
    });

    testWidgets('window restore and foreground focus reconcile live policyGroups without reconnecting', (tester) async {
      final control = _LiveReconcileControl(
        groups: const [mediaGroup],
        initialLive: freshLive(activeMemberId: 'm1', activeSlot: 0, gen: 3),
      );
      addTearDown(
        () => tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed),
      );
      await tester.binding.setSurfaceSize(const Size(1280, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        ElarniApp(tunnelControl: control, windows: true),
      );
      await tester.pumpAndSettle();
      final initialConnects = control.connectCalls;
      expect(control.policyStatusCalls, greaterThanOrEqualTo(1));

      // Background live switch happens while window is hidden; restoring reconciles without reconnecting.
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump();
      control.liveSnapshot = freshLive(activeMemberId: 'm2', activeSlot: 1, gen: 4);
      final beforeRestore = control.policyStatusCalls;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(control.policyStatusCalls, greaterThan(beforeRestore));
      expect(control.connectCalls, initialConnects);

      // Focus regain (resumed -> inactive -> resumed) also reconciles live state without reconnecting.
      final beforeFocus = control.policyStatusCalls;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(control.policyStatusCalls, greaterThan(beforeFocus));
      expect(control.connectCalls, initialConnects);
    });

    testWidgets('PerAppRoutingEditor retains historical policyRevision labels across rename/delete and never falls back to newer revision', (tester) async {
      final liveRev1 = LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': 'sess-1',
        'revision': 1,
        'policySequence': 1,
        'groups': [
          {
            'groupId': 'g1',
            'slot': 0,
            'generation': 1,
            'strategy': 'select',
            'state': 'ready',
            'active': 0,
            'activeMemberId': 'm1',
            'members': [
              {'memberId': 'm1', 'slot': 0, 'state': 'active'},
            ],
          },
        ],
      });
      final liveRev2 = LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': 'sess-2',
        'revision': 2,
        'policySequence': 2,
        'groups': [
          {
            'groupId': 'g1',
            'slot': 0,
            'generation': 1,
            'strategy': 'select',
            'state': 'ready',
            'active': 0,
            'activeMemberId': 'm2',
            'members': [
              {'memberId': 'm2', 'slot': 0, 'state': 'active'},
            ],
          },
        ],
      });
      final store = PolicyRevisionLabelStore()
        ..captureFromSnapshot(
          revision: 1,
          catalogRevision: 1,
          groups: const [
            PolicyGroup(
              id: 'g1',
              name: 'Old Media',
              strategy: 'select',
              selectedMemberId: 'm1',
              members: [
                PolicyGroupMember(id: 'm1', server: ServerRef(subscriptionId: 's1', nodeId: 'n1')),
              ],
            ),
          ],
          serverLabelsByNodeId: const {'n1': 'DE-Original'},
          live: liveRev1,
        )
        // Revision 2 renames and deletes original labels.
        ..captureFromSnapshot(
          revision: 2,
          catalogRevision: 2,
          groups: const [
            PolicyGroup(
              id: 'g1',
              name: 'New Renamed Group',
              strategy: 'select',
              selectedMemberId: 'm2',
              members: [
                PolicyGroupMember(id: 'm2', server: ServerRef(subscriptionId: 's1', nodeId: 'n2')),
              ],
            ),
          ],
          serverLabelsByNodeId: const {'n2': 'NL-New'},
          live: liveRev2,
        );
      final connections = RecentConnections(1, 2, [
        RecentConnection.fromMap({
          'key': 1,
          'seq': 1,
          'time': 1700000000000,
          'network': 'tcp',
          'host': 'video.example',
          'port': 443,
          'outbound': 'elarni-policy-client',
          'kind': 'proxy',
          'owner': 'found',
          'name': 'chrome.exe',
          'path': 'C:/chrome.exe',
          'policyRevision': 1,
          'policyGroupSlot': 0,
          'policyMemberSlot': 0,
        })!,
        RecentConnection.fromMap({
          'key': 2,
          'seq': 2,
          'time': 1700000001000,
          'network': 'tcp',
          'host': 'stale.example',
          'port': 443,
          'outbound': 'elarni-policy-client',
          'kind': 'proxy',
          'owner': 'found',
          'name': 'firefox.exe',
          'path': 'C:/firefox.exe',
          'policyRevision': 9, // uncaptured revision != catalog revision 2
          'policyGroupSlot': 0,
          'policyMemberSlot': 0,
        })!,
      ]);

      await tester.binding.setSurfaceSize(const Size(1100, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: SingleChildScrollView(
              child: PerAppRoutingEditor(
                settings: _vpn,
                windows: true,
                connected: true,
                servers: const [('n2', 'NL-New', 'My provider', 'vless')],
                policyRevisionLabels: store,
                readConnections: ({epoch = 0, after = 0}) async => connections,
                onSave: (_) async {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('Recent connections'));
      await tester.pumpAndSettle();
      // Historical row retains original revision 1 labels despite revision 2 rename/delete.
      expect(find.textContaining('Old Media → DE-Original'), findsOneWidget);
      // Uncaptured revision 9 NEVER falls back to revision 2's "New Renamed Group" / "NL-New".
      expect(find.textContaining('New Renamed Group'), findsNothing);
      expect(find.textContaining('NL-New'), findsNothing);
      expect(find.textContaining('Previous route (unavailable)'), findsOneWidget);
    });

    testWidgets('PR 34B R1 #2: RoutingOverview forwards profile managedLists into both Overview and Check a site requests', (tester) async {
      final seenPayloads = <String, Map<String, Object?>>{};
      final explainControl = NativeTunnelControl(
        invoke: (method, args) async {
          if (method == 'routePlan') {
            return liveDomain('routePlan', args ?? const {});
          }
          if (args != null) {
            seenPayloads[method] = Map<String, Object?>.from(args);
          }
          if (method == 'routingOverview') return samplePolicyOverview();
          if (method == 'routingCheck') return samplePolicyCheck();
          throw MissingPluginException(method);
        },
      );
      final managedProfile = RoutingProfile(
        id: 'p-managed',
        name: 'Managed Policy',
        source: 'manual',
        edited: true,
        enabled: true,
        geofileStatus: 'none',
        json: '{"Name":"Managed Policy","RouteOrder":"proxy-direct-block","ManagedSources":[{"id":"list1","url":"https://lists.example.test/list1.txt","destination":"proxy","matchMode":"subdomains"}]}',
        managedLists: const {'list1': ['domain:example.org']},
        managedRevisions: const {'list1': 'rev-1'},
        policy: RoutingPolicy.fromMap({
          'version': 1,
          'rules': [
            {
              'kind': 'managed',
              'sourceId': 'list1',
              'target': {'kind': 'group', 'groupId': 'g-media'},
            },
            {'kind': 'builtin', 'action': 'proxy'},
            {'kind': 'builtin', 'action': 'direct'},
            {'kind': 'builtin', 'action': 'block'},
          ],
        }),
      );
      await tester.binding.setSurfaceSize(const Size(1300, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: Scaffold(
            body: SingleChildScrollView(
              child: RoutingOverview(
                explain: RoutingExplainClient(explainControl),
                checkSettle: Duration.zero,
                settings: _vpn,
                desktopCore: true,
                profiles: [managedProfile],
                assignedId: managedProfile.id,
                subscriptionName: 'My provider',
                servers: servers,
                enabled: true,
                connected: true,
                policyGroups: const [mediaGroup],
                livePolicyGroups: freshLive(),
                onEditNetworkRoutes: () {},
                onEditApps: () {},
                onEditProfile: (_, {section = 0}) {},
                onAssign: (_) {},
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(seenPayloads['routingOverview']?['managedLists'], {
        'list1': {
          'state': 'ready',
          'domains': ['domain:example.org'],
          'revision': 'rev-1',
        },
      });

      await tester.enterText(find.byKey(const Key('routing-check')), 'example.org');
      await tester.pumpAndSettle();
      expect(seenPayloads['routingCheck']?['managedLists'], {
        'list1': {
          'state': 'ready',
          'domains': ['domain:example.org'],
          'revision': 'rev-1',
        },
      });
    });

    testWidgets('PR 34B R1 #1: consecutive A -> B -> A live selections through ElarniApp succeed without reconnecting', (tester) async {
      final control = _LiveReconcileControl(
        groups: const [mediaGroup],
        initialLive: freshLive(activeMemberId: 'm1', activeSlot: 0, gen: 3),
        enforceSelectConcurrency: true,
      )
        ..snapshot = const SubscriptionSnapshot(
          selectedNodeId: 'n1',
          revision: 42,
          subscriptions: [
            SubscriptionGroup(
              id: 's1',
              name: 'My provider',
              status: 'ready',
              nodes: [
                SubscriptionNode(
                  id: 'n1',
                  name: 'DE-1',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: true,
                ),
                SubscriptionNode(
                  id: 'n2',
                  name: 'NL-2',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: false,
                ),
              ],
            ),
          ],
        )
        ..routingSnapshot = RoutingSnapshot(
          revision: 42,
          policyGroups: const [mediaGroup],
          profiles: [policyProfile],
          assignments: {'s1': policyProfile.id},
        )
        ..policyOverviewReply = samplePolicyOverview()
        ..policyCheckReply = samplePolicyCheck();

      await tester.binding.setSurfaceSize(const Size(1300, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();
      final initialConnects = control.connectCalls;

      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();

      // Switch 1: m1 -> m2 (catalog rev 42 -> 43, live rev stays 42, gen 3 -> 4).
      final chipM2 = find.byKey(const ValueKey('routing-live-select:g-media:m2'));
      await tester.ensureVisible(chipM2);
      await tester.tap(chipM2);
      await tester.pumpAndSettle();
      expect(control.selectCalls, hasLength(1));
      expect(control.selectCalls[0]['expectedRevision'], 42);
      expect(control.selectCalls[0]['expectedLiveRevision'], 42);
      expect(control.selectCalls[0]['expectedGroupGeneration'], 3);
      expect(tester.widget<ChoiceChip>(chipM2).selected, isTrue);

      // Switch 2: m2 -> m1 (catalog rev 43 -> 44, live rev still 42, gen 4 -> 5).
      final chipM1 = find.byKey(const ValueKey('routing-live-select:g-media:m1'));
      await tester.ensureVisible(chipM1);
      await tester.tap(chipM1);
      await tester.pumpAndSettle();
      expect(control.selectCalls, hasLength(2));
      expect(control.selectCalls[1]['expectedRevision'], 43);
      expect(control.selectCalls[1]['expectedLiveRevision'], 42);
      expect(control.selectCalls[1]['expectedGroupGeneration'], 4);
      expect(tester.widget<ChoiceChip>(chipM1).selected, isTrue);
      expect(control.connectCalls, initialConnects);
    });

    testWidgets('PR 34B R1 #5: late live policyGroupStatus responses cannot overwrite newer policySequence or survive disconnect/reconnect', (tester) async {
      LivePolicyGroupsSnapshot makeLive({
        required String session,
        required int seq,
        required String activeId,
        required int activeSlot,
        required int gen,
      }) => LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': session,
        'revision': 42,
        'policySequence': seq,
        'groups': [
          {
            'groupId': 'g-media',
            'slot': 0,
            'generation': gen,
            'strategy': 'select',
            'state': 'ready',
            'active': activeSlot,
            'activeMemberId': activeId,
            'members': [
              {'memberId': 'm1', 'slot': 0, 'state': activeSlot == 0 ? 'active' : 'available'},
              {'memberId': 'm2', 'slot': 1, 'state': activeSlot == 1 ? 'active' : 'available'},
            ],
          },
        ],
      });

      final statusCompleters = <Completer<LivePolicyGroupsSnapshot>>[];
      final control = _LiveReconcileControl(
        groups: const [mediaGroup],
        initialLive: makeLive(session: 'sess-1', seq: 5, activeId: 'm1', activeSlot: 0, gen: 1),
        onStatusRequest: () {
          final c = Completer<LivePolicyGroupsSnapshot>();
          statusCompleters.add(c);
          return c.future;
        },
      )
        ..snapshot = const SubscriptionSnapshot(
          selectedNodeId: 'n1',
          revision: 42,
          subscriptions: [
            SubscriptionGroup(
              id: 's1',
              name: 'My provider',
              status: 'ready',
              nodes: [
                SubscriptionNode(
                  id: 'n1',
                  name: 'DE-1',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: true,
                ),
                SubscriptionNode(
                  id: 'n2',
                  name: 'NL-2',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: false,
                ),
              ],
            ),
          ],
        )
        ..routingSnapshot = RoutingSnapshot(
          revision: 42,
          policyGroups: const [mediaGroup],
          profiles: [policyProfile],
          assignments: {'s1': policyProfile.id},
        )
        ..policyOverviewReply = samplePolicyOverview()
        ..policyCheckReply = samplePolicyCheck();

      addTearDown(
        () => tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed),
      );
      await tester.binding.setSurfaceSize(const Size(1300, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));

      // Navigate to Routing Overview while initial status request #0 is still pending.
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      expect(statusCompleters, isNotEmpty);
      final slowOldPoll = statusCompleters.first;

      // Trigger foreground resume -> starts newer status request #last.
      final beforeResumeCount = statusCompleters.length;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(statusCompleters.length, greaterThan(beforeResumeCount));
      final newerPoll = statusCompleters.last;

      // Complete NEWER request first (policySequence: 6, active: m2).
      newerPoll.complete(
        makeLive(session: 'sess-1', seq: 6, activeId: 'm2', activeSlot: 1, gen: 2),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m2'))).selected,
        isTrue,
      );

      // Now complete DELAYED OLDER request (policySequence: 5, active: m1) AFTER newerPoll!
      slowOldPoll.complete(
        makeLive(session: 'sess-1', seq: 5, activeId: 'm1', activeSlot: 0, gen: 1),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m2'))).selected,
        isTrue,
        reason: 'Delayed lower-sequence status response must NOT overwrite newer live selection',
      );
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m1'))).selected,
        isFalse,
      );

      // Start another slow poll BEFORE disconnect/reconnect.
      final beforePreDisconnectCount = statusCompleters.length;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(statusCompleters.length, greaterThan(beforePreDisconnectCount));
      final preDisconnectPoll = statusCompleters.last;

      // Disconnect: state leaves connected, live controls disable.
      control.phase = 'disconnected';
      control.stateListener?.call();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m2'))).onSelected,
        isNull,
      );

      // Reconnect into a NEW session 'sess-2' (policySequence: 1, active: m2).
      final beforeReconnectCount = statusCompleters.length;
      control.phase = 'connected';
      control.stateListener?.call();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      expect(statusCompleters.length, greaterThan(beforeReconnectCount));
      statusCompleters.last.complete(
        makeLive(session: 'sess-2', seq: 1, activeId: 'm2', activeSlot: 1, gen: 1),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m2'))).selected,
        isTrue,
      );

      // Delayed pre-disconnect completion from 'sess-1' with higher seq (99) must
      // STILL be rejected by the connection epoch fence!
      preDisconnectPoll.complete(
        makeLive(session: 'sess-1', seq: 99, activeId: 'm1', activeSlot: 0, gen: 9),
      );
      await tester.pumpAndSettle();
      expect(
        tester.widget<ChoiceChip>(find.byKey(const ValueKey('routing-live-select:g-media:m2'))).selected,
        isTrue,
        reason: 'Pre-disconnect status read from prior epoch/session must never overwrite reconnected session',
      );
      for (final c in statusCompleters) {
        if (!c.isCompleted) {
          c.complete(makeLive(session: 'sess-2', seq: 1, activeId: 'm2', activeSlot: 1, gen: 1));
        }
      }
      await tester.pumpAndSettle();
    });

    testWidgets('PR 34B R2 #5: server selection resets live policy epoch and refreshes status even without intermediate disconnected notification', (tester) async {
      LivePolicyGroupsSnapshot makeLive({
        required String session,
        required int seq,
        required String activeId,
        required int activeSlot,
        required int gen,
      }) => LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': session,
        'revision': 42,
        'policySequence': seq,
        'groups': [
          {
            'groupId': 'g-media',
            'slot': 0,
            'generation': gen,
            'strategy': 'select',
            'state': 'ready',
            'active': activeSlot,
            'activeMemberId': activeId,
            'members': [
              {'memberId': 'm1', 'slot': 0, 'state': activeSlot == 0 ? 'active' : 'available'},
              {'memberId': 'm2', 'slot': 1, 'state': activeSlot == 1 ? 'active' : 'available'},
            ],
          },
        ],
      });

      final statusCompleters = <Completer<LivePolicyGroupsSnapshot>>[];
      final control = _LiveReconcileControl(
        groups: const [mediaGroup],
        initialLive: makeLive(session: 'sess-1', seq: 1, activeId: 'm1', activeSlot: 0, gen: 1),
        onStatusRequest: () {
          final c = Completer<LivePolicyGroupsSnapshot>();
          statusCompleters.add(c);
          return c.future;
        },
      )
        ..snapshot = const SubscriptionSnapshot(
          selectedNodeId: 'n1',
          revision: 42,
          subscriptions: [
            SubscriptionGroup(
              id: 's1',
              name: 'My provider',
              status: 'ready',
              nodes: [
                SubscriptionNode(
                  id: 'n1',
                  name: 'DE-1',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: true,
                ),
                SubscriptionNode(
                  id: 'n2',
                  name: 'NL-2',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: false,
                ),
              ],
            ),
          ],
        )
        ..routingSnapshot = RoutingSnapshot(
          revision: 42,
          policyGroups: const [mediaGroup],
          profiles: [policyProfile],
          assignments: {'s1': policyProfile.id},
        )
        ..policyOverviewReply = samplePolicyOverview()
        ..policyCheckReply = samplePolicyCheck();

      await tester.binding.setSurfaceSize(const Size(1300, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));

      // Capture the in-flight status poll from sess-1 before switching servers.
      expect(statusCompleters, isNotEmpty);
      final preSwitchPoll = statusCompleters.last;
      final beforeSelectCount = statusCompleters.length;

      // Select server NL-2 on Home while connected; selectNode returns 'connected'
      // directly with NO intermediate disconnected stateListener notification.
      await tester.tap(find.text('NL-2'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      expect(control.selectedIDs, contains('n2'));

      // A fresh policyGroupStatus request must have been issued for the new session.
      expect(
        statusCompleters.length,
        greaterThan(beforeSelectCount),
        reason: 'Connected server switch must refresh live policy status',
      );
      final postSwitchPoll = statusCompleters.last;

      // Open Routing Overview and complete the stale pre-switch sess-1 poll.
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));
      preSwitchPoll.complete(
        makeLive(session: 'sess-1', seq: 99, activeId: 'm2', activeSlot: 1, gen: 9),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 50));

      // Stale pre-switch sess-1 response MUST be ignored; live controls remain disabled
      // until the new session's status arrives.
      final chipM1 = find.byKey(const ValueKey('routing-live-select:g-media:m1'));
      final chipM2 = find.byKey(const ValueKey('routing-live-select:g-media:m2'));
      expect(
        tester.widget<ChoiceChip>(chipM1).onSelected,
        isNull,
        reason: 'Delayed pre-switch poll must never enable controls or adopt old session state',
      );
      expect(tester.widget<ChoiceChip>(chipM2).onSelected, isNull);
      expect(tester.widget<ChoiceChip>(chipM2).selected, isFalse);

      // Now complete the post-switch sess-2 poll (active: m1).
      postSwitchPoll.complete(
        makeLive(session: 'sess-2', seq: 1, activeId: 'm1', activeSlot: 0, gen: 1),
      );
      await tester.pumpAndSettle();
      expect(tester.widget<ChoiceChip>(chipM1).selected, isTrue);
      expect(tester.widget<ChoiceChip>(chipM2).onSelected, isNotNull);

      for (final c in statusCompleters) {
        if (!c.isCompleted) {
          c.complete(makeLive(session: 'sess-2', seq: 1, activeId: 'm1', activeSlot: 0, gen: 1));
        }
      }
      await tester.pumpAndSettle();
    });

    testWidgets('PR 34B R2 #5b: connected profile-group rollback refreshes live policy status and restores live controls without state notification', (tester) async {
      final live = LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': 'sess-1',
        'revision': 42,
        'policySequence': 2,
        'groups': [
          {
            'groupId': 'g-media',
            'slot': 0,
            'generation': 1,
            'strategy': 'select',
            'state': 'ready',
            'active': 0,
            'activeMemberId': 'm1',
            'members': [
              {'memberId': 'm1', 'slot': 0, 'state': 'active'},
              {'memberId': 'm2', 'slot': 1, 'state': 'available'},
            ],
          },
        ],
      });
      final control = _LiveReconcileControl(
        groups: const [mediaGroup],
        initialLive: live,
      )
        ..failProfileGroupSelect = true
        ..snapshot = const SubscriptionSnapshot(
          selectedNodeId: 'n1',
          revision: 42,
          subscriptions: [
            SubscriptionGroup(
              id: 's1',
              name: 'My provider',
              status: 'ready',
              nodes: [
                SubscriptionNode(
                  id: 'n1',
                  name: 'DE-1',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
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
        )
        ..routingSnapshot = RoutingSnapshot(
          revision: 42,
          policyGroups: const [mediaGroup],
          profiles: [policyProfile],
          assignments: {'s1': policyProfile.id},
        )
        ..policyOverviewReply = samplePolicyOverview()
        ..policyCheckReply = samplePolicyCheck();

      await tester.binding.setSurfaceSize(const Size(1300, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      // Open Subscriptions -> My provider and trigger failing selectProfileGroup while connected.
      await tester.tap(find.byKey(const Key('nav-subscriptions')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('My provider'));
      await tester.pumpAndSettle();

      final callsBefore = control.policyStatusCalls;
      final groupSelect = find.byKey(const ValueKey('n1:PROXY'));
      await tester.ensureVisible(groupSelect);
      await tester.pumpAndSettle();
      await tester.tap(groupSelect);
      await tester.pumpAndSettle();
      await tester.tap(find.text('two').last);
      await tester.pumpAndSettle();

      expect(control.groupChoices, [
        ['n1', 'PROXY', 'two'],
      ]);
      expect(
        control.policyStatusCalls,
        greaterThan(callsBefore),
        reason: 'Connected profile-group rollback must refresh live policy status',
      );

      // Navigate to Routing Overview and verify live controls remain enabled and active.
      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      final chipM1 = find.byKey(const ValueKey('routing-live-select:g-media:m1'));
      final chipM2 = find.byKey(const ValueKey('routing-live-select:g-media:m2'));
      expect(tester.widget<ChoiceChip>(chipM1).selected, isTrue);
      expect(
        tester.widget<ChoiceChip>(chipM2).onSelected,
        isNotNull,
        reason: 'Live controls must be restored after connected profile-group rollback',
      );
    });

    testWidgets('PR 34B R1 #3(a): ElarniApp does not attribute pending catalog renames to an older running policyRevision', (tester) async {
      // Running live snapshot is on revision 5 while catalog has moved to
      // revision 6 with a renamed group and server (`runningSnapshotDiverged: true`).
      const pendingRenamedGroup = PolicyGroup(
        id: 'g-media',
        name: 'Pending Renamed Media',
        strategy: 'select',
        selectedMemberId: 'm1',
        members: [
          PolicyGroupMember(id: 'm1', server: ServerRef(subscriptionId: 's1', nodeId: 'n1')),
        ],
      );
      final control = _LiveReconcileControl(
        groups: const [pendingRenamedGroup],
        catalogRevision: 6,
        repairState: const {'runningSnapshotDiverged': true},
        initialLive: LivePolicyGroupsSnapshot.decode({
          'active': true,
          'session': 'sess-rev5',
          'revision': 5,
          'policySequence': 1,
          'groups': [
            {
              'groupId': 'g-media',
              'slot': 0,
              'generation': 1,
              'strategy': 'select',
              'state': 'ready',
              'active': 0,
              'activeMemberId': 'm1',
              'members': [
                {'memberId': 'm1', 'slot': 0, 'state': 'active'},
              ],
            },
          ],
        }),
      )
        ..settings = _vpn
        ..snapshot = const SubscriptionSnapshot(
          selectedNodeId: 'n1',
          revision: 6,
          subscriptions: [
            SubscriptionGroup(
              id: 's1',
              name: 'My provider',
              status: 'ready',
              nodes: [
                SubscriptionNode(
                  id: 'n1',
                  name: 'DE-Pending-Rename',
                  protocol: 'VLESS',
                  transport: 'tcp',
                  security: 'tls',
                  selected: true,
                ),
              ],
            ),
          ],
        )
        ..routingSnapshot = RoutingSnapshot(
          revision: 6,
          policyGroups: const [pendingRenamedGroup],
          profiles: [policyProfile],
          assignments: {'s1': policyProfile.id},
        )
        ..recentConnectionsReply = RecentConnections(1, 1, [
          RecentConnection.fromMap({
            'key': 1,
            'seq': 1,
            'time': 1700000000000,
            'network': 'tcp',
            'host': 'hist.example',
            'port': 443,
            'outbound': 'elarni-policy-client',
            'kind': 'proxy',
            'owner': 'found',
            'name': 'chrome.exe',
            'path': 'C:/chrome.exe',
            'policyRevision': 5,
            'policyGroupSlot': 0,
            'policyMemberSlot': 0,
          })!,
        ]);

      await tester.binding.setSurfaceSize(const Size(1300, 1400));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(ElarniApp(tunnelControl: control, windows: true));
      await tester.pumpAndSettle();

      await tester.tap(find.byKey(const Key('nav-routing')));
      await tester.pumpAndSettle();
      final editApps = find.byKey(const Key('routing-edit-apps'));
      await tester.ensureVisible(editApps);
      await tester.tap(editApps);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Recent connections'));
      await tester.pumpAndSettle();

      expect(find.textContaining('Previous route (unavailable)'), findsOneWidget);
      expect(find.textContaining('Pending Renamed Media'), findsNothing);
      expect(find.textContaining('DE-Pending-Rename'), findsNothing);
    });
  });
}

class _LiveReconcileControl extends FakeTunnelControl
    implements RoutingPolicyControl, PolicyRoutingExplain {
  _LiveReconcileControl({
    required this.groups,
    required LivePolicyGroupsSnapshot initialLive,
    int? catalogRevision,
    this.repairState = const {},
    this.enforceSelectConcurrency = false,
    this.onStatusRequest,
  }) : liveSnapshot = initialLive,
       _catalogRevision = catalogRevision ?? initialLive.revision ?? 1 {
    phase = 'connected';
  }

  final List<PolicyGroup> groups;
  LivePolicyGroupsSnapshot liveSnapshot;
  int _catalogRevision;
  final Map<String, Object?> repairState;
  final bool enforceSelectConcurrency;
  final Future<LivePolicyGroupsSnapshot> Function()? onStatusRequest;
  Map<String, Object?>? policyOverviewReply;
  Map<String, Object?>? policyCheckReply;
  RecentConnections? recentConnectionsReply;
  int policyStatusCalls = 0;
  bool failProfileGroupSelect = false;
  final List<Map<String, Object?>> selectCalls = [];

  @override
  Future<SubscriptionOperationResult> selectProfileGroup(
    String nodeID,
    String group,
    String choice,
  ) async {
    groupChoices.add([nodeID, group, choice]);
    if (failProfileGroupSelect) {
      throw PlatformException(code: 'operation_failed');
    }
    return SubscriptionOperationResult(snapshot: snapshot);
  }

  @override
  Future<RecentConnections> readConnections({int epoch = 0, int after = 0}) async =>
      recentConnectionsReply ?? await super.readConnections(epoch: epoch, after: after);

  @override
  Future<PolicyOverviewData> policyRoutingOverview(Map<String, Object?> payload) async {
    if (policyOverviewReply != null) {
      return PolicyOverviewData.fromMap(policyOverviewReply!);
    }
    throw PlatformException(code: 'policy_runtime_unsupported');
  }

  @override
  Future<PolicyCheckData> policyRoutingCheck(Map<String, Object?> payload) async {
    if (policyCheckReply != null) {
      return PolicyCheckData.fromMap(policyCheckReply!);
    }
    throw PlatformException(code: 'policy_runtime_unsupported');
  }

  @override
  Future<({int revision, List<PolicyGroup> groups})> policyGroups() async =>
      (revision: _catalogRevision, groups: groups);

  @override
  Future<LivePolicyGroupsSnapshot> policyGroupStatus() async {
    policyStatusCalls++;
    if (onStatusRequest != null) return onStatusRequest!();
    return liveSnapshot;
  }

  @override
  Future<LivePolicyGroupsSnapshot> checkPolicyGroup(
    String id, {
    required String session,
    required int expectedRevision,
    required int expectedGroupGeneration,
  }) async => liveSnapshot;

  @override
  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups, LivePolicyGroupsSnapshot? live})>
  selectPolicyMember(
    String id,
    String memberId, {
    int? expectedRevision,
    int? expectedLiveRevision,
    String? session,
    int? expectedGroupGeneration,
    String? requestId,
  }) async {
    selectCalls.add({
      'id': id,
      'memberId': memberId,
      'expectedRevision': expectedRevision,
      'expectedLiveRevision': expectedLiveRevision,
      'session': session,
      'expectedGroupGeneration': expectedGroupGeneration,
      'requestId': requestId,
    });
    if (enforceSelectConcurrency) {
      if (expectedRevision != _catalogRevision) {
        throw PlatformException(code: 'policy_revision_conflict');
      }
      if (expectedLiveRevision != null &&
          expectedLiveRevision != liveSnapshot.revision) {
        throw PlatformException(code: 'policy_revision_conflict');
      }
      final g = liveSnapshot.groups.firstWhere((g) => g.id == id);
      if (expectedGroupGeneration != null &&
          expectedGroupGeneration != g.generation) {
        throw PlatformException(code: 'policy_revision_conflict');
      }
      _catalogRevision++;
      final mSlot = g.members.firstWhere((m) => m.id == memberId).slot;
      liveSnapshot = LivePolicyGroupsSnapshot.decode({
        'active': true,
        'session': liveSnapshot.session,
        'revision': liveSnapshot.revision,
        'policySequence': (liveSnapshot.policySequence ?? 0) + 1,
        'groups': [
          {
            'groupId': g.id,
            'slot': g.slot,
            'generation': g.generation + 1,
            'strategy': g.strategy,
            'state': 'ready',
            'active': mSlot,
            'activeMemberId': memberId,
            'members': [
              for (final m in g.members)
                {
                  'memberId': m.id,
                  'slot': m.slot,
                  'state': m.slot == mSlot ? 'active' : 'available',
                },
            ],
          },
        ],
      });
      return (
        revision: _catalogRevision,
        group: groups.first,
        groups: groups,
        live: liveSnapshot,
      );
    }
    _catalogRevision++;
    return (
      revision: _catalogRevision,
      group: groups.first,
      groups: groups,
      live: liveSnapshot,
    );
  }

  @override
  Future<Map<String, Object?>> policyRepairState() async => repairState;

  @override
  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  createPolicyGroup({
    required String name,
    required String strategy,
    required List<PolicyGroupMember> members,
    String? selectedMemberId,
    int? expectedRevision,
  }) => throw UnimplementedError();

  @override
  Future<({int revision, PolicyGroup group, List<PolicyGroup> groups})>
  updatePolicyGroup(
    String id, {
    String? name,
    String? strategy,
    List<PolicyGroupMember>? members,
    String? selectedMemberId,
    bool clearSelectedMember = false,
    int? expectedRevision,
  }) => throw UnimplementedError();

  @override
  Future<({int revision, Map<String, Object?> impact, List<PolicyGroup> groups})>
  deletePolicyGroup(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) => throw UnimplementedError();

  @override
  Future<({String id, int revision, RoutingPolicy? policy})> routingPolicy(String id) =>
      throw UnimplementedError();

  @override
  Future<Map<String, Object?>> validateRoutingPolicy(String id, RoutingPolicy policy) =>
      throw UnimplementedError();

  @override
  Future<Map<String, Object?>> updateRoutingPolicy(String id, RoutingPolicy policy, {int? expectedRevision}) =>
      throw UnimplementedError();

  @override
  Future<Map<String, Object?>> routingPolicyImpact(Map<String, Object?> mutation) =>
      throw UnimplementedError();

  @override
  Future<Map<String, Object?>> routingPolicyBatchImpact(List<Map<String, Object?>> mutations) =>
      throw UnimplementedError();

  @override
  Future<Map<String, Object?>> exportRoutingProfile(
    String id, {
    String mode = 'preview',
    String format = 'json',
    bool acceptLoss = false,
    bool allowManagedSnapshot = false,
  }) => throw UnimplementedError();

  @override
  Future<Map<String, Object?>> confirmRoutingTarget(
    List<Map<String, Object?>> confirmations, {
    int? expectedRevision,
  }) => throw UnimplementedError();

  @override
  Future<Map<String, Object?>> resetRoutingProfilePreview(String id) =>
      throw UnimplementedError();

  @override
  Future<SubscriptionSnapshot> deleteNodeWithPolicy(
    String nodeId, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) => throw UnimplementedError();

  @override
  Future<SubscriptionSnapshot> deleteNodesWithPolicy(
    List<String> nodeIds, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) => throw UnimplementedError();

  @override
  Future<SubscriptionSnapshot> deleteSubscriptionWithPolicy(
    String id, {
    int? expectedRevision,
    Map<String, Object?>? policyResolution,
  }) => throw UnimplementedError();

  @override
  Future<RoutingSnapshot> updateRoutingProfileWithPolicy(
    String id,
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
    bool overwritePolicy = false,
    bool discardPolicy = false,
  }) => throw UnimplementedError();

  @override
  Future<RoutingSnapshot> createRoutingProfileWithPolicy(
    String content, {
    RoutingPolicy? policy,
    int? expectedRevision,
  }) => throw UnimplementedError();
}
