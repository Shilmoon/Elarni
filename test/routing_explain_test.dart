import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show Locale;

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/domain_ffi.dart';
import 'package:elarni/platform_services.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/routing_rule_text.dart';
import 'package:elarni/src/generated/elarni_ffi.g.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';
import 'support/routing_explain_fixture.dart';

GeoFilePaths _filesFromPayload(Map<String, Object?> payload) {
  final files = payload['files'] as Map?;
  return files == null
      ? GeoFilePaths.none
      : GeoFilePaths(
          sites: files['sites'] as String?,
          networks: files['networks'] as String?,
        );
}

NetworkRoutes? _routesFromPayload(Map<String, Object?> payload) {
  final routes = payload['routes'] as Map?;
  return routes == null
      ? null
      : NetworkRoutes(
          included: List<String>.from(routes['included'] as List? ?? const []),
          excluded: List<String>.from(routes['excluded'] as List? ?? const []),
          includeAll: routes['includeAll'] as bool? ?? false,
        );
}

void main() {
  final fixture = RoutingExplainFixture.shared;

  test('all 55 golden fixture cases decode cleanly and replay via FakeTunnelControl', () async {
    expect(fixture.cases.length, 55);
    final control = FakeTunnelControl();
    final counts = <String, int>{};
    final describeForms = <RuleMeaningForm>{};

    for (final entry in fixture.cases) {
      counts[entry.operation] = (counts[entry.operation] ?? 0) + 1;
      final payload = entry.payload;
      final files = _filesFromPayload(payload);
      switch (entry.operation) {
        case 'routingOverview':
          final decoded = RoutingOverviewData.fromMap(entry.response);
          final replayed = await control.routingOverview(
            profile: payload['profile']! as String,
            files: files,
            serverCarriesUdp: payload['serverCarriesUdp'] as bool? ?? true,
          );
          expect(replayed, decoded, reason: entry.name);
        case 'routingCheck':
          final decoded = RoutingCheckData.fromMap(entry.response);
          final replayed = await control.routingCheck(
            profile: payload['profile'] as String?,
            files: files,
            target: payload['target']! as String,
            routes: _routesFromPayload(payload),
          );
          expect(replayed, decoded, reason: entry.name);
        case 'routingLists':
          final decoded = RoutingListsData.fromMap(entry.response);
          expect(await control.routingLists(files), decoded, reason: entry.name);
        case 'routingEntries':
          final decoded = RoutingEntriesData.fromMap(entry.response);
          final replayed = await control.routingEntries(
            files,
            payload['rule']! as String,
            limit: payload['limit'] as int? ?? 4,
          );
          expect(replayed, decoded, reason: entry.name);
        case 'routingDescribe':
          final decoded = RuleMeaning.fromMap(entry.response);
          describeForms.add(decoded.form);
          final replayed = await control.routingDescribe(
            payload['rule']! as String,
            files,
          );
          expect(replayed, decoded, reason: entry.name);
        default:
          fail('Unexpected operation ${entry.operation}');
      }
    }

    expect(counts, {
      'routingOverview': 7,
      'routingCheck': 18,
      'routingLists': 2,
      'routingDescribe': 23,
      'routingEntries': 5,
    });
    expect(describeForms, RuleMeaningForm.values.toSet());
    expect(control.explainCalls.length, 55);
  });

  test('RuleView.plain, RuleMeaning extFile kind, overlaps, lists, and entries decode verbatim', () {
    Map<String, Object?> responseOf(String name) =>
        fixture.cases.singleWhere((entry) => entry.name == name).response;

    final roscom = RoutingOverviewData.fromMap(responseOf('overview: roscom with lists'));
    expect(roscom.proxyFallback, isTrue);
    expect(roscom.domainStrategy, DomainStrategy.asIs);
    expect(roscom.networkNote, DomainStrategy.asIs);
    expect(roscom.dns.fakeDns, isTrue);
    expect(roscom.dns.hosts.single, (name: 'lkfl2.nalog.ru', address: '198.51.100.5', wildcard: false));
    expect(roscom.dns.resolvers.first.type, DnsType.doH);
    expect(roscom.dns.resolvers.map((r) => r.answers), [ResolverAnswers.all, ResolverAnswers.all]);
    expect(roscom.dns.system, isNull);

    // Resolvers in order, each with the names it is asked for; System DNS;
    // fixed addresses with "*." names.
    final lookups = RoutingOverviewData.fromMap(
      responseOf('overview: ordered dns lookups, system dns and wildcard hosts'),
    );
    expect(lookups.dns.resolvers.map((r) => (r.host, r.answers)), [
      ('resolver.example', ResolverAnswers.all),
      ('198.51.100.53', ResolverAnswers.sites),
      ('203.0.113.53', ResolverAnswers.all),
    ]);
    expect(lookups.dns.resolvers[1].sites.single.text, 'domain:corp.example');
    expect(lookups.dns.resolvers[1].lists, ['https://lists.example/corp.txt']);
    expect(lookups.dns.system, ['*.corp.lan', 'nas.home.arpa']);
    expect(
      lookups.dns.hosts.where((host) => host.wildcard).map((host) => host.name),
      ['*.dev.internal.lan', '*.internal.lan'],
    );
    DnsCheckView dnsOf(String name) => RoutingCheckData.fromMap(responseOf(name)).dns!;
    expect(
      dnsOf('check: dns exact fixed address beats wildcards').fixed,
      (name: 'db.internal.lan', address: '192.0.2.10', wildcard: false),
    );
    expect(dnsOf('check: dns longest wildcard answers').fixed?.name, '*.dev.internal.lan');
    final system = dnsOf('check: dns system first, then the resolvers');
    expect((system.system, system.fixed, system.uncertain), ('*.corp.lan', null, true));
    expect(system.resolvers, [0, 2]);
    expect(dnsOf('check: dns scoped resolver answers its sites alone').resolvers, [1]);
    expect(
      RoutingCheckData.fromMap(responseOf('check: roscom invalid target')).dns,
      isNull,
    );
    final direct = roscom.groups[1].rules;
    expect(direct.firstWhere((r) => r.text == 'lkfl2.nalog.ru').plain, isTrue);
    expect(direct.firstWhere((r) => r.text == 'domain:ru').plain, isFalse);
    expect(direct.firstWhere((r) => r.text == '203.0.113.7').plain, isFalse);
    expect(direct.firstWhere((r) => r.text == '203.0.113.7').field, RuleField.ips);
    expect(roscom.overlap(RuleAction.proxy, 'geosite:youtube')?.taken, 1);

    final unread = RoutingOverviewData.fromMap(responseOf('overview: roscom without lists'));
    expect(unread.overlaps, isNull);
    expect(unread.groups.first.rules.first.list!.count, isNull);

    final extSite = RuleMeaning.fromMap(responseOf('describe: ext site file'));
    expect(extSite, const RuleMeaning(form: RuleMeaningForm.extFile, file: 'custom.dat', kind: ListKind.sites));
    expect(extSite.isNetwork, isFalse);

    for (final name in ['describe: ext-ip network file', 'describe: negated ext network file']) {
      final extIp = RuleMeaning.fromMap(responseOf(name));
      expect(extIp, const RuleMeaning(form: RuleMeaningForm.extFile, file: 'custom.dat', kind: ListKind.networks));
      expect(extIp.isNetwork, isTrue);
    }

    final invalidNet = RuleMeaning.fromMap(responseOf('describe: invalid network'));
    expect(invalidNet.isNetwork, isTrue);
    expect(invalidNet.invalidAddress, isTrue);

    final lists = RoutingListsData.fromMap(responseOf('lists: read site and network files'));
    expect(lists.sites!.singleWhere((i) => i.code == 'google').attributes, ['ads', 'cn']);
    final unreadLists = RoutingListsData.fromMap(responseOf('lists: unread files return null'));
    expect(unreadLists.sites, isNull);
    expect(unreadLists.networks, isNull);

    expect(RoutingEntriesData.fromMap(responseOf('entries: unread file')), const RoutingEntriesData.unread());
    final yt = RoutingEntriesData.fromMap(responseOf('entries: site list with limit'));
    expect(yt.unread, isFalse);
    expect(yt.count, 5);
    expect(yt.examples.length, 4);
  });

  test('FakeRoutingExplain rejects unknown requests and honors handler and gate', () async {
    final fake = StandaloneFakeRoutingExplain();
    await expectLater(fake.routingDescribe('unknown-not-in-fixture'), throwsStateError);

    final gate = Completer<void>();
    fake.explainGate = (_, _) => gate.future;
    final pending = fake.routingDescribe('domain:ru');
    expect(fake.explainCalls.last.operation, 'routingDescribe');
    var done = false;
    unawaited(pending.then((_) => done = true));
    await Future<void>.delayed(Duration.zero);
    expect(done, isFalse);
    gate.complete();
    expect(await pending, const RuleMeaning(form: RuleMeaningForm.tld, tld: 'ru'));

    fake.explainGate = null;
    fake.explainHandler = (op, payload) {
      if (op == 'routingEntries' && payload['rule'] == 'domain:ru') {
        throw PlatformException(code: 'not_a_list_rule');
      }
      if (op == 'routingOverview') throw PlatformException(code: 'invalid_routing');
      if (op == 'routingLists') throw PlatformException(code: 'native_unavailable');
      return null;
    };
    expect(await fake.routingEntries(GeoFilePaths.none, 'domain:ru'), isNull);
    await expectLater(
      fake.routingOverview(profile: '{bad'),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_routing')),
    );
    await expectLater(
      fake.routingLists(),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable')),
    );
    expect(
      await fake.routingDescribe('full:example.com'),
      const RuleMeaning(form: RuleMeaningForm.full, name: 'example.com'),
    );
  });

  test('GeoFilePaths extracts original paths from profile geofiles', () {
    final geofiles = [
      {'name': 'geoip', 'original': '/a/geoip.original.dat'},
      {'name': 'geosite', 'original': null},
    ];
    expect(GeoFilePaths.original(geofiles, 'geoip'), '/a/geoip.original.dat');
    expect(GeoFilePaths.original(geofiles, 'geosite'), isNull);
    final profile = RoutingProfile(
      id: 'p1', name: 'Test', source: 'manual', edited: false, enabled: true,
      geofileStatus: 'ready', json: '{}',
      geofiles: [
        {'name': 'geosite', 'original': '/a/geosite.original.dat'},
        {'name': 'geoip', 'original': ''},
      ],
    );
    final paths = GeoFilePaths.fromProfile(profile);
    expect(paths, const GeoFilePaths(sites: '/a/geosite.original.dat'));
    expect(const GeoFilePaths(sites: ''), GeoFilePaths.none);
    expect(paths.toMap(), {'sites': '/a/geosite.original.dat'});
    expect(GeoFilePaths.none.isEmpty, isTrue);
  });

  test('domainFailureCode maps explain failures by operation and status', () {
    const parse = ElarniDomainFailure(ELARNI_STATUS_PARSE_ERROR, 'bad');
    const invalidArg = ElarniDomainFailure(ELARNI_STATUS_INVALID_ARGUMENT, 'x');
    const panic = ElarniDomainFailure(ELARNI_STATUS_PANIC, 'panic');

    expect(domainFailureCode('routingOverview', parse), 'invalid_routing');
    expect(domainFailureCode('routingCheck', parse), 'invalid_routing');
    expect(domainFailureCode('routingEntries', parse), 'not_a_list_rule');
    expect(domainFailureCode('routingLists', parse), 'native_unavailable');
    expect(domainFailureCode('routingDescribe', parse), 'native_unavailable');

    for (final op in const ['routingOverview', 'routingCheck', 'routingLists', 'routingEntries', 'routingDescribe']) {
      for (final err in const <Object>[invalidArg, panic, FormatException('bad')]) {
        expect(domainFailureCode(op, err), 'native_unavailable', reason: '$op $err');
      }
    }
  });

  test('DesktopProxy runs routing explain before catalog init and preserves error codes', () async {
    final calls = <String>[];
    final proxy = DesktopProxy(
      corePath: 'unused',
      domainPath: 'unused',
      catalogIO: (method, _) => throw StateError('catalogIO must not run: $method'),
      domainIO: (operation, payload) async {
        calls.add(operation);
        if (operation == 'routingEntries' && payload['rule'] == 'domain:ru') {
          throw PlatformException(code: 'not_a_list_rule');
        }
        if (operation == 'routingOverview' && payload['profile'] == '{bad') {
          throw PlatformException(code: 'invalid_routing');
        }
        return fixture.lookup(operation, payload) ??
            (throw PlatformException(code: 'native_unavailable'));
      },
    );
    addTearDown(proxy.dispose);

    expect(await proxy.control.routingDescribe('domain:ru'), const RuleMeaning(form: RuleMeaningForm.tld, tld: 'ru'));
    expect(await proxy.control.routingEntries(GeoFilePaths.none, 'domain:ru'), isNull);
    await expectLater(
      proxy.control.routingOverview(profile: '{bad'),
      throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_routing')),
    );
    expect(calls, ['routingDescribe', 'routingEntries', 'routingOverview']);
  });

  test('DTO decoders reject unsupported schemaVersion or malformed shapes', () {
    expect(() => RoutingListsData.fromMap({'schemaVersion': 2, 'sites': null, 'networks': null}), throwsFormatException);
    expect(() => RuleMeaning.fromMap({'schemaVersion': 1, 'form': 'futureForm'}), throwsFormatException);
    expect(() => RoutingEntriesData.fromMap({'schemaVersion': 1, 'unread': false}), throwsFormatException);
    expect(() => CheckTarget.fromMap({'name': 'a', 'address': '1.1.1.1'}), throwsFormatException);
  });

  group('effectiveRoutes', () {
    const discovery = ['224.0.0.0/4', '255.255.255.255/32', 'ff00::/8'];
    const hideIcon = ['0.0.0.0/8', '::/128'];
    const allDefault = ['0.0.0.0/0', '::/0'];

    test('matches desktop tunnel routes across OS, mode, discovery, hideVPNIcon, kill switch, and split routes', () {
      const cases = <(String, TunnelSettings, bool, bool, NetworkRoutes?)>[
        ('Win proxy mode -> null', TunnelSettings(xrayTunEnabled: false), true, false, null),
        ('Linux proxy mode -> null', TunnelSettings(xrayTunEnabled: false), true, true, null),
        (
          'macOS always VPN even with xrayTunEnabled false',
          TunnelSettings(xrayTunEnabled: false), false, false,
          NetworkRoutes(included: allDefault, excluded: discovery, includeAll: true),
        ),
        (
          'Win TUN default excludes discovery',
          TunnelSettings(xrayTunEnabled: true), true, false,
          NetworkRoutes(included: allDefault, excluded: discovery, includeAll: true),
        ),
        (
          'Win TUN blockWithoutVPN keeps discovery and sets includeAll',
          TunnelSettings(xrayTunEnabled: true, blockWithoutVPN: true, includedRoutes: ['10.0.0.0/8'], excludedRoutes: ['192.168.0.0/16']),
          true, false,
          NetworkRoutes(included: allDefault, excluded: ['192.168.0.0/16'], includeAll: true),
        ),
        (
          'Win TUN includeAllNetworks without blockWithoutVPN still excludes discovery',
          TunnelSettings(xrayTunEnabled: true, includeAllNetworks: true, blockWithoutVPN: false, includedRoutes: ['10.0.0.0/8']),
          true, false,
          NetworkRoutes(included: allDefault, excluded: discovery, includeAll: true),
        ),
        (
          'macOS includeAllNetworks keeps discovery and sets includeAll',
          TunnelSettings(includeAllNetworks: true, includedRoutes: ['10.0.0.0/8'], excludedRoutes: ['192.168.0.0/16']),
          false, false,
          NetworkRoutes(included: allDefault, excluded: ['192.168.0.0/16'], includeAll: true),
        ),
        (
          'macOS blockWithoutVPN alone does not keep discovery or set includeAll',
          TunnelSettings(blockWithoutVPN: true, includeAllNetworks: false, includedRoutes: ['10.0.0.0/8']),
          false, false,
          NetworkRoutes(included: ['10.0.0.0/8', '198.18.0.0/15'], excluded: discovery, includeAll: false),
        ),
        (
          'hideVPNIcon adds exclusions on Windows',
          TunnelSettings(xrayTunEnabled: true, hideVPNIcon: true, excludedRoutes: ['192.168.0.0/16']),
          true, false,
          NetworkRoutes(included: allDefault, excluded: ['192.168.0.0/16', ...discovery, ...hideIcon], includeAll: true),
        ),
        (
          'hideVPNIcon adds exclusions on macOS',
          TunnelSettings(hideVPNIcon: true, includeAllNetworks: true),
          false, false,
          NetworkRoutes(included: allDefault, excluded: hideIcon, includeAll: true),
        ),
        (
          'hideVPNIcon ignored on Linux',
          TunnelSettings(xrayTunEnabled: true, hideVPNIcon: true, blockWithoutVPN: true),
          true, true,
          NetworkRoutes(included: allDefault, excluded: [], includeAll: true),
        ),
        (
          'custom IPv4-only routes add IPv4 FakeDNS and tunnel DNS pools',
          TunnelSettings(xrayTunEnabled: true, includedRoutes: ['10.0.0.0/8']),
          true, false,
          NetworkRoutes(included: ['10.0.0.0/8', '198.18.0.0/15', '198.51.100.252/30'], excluded: discovery, includeAll: false),
        ),
        (
          'custom IPv6 routes on desktopCore add IPv4 and IPv6 FakeDNS and tunnel DNS',
          TunnelSettings(xrayTunEnabled: true, includedRoutes: ['10.0.0.0/8', '2001:db8::/32']),
          true, true,
          NetworkRoutes(
            included: ['10.0.0.0/8', '2001:db8::/32', '198.18.0.0/15', '198.51.100.252/30', 'fc00::/18', 'fd76:6f75:7465::/126'],
            excluded: discovery,
            includeAll: false,
          ),
        ),
        (
          'custom IPv6 routes on macOS add fc00::/18 and 2001:2::1/128',
          TunnelSettings(includedRoutes: ['10.0.0.0/8', '2001:db8::/32']),
          false, false,
          NetworkRoutes(included: ['10.0.0.0/8', '2001:db8::/32', '198.18.0.0/15', 'fc00::/18', '2001:2::1/128'], excluded: discovery, includeAll: false),
        ),
        (
          'split default IPv4-only keeps includeAll false',
          TunnelSettings(xrayTunEnabled: true, includedRoutes: ['0.0.0.0/0']),
          true, false,
          NetworkRoutes(included: ['0.0.0.0/0', '198.18.0.0/15', '198.51.100.252/30'], excluded: discovery, includeAll: false),
        ),
        (
          'split default IPv6-only keeps includeAll false',
          TunnelSettings(includedRoutes: ['::/0']),
          false, false,
          NetworkRoutes(included: ['::/0', '198.18.0.0/15', 'fc00::/18', '2001:2::1/128'], excluded: discovery, includeAll: false),
        ),
      ];
      for (final (name, settings, desktopCore, linux, expected) in cases) {
        expect(effectiveRoutes(settings, desktopCore: desktopCore, linux: linux), expected, reason: name);
      }
    });

    test('subtracts protected FakeDNS and tunnel DNS ranges from excluded and derives IPv6 post-exclusion', () {
      final desktop = effectiveRoutes(
        const TunnelSettings(
          xrayTunEnabled: true,
          excludedRoutes: ['fc00::/7', '198.18.0.0/15', '198.51.100.0/24', '192.168.0.0/16'],
        ),
        desktopCore: true,
        linux: false,
      )!;
      expect(desktop.excluded, isNot(contains('198.18.0.0/15')));
      expect(desktop.excluded, isNot(contains('fc00::/7')));
      expect(desktop.excluded, isNot(contains('198.51.100.0/24')));
      expect(desktop.excluded, contains('192.168.0.0/16'));
      expect(desktop.excluded, contains('198.51.100.0/25'));
      expect(desktop.excluded, isNot(contains('198.51.100.252/30')));
      expect(desktop.excluded, isNot(contains('fd76:6f75:7465::/126')));

      final macos = effectiveRoutes(
        const TunnelSettings(
          excludedRoutes: ['fc00::/7', '198.18.0.0/15', '198.51.100.0/24', '2001:2::/48'],
        ),
        desktopCore: false,
        linux: false,
      )!;
      expect(macos.excluded, isNot(contains('198.18.0.0/15')));
      expect(macos.excluded, isNot(contains('fc00::/7')));
      expect(macos.excluded, isNot(contains('2001:2::/48')));
      expect(macos.excluded, contains('198.51.100.0/24'));
      expect(macos.excluded, contains('fd00::/8'));

      final v6ExcludedDefault = effectiveRoutes(
        const TunnelSettings(
          xrayTunEnabled: true,
          excludedRoutes: ['::/0'],
        ),
        desktopCore: true,
        linux: false,
      )!;
      expect(v6ExcludedDefault.excluded, contains('::/0'));

      final v6ExcludedCustom = effectiveRoutes(
        const TunnelSettings(
          xrayTunEnabled: true,
          includedRoutes: ['10.0.0.0/8', '2001:db8::/32'],
          excludedRoutes: ['2001:db8::/32'],
        ),
        desktopCore: true,
        linux: false,
      )!;
      expect(v6ExcludedCustom.included, ['10.0.0.0/8', '2001:db8::/32', '198.18.0.0/15', '198.51.100.252/30']);
      expect(v6ExcludedCustom.excluded, contains('2001:db8::/32'));

      final macosV6Excluded = effectiveRoutes(
        const TunnelSettings(
          includedRoutes: ['10.0.0.0/8', '2001:db8::/32'],
          excludedRoutes: ['2001:db8::/32', 'fc00::/7'],
        ),
        desktopCore: false,
        linux: false,
      )!;
      expect(macosV6Excluded.included, ['10.0.0.0/8', '2001:db8::/32', '198.18.0.0/15']);
      expect(macosV6Excluded.excluded, containsAll(['2001:db8::/32', 'fc00::/7']));
    });
  });

  group('routing_rule_text', () {
    setUp(() => appLocale = const Locale('en'));
    tearDown(() => appLocale = const Locale('en'));

    test('formats labels, inverted geoip, sizes, overlaps, meanings, and entries', () {
      expect([ruleActionName(RuleAction.block), ruleActionName(RuleAction.direct), ruleActionName(RuleAction.proxy)], ['Block', 'Direct', 'Proxy']);
      expect(ruleLabelText((kind: RuleLabelKind.private, value: 'private')), 'Local network');
      expect(ruleLabelText((kind: RuleLabelKind.brand, value: 'YouTube')), 'YouTube');
      expect(ruleLabelText((kind: RuleLabelKind.country, value: 'RU')), 'Russia');
      expect(ruleLabelText((kind: RuleLabelKind.list, value: 'category-ru')), 'category-ru');
      expect(ruleLabelText((kind: RuleLabelKind.tld, value: 'ru')), 'All .ru sites');
      expect(ruleLabelText((kind: RuleLabelKind.site, value: 'example.com')), 'example.com');
      expect(ruleLabelText((kind: RuleLabelKind.raw, value: '!192.0.2.0/24')), '!192.0.2.0/24');

      const RuleView invertedRu = (
        text: 'geoip:!ru', field: RuleField.ips, label: (kind: RuleLabelKind.country, value: 'RU'),
        list: (kind: ListKind.networks, code: 'ru', count: 1200), inverted: true, plain: false,
      );
      expect(ruleViewLabel(invertedRu), 'Not Russia');
      expect(ruleViewSize(invertedRu), '1,200 networks');
      expect(ruleViewText(invertedRu), (name: 'Not Russia', size: '1,200 networks'));
      expect(ruleViewName(invertedRu), 'Not Russia · 1,200 networks');

      const RuleView invertedCidr = (
        text: '!192.0.2.0/24', field: RuleField.ips, label: (kind: RuleLabelKind.raw, value: '!192.0.2.0/24'),
        list: null, inverted: true, plain: false,
      );
      expect((ruleViewLabel(invertedCidr), ruleViewSize(invertedCidr), ruleViewName(invertedCidr)), ('!192.0.2.0/24', null, '!192.0.2.0/24'));

      const RuleView unreadYt = (
        text: 'geosite:youtube', field: RuleField.sites, label: (kind: RuleLabelKind.brand, value: 'YouTube'),
        list: (kind: ListKind.sites, code: 'youtube', count: null), inverted: false, plain: false,
      );
      expect((ruleViewSize(unreadYt), ruleViewName(unreadYt)), ('sites', 'YouTube · sites'));
      expect((ruleListSize(ListKind.sites, 1), ruleListSize(ListKind.networks, null)), ('1 site', 'networks'));

      appLocale = const Locale('ru');
      expect(ruleViewLabel(invertedRu), 'Кроме: Россия');
      expect(l10n.checkUnreadable, 'Правила в этом виде не удаётся прочитать, поэтому проверка не выполняется.');
      appLocale = const Locale('en');
      expect(l10n.checkUnreadable, "The rules as edited can't be read, so the check can't run.");

      expect(managedListName('https://lists.example.com/block.txt'), 'List from lists.example.com');
      expect(networkNoteText(DomainStrategy.asIs), l10n.routingNetworkAsIs);
      expect(networkNoteText(DomainStrategy.ipIfNonMatch), l10n.routingNetworkIfNoMatch);
      expect(networkNoteText(DomainStrategy.ipOnDemand), l10n.routingNetworkOnDemand);

      const overview = RoutingOverviewData(
        groups: [
          RuleGroupView(action: RuleAction.direct, rules: [
            (
              text: 'geoip:!ru', field: RuleField.sites, label: (kind: RuleLabelKind.country, value: 'RU'),
              list: (kind: ListKind.networks, code: 'ru', count: 1200), inverted: false, plain: true,
            ),
            invertedRu,
          ]),
        ],
        managed: [], proxyFallback: true, domainStrategy: DomainStrategy.asIs, networkNote: null,
        dns: DnsView(resolvers: [], hosts: [], fakeDns: false), overlaps: null,
      );
      expect(overviewRuleLabel(overview, 'geoip:!ru', action: RuleAction.direct, field: RuleField.ips), 'Not Russia');
      expect(overviewRuleLabel(overview, 'geoip:!ru', action: RuleAction.direct, field: RuleField.sites), 'Russia');
      expect(overviewRuleName(overview, 'https://lists.example.com/a.txt'), 'List from lists.example.com');
      expect(overviewRuleName(overview, 'unknown.rule'), 'unknown.rule');

      // Overlaps.
      final partialOverlap = overlapText(
        const OverlapView(
          action: RuleAction.proxy, rule: 'geosite:youtube', sites: true, taken: 5, whole: 1,
          checked: 5, complete: true, never: false,
          examples: [(item: 'youtube.ru', action: RuleAction.direct, rule: 'domain:ru')],
        ),
        ruleNameOf: (_, rule) => rule == 'domain:ru' ? 'All .ru sites' : rule,
      );
      expect(partialOverlap.heading, '5 sites go elsewhere first:');
      expect(partialOverlap.lines, ['youtube.ru → Direct, by All .ru sites', 'and 4 more']);

      final neverOverlap = overlapText(const OverlapView(
        action: RuleAction.direct, rule: 'domain:youtube.com', sites: true, taken: 1, whole: 1,
        checked: 1, complete: true, never: true,
        examples: [(item: 'youtube.com', action: RuleAction.block, rule: 'domain:com')],
      ));
      expect(neverOverlap.heading, 'Never applies: a group above takes all of it.');
      expect(neverOverlap.lines, ['youtube.com → Block, by domain:com']);
      expect(
        overlapText(const OverlapView(
          action: RuleAction.proxy, rule: 'geoip:ru', sites: false, taken: 1, whole: 1,
          checked: 3, complete: true, never: false,
          examples: [(item: '77.88.0.0/18', action: RuleAction.direct, rule: 'geoip:direct')],
        )).heading,
        '1 network goes elsewhere first:',
      );

      // All 13 RuleMeaning forms.
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.managedList, url: 'https://e.test/l', matchMode: 'subdomains')), l10n.ruleManaged('https://e.test/l', l10n.includeSubdomains));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.managedList, url: 'https://e.test/l', matchMode: 'exact')), l10n.ruleManaged('https://e.test/l', l10n.exactDomains));
      const readList = RuleMeaning(form: RuleMeaningForm.list, kind: ListKind.sites, code: 'yt', inverted: false, state: ListState.read, count: 5, examples: ['a', 'b']);
      expect(ruleMeaningText(readList), l10n.ruleSiteList('5 sites', 'a, b'));
      expect(ruleMeaningText(readList, includeExamples: false), l10n.ruleSiteListSize('5 sites'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.list, kind: ListKind.networks, code: 'ru', inverted: true, state: ListState.read, count: 2, examples: ['77.88.0.0/18'])), '${l10n.ruleOutsideList} ${l10n.ruleNetworkList('2 networks', '77.88.0.0/18')}');
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.list, kind: ListKind.sites, code: 'nope', inverted: false, state: ListState.missing)), l10n.ruleListMissing('nope'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.list, kind: ListKind.networks, code: 'ru', inverted: false, state: ListState.unread)), l10n.ruleNetworkListNotRead);
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.extFile, file: 'c.dat', kind: ListKind.sites)), l10n.ruleExtFile('c.dat'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.notNetwork, network: '192.0.2.0/24', valid: true)), l10n.ruleNotNetwork('192.0.2.0/24'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.network, network: '192.0.2.0/24', valid: true)), l10n.ruleNetwork('192.0.2.0/24'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.address, address: '192.0.2.1', valid: true)), l10n.ruleAddress('192.0.2.1'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.regexp, pattern: r'\.ru$')), l10n.ruleRegexp(r'\.ru$'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.tld, tld: 'ru')), l10n.ruleTld('ru'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.domain, domain: 'example.com')), l10n.ruleDomain('example.com'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.full, name: 'example.com')), l10n.ruleFull('example.com'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.keyword, keyword: 'bank')), l10n.ruleKeyword('bank'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.dotless, value: 'intranet')), l10n.ruleDotless('intranet'));
      expect(ruleMeaningText(const RuleMeaning(form: RuleMeaningForm.plain, text: 'example.com', suggestion: 'domain:example.com')), l10n.rulePlain('example.com'));

      // RoutingEntriesData summaries.
      expect(ruleEntriesSummary(const RoutingEntriesData(kind: ListKind.sites, code: 'yt', inverted: false, missing: false, count: 5, examples: ['a', 'b'])), 'a · b · …');
      expect(ruleEntriesSummary(const RoutingEntriesData(kind: ListKind.sites, code: 's', inverted: false, missing: false, count: 2, examples: ['a', 'b'])), 'a · b');
      expect(ruleEntriesSummary(const RoutingEntriesData(kind: ListKind.networks, code: 'ru', inverted: true, missing: false, count: 2, examples: ['77.88.0.0/18'])), l10n.ruleOutsideList);
      expect(ruleEntriesSummary(const RoutingEntriesData(kind: ListKind.networks, code: 'nope', inverted: true, missing: true, count: 0, examples: [])), '${l10n.ruleOutsideList} ${l10n.ruleListMissing('nope')}');
      expect(ruleEntriesSummary(const RoutingEntriesData.unread()), isNull);
      expect(ruleEntriesSummary(const RoutingEntriesData.unread(), kind: ListKind.networks, inverted: true), '${l10n.ruleOutsideList} ${l10n.ruleNetworkListNotRead}');
    });
  });

  group('policy-aware routing explain (policyVersion: 1)', () {
    Map<String, Object?> policyOverviewJson({int schemaVersion = 1, Object? policyVersion = 1}) => {
      'schemaVersion': schemaVersion,
      if (policyVersion != null) 'policyVersion': policyVersion,
      'rules': [
        {
          'id': 'r1',
          'origin': {'kind': 'custom', 'index': 0},
          'target': {
            'kind': 'group',
            'slot': 0,
            'groupId': 'g-media',
            'name': 'Media',
            'strategy': 'select',
            'state': 'ready',
            'blocked': false,
            'generation': 4,
            'activeMember': {'memberId': 'm1', 'slot': 0, 'label': 'DE-1', 'state': 'active', 'latencyMs': 42},
            'members': [
              {'memberId': 'm1', 'slot': 0, 'label': 'DE-1', 'state': 'active', 'latencyMs': 42},
              {'memberId': 'm2', 'slot': 1, 'label': 'NL-1', 'state': 'available'},
            ],
          },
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
      ],
      'fallback': {'kind': 'proxy', 'defaultProxyKind': 'node', 'label': 'Main-1'},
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
        'hosts': [{'name': 'db.lan', 'address': '192.0.2.5', 'wildcard': false}],
        'fakeDns': false,
        'preliminaryLookupPossible': true,
      },
      'overlaps': [
        {
          'ruleId': 'r1',
          'origin': {'kind': 'custom', 'index': 0},
          'target': {'kind': 'group', 'groupId': 'g-media', 'name': 'Media', 'state': 'ready', 'blocked': false, 'memberCount': 2},
          'field': 'sites',
          'matcher': 'geosite:youtube',
          'normalizedMatcher': 'geosite:youtube',
          'kind': 'identicalTextDifferentTarget',
          'identicalMatcher': true,
          'sites': true,
          'taken': 5,
          'whole': 5,
          'checked': 5,
          'complete': true,
          'never': true,
          'examples': [
            {
              'item': 'youtube.com',
              'ruleId': 'b0',
              'origin': {'kind': 'builtin', 'action': 'block', 'index': 0},
              'target': {'kind': 'block'},
              'matcher': 'geosite:youtube',
              'normalizedMatcher': 'geosite:youtube',
            },
          ],
        },
      ],
      'overlapsComplete': true,
      'warnings': [{'code': 'preliminary_lookup', 'ruleId': 'r1'}],
      'runtime': {'revision': 7, 'policySequence': 12, 'usingPreviousConfig': true},
      'draftRevision': 'd1',
      'assetRevision': 'a1',
      'cacheKey': 'k1',
    };

    Map<String, Object?> policyCheckJson({Object? policyVersion = 1}) => {
      'schemaVersion': 1,
      if (policyVersion != null) 'policyVersion': policyVersion,
      'target': {'name': 'youtube.com'},
      'outsideVpn': false,
      'decision': {
        'target': {
          'kind': 'group',
          'slot': 0,
          'groupId': 'g-media',
          'name': 'Media',
          'strategy': 'select',
          'state': 'ready',
          'blocked': false,
          'activeMember': {'memberId': 'm1', 'slot': 0, 'label': 'DE-1', 'state': 'active'},
          'members': const [],
        },
        'blocked': false,
        'origin': {'kind': 'custom', 'index': 0},
        'actualChoice': {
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
      'unchecked': [
        {
          'ruleId': 'r0',
          'origin': {'kind': 'managed', 'sourceId': 'list1', 'index': 0},
          'target': {'kind': 'block'},
          'matcher': 'managed:list1',
          'reason': 'missingManagedList',
        },
      ],
      'note': 'addressNext',
      'uncertain': true,
      'uncertaintyReasons': ['missingManagedList', 'addressNext'],
      'dns': {
        'fixed': null,
        'system': 'corp.lan',
        'systemSuppressed': true,
        'systemSuppressedByRuleId': 'r1',
        'systemDisabledByStrict': false,
        'fake': false,
        'resolvers': [0],
        'path': 'pinnedToTarget',
        'preliminaryLookup': false,
        'pinnedTarget': {'kind': 'group', 'groupId': 'g-media', 'name': 'Media', 'state': 'ready', 'blocked': false, 'members': const []},
        'uncertain': false,
        'warnings': const [],
      },
      'runtime': {'revision': 7, 'policySequence': 12, 'usingPreviousConfig': false},
      'cacheKey': 'ck1',
    };

    test('decodes valid policyVersion 1 overview and check responses strictly', () {
      final ov = PolicyOverviewData.fromMap(policyOverviewJson());
      expect(ov.policyVersion, 1);
      expect(ov.rules.single.target.kind, ExplainTargetKind.group);
      expect(ov.rules.single.target.activeMember?.label, 'DE-1');
      expect(ov.dns.resolvers.single.type, PolicyDnsType.tcp);
      expect(ov.dns.systemSuppressedCount, 1);
      expect(ov.dns.preliminaryLookupPossible, isTrue);
      expect(ov.overlaps.single.kind, OverlapKind.identicalTextDifferentTarget);
      expect(ov.runtime?.usingPreviousConfig, isTrue);

      final chk = PolicyCheckData.fromMap(policyCheckJson());
      expect(chk.policyVersion, 1);
      expect(chk.decision?.actualChoice?.kind, ExplainChoiceKind.groupMember);
      expect(chk.alsoMatch.single.kind, OverlapKind.shadowed);
      expect(chk.unchecked.single.reason, UncheckedReason.missingManagedList);
      expect(chk.uncertaintyReasons, [UncertaintyReason.missingManagedList, UncertaintyReason.addressNext]);
      expect(chk.dns?.path, DnsResolutionPath.pinnedToTarget);
    });

    test('fails closed on missing or unsupported policyVersion, schemaVersion, or enum variants', () {
      expect(() => PolicyOverviewData.fromMap(policyOverviewJson(policyVersion: null)), throwsFormatException);
      expect(() => PolicyOverviewData.fromMap(policyOverviewJson(policyVersion: 2)), throwsFormatException);
      expect(() => PolicyOverviewData.fromMap(policyOverviewJson(schemaVersion: 2)), throwsFormatException);
      expect(() => PolicyCheckData.fromMap(policyCheckJson(policyVersion: null)), throwsFormatException);
      expect(() => PolicyCheckData.fromMap(policyCheckJson(policyVersion: 99)), throwsFormatException);
      expect(
        () => ExplainTarget.fromMap({'kind': 'futureTarget'}),
        throwsFormatException,
      );
      expect(
        () => PolicyCheckData.fromMap({
          ...policyCheckJson(),
          'dns': {...(policyCheckJson()['dns']! as Map), 'path': 'futurePath'},
        }),
        throwsFormatException,
      );
    });

    test('RoutingExplainClient fails closed on non-policy backends and isolates policy cache keys', () async {
      final legacyClient = RoutingExplainClient(StandaloneFakeRoutingExplain());
      expect(legacyClient.supportsPolicy, isFalse);
      await expectLater(
        legacyClient.policyRoutingOverview(policyRoutingOverviewPayload(profile: '{}')),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'policy_runtime_unsupported')),
      );

      var calls = 0;
      final policyControl = NativeTunnelControl(
        invoke: (method, args) async {
          calls++;
          if (method == 'routingOverview') return policyOverviewJson();
          if (method == 'routingCheck') return policyCheckJson();
          throw MissingPluginException(method);
        },
      );
      final client = RoutingExplainClient(policyControl);
      expect(client.supportsPolicy, isTrue);
      final p1 = policyRoutingOverviewPayload(profile: '{}', draftRevision: 'r1');
      final p2 = policyRoutingOverviewPayload(profile: '{}', draftRevision: 'r2');
      await client.policyRoutingOverview(p1);
      await client.policyRoutingOverview(p1);
      expect(calls, 1);
      expect(client.peekPolicyOverview(p1), isNotNull);
      await client.policyRoutingOverview(p2);
      expect(calls, 2);
    });

    test('decodeDirectSources validates policyVersion and provenance helpers', () {
      final v2 = decodeDirectSources({
        'schemaVersion': 1,
        'policyVersion': 1,
        'sources': [
          {'id': 'rules', 'certainty': 'certain'},
          {'id': 'profileOwn', 'certainty': 'possible'},
        ],
      });
      expect(v2, const [
        DirectSource(DirectSourceId.rules, DirectCertainty.certain),
        DirectSource(DirectSourceId.profileOwn, DirectCertainty.possible),
      ]);
      expect(hasUserDirectSources(v2!), isTrue);
      expect(hasProfileOwnDirectSource(v2), isTrue);
      expect(hasPossibleDirectSource(v2), isTrue);
      expect(
        decodeDirectSources({'schemaVersion': 1, 'policyVersion': 2, 'sources': const []}),
        isNull,
      );
    });

    test('DesktopCatalog.routingSnapshot + real Rust FFI resolve downloaded managedLists to configured group with uncertain: false', () {
      String? resolveDomainLibPath() {
        final env = Platform.environment['ELARNI_TEST_DOMAIN'];
        if (env != null && env.isNotEmpty && File(env).existsSync()) {
          return env;
        }
        final libName = Platform.isWindows
            ? 'elarni_domain.dll'
            : (Platform.isMacOS
                  ? 'libelarni_domain.dylib'
                  : 'libelarni_domain.so');
        final path = '.build/domain-ffi/debug/$libName';
        if (File(path).existsSync()) return path;
        final build = Process.runSync('cargo', [
          'build',
          '-p',
          'elarni-domain',
          '--locked',
          '--target-dir',
          '.build/domain-ffi',
        ]);
        if (build.exitCode != 0) return null;
        return File(path).existsSync() ? path : null;
      }

      final libPath = resolveDomainLibPath();
      expect(libPath, isNotNull, reason: 'elarni-domain FFI library must be available');
      final ffi = ElarniDomainFfi.openLibrary(libPath!);
      addTearDown(ffi.dispose);

      Map<String, Object?> realDomain(String operation, Map<String, Object?> payload) =>
          ffi.request({
            'schemaVersion': 1,
            'operation': operation,
            'payload': payload,
          });

      const serverRef = ServerRef(subscriptionId: 'sub-1', nodeId: 'n1');
      final profileJson = jsonEncode({
        'Name': 'Managed Policy',
        'RouteOrder': 'proxy-direct-block',
        'ManagedSources': [
          {
            'id': 'list1',
            'url': 'https://lists.example.test/list1.txt',
            'destination': 'proxy',
            'matchMode': 'subdomains',
          },
        ],
      });
      final catalog = DesktopCatalog({
        'version': 2,
        'revision': 3,
        'sources': [
          {
            'id': 'sub-1',
            'name': 'My provider',
            'nodes': [
              {'id': 'n1', 'name': 'DE-1', 'protocol': 'VLESS'},
            ],
          },
        ],
        'policyGroups': [
          {
            'id': 'g-media',
            'name': 'Media',
            'strategy': 'select',
            'selectedMemberId': 'm1',
            'members': [
              {
                'id': 'm1',
                'server': {'subscriptionId': 'sub-1', 'nodeId': 'n1'},
              },
            ],
          },
        ],
        'profiles': [
          {
            'id': 'rp-1',
            'name': 'Managed Policy',
            'source': 'manual',
            'edited': true,
            'enabled': true,
            'geofileStatus': 'none',
            'profile': jsonDecode(profileJson),
            'lists': {
              'list1': ['domain:example.org'],
              // Orphan list not declared in ManagedSources must be filtered out.
              'orphan-list': ['domain:ignored.example'],
            },
            'managedRevisions': {
              'list1': 'rev-42',
              'orphan-list': 'rev-orphan',
            },
            'policy': {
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
            },
          },
        ],
        'assignments': {'sub-1': 'rp-1'},
      }, (_, _) async => const {}, realDomain);

      final routingSnap = RoutingSnapshot.fromMap(catalog.routingSnapshot());
      final profile = routingSnap.profiles.single;
      expect(profile.managedLists, {'list1': ['domain:example.org']});
      expect(profile.managedRevisions, {'list1': 'rev-42'});

      final servers = [
        ExplainServerMeta(
          subscriptionId: serverRef.subscriptionId,
          nodeId: serverRef.nodeId,
          label: 'DE-1',
          sourceLabel: 'My provider',
          carriesUdp: true,
        ),
      ];
      final groups = [for (final g in routingSnap.policyGroups) g.toMap()];
      final managedLists = {
        for (final MapEntry(:key, :value) in profile.managedLists.entries)
          key: ManagedListInput.ready(
            domains: value,
            revision: profile.managedRevisions[key],
          ),
      };

      // Regression baseline: omitting managedLists causes Rust FFI to fall back
      // to Proxy with missingManagedList + uncertain: true.
      final withoutListsPayload = policyRoutingCheckPayload(
        profile: profile.json,
        policy: profile.policy?.toMap(),
        servers: servers,
        groups: groups,
        target: 'example.org',
      );
      final withoutListsCheck = PolicyCheckData.fromMap(
        realDomain('routingCheck', withoutListsPayload),
      );
      expect(withoutListsCheck.uncertain, isTrue);
      expect(
        withoutListsCheck.unchecked.any((u) => u.reason == UncheckedReason.missingManagedList),
        isTrue,
      );

      // Fixed path: passing resolved managedLists from RoutingProfile resolves
      // Overview and Check a site to the configured group with uncertain: false.
      final overviewPayload = policyRoutingOverviewPayload(
        profile: profile.json,
        policy: profile.policy?.toMap(),
        servers: servers,
        groups: groups,
        managedLists: managedLists,
      );
      final overviewRaw = realDomain('routingOverview', overviewPayload);
      final overview = PolicyOverviewData.fromMap(overviewRaw);
      final rawManaged = (overviewRaw['assets'] as Map?)?['managedLists'] as List? ?? const [];
      expect(
        rawManaged.any(
          (m) =>
              m is Map &&
              m['sourceId'] == 'list1' &&
              m['status'] == 'ready' &&
              m['count'] == 1 &&
              m['revision'] == 'rev-42',
        ),
        isTrue,
      );
      expect(
        overview.warnings.any((w) => w.code == 'missing_managed_list'),
        isFalse,
      );
      expect(
        overview.rules.any(
          (r) => r.target.kind == ExplainTargetKind.group && r.target.groupId == 'g-media',
        ),
        isTrue,
      );

      final checkPayload = policyRoutingCheckPayload(
        profile: profile.json,
        policy: profile.policy?.toMap(),
        servers: servers,
        groups: groups,
        managedLists: managedLists,
        target: 'example.org',
      );
      final check = PolicyCheckData.fromMap(
        realDomain('routingCheck', checkPayload),
      );
      expect(check.uncertain, isFalse);
      expect(check.unchecked, isEmpty);
      expect(check.decision?.target.kind, ExplainTargetKind.group);
      expect(check.decision?.target.groupId, 'g-media');
    });
  });
}
