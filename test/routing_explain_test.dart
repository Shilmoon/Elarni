import 'dart:async';

import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/domain_ffi.dart';
import 'package:elarni/platform_services.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/src/generated/elarni_ffi.g.dart';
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

  test('all 48 golden fixture cases decode cleanly and replay via FakeTunnelControl', () async {
    expect(fixture.cases.length, 48);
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
      'routingOverview': 6,
      'routingCheck': 14,
      'routingLists': 2,
      'routingDescribe': 21,
      'routingEntries': 5,
    });
    expect(describeForms, RuleMeaningForm.values.toSet());
    expect(control.explainCalls.length, 48);
  });

  test('RuleView.plain, RuleMeaning extFile kind, overlaps, lists, and entries decode verbatim', () {
    Map<String, Object?> responseOf(String name) =>
        fixture.cases.singleWhere((entry) => entry.name == name).response;

    final roscom = RoutingOverviewData.fromMap(responseOf('overview: roscom with lists'));
    expect(roscom.proxyFallback, isTrue);
    expect(roscom.domainStrategy, DomainStrategy.asIs);
    expect(roscom.networkNote, DomainStrategy.asIs);
    expect(roscom.dns.fakeDns, isTrue);
    expect(roscom.dns.hosts.single, (name: 'lkfl2.nalog.ru', address: '198.51.100.5'));
    expect(roscom.dns.resolvers.first.role, ResolverRole.remote);
    expect(roscom.dns.resolvers.first.type, DnsType.doH);
    expect(roscom.dns.second!.answers, SecondAnswers.fallback);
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
}
