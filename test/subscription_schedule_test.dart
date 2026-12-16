import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';

import 'support/subscription_domain.dart';

String _canonicalKey(Object? value) {
  if (value is Map) {
    final keys = value.keys.map((k) => k.toString()).toList()..sort();
    return '{${keys.map((k) => '${jsonEncode(k)}:${_canonicalKey(value[k])}').join(',')}}';
  }
  if (value is List) return '[${value.map(_canonicalKey).join(',')}]';
  if (value is num) return jsonEncode(value.toDouble());
  return jsonEncode(value);
}

final class _ManagedFixture {
  _ManagedFixture._(this.cases, this._byKey);
  factory _ManagedFixture.load() {
    final decoded = jsonDecode(File('native/elarni-domain/tests/fixtures/managed_refresh_schedule.json').readAsStringSync()) as Map<String, Object?>;
    final cases = [for (final item in decoded['cases']! as List<Object?>) catalogMap(item)];
    final byKey = <String, CatalogMap>{};
    for (final entry in cases) {
      final key = _canonicalKey(entry['payload']);
      if (byKey.containsKey(key)) throw StateError('Duplicate key: $key');
      byKey[key] = catalogMap(entry['response']);
    }
    return _ManagedFixture._(cases, byKey);
  }
  final List<CatalogMap> cases;
  final Map<String, CatalogMap> _byKey;
  CatalogMap lookup(CatalogMap payload) => _byKey[_canonicalKey(payload)] ?? (throw StateError('Unexpected managedRefreshSchedule payload: $payload'));
}

// Stand-in for legacy tests using arbitrary timestamps; rules are pinned in the fixture replay test below.
CatalogMap _managedDomainStandIn(_ManagedFixture fixture, CatalogMap payload) => switch (payload['op']) {
  'retryDelay' => fixture.lookup(payload),
  'clockCheck' => () {
    final at = payload['at'] as num?, now = payload['now']! as num, longest = payload['longest']! as num;
    final clamped = at != null && at > now + longest + 3600;
    return <String, Object?>{'schemaVersion': 1, 'due': at != null && (at <= now || clamped), 'effectiveAt': clamped ? now : at};
  }(),
  'managedOutcome' => () {
    final now = payload['now']! as num, interval = (payload['interval'] as num?) ?? 86400;
    final failed = payload['failed']! as bool, failures = failed ? (payload['previousFailures'] as int? ?? 0) + 1 : 0;
    final delay = failed ? (fixture.lookup({'op': 'retryDelay', 'failures': failures, 'mode': 'cap'})['delay']! as num) : interval;
    final computed = now + delay, existing = payload['existingNextAt'] as num?;
    final keep = payload['hasApprovalRequired'] == true && existing != null && existing <= now + interval &&
        (payload['preserveExistingApproval'] == true || existing > computed);
    return <String, Object?>{'schemaVersion': 1, 'failures': failures, 'nextRefreshAt': keep ? existing : computed};
  }(),
  _ => throw StateError('Unexpected op: ${payload['op']}'),
};

void main() {
  final managedFixture = _ManagedFixture.load();
  test(
    'managed lists refresh independently and keep the last good download',
    () async {
      var now = DateTime.fromMillisecondsSinceEpoch(100000 * 1000);
      var reachable = false;
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async {
          final host = Uri.parse(payload['url']! as String).host;
          if (host == 'broken.example' && !reachable)
            throw PlatformException(code: 'fetch_failed');
          return {'body': host};
        },
        (operation, payload) => switch (operation) {
          'parseManagedDomains' => {
            'domains': ['full:${payload['text']}'],
          },
          'mergeManagedRouting' => {
            'routeModel': {'lists': payload['lists']},
          },
          'managedRefreshSchedule' => _managedDomainStandIn(
            managedFixture,
            payload,
          ),
          _ => throw StateError(operation),
        },
        clock: () => now,
      );
      CatalogMap source(String id) => {
        'id': id,
        'url': 'https://$id.example/list',
        'destination': 'proxy',
        'matchMode': 'exact',
      };
      catalog.putRoute({
        'id': 'route',
        'profile': {
          'ManagedSources': [source('broken'), source('fresh')],
        },
        'lists': {
          'broken': ['full:kept.example'],
        },
        'routeModel': <String, Object?>{},
      });
      String? shownError() =>
          catalogList(
                catalog.routingSnapshot()['profiles'],
              ).single['managedError']
              as String?;
      // The interface words the code; the message is for the headless output.
      String? shownCode() =>
          catalogList(
                catalog.routingSnapshot()['profiles'],
              ).single['managedErrorCode']
              as String?;
      final kept = {
        'broken': ['full:kept.example'],
        'fresh': ['full:fresh.example'],
      };
      // The failed list keeps its last download and retries on the
      // subscription schedule while the other list still updates.
      for (final delay in [60, 300, 1800, 1800]) {
        await catalog.refreshManaged('route');
        final route = catalog.route('route');
        expect(route['lists'], kept);
        expect(route['routeModel'], {'lists': kept});
        expect(route['managedError'], 'fetch_failed');
        expect(route['nextManagedRefreshAt'], catalog.now + delay);
        expect(shownError(), desktopError('fetch_failed').message);
        expect(shownCode(), 'fetch_failed');
        now = now.add(Duration(seconds: delay));
      }
      reachable = true;
      await catalog.refreshManaged('route');
      final route = catalog.route('route');
      expect(route['lists'], {
        ...kept,
        'broken': ['full:broken.example'],
      });
      expect(route['managedError'], isNull);
      expect(route['nextManagedRefreshAt'], catalog.now + 86400);
      expect(shownError(), isNull);
      expect(shownCode(), isNull);
      reachable = false;
      await catalog.refreshManaged('route');
      expect(
        catalog.route('route')['nextManagedRefreshAt'],
        catalog.now + 60,
        reason: 'A success restarts the retry schedule',
      );
    },
  );

  test(
    'one managed list refreshed alone leaves the others and their schedule',
    () async {
      final now = DateTime.fromMillisecondsSinceEpoch(100000 * 1000);
      final fetched = <String>[];
      var reachable = true;
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async {
          final host = Uri.parse(payload['url']! as String).host;
          fetched.add(host);
          if (!reachable) throw PlatformException(code: 'fetch_failed');
          return {'body': host};
        },
        (operation, payload) => switch (operation) {
          'parseManagedDomains' => {
            'domains': ['full:${payload['text']}'],
          },
          'mergeManagedRouting' => {
            'routeModel': {'lists': payload['lists']},
          },
          'managedRefreshSchedule' => _managedDomainStandIn(
            managedFixture,
            payload,
          ),
          _ => throw StateError(operation),
        },
        clock: () => now,
      );
      CatalogMap source(String id) => {
        'id': id,
        'url': 'https://$id.example/list',
        'destination': 'proxy',
        'matchMode': 'exact',
      };
      final scheduled = catalog.now + 5000;
      catalog.putRoute({
        'id': 'route',
        'profile': {
          'ManagedSources': [source('first'), source('second')],
        },
        'lists': {
          'first': ['full:old-first.example'],
          'second': ['full:old-second.example'],
        },
        'routeModel': <String, Object?>{},
        'nextManagedRefreshAt': scheduled,
        'managedError': 'fetch_failed',
        'managedFailures': 2,
      });
      expect(await catalog.refreshManaged('route', sourceId: 'second'), isNull);
      expect(fetched, ['second.example']);
      var route = catalog.route('route');
      final lists = {
        'first': ['full:old-first.example'],
        'second': ['full:second.example'],
      };
      expect(route['lists'], lists);
      expect(route['routeModel'], {'lists': lists});
      // The other list's failure still stands, and is retried on time.
      expect(route['managedError'], 'fetch_failed');
      expect(route['managedFailures'], 2);
      expect(route['nextManagedRefreshAt'], scheduled);

      reachable = false;
      expect(
        await catalog.refreshManaged('route', sourceId: 'first'),
        'fetch_failed',
      );
      expect(fetched, ['second.example', 'first.example']);
      route = catalog.route('route');
      expect(route['lists'], lists, reason: 'the last good copy stays');
      expect(route['managedError'], 'fetch_failed');
      expect(route['managedFailures'], 3);
      expect(route['nextManagedRefreshAt'], catalog.now + 1800);

      await expectLater(
        catalog.refreshManaged('route', sourceId: 'missing'),
        throwsA(
          isA<PlatformException>().having(
            (error) => error.code,
            'code',
            'not_found',
          ),
        ),
      );
      expect(fetched, hasLength(2));

      reachable = true;
      expect(await catalog.refreshManaged('route'), isNull);
      route = catalog.route('route');
      expect(route['managedError'], isNull);
      expect(route['managedFailures'], 0);
      expect(route['nextManagedRefreshAt'], catalog.now + 86400);
    },
  );

  // A refresh under a clock set years ahead writes a time years away; once
  // the clock is right again, the schedule must not wait for it.
  test('a schedule written under a clock that was ahead is due again', () {
    var now = DateTime.utc(2036);
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, _) async => {},
      (operation, payload) => operation == 'managedRefreshSchedule'
          ? _managedDomainStandIn(managedFixture, payload)
          : throw StateError(operation),
      clock: () => now,
    );
    final written = catalog.now + 86400;
    expect(catalog.refreshDue(written, 86400), isFalse);
    expect(catalog.refreshDue(null, 86400), isFalse, reason: 'a paused one');

    now = DateTime.utc(2026, 11, 13);
    expect(catalog.refreshDue(written, 86400), isTrue);
    expect(catalog.refreshDue(catalog.now + 86400, 86400), isFalse);
    expect(
      catalog.refreshDue(catalog.now + 86400 + 600, 86400),
      isFalse,
      reason: 'a clock corrected by minutes refreshes nothing early',
    );
    expect(catalog.refreshDue(catalog.now - 1, 86400), isTrue);
  });

  test('failed routing downloads retry on the subscription schedule', () {
    var now = DateTime.fromMillisecondsSinceEpoch(100000 * 1000);
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, _) async => {},
      (operation, payload) => operation == 'managedRefreshSchedule'
          ? _managedDomainStandIn(managedFixture, payload)
          : throw StateError(operation),
      clock: () => now,
    );
    catalog.putRoute({
      'id': 'route',
      'profile': <String, Object?>{},
      'routeModel': <String, Object?>{},
      'geofileStatus': 'ready',
    });
    final failure = desktopError('fetch_failed');
    for (final delay in [60, 300, 1800, 1800]) {
      catalog.geofilesFailed('route', failure);
      final route = catalog.route('route');
      expect(route['geofileStatus'], 'failed');
      expect(route['geofileError'], failure.message);
      // The interface words the code; the message is for the headless output.
      expect(route['geofileErrorCode'], 'fetch_failed');
      final shown = catalogList(catalog.routingSnapshot()['profiles']).single;
      expect(shown['geofileError'], failure.message);
      expect(shown['geofileErrorCode'], 'fetch_failed');
      expect(route['nextGeoRefreshAt'], catalog.now + delay);
      now = now.add(Duration(seconds: delay));
    }
  });

  // The schedule's rules are the shared code's (subscriptionSchedule,
  // native/elarni-domain/tests/fixtures/subscription_schedule.json); this is
  // what the catalog sends it and keeps of its answers.
  test(
    'a subscription\'s schedule is the shared one, with its own fields',
    () async {
      final requests = <CatalogMap>[];
      final catalog = DesktopCatalog(
        DesktopCatalog.empty(),
        (method, payload) async => {
          'warning': {
            'riskCodes': ['privateTarget'],
            'chain': ['fingerprint'],
          },
        },
        (operation, payload) {
          if (operation == 'subscriptionSchedule') requests.add(payload);
          return subscriptionDomain(operation, payload) ??
              (throw StateError(operation));
        },
        clock: () => DateTime.fromMillisecondsSinceEpoch(100000 * 1000),
      );
      catalog.putSource({
        'id': 'source',
        'url': 'https://provider.example/feed',
        // A status the schedule does not know, as a backup could hold.
        'status': 'paused',
        'format': 'source',
        'fetchOptions': {'refreshHours': '12'},
        'metadata': {'updateIntervalHours': 6},
        'failures': 2,
        'refreshError': 'fetch_failed',
        'lastSuccessfulFetch': 99000,
        'refreshInterval': 21600,
        'nextRefreshAt': 100300,
      });
      expect(catalog.nextSubscriptionRefresh(catalog.source('source')), 100300);
      expect(requests.single, {
        'op': 'next',
        'state': {
          'nextRefreshAt': 100300,
          'failures': 2,
          'refreshError': 'fetch_failed',
          'lastSuccessfulFetch': 99000,
          'refreshInterval': 21600,
        },
        'hours': {
          'override': '12',
          'provider': 6,
          'setting': catalog.settings.subscriptionAutoUpdateHours,
        },
        'now': 100000.0,
      });
      requests.clear();
      expect(catalog.subscriptionRefreshDue(catalog.source('source')), isFalse);
      expect([for (final request in requests) request['op']], ['next', 'due']);
      expect(requests.last['at'], 100300);
      // A risky answer stores the approval state the schedule returns.
      expect((await catalog.refresh('source'))?['riskCodes'], [
        'privateTarget',
      ]);
      final waiting = catalog.source('source');
      expect(waiting['status'], 'needsApproval');
      expect(waiting['riskCodes'], ['privateTarget']);
      expect(waiting['nextRefreshAt'], 100000 + 7200);
      expect(
        catalogList(
          catalog.snapshot()['subscriptions'],
        ).single['nextRefreshAt'],
        100000 + 7200,
      );
      // A failure tells the schedule its code and whether the user started it.
      requests.clear();
      catalog.refreshFailed('source', 'hwid_limit', manual: true);
      expect(requests.single['op'], 'failure');
      expect(requests.single['code'], 'hwid_limit');
      expect(requests.single['manual'], isTrue);
      expect(catalog.source('source')['refreshError'], 'hwid_limit');
      // A local group has no schedule.
      expect(catalog.nextSubscriptionRefresh({'id': 'local'}), isNull);
      expect(catalog.subscriptionRefreshDue({'id': 'local'}), isFalse);
    },
  );

  test('editing managed source URL clears approval_required error', () async {
    final now = DateTime.fromMillisecondsSinceEpoch(100000 * 1000);
    CatalogMap profile(String url) => {
      'Name': 'R',
      'ManagedSources': [
        {'id': 'm1', 'url': url, 'destination': 'proxy', 'matchMode': 'exact'},
      ],
    };
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, _) async => {
        'warning': {
          'riskCodes': ['privateTarget'],
        },
      },
      (operation, payload) => switch (operation) {
        'decodeRouting' => {
          'import': {
            'action': 'add',
            'profile': profile(payload['content']! as String),
          },
        },
        'mergeManagedRouting' => {
          'routeModel': {'lists': payload['lists']},
        },
        'managedRefreshSchedule' => _managedDomainStandIn(
          managedFixture,
          payload,
        ),
        _ => throw StateError(operation),
      },
      clock: () => now,
    );
    final id = catalog.importRouting('https://a.example/list')!;
    expect(await catalog.refreshManaged(id), 'approval_required');
    expect(catalog.route(id)['managedError'], 'approval_required');
    expect(catalog.route(id)['managedApprovalRequired'], ['https://a.example/list']);
    expect(catalog.route(id)['nextManagedRefreshAt'], catalog.now + 60);
    catalog.importRouting('https://a.example/list', update: id);
    expect(catalog.route(id)['managedError'], 'approval_required');
    expect(catalog.route(id)['managedApprovalRequired'], ['https://a.example/list']);
    catalog.importRouting('https://b.example/list', update: id);
    expect(catalog.route(id)['managedError'], isNull);
    expect(catalog.route(id)['managedFailures'], 0);
    expect(catalog.route(id)['managedApprovalRequired'], isEmpty);
  });

  test('managedRefreshSchedule golden fixture replays through DesktopCatalog', () async {
    final now = DateTime.fromMillisecondsSinceEpoch(1767225600 * 1000);
    final hitPayloads = <String>{};
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, _) async => {'body': 'ok.example'},
      (operation, payload) => switch (operation) {
        'parseManagedDomains' => {'domains': ['full:${payload['text']}']},
        'mergeManagedRouting' => {'routeModel': {'lists': payload['lists']}},
        'managedRefreshSchedule' => () {
          hitPayloads.add(_canonicalKey(payload));
          return managedFixture.lookup(payload);
        }(),
        _ => throw StateError(operation),
      },
      clock: () => now,
    );
    for (final entry in managedFixture.cases) {
      final name = entry['name'] as String?;
      final payload = catalogMap(entry['payload']), response = catalogMap(entry['response']);
      switch (payload['op']) {
        case 'retryDelay' when payload['mode'] == 'cap':
          expect(catalog.managedRetryDelay(payload['failures']! as int), (response['delay']! as num).round(), reason: name);
        case 'retryDelay' when payload['mode'] == 'reset':
          final f = payload['failures']! as int;
          expect(response['delay'], f >= 4 ? isNull : isA<num>(), reason: name);
          expect(response['nextRetryIndex'], f >= 4 ? 0 : f, reason: name);
        case 'clockCheck':
          expect(catalog.refreshDue(payload['at'], payload['longest']! as num), response['due'], reason: name);
        case 'managedOutcome':
          final hasApproval = payload['hasApprovalRequired'] == true, preserve = payload['preserveExistingApproval'] == true;
          final shouldFail = payload['failed'] == true;
          if (hasApproval && !shouldFail) {
            // Rust-only contract case: host full refresh with outstanding approval records failure.
            continue;
          }
          catalog.putRoute({
            'id': 'fixture-route',
            'profile': {
              'ManagedSources': [
                {'id': 'm1', 'url': 'https://m1.example/list', 'destination': 'proxy', 'matchMode': 'exact'},
                {'id': 'm2', 'url': 'https://m2.example/list', 'destination': 'proxy', 'matchMode': 'exact'},
              ],
            },
            'lists': <String, Object?>{}, 'routeModel': <String, Object?>{},
            'managedFailures': payload['previousFailures'], 'nextManagedRefreshAt': payload['existingNextAt'],
            'managedApprovalRequired': hasApproval ? ['https://m2.example/list'] : <String>[],
          });
          await catalog.refreshManaged(
            'fixture-route',
            sourceId: preserve ? 'm1' : null,
            fetch: (_, req) async {
              if (hasApproval && !preserve && req['url'] == 'https://m2.example/list') {
                return {'warning': {'riskCodes': ['privateTarget']}};
              }
              if (shouldFail) throw PlatformException(code: 'fetch_failed');
              return {'body': 'ok.example'};
            },
          );
          final stored = catalog.route('fixture-route');
          expect(stored['managedFailures'], response['failures'], reason: name);
          expect(stored['nextManagedRefreshAt'], response['nextRefreshAt'], reason: name);
      }
    }
    catalog.putRoute({'id': 'geo-route', 'profile': <String, Object?>{}, 'routeModel': <String, Object?>{}, 'geofileStatus': 'ready'});
    for (final expected in [60, 300, 1800, 1800]) {
      catalog.geofilesFailed('geo-route', desktopError('fetch_failed'));
      expect(catalog.route('geo-route')['nextGeoRefreshAt'], catalog.now + expected);
    }
    for (final entry in managedFixture.cases) {
      final p = catalogMap(entry['payload']), op = p['op'];
      final hostManagedOutcome =
          op == 'managedOutcome' &&
          !(p['hasApprovalRequired'] == true && p['failed'] != true);
      if (op == 'clockCheck' ||
          hostManagedOutcome ||
          (op == 'retryDelay' && p['mode'] == 'cap')) {
        expect(hitPayloads, contains(_canonicalKey(p)), reason: 'Missed fixture case: ${entry['name']}');
      }
    }
  });
}
