
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/tunnel_channel.dart';

import 'support/live_domain.dart';
import 'support/subscription_domain.dart';

CatalogMap _managedDomain(String operation, CatalogMap payload) =>
    switch (operation) {
      'parseManagedDomains' => {
        'domains': ['full:${payload['text']}'],
      },
      'mergeManagedRouting' => {
        'routeModel': {'lists': payload['lists']},
      },
      'managedRefreshSchedule' => liveDomain(operation, payload),
      _ => throw StateError(operation),
    };

CatalogMap _source(String id) => {
  'id': id,
  'url': 'https://$id.example/list',
  'destination': 'proxy',
  'matchMode': 'exact',
};

void main() {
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
        _managedDomain,
        clock: () => now,
      );
      catalog.putRoute({
        'id': 'route',
        'profile': {
          'ManagedSources': [_source('broken'), _source('fresh')],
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
        _managedDomain,
        clock: () => now,
      );
      final scheduled = catalog.now + 5000;
      catalog.putRoute({
        'id': 'route',
        'profile': {
          'ManagedSources': [_source('first'), _source('second')],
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
        (await catalog.refreshManaged('route', sourceId: 'first'))?.code,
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
      _managedDomain,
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
      _managedDomain,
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
    final sent = <Object?>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, payload) async {
        sent.add(payload['approvedChain']);
        return payload['approvedChain'] == null
            ? {
                'warning': {
                  'riskCodes': ['private_target'],
                  'chain': ['fingerprint'],
                  'destinations': ['https://a.example'],
                },
              }
            : {'body': 'listed.example'};
      },
      (operation, payload) => switch (operation) {
        'decodeRouting' => {
          'import': {
            'action': 'add',
            'profile': profile(payload['content']! as String),
          },
        },
        _ => _managedDomain(operation, payload),
      },
      clock: () => now,
    );
    final id = catalog.importRouting('https://a.example/list')!;
    final refused = await catalog.refreshManaged(id);
    expect(refused?.code, 'approval_required');
    final asked = ResourceApproval.of(refused!)!;
    expect(asked.risks, [SubscriptionRisk.privateTarget]);
    expect(asked.destinations, ['https://a.example']);
    expect(catalog.route(id)['managedError'], 'approval_required');
    expect(catalog.route(id)['managedApprovalRequired'], ['https://a.example/list']);
    expect(catalog.route(id)['nextManagedRefreshAt'], catalog.now + 60);
    catalog.importRouting('https://a.example/list', update: id);
    expect(catalog.route(id)['managedError'], 'approval_required');
    expect(catalog.route(id)['managedApprovalRequired'], ['https://a.example/list']);
    final kept = catalog.copy();
    catalog.importRouting('https://b.example/list', update: id);
    expect(catalog.route(id)['managedError'], isNull);
    expect(catalog.route(id)['managedFailures'], 0);
    expect(catalog.route(id)['managedApprovalRequired'], isEmpty);
    expect(
      () => catalog.approveResource(id, asked.url, asked.chain),
      throwsA(
        isA<PlatformException>().having((e) => e.code, 'code', 'not_found'),
      ),
    );

    // The user approves the address: this refresh and every later one sends it.
    kept.approveResource(id, asked.url, asked.chain);
    expect(kept.route(id)['managedError'], isNull);
    expect(kept.route(id)['managedApprovalRequired'], isEmpty);
    sent.clear();
    expect(await kept.refreshManaged(id), isNull);
    expect(await kept.refreshManaged(id), isNull);
    expect(sent, [
      ['fingerprint'],
      ['fingerprint'],
    ]);
    // An approval of an address the profile no longer names goes with the next.
    kept.importRouting('https://b.example/list', update: id);
    kept.approveResource(id, 'https://b.example/list', ['other']);
    expect(kept.route(id)['approvedResources'], {
      'https://b.example/list': ['other'],
    });
  });

  test('a list that fails does not hide that another needs approval', () async {
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, payload) async {
        if (Uri.parse(payload['url']! as String).host == 'first.example')
          throw PlatformException(code: 'fetch_failed');
        return payload['approvedChain'] == null
            ? {
                'warning': {
                  'riskCodes': ['private_target'],
                  'chain': ['fingerprint'],
                  'destinations': ['https://second.example'],
                },
              }
            : {'body': 'listed.example'};
      },
      _managedDomain,
    );
    catalog.putRoute({
      'id': 'route',
      'profile': {
        'ManagedSources': [_source('first'), _source('second')],
      },
    });
    final asked = ResourceApproval.of((await catalog.refreshManaged('route'))!)!;
    expect(asked.destinations, ['https://second.example']);
    expect(catalog.route('route')['managedError'], 'fetch_failed');

    catalog.approveResource('route', asked.url, asked.chain);
    expect((await catalog.refreshManaged('route'))?.code, 'fetch_failed');
    expect(catalog.route('route')['lists'], {
      'second': ['full:listed.example'],
    });
  });

  test('managedRefreshSchedule golden fixture replays through DesktopCatalog', () async {
    final now = DateTime.fromMillisecondsSinceEpoch(1767225600 * 1000);
    final hitPayloads = <CatalogMap>[];
    final catalog = DesktopCatalog(
      DesktopCatalog.empty(),
      (_, _) async => {'body': 'ok.example'},
      (operation, payload) => switch (operation) {
        'parseManagedDomains' => {'domains': ['full:${payload['text']}']},
        'mergeManagedRouting' => {'routeModel': {'lists': payload['lists']}},
        'managedRefreshSchedule' => () {
          hitPayloads.add(payload);
          return liveDomain(operation, payload);
        }(),
        _ => throw StateError(operation),
      },
      clock: () => now,
    );
    final cases = fixtureCases('managed_refresh_schedule.json');
    for (final entry in cases) {
      final (:name, operation: _, :payload, :response) = entry;
      switch (payload['op']) {
        case 'retryDelay':
          expect(catalog.managedRetryDelay(payload['failures']! as int), (response['delay']! as num).round(), reason: name);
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
    for (final entry in cases) {
      final p = entry.payload, op = p['op'];
      final hostManagedOutcome =
          op == 'managedOutcome' &&
          !(p['hasApprovalRequired'] == true && p['failed'] != true);
      if (op == 'clockCheck' || hostManagedOutcome || op == 'retryDelay') {
        expect(hitPayloads, contains(equals(p)), reason: 'Missed fixture case: ${entry.name}');
      }
    }
    final recorded = anyOf([for (final entry in cases) equals(entry.payload)]);
    expect(hitPayloads, everyElement(recorded));
  });
}
