import 'dart:async';

import 'package:elarni/latest_request.dart';
import 'package:elarni/platform_services.dart';
import 'package:elarni/routing_explain.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/routing_explain_fixture.dart';

final class _FakeClock {
  var _now = Duration.zero;
  final _timers = <_FakeTimer>[];
  final durations = <Duration>[];

  Timer start(Duration duration, void Function() callback) {
    durations.add(duration);
    final timer = _FakeTimer(_now + duration, callback);
    _timers.add(timer);
    return timer;
  }

  int get activeCount => _timers.where((t) => t.isActive).length;

  void advance(Duration delta) {
    _now += delta;
    while (true) {
      _FakeTimer? next;
      for (final timer in _timers) {
        if (timer.isActive && timer.due <= _now && (next == null || timer.due < next.due)) {
          next = timer;
        }
      }
      if (next == null) break;
      next.fire();
    }
  }
}

final class _FakeTimer implements Timer {
  _FakeTimer(this.due, this._callback);
  final Duration due;
  final void Function() _callback;
  var _active = true, _tick = 0;
  @override
  bool get isActive => _active;
  @override
  int get tick => _tick;
  @override
  void cancel() => _active = false;
  void fire() {
    if (!_active) return;
    _active = false;
    _tick = 1;
    _callback();
  }
}

Future<void> _flush() async {
  for (var i = 0; i < 6; i++) {
    await Future<void>.microtask(() {});
  }
}

final class _ControlledExplain implements RoutingExplain {
  final started = <String>[];
  var active = 0, maxActive = 0;
  final _gates = <String, Completer<void>>{};
  Object? Function(String op, String id)? failWith;

  Completer<void> gate(String tag) => _gates.putIfAbsent(tag, Completer<void>.new);

  Future<T> _run<T>(String op, String id, T Function() build) async {
    final tag = '$op:$id';
    started.add(tag);
    active++;
    if (active > maxActive) maxActive = active;
    try {
      final pending = _gates.remove(tag);
      if (pending != null) await pending.future;
      final error = failWith?.call(op, id);
      if (error != null) throw error;
      return build();
    } finally {
      active--;
    }
  }

  @override
  Future<RoutingOverviewData> routingOverview({
    required String profile,
    GeoFilePaths files = GeoFilePaths.none,
    bool serverCarriesUdp = true,
  }) => _run('overview', profile, () => RoutingOverviewData(
    groups: const [], managed: const [], proxyFallback: serverCarriesUdp,
    domainStrategy: DomainStrategy.asIs, networkNote: null,
    dns: const DnsView(resolvers: [], hosts: [], fakeDns: false), overlaps: null,
  ));

  @override
  Future<RoutingCheckData> routingCheck({
    String? profile,
    GeoFilePaths files = GeoFilePaths.none,
    required String target,
    NetworkRoutes? routes,
  }) => _run('check', target, () => RoutingCheckData(
    target: CheckTarget.name(target), outsideVpn: false, action: RuleAction.proxy,
    hit: null, alsoMatch: const [], unchecked: const [], note: null, uncertain: false,
  ));

  @override
  Future<RoutingListsData> routingLists([GeoFilePaths files = GeoFilePaths.none]) =>
      _run('lists', files.sites ?? '', () => const RoutingListsData(sites: [], networks: []));

  @override
  Future<RoutingEntriesData?> routingEntries(GeoFilePaths files, String rule, {int limit = 4}) =>
      _run('entries', rule, () => rule.startsWith('geosite:')
          ? RoutingEntriesData(
              kind: ListKind.sites, code: rule.substring(8), inverted: false,
              missing: false, count: 2, examples: const ['a.example', 'b.example'],
            )
          : null);

  @override
  Future<RuleMeaning> routingDescribe(String rule, [GeoFilePaths files = GeoFilePaths.none]) =>
      _run('describe', rule, () => RuleMeaning(form: RuleMeaningForm.domain, domain: rule));

  @override
  Future<RoutePlanData> routePlan({
    required String platform,
    required List<String> includedRoutes,
    List<String> excludedRoutes = const [],
    bool includeAllNetworks = false,
    bool blockWithoutVpn = false,
    bool hideVpnIcon = false,
    bool keepDiscovery = false,
    bool enforceRoutes = false,
  }) => _run(
    'routePlan',
    '$platform:${includedRoutes.join(",")}',
    () => RoutePlanData(
      ok: true,
      canonicalIncluded: includedRoutes,
      canonicalExcluded: excludedRoutes,
      hasEffectiveRoutes: true,
      routesIpv6: false,
      requiredRoutes: const ['198.18.0.0/15'],
      preview: NetworkRoutes(
        included: includedRoutes,
        excluded: excludedRoutes,
        includeAll: includeAllNetworks,
      ),
      installed: includedRoutes,
    ),
  );

  @override
  Future<DnsDraftData> dnsDraft({
    required Map<String, Object?> profile,
    List<String>? managedListIds,
  }) => _run('dnsDraft', '${profile['Name'] ?? ''}', () => const DnsDraftData(
    rows: [], placedRows: [], system: null, hosts: [], importedHosts: [],
    fakeDns: false, domesticDomainsAbsent: false, implicitOwnerId: null, unsupported: false,
  ));

  @override
  Future<DnsComposeData> dnsCompose(DnsComposeInput input) => _run(
    'dnsCompose',
    '${input.rows.length}',
    () => const DnsComposeData(ok: true, issues: [], placedRows: [], set: {}, remove: []),
  );

  @override
  Future<RoutingPresetsData> routingPresets() => _run(
    'presets',
    '',
    () => const RoutingPresetsData(
      russianSites: ['domain:ru'],
      profileDefaults: {'Name': 'My routing'},
      customDnsDefaults: {'FakeDNS': 'false'},
      customDnsFields: ['FakeDNS'],
    ),
  );

  @override
  Future<RoutingDraftNormalizeData> routingDraftNormalize(Map<String, Object?> profile) =>
      _run('draftNormalize', '${profile['RouteOrder'] ?? ''}', () => RoutingDraftNormalizeData(
        profile: Map<String, Object?>.from(profile),
        routeOrder: const [RuleAction.block, RuleAction.proxy, RuleAction.direct],
        proxyFallback: true,
      ));

  @override
  Future<RoutingDraftDescribeData> routingDraftDescribe({
    required RoutingDraftState before,
    required RoutingDraftState after,
  }) => _run('draftDescribe', '${before.profile['Name'] ?? ''}->${after.profile['Name'] ?? ''}', () =>
      const RoutingDraftDescribeData(changes: []));

  @override
  Future<RoutingDraftUndoData> routingDraftUndo({
    required RoutingDraftState before,
    required RoutingDraftState after,
    required String changeId,
  }) => _run('draftUndo', changeId, () => RoutingDraftUndoData(
        profile: Map<String, Object?>.from(before.profile),
      ));

  @override
  Future<RoutingDraftMatchPendingData> routingDraftMatchPending({
    required List<PendingResolverRow> previous,
    required List<PendingResolverRow> next,
  }) => _run('draftMatchPending', '${previous.length}->${next.length}', () =>
      RoutingDraftMatchPendingData(matches: List<int?>.filled(next.length, null)));
}

void main() {
  group('LatestRequest', () {
    test('default 150ms settle timer debounces and restarts on new keys', () async {
      final clock = _FakeClock();
      final req = LatestRequest<String>(startTimer: clock.start);
      addTearDown(req.dispose);
      final calls = <String>[];
      var notifications = 0;
      req.addListener(() => notifications++);

      req.ask('a', () async { calls.add('a'); return 'A'; });
      expect(req.pending, isTrue);
      expect(clock.durations, [const Duration(milliseconds: 150)]);
      expect(clock.activeCount, 1);

      clock.advance(const Duration(milliseconds: 100));
      expect(calls, isEmpty);

      // Asking a new key cancels 'a' and restarts the 150ms settle timer.
      req.ask('b', () async { calls.add('b'); return 'B'; });
      expect(clock.activeCount, 1);

      // Same key does not restart the timer or re-notify.
      final beforeRepeat = notifications;
      req.ask('b', () async { calls.add('b-dup'); return 'B2'; });
      expect(notifications, beforeRepeat);
      expect(clock.durations.length, 2);

      clock.advance(const Duration(milliseconds: 100));
      expect(calls, isEmpty);
      clock.advance(const Duration(milliseconds: 50));
      expect(calls, ['b']);
      await _flush();
      expect((req.pending, req.value, req.lastGood, req.error), (false, 'B', 'B', null));
    });

    test('latest-wins drops stale completion and keeps lastGood across pending and error', () async {
      final req = LatestRequest<String>(settle: Duration.zero);
      addTearDown(req.dispose);

      req.ask('first', () async => 'v1');
      await _flush();
      expect((req.value, req.lastGood), ('v1', 'v1'));

      final second = Completer<String>(), third = Completer<String>();
      final started = <String>[];
      req.ask('second', () { started.add('second'); return second.future; });
      expect((req.pending, req.value, req.lastGood), (true, null, 'v1'));

      req.ask('third', () { started.add('third'); return third.future; });
      expect(started, ['second']);

      // Stale second completion is dropped and launches parked third.
      second.complete('stale-v2');
      await _flush();
      expect(started, ['second', 'third']);
      expect((req.pending, req.value, req.lastGood), (true, null, 'v1'));

      final boom = PlatformException(code: 'invalid_routing');
      third.completeError(boom);
      await _flush();
      expect((req.pending, req.value, req.lastGood, req.error), (false, null, 'v1', boom));

      req.clear();
      expect((req.key, req.value, req.lastGood, req.error, req.pending), (null, null, null, null, false));
    });

    test('parks only the newest settled key while an un-cancellable load is in flight', () async {
      final clock = _FakeClock();
      final req = LatestRequest<String>(settle: const Duration(milliseconds: 100), startTimer: clock.start);
      addTearDown(req.dispose);

      final first = Completer<String>(), fourth = Completer<String>();
      final started = <String>[];

      req.ask('k1', () { started.add('k1'); return first.future; });
      clock.advance(const Duration(milliseconds: 100));
      // k2 settles while k1 is in flight -> parked; k3 replaces k2; k4 clears parked k3.
      req.ask('k2', () async { started.add('k2'); return 'v2'; });
      clock.advance(const Duration(milliseconds: 100));
      req.ask('k3', () async { started.add('k3'); return 'v3'; });
      clock.advance(const Duration(milliseconds: 100));
      req.ask('k4', () { started.add('k4'); return fourth.future; });
      expect(started, ['k1']);

      // k1 finishes before k4 settles: neither k2 nor k3 runs.
      first.complete('v1');
      await _flush();
      expect(started, ['k1']);
      expect((req.pending, req.value), (true, null));

      clock.advance(const Duration(milliseconds: 100));
      expect(started, ['k1', 'k4']);
      fourth.complete('v4');
      await _flush();
      expect((req.pending, req.value, req.lastGood), (false, 'v4', 'v4'));
    });

    test('checks both generation and key, supports resolve, nullable V, and sync throws', () async {
      final req = LatestRequest<String>(settle: Duration.zero);
      addTearDown(req.dispose);
      final firstA = Completer<String>(), secondA = Completer<String>();
      var aRuns = 0;

      req.ask('a', () { aRuns++; return firstA.future; });
      req.ask('b', () async => 'B');
      req.ask('a', () { aRuns++; return secondA.future; });
      firstA.complete('old-A');
      await _flush();
      expect((aRuns, req.pending, req.value), (2, true, null));

      // Sync cache hit via resolve supersedes secondA while keeping inFlight tracked.
      req.resolve('cached', 'C');
      expect((req.pending, req.value, req.lastGood), (false, 'C', 'C'));
      final third = Completer<String>();
      var thirdStarted = false;
      req.ask('after-resolve', () { thirdStarted = true; return third.future; });
      expect(thirdStarted, isFalse);
      secondA.complete('stale-A');
      await _flush();
      expect(thirdStarted, isTrue);
      third.complete('T');
      await _flush();
      expect(req.value, 'T');

      // Nullable V and synchronous load throws.
      final nullable = LatestRequest<RoutingEntriesData?>(settle: Duration.zero);
      addTearDown(nullable.dispose);
      nullable.ask('not-list', () async => null);
      await _flush();
      expect((nullable.hasValue, nullable.value, nullable.hasLastGood), (true, null, true));

      nullable.ask('boom', () => throw StateError('sync'));
      await _flush();
      expect((nullable.pending, nullable.hasValue), (false, false));
      expect(nullable.error, isA<StateError>());
      nullable.ask('ok', () async => const RoutingEntriesData.unread());
      await _flush();
      expect(nullable.value, const RoutingEntriesData.unread());
    });

    test('dispose cancels settle timer and drops in-flight and parked work safely', () async {
      final clock = _FakeClock();
      final req = LatestRequest<String>(settle: const Duration(milliseconds: 150), startTimer: clock.start);
      var notifications = 0;
      req.addListener(() => notifications++);

      final inFlight = Completer<String>();
      var parkedRan = false;
      req.ask('k1', () => inFlight.future);
      clock.advance(const Duration(milliseconds: 150));
      req.ask('k2', () async { parkedRan = true; return 'v2'; });
      clock.advance(const Duration(milliseconds: 150));
      req.ask('k3', () async { parkedRan = true; return 'v3'; });
      expect(clock.activeCount, 1);

      final before = notifications;
      req.dispose();
      expect(clock.activeCount, 0);
      clock.advance(const Duration(milliseconds: 500));
      inFlight.complete('late');
      await _flush();
      expect(parkedRan, isFalse);
      expect(notifications, before);
    });
  });

  group('RoutingExplainClient', () {
    test('sync peek hits LRU cache (capacity 32) and promotes recently used entries', () async {
      final backend = _ControlledExplain();
      final client = RoutingExplainClient(backend);

      expect(client.peekDescribe('d0'), isNull);
      final first = await client.routingDescribe('d0');
      expect(client.peekDescribe('d0'), first);
      expect(await client.routingDescribe('d0'), first);
      expect(backend.started, ['describe:d0']);

      for (var i = 1; i < 32; i++) {
        await client.routingDescribe('d$i');
      }
      // Touch d0 via peek so d1 becomes LRU and is evicted by d32.
      expect(client.peekDescribe('d0'), first);
      await client.routingDescribe('d32');
      expect(client.peekDescribe('d0'), first);
      expect(client.peekDescribe('d1'), isNull);
      expect(client.peekDescribe('d2'), isNotNull);
      expect(client.peekDescribe('d32'), isNotNull);

      const files = GeoFilePaths(sites: '/s.dat');
      final ov = await client.routingOverview(profile: '{}', files: files);
      final chk = await client.routingCheck(profile: '{}', files: files, target: 'example.com');
      final lists = await client.routingLists(files);
      final entries = await client.routingEntries(files, 'geosite:yt');
      expect(client.peekOverview(profile: '{}', files: files), ov);
      expect(client.peekCheck(profile: '{}', files: files, target: 'example.com'), chk);
      expect(client.peekLists(files), lists);
      expect(client.peekEntries(files, 'geosite:yt'), entries);

      // Cached null for non-list rule skips backend on repeat.
      expect(await client.routingEntries(files, 'domain:ru'), isNull);
      final callsBefore = backend.started.length;
      expect(await client.routingEntries(files, 'domain:ru'), isNull);
      expect(backend.started.length, callsBefore);
    });

    test('deduplicates identical in-flight requests and serializes distinct calls FIFO', () async {
      final backend = _ControlledExplain();
      final client = RoutingExplainClient(backend);
      final g1 = backend.gate('overview:p1');
      final g2 = backend.gate('check:example.com');
      final g3 = backend.gate('describe:domain:ru');

      final f1a = client.routingOverview(profile: 'p1');
      final f1b = client.routingOverview(profile: 'p1');
      final f2 = client.routingCheck(profile: 'p1', target: 'example.com');
      final f3a = client.routingDescribe('domain:ru');
      final f3b = client.routingDescribe('domain:ru');

      await _flush();
      expect(backend.started, ['overview:p1']);
      expect(backend.active, 1);

      g1.complete();
      final (r1a, r1b) = await (f1a, f1b).wait;
      expect(r1a, r1b);
      await _flush();
      // Cache hit for p1 resolves immediately even while check is running.
      expect(backend.started, ['overview:p1', 'check:example.com']);
      expect(await client.routingOverview(profile: 'p1'), r1a);

      g2.complete();
      await f2;
      await _flush();
      expect(backend.started, ['overview:p1', 'check:example.com', 'describe:domain:ru']);

      g3.complete();
      final (r3a, r3b) = await (f3a, f3b).wait;
      expect(r3a, r3b);
      expect((backend.maxActive, backend.active), (1, 0));
    });

    test('caches invalid_routing per key, never caches native_unavailable or unexpected errors', () async {
      final backend = _ControlledExplain();
      final client = RoutingExplainClient(backend);
      var failUnavailable = true, failUnexpected = true;
      backend.failWith = (op, id) => switch (id) {
        '{bad' => PlatformException(code: 'invalid_routing'),
        'unavail' when failUnavailable => PlatformException(code: 'native_unavailable'),
        'boom' when failUnexpected => StateError('unexpected'),
        _ => null,
      };

      await expectLater(
        client.routingOverview(profile: '{bad'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_routing')),
      );
      expect(client.peekOverview(profile: '{bad'), isNull);
      await expectLater(
        client.routingOverview(profile: '{bad'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'invalid_routing')),
      );
      expect(backend.started, ['overview:{bad']);

      await expectLater(
        client.routingOverview(profile: 'unavail'),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable')),
      );
      failUnavailable = false;
      expect(await client.routingOverview(profile: 'unavail'), isNotNull);
      expect(backend.started.where((s) => s == 'overview:unavail').length, 2);

      await expectLater(client.routingDescribe('boom'), throwsStateError);
      failUnexpected = false;
      expect(await client.routingDescribe('boom'), const RuleMeaning(form: RuleMeaningForm.domain, domain: 'boom'));
      expect(backend.started.where((s) => s == 'describe:boom').length, 2);

      var failPresets = true;
      backend.failWith = (op, _) => op == 'presets' && failPresets
          ? PlatformException(code: 'native_unavailable')
          : null;
      expect(client.peekPresets(), isNull);
      await expectLater(
        client.routingPresets(),
        throwsA(isA<PlatformException>().having((e) => e.code, 'code', 'native_unavailable')),
      );
      expect(client.peekPresets(), isNull);
      failPresets = false;
      final loaded = await client.routingPresets();
      expect(client.peekPresets(), loaded);
      expect(await client.routingPresets(), loaded);
      expect(backend.started.where((s) => s == 'presets:').length, 2);
    });

    test('clearCache prevents stale write while keeping single-flight FIFO; composes with LatestRequest', () async {
      final backend = _ControlledExplain();
      final client = RoutingExplainClient(backend);
      final gate = backend.gate('describe:ru');
      final oldCall = client.routingDescribe('ru');
      await _flush();

      client.clearCache();
      final freshCall = client.routingDescribe('ru');
      await _flush();
      expect(backend.started, ['describe:ru']);
      gate.complete();
      await (oldCall, freshCall).wait;
      expect(backend.started, ['describe:ru', 'describe:ru']);
      expect(backend.maxActive, 1);

      final clock = _FakeClock();
      final fake = StandaloneFakeRoutingExplain();
      final fixtureClient = RoutingExplainClient(fake);
      final req = LatestRequest<RuleMeaning>(startTimer: clock.start);
      addTearDown(req.dispose);
      req.ask('domain:ru', () => fixtureClient.routingDescribe('domain:ru'));
      clock.advance(const Duration(milliseconds: 50));
      req.ask('full:example.com', () => fixtureClient.routingDescribe('full:example.com'));
      clock.advance(const Duration(milliseconds: 150));
      await _flush();
      expect(fake.explainCalls.length, 1);
      expect(req.value, const RuleMeaning(form: RuleMeaningForm.full, name: 'example.com'));
      expect(fixtureClient.peekDescribe('full:example.com'), req.value);
    });
  });
}
