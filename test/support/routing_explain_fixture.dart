import 'dart:async';

import 'package:elarni/platform_services.dart';
import 'package:elarni/routing_explain.dart';

import 'live_domain.dart';

/// The geo files of `native/elarni-domain/tests/fixtures/routing_explain.json`.
const routingExplainFixtureFiles = GeoFilePaths(sites: '@sites', networks: '@networks');

Map<String, Object?> _withGeoFiles(Map<String, Object?> payload) => switch (payload['files']) {
  final Map files => {
    ...payload,
    'files': {
      for (final MapEntry(:key, :value) in files.entries)
        '$key': switch (value) {
          '@sites' => 'native/elarni-domain/tests/fixtures/explain_geosite.dat',
          '@networks' => 'native/elarni-domain/tests/fixtures/explain_geoip.dat',
          _ => value,
        },
    },
  },
  _ => payload,
};

final explainCases = fixtureCases('routing_explain.json');
final policyExplainCases = fixtureCases('routing_explain.json', key: 'policyCases');

final routingPresetsFixture = Map<String, Object?>.unmodifiable(
  liveDomain('routingPresets', const {}),
);

typedef RoutingExplainHandler =
    FutureOr<Map<String, Object?>?> Function(String operation, Map<String, Object?> payload);

/// Answers with the shared library and records what was asked;
/// [explainHandler] answers first, and [explainGate] holds a reply back.
mixin FakeRoutingExplain implements RoutingExplain {
  final List<({String operation, Map<String, Object?> payload})> explainCalls = [];
  RoutingExplainHandler? explainHandler;
  Future<void> Function(String operation, Map<String, Object?> payload)? explainGate;

  Future<Map<String, Object?>> _explain(String operation, Map<String, Object?> payload) async {
    explainCalls.add((operation: operation, payload: payload));
    if (explainGate case final gate?) await gate(operation, payload);
    if (explainHandler case final handler?) {
      final handled = await handler(operation, payload);
      if (handled != null) return handled;
    }
    return liveDomain(operation, _withGeoFiles(payload));
  }

  @override
  Future<RoutingOverviewData> routingOverview({
    required String profile,
    GeoFilePaths files = GeoFilePaths.none,
    bool serverCarriesUdp = true,
  }) async => RoutingOverviewData.fromMap(
    await _explain('routingOverview', routingOverviewPayload(
      profile: profile, files: files, serverCarriesUdp: serverCarriesUdp,
    )),
  );

  @override
  Future<RoutingCheckData> routingCheck({
    String? profile,
    GeoFilePaths files = GeoFilePaths.none,
    required String target,
    NetworkRoutes? routes,
  }) async => RoutingCheckData.fromMap(
    await _explain('routingCheck', routingCheckPayload(
      profile: profile, files: files, target: target, routes: routes,
    )),
  );

  @override
  Future<RoutingListsData> routingLists([GeoFilePaths files = GeoFilePaths.none]) async =>
      RoutingListsData.fromMap(await _explain('routingLists', routingListsPayload(files)));

  @override
  Future<RoutingEntriesData?> routingEntries(
    GeoFilePaths files, String rule, {int limit = 4}
  ) async {
    try {
      return RoutingEntriesData.fromMap(
        await _explain('routingEntries', routingEntriesPayload(files, rule, limit: limit)),
      );
    } on PlatformException catch (error) {
      if (error.code == 'not_a_list_rule') return null;
      rethrow;
    }
  }

  @override
  Future<RuleMeaning> routingDescribe(String rule, [GeoFilePaths files = GeoFilePaths.none]) async =>
      RuleMeaning.fromMap(await _explain('routingDescribe', routingDescribePayload(rule, files)));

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
  }) async => decodeRoutePlan(
    await _explain(
      'routePlan',
      routePlanPayload(
        platform: platform,
        includedRoutes: includedRoutes,
        excludedRoutes: excludedRoutes,
        includeAllNetworks: includeAllNetworks,
        blockWithoutVpn: blockWithoutVpn,
        hideVpnIcon: hideVpnIcon,
        keepDiscovery: keepDiscovery,
        enforceRoutes: enforceRoutes,
      ),
    ),
  );

  @override
  Future<DnsDraftData> dnsDraft({
    required Map<String, Object?> profile,
  }) async => DnsDraftData.fromMap(
    await _explain('dnsDraft', dnsDraftPayload(profile: profile)),
  );

  @override
  Future<DnsComposeData> dnsCompose(DnsComposeInput input) async =>
      DnsComposeData.fromMap(await _explain('dnsCompose', input.toMap()));
  @override
  Future<RoutingPresetsData> routingPresets() async =>
      RoutingPresetsData.fromMap(await _explain('routingPresets', const {}));
  @override
  Future<RoutingDraftNormalizeData> routingDraftNormalize(Map<String, Object?> profile) async =>
      RoutingDraftNormalizeData.fromMap(
        await _explain('routingDraft', routingDraftNormalizePayload(profile)),
      );

  @override
  Future<RoutingDraftDescribeData> routingDraftDescribe({
    required RoutingDraftState before,
    required RoutingDraftState after,
  }) async => RoutingDraftDescribeData.fromMap(
    await _explain('routingDraft', routingDraftDescribePayload(before: before, after: after)),
  );

  @override
  Future<RoutingDraftUndoData> routingDraftUndo({
    required RoutingDraftState before,
    required RoutingDraftState after,
    required String changeId,
  }) async => RoutingDraftUndoData.fromMap(
    await _explain(
      'routingDraft',
      routingDraftUndoPayload(before: before, after: after, changeId: changeId),
    ),
  );

  @override
  Future<RoutingDraftMatchPendingData> routingDraftMatchPending({
    required List<PendingResolverRow> previous,
    required List<PendingResolverRow> next,
  }) async => RoutingDraftMatchPendingData.fromMap(
    await _explain(
      'routingDraft',
      routingDraftMatchPendingPayload(previous: previous, next: next),
    ),
  );
}

/// Standalone [RoutingExplain] fake for widgets and tests built without [FakeTunnelControl].
final class StandaloneFakeRoutingExplain with FakeRoutingExplain {
  StandaloneFakeRoutingExplain({
    RoutingExplainHandler? handler,
    Future<void> Function(String operation, Map<String, Object?> payload)? gate,
  }) {
    explainHandler = handler;
    explainGate = gate;
  }
}
