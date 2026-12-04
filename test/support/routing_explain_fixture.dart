import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/platform_services.dart';
import 'package:elarni/routing_explain.dart';

/// Placeholder paths matching `native/elarni-domain/tests/fixtures/routing_explain.json`.
const routingExplainFixtureFiles = GeoFilePaths(sites: '@sites', networks: '@networks');

typedef RoutingExplainFixtureCase = ({
  String name,
  String operation,
  Map<String, Object?> payload,
  Map<String, Object?> response,
});

/// Golden routing-explain fixture backed by
/// `native/elarni-domain/tests/fixtures/routing_explain.json`.
final class RoutingExplainFixture {
  RoutingExplainFixture._(this.cases, this._byKey);
  static final RoutingExplainFixture shared = RoutingExplainFixture.load();

  factory RoutingExplainFixture.load([
    String path = 'native/elarni-domain/tests/fixtures/routing_explain.json',
  ]) {
    final decoded = jsonDecode(File(path).readAsStringSync()) as Map<String, Object?>;
    final cases = <RoutingExplainFixtureCase>[];
    final byKey = <String, RoutingExplainFixtureCase>{};
    for (final raw in decoded['cases']! as List<Object?>) {
      final item = raw! as Map<String, Object?>;
      final entry = (
        name: item['name']! as String,
        operation: item['operation']! as String,
        payload: Map<String, Object?>.from(item['payload']! as Map),
        response: Map<String, Object?>.from(item['response']! as Map),
      );
      final key = canonicalExplainRequestKey(entry.operation, entry.payload);
      if (byKey.containsKey(key)) throw StateError('Duplicate fixture key: ${entry.name}');
      cases.add(entry);
      byKey[key] = entry;
    }
    return RoutingExplainFixture._(List.unmodifiable(cases), byKey);
  }

  final List<RoutingExplainFixtureCase> cases;
  final Map<String, RoutingExplainFixtureCase> _byKey;

  Map<String, Object?>? lookup(String operation, Map<String, Object?> payload) =>
      _byKey[canonicalExplainRequestKey(operation, payload)]?.response;
}

typedef RoutingExplainHandler =
    FutureOr<Map<String, Object?>?> Function(String operation, Map<String, Object?> payload);

/// Replays [RoutingExplainFixture] by exact `(operation, payload)` without a
/// native library; unknown requests fail the test loudly.
mixin FakeRoutingExplain implements RoutingExplain {
  RoutingExplainFixture get explainFixture => RoutingExplainFixture.shared;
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
    return explainFixture.lookup(operation, payload) ??
        (throw StateError('Unexpected routing explain request: $operation ${jsonEncode(payload)}'));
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
}

/// Standalone [RoutingExplain] fake for widgets and tests built without [FakeTunnelControl].
final class StandaloneFakeRoutingExplain with FakeRoutingExplain {
  StandaloneFakeRoutingExplain({
    RoutingExplainFixture? fixture,
    RoutingExplainHandler? handler,
    Future<void> Function(String operation, Map<String, Object?> payload)? gate,
  }) : _fixture = fixture {
    explainHandler = handler;
    explainGate = gate;
  }
  final RoutingExplainFixture? _fixture;
  @override
  RoutingExplainFixture get explainFixture => _fixture ?? RoutingExplainFixture.shared;
}

/// Canonical JSON key for `(operation, payload)`, normalizing Rust's serde defaults
/// while preserving any mismatch or unknown field.
String canonicalExplainRequestKey(String operation, Map<String, Object?> payload) {
  final normalized = Map<String, Object?>.of(payload);
  final rawFiles = normalized.remove('files');
  if (rawFiles is Map) {
    final files = <String, Object?>{
      for (final MapEntry(:key, :value) in rawFiles.entries)
        if (key is String && value is String && value.isNotEmpty)
          key: value
        else if (key is! String || (key != 'sites' && key != 'networks') || (value != null && value != ''))
          '$key': value,
    };
    if (files.isNotEmpty) normalized['files'] = files;
  } else if (rawFiles != null) {
    normalized['files'] = rawFiles;
  }
  switch (operation) {
    case 'routingOverview':
      normalized.putIfAbsent('serverCarriesUdp', () => true);
    case 'routingCheck':
      if (normalized['profile'] == null) normalized.remove('profile');
      final rawRoutes = normalized['routes'];
      if (rawRoutes == null) {
        normalized.remove('routes');
      } else if (rawRoutes is Map) {
        normalized['routes'] = <String, Object?>{
          'included': const <Object?>[], 'excluded': const <Object?>[], 'includeAll': false,
          for (final MapEntry(:key, :value) in rawRoutes.entries) '$key': value,
        };
      }
    case 'routingEntries':
      normalized.putIfAbsent('limit', () => 4);
  }
  return jsonEncode([operation, _sortKeys(normalized)]);
}

Object? _sortKeys(Object? value) => switch (value) {
  final Map map => {
    for (final k in map.keys.map((k) => '$k').toList()..sort()) k: _sortKeys(map[k]),
  },
  final List list => [for (final item in list) _sortKeys(item)],
  _ => value,
};
