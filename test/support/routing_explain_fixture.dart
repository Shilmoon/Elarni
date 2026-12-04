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

const _fixtureSiteCounts = {
  'win-spy': 2, 'torrent': 1, 'category-ads': 2, 'category-ru': 2,
  'whitelist': 2, 'private': 2, 'youtube': 5, 'telegram': 2,
  'twitch': 1, 'video': 4, 'ruonly': 2, 'google': 3,
};
const _fixtureNetworkCounts = {'direct': 2, 'private': 3, 'ru': 1, 'cloudflare': 2};
const _fixtureBrands = {
  'cloudflare': 'Cloudflare', 'google': 'Google', 'telegram': 'Telegram',
  'twitch': 'Twitch', 'youtube': 'YouTube',
};
const _validOrders = {
  'block-direct-proxy', 'block-proxy-direct', 'direct-block-proxy',
  'direct-proxy-block', 'proxy-block-direct', 'proxy-direct-block',
};
const _sitePrefixes = {
  'geosite', 'ext', 'ext-site', 'ext-domain', 'regexp', 'domain', 'full', 'keyword', 'dotless',
};

/// Opt-in [RoutingExplainHandler] for editor widget tests whose edits produce
/// dynamic draft profiles not present verbatim in [RoutingExplainFixture.shared].
/// Never installed by default on [FakeRoutingExplain].
Map<String, Object?>? editorDraftOverview(String operation, Map<String, Object?> payload) {
  if (operation != 'routingOverview') return null;
  final rawProfile = payload['profile'];
  if (rawProfile is! String) throw PlatformException(code: 'invalid_routing');
  final Object? decoded;
  try {
    decoded = jsonDecode(rawProfile);
  } on FormatException {
    throw PlatformException(code: 'invalid_routing');
  }
  if (decoded is! Map) throw PlatformException(code: 'invalid_routing');
  final p = Map<String, Object?>.from(decoded);
  final files = payload['files'] is Map ? payload['files']! as Map : const {};
  final hasSites = files['sites'] == '@sites', hasNets = files['networks'] == '@networks';
  final udp = payload['serverCarriesUdp'] != false;

  List<String> strs(String k) => [
    if (p[k] case final List items)
      for (final item in items) if (item is String && item.trim().isNotEmpty) item.trim(),
  ];
  Map<String, Object?> siteView(String rule) {
    final c = rule.indexOf(':');
    final pre = c < 0 ? '' : rule.substring(0, c).toLowerCase();
    final val = c < 0 ? rule : rule.substring(c + 1);
    if (pre == 'geosite' && val.isNotEmpty) {
      final code = val.split('@').first.toLowerCase();
      final label = code == 'private'
          ? {'kind': 'private', 'value': 'private'}
          : _fixtureBrands.containsKey(val.toLowerCase())
          ? {'kind': 'brand', 'value': _fixtureBrands[val.toLowerCase()]!}
          : {'kind': 'list', 'value': val};
      return {
        'text': rule, 'field': 'sites', 'label': label, 'inverted': false, 'plain': false,
        'list': {'kind': 'sites', 'code': code, 'count': hasSites ? _fixtureSiteCounts[code] : null},
      };
    }
    if (pre == 'domain' && val.isNotEmpty) {
      final clean = val.replaceFirst(RegExp(r'^\.'), '');
      final label = !clean.contains('.')
          ? {'kind': 'tld', 'value': clean.toLowerCase()}
          : {'kind': 'site', 'value': clean};
      return {'text': rule, 'field': 'sites', 'label': label, 'list': null, 'inverted': false, 'plain': false};
    }
    if (pre == 'full' && val.isNotEmpty) {
      return {'text': rule, 'field': 'sites', 'label': {'kind': 'site', 'value': val}, 'list': null, 'inverted': false, 'plain': false};
    }
    return {
      'text': rule, 'field': 'sites', 'label': {'kind': 'raw', 'value': rule}, 'list': null,
      'inverted': false, 'plain': !_sitePrefixes.contains(pre) || val.isEmpty,
    };
  }
  Map<String, Object?> ipView(String rule) {
    final body = rule.replaceFirst(RegExp('^!+'), '');
    final leadBangs = rule.length - body.length;
    final c = body.indexOf(':');
    final pre = c < 0 ? '' : body.substring(0, c).toLowerCase();
    final val = c < 0 ? '' : body.substring(c + 1);
    if (pre == 'geoip' && val.isNotEmpty) {
      final clean = val.replaceFirst(RegExp('^!+'), '');
      final code = clean.toLowerCase();
      final inv = ((leadBangs + val.length - clean.length) & 1) == 1;
      final label = code == 'private'
          ? {'kind': 'private', 'value': 'private'}
          : RegExp(r'^[a-z]{2}$').hasMatch(code)
          ? {'kind': 'country', 'value': code.toUpperCase()}
          : _fixtureBrands.containsKey(code)
          ? {'kind': 'brand', 'value': _fixtureBrands[code]!}
          : {'kind': 'list', 'value': clean};
      return {
        'text': rule, 'field': 'ips', 'label': label, 'inverted': inv, 'plain': false,
        'list': {'kind': 'networks', 'code': code, 'count': hasNets ? _fixtureNetworkCounts[code] : null},
      };
    }
    return {'text': rule, 'field': 'ips', 'label': {'kind': 'raw', 'value': rule}, 'list': null, 'inverted': (leadBangs & 1) == 1, 'plain': false};
  }

  final rawOrder = '${p['RouteOrder'] ?? ''}'.trim().toLowerCase();
  final order = (_validOrders.contains(rawOrder) ? rawOrder : 'block-proxy-direct').split('-');
  final keyOf = const {'block': 'Block', 'direct': 'Direct', 'proxy': 'Proxy'};
  final fallback = p['GlobalProxy'] == null || p['GlobalProxy'] == true || p['GlobalProxy'] == 'true';
  final groups = <Map<String, Object?>>[];
  String? ruGroup, ytGroup;
  var hasIps = false;
  for (final action in order) {
    final sites = strs('${keyOf[action]}Sites'), ips = strs('${keyOf[action]}Ip');
    if (ips.isNotEmpty) hasIps = true;
    if (sites.contains('domain:ru')) ruGroup ??= action;
    if (sites.contains('geosite:youtube')) ytGroup ??= action;
    final rules = [for (final s in sites) siteView(s), for (final i in ips) ipView(i)];
    if (rules.isNotEmpty) groups.add({'action': action, 'rules': rules});
  }
  final managed = <Map<String, Object?>>[], dnsLists = <String>[];
  if (p['ManagedSources'] case final List sources) {
    for (final s in sources) {
      if (s case {'url': final String url, 'destination': final String dst} when url.trim().isNotEmpty) {
        if (dst == 'dns') dnsLists.add(url.trim());
        if (keyOf.containsKey(dst)) managed.add({'action': dst, 'url': url.trim()});
      }
    }
  }
  final directHasList = strs('DirectIp').contains('geoip:direct');
  Map<String, Object?>? resolver(String role, bool first) {
    final type = '${p['${role}DNSType'] ?? ''}'.toLowerCase() == 'dou' ? 'DoU' : 'DoH';
    final ip = '${p['${role}DNSIP'] ?? p['${role}DNSIp'] ?? p['${role}Dns'] ?? ''}'.trim();
    final addr = type == 'DoH' ? '${p['${role}DNSDomain'] ?? ''}'.trim() : ip;
    if (addr.isEmpty && ip.isEmpty) return null;
    final host = type == 'DoH' ? (Uri.tryParse(addr)?.host ?? addr) : ip;
    final forced = first && type == 'DoU' && udp;
    final route = forced
        ? 'proxy'
        : (host == '77.88.8.8' || ip == '77.88.8.8') && directHasList && hasNets
        ? 'direct'
        : fallback ? 'proxy' : 'direct';
    return {'role': role.toLowerCase(), 'type': type, 'address': addr.isEmpty ? ip : addr, 'host': host.isEmpty ? ip : host, 'route': route, 'forced': forced};
  }
  final resolvers = [
    if (resolver('Remote', true) case final r?) r,
    if (resolver('Domestic', false) case final d?) d,
  ];
  final explicitDns = p['DomesticDNSDomains'] is List;
  final dnsSites = explicitDns ? [for (final s in strs('DomesticDNSDomains')) siteView(s)] : <Map<String, Object?>>[];
  final secondAnswers = dnsSites.isNotEmpty || dnsLists.isNotEmpty ? 'sites' : explicitDns ? 'none' : 'fallback';
  final hosts = <Map<String, Object?>>[
    if (p['DnsHosts'] case final Map h)
      for (final k in h.keys.map((e) => '$e').toList()..sort((a, b) => a.toLowerCase().compareTo(b.toLowerCase())))
        if (k.trim().isNotEmpty && '${h[k]}'.trim().isNotEmpty) {'name': k.trim().toLowerCase(), 'address': '${h[k]}'.trim()},
  ];
  final overlaps = !hasSites && !hasNets
      ? null
      : hasSites && ruGroup != null && ytGroup != null && order.indexOf(ruGroup) < order.indexOf(ytGroup)
      ? [
          {
            'action': ytGroup, 'rule': 'geosite:youtube', 'sites': true, 'taken': 1, 'whole': 1,
            'checked': 5, 'complete': true, 'never': false,
            'examples': [{'item': 'youtube.ru', 'action': ruGroup, 'rule': 'domain:ru'}],
          },
        ]
      : <Map<String, Object?>>[];
  final strategy = switch ('${p['DomainStrategy'] ?? ''}'.trim()) {
    'AsIs' => 'AsIs', 'IPOnDemand' => 'IPOnDemand', _ => 'IPIfNonMatch',
  };
  return {
    'schemaVersion': 1, 'groups': groups, 'managed': managed, 'proxyFallback': fallback,
    'domainStrategy': strategy, 'networkNote': hasIps ? strategy : null, 'overlaps': overlaps,
    'dns': {
      'resolvers': resolvers,
      'second': resolvers.length >= 2 ? {'answers': secondAnswers, 'sites': dnsSites, 'lists': dnsLists} : null,
      'hosts': hosts,
      'fakeDns': p['FakeDNS'] == true || p['FakeDNS'] == 'true' || p['FakeDns'] == true || p['FakeDns'] == 'true',
    },
  };
}
