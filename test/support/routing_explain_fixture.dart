import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:elarni/platform_services.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_rules_editor.dart' show validIpTarget;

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

typedef RoutePlanFixtureCase = ({
  String name,
  Map<String, Object?> payload,
  Map<String, Object?> response,
});

/// Golden `routePlan` v1 fixture backed by
/// `native/elarni-domain/tests/fixtures/route_plans.json`.
final class RoutePlanFixture {
  RoutePlanFixture._(this.cases, this._byKey);
  static final RoutePlanFixture shared = RoutePlanFixture.load();

  factory RoutePlanFixture.load([
    String path = 'native/elarni-domain/tests/fixtures/route_plans.json',
  ]) {
    final decoded = jsonDecode(File(path).readAsStringSync()) as Map<String, Object?>;
    final cases = <RoutePlanFixtureCase>[];
    final byKey = <String, RoutePlanFixtureCase>{};
    for (final raw in decoded['cases']! as List<Object?>) {
      final item = raw! as Map<String, Object?>;
      final entry = (
        name: item['name']! as String,
        payload: Map<String, Object?>.from(item['payload']! as Map),
        response: Map<String, Object?>.from(item['response']! as Map),
      );
      final key = canonicalRoutePlanRequestKey(entry.payload);
      if (byKey.containsKey(key)) throw StateError('Duplicate routePlan fixture key: ${entry.name}');
      cases.add(entry);
      byKey[key] = entry;
    }
    return RoutePlanFixture._(List.unmodifiable(cases), byKey);
  }

  final List<RoutePlanFixtureCase> cases;
  final Map<String, RoutePlanFixtureCase> _byKey;

  Map<String, Object?>? lookup(Map<String, Object?> payload) {
    var hit = _byKey[canonicalRoutePlanRequestKey(payload)]?.response;
    if (hit == null &&
        const {'windows', 'linux'}.contains(payload['platform']) &&
        payload['blockWithoutVpn'] == true &&
        payload['keepDiscovery'] == true) {
      hit = _byKey[canonicalRoutePlanRequestKey({...payload, 'keepDiscovery': false})]?.response;
    }
    return hit == null ? null : jsonDecode(jsonEncode(hit)) as Map<String, Object?>;
  }

  /// Synchronous domain stand-in for `DesktopProxy(domainSync: ...)` unit tests.
  Map<String, Object?> domain(String operation, Map<String, Object?> payload) {
    if (operation == 'routePlan') {
      return lookup(payload) ??
          (throw StateError('Unexpected routePlan request: ${jsonEncode(payload)}'));
    }
    throw StateError('Unexpected domainSync operation in RoutePlanFixture: $operation');
  }
}

/// Canonical JSON key for a `routePlan` v1 request, normalizing Rust's serde
/// defaults while preserving any mismatch or unknown field.
String canonicalRoutePlanRequestKey(Map<String, Object?> payload) {
  final normalized = <String, Object?>{
    'excludedRoutes': const <Object?>[],
    'includeAllNetworks': false,
    'blockWithoutVpn': false,
    'hideVpnIcon': false,
    'keepDiscovery': false,
    'enforceRoutes': false,
    ...payload,
  };
  return jsonEncode(_sortKeys(normalized));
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
    if (operation == 'routePlan') {
      return RoutePlanFixture.shared.lookup(payload) ??
          (throw StateError('Unexpected routePlan request: ${jsonEncode(payload)}'));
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

const _fixtureSiteEntries = {
  'win-spy': ['c.msn.com', 'telemetry.microsoft.com'], 'torrent': ['rutracker.org'],
  'category-ads': ['ads.example', 'adservice'], 'category-ru': ['yandex.ru', 'vk.com'],
  'whitelist': ['1c.ru', 'hh.ru'], 'private': ['localhost', 'local'],
  'youtube': ['yt.be', 'youtu.be', 'ytimg.com', 'youtube.ru', 'youtube.com'],
  'telegram': ['t.me', 'telegram.org'], 'twitch': ['twitch.tv'],
  'video': ['video.com', 'video.ru', 'cdn.video.ru', 'mail.org'],
  'ruonly': ['shop.ru', r'^x\d+\.ru$'], 'google': ['google.cn', 'gstatic.cn', 'Mail.Google.COM'],
};
const _fixtureNetworkEntries = {
  'direct': ['77.88.0.0/18', '2.26.8.0/24'],
  'private': ['10.0.0.0/8', '192.168.0.0/16', 'fc00::/7'],
  'ru': ['77.88.0.0/18'], 'cloudflare': ['1.1.1.0/24', '104.16.0.0/13'],
};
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

({String kind, String code, bool inverted})? _parseFixtureList(String rule) {
  final text = rule.trim();
  if (text.startsWith('geosite:')) {
    final code = text.substring(8).split('@').first.toLowerCase();
    return code.isEmpty ? null : (kind: 'sites', code: code, inverted: false);
  }
  final body = text.replaceFirst(RegExp('^!+'), '');
  if (!body.startsWith('geoip:')) return null;
  final lead = text.length - body.length, rest = body.substring(6);
  final bare = rest.replaceFirst(RegExp('^!+'), ''), code = bare.split('@').first.toLowerCase();
  return code.isEmpty ? null : (kind: 'networks', code: code, inverted: ((lead + rest.length - bare.length) & 1) == 1);
}

bool _cidrContains(String cidr, String ip) {
  final parts = cidr.split('/');
  final net = InternetAddress.tryParse(parts[0]), addr = InternetAddress.tryParse(ip);
  if (net == null || addr == null || net.type != addr.type) return false;
  final bits = parts.length == 1 ? net.rawAddress.length * 8 : int.tryParse(parts[1]) ?? -1;
  if (bits < 0 || bits > net.rawAddress.length * 8) return false;
  for (var i = 0; i < bits ~/ 8; i++) { if (net.rawAddress[i] != addr.rawAddress[i]) return false; }
  final rem = bits % 8;
  return rem == 0 || (net.rawAddress[bits ~/ 8] & ((0xff << (8 - rem)) & 0xff)) == (addr.rawAddress[bits ~/ 8] & ((0xff << (8 - rem)) & 0xff));
}

Map<String, Object?> _fixtureDescribe(String rule, bool hasSites, bool hasNets) {
  final text = rule.trim();
  if (RegExp(r'^https?://', caseSensitive: false).hasMatch(text)) return {'schemaVersion': 1, 'form': 'managedList', 'url': text, 'matchMode': 'subdomains'};
  if (_parseFixtureList(text) case (:final kind, :final code, :final inverted)) {
    final read = kind == 'sites' ? hasSites : hasNets;
    final entries = read ? (kind == 'sites' ? _fixtureSiteEntries[code] : _fixtureNetworkEntries[code]) : null;
    return {'schemaVersion': 1, 'form': 'list', 'kind': kind, 'code': code, 'inverted': inverted, 'state': !read ? 'unread' : entries == null ? 'missing' : 'read', 'count': entries?.length, 'examples': entries?.take(4).toList() ?? <String>[]};
  }
  final slash = text.indexOf('/'), host = slash < 0 ? text : text.substring(0, slash), pct = host.indexOf('%');
  final isNet = text.startsWith('!') || RegExp('^(geoip|ext-ip):', caseSensitive: false).hasMatch(text) ||
      InternetAddress.tryParse(host) != null || (pct > 0 && pct + 1 < host.length && InternetAddress.tryParse(host.substring(0, pct))?.type == InternetAddressType.IPv6);
  if (isNet) {
    final inv = text.startsWith('!'), net = text.replaceFirst(RegExp('^!+'), '');
    if (RegExp('^(ext|ext-ip):', caseSensitive: false).hasMatch(net)) return {'schemaVersion': 1, 'form': 'extFile', 'file': net.split(':').elementAtOrNull(1) ?? '', 'kind': 'networks'};
    final valid = validIpTarget(text);
    return inv ? {'schemaVersion': 1, 'form': 'notNetwork', 'network': net, 'valid': valid}
        : net.contains('/') ? {'schemaVersion': 1, 'form': 'network', 'network': net, 'valid': valid}
        : {'schemaVersion': 1, 'form': 'address', 'address': net, 'valid': valid};
  }
  final c = text.indexOf(':'), pre = c < 0 ? '' : text.substring(0, c), val = c < 0 ? text : text.substring(c + 1), bare = val.replaceFirst(RegExp(r'^\.'), '');
  return switch (pre) {
    'ext' || 'ext-site' || 'ext-domain' => {'schemaVersion': 1, 'form': 'extFile', 'file': val.split(':').first, 'kind': 'sites'},
    'regexp' => {'schemaVersion': 1, 'form': 'regexp', 'pattern': val},
    'domain' when !bare.contains('.') => {'schemaVersion': 1, 'form': 'tld', 'tld': bare},
    'domain' => {'schemaVersion': 1, 'form': 'domain', 'domain': bare},
    'full' => {'schemaVersion': 1, 'form': 'full', 'name': val},
    'keyword' => {'schemaVersion': 1, 'form': 'keyword', 'keyword': val},
    'dotless' => {'schemaVersion': 1, 'form': 'dotless', 'value': val},
    _ => {'schemaVersion': 1, 'form': 'plain', 'text': text, 'suggestion': _sitePrefixes.contains(pre) ? null : 'domain:$text'},
  };
}

Map<String, Object?> _fixtureEntries(String rule, bool hasSites, bool hasNets, int limit) {
  final list = _parseFixtureList(rule);
  if (list == null) throw PlatformException(code: 'not_a_list_rule');
  if (!(list.kind == 'sites' ? hasSites : hasNets)) return {'schemaVersion': 1, 'unread': true};
  final entries = list.kind == 'sites' ? _fixtureSiteEntries[list.code] : _fixtureNetworkEntries[list.code];
  return entries == null
      ? {'schemaVersion': 1, 'kind': list.kind, 'code': list.code, 'inverted': list.inverted, 'missing': true, 'count': 0, 'examples': <String>[]}
      : {'schemaVersion': 1, 'kind': list.kind, 'code': list.code, 'inverted': list.inverted, 'missing': false, 'count': entries.length, 'examples': entries.take(limit).toList()};
}

Map<String, Object?> _fixtureCheck(Map<String, Object?> payload, bool hasSites, bool hasNets) {
  final rawProfile = payload['profile'];
  Map<String, Object?> p = const {};
  if (rawProfile != null) {
    if (rawProfile is! String) throw PlatformException(code: 'invalid_routing');
    final Object? decoded;
    try { decoded = jsonDecode(rawProfile); } on FormatException { throw PlatformException(code: 'invalid_routing'); }
    if (decoded is! Map) throw PlatformException(code: 'invalid_routing');
    p = Map<String, Object?>.from(decoded);
  }
  final target = '${payload['target'] ?? ''}'.trim().toLowerCase(), isAddr = InternetAddress.tryParse(target) != null;
  if (!isAddr && (target.isEmpty || !RegExp(r'^[a-z0-9.-]+$').hasMatch(target))) {
    return {'schemaVersion': 1, 'target': null, 'outsideVpn': false, 'action': null, 'hit': null, 'alsoMatch': <Object?>[], 'unchecked': <String>[], 'note': null, 'uncertain': false};
  }
  List<String> strs(String k) => [if (p[k] case final List items) for (final i in items) if (i is String && i.trim().isNotEmpty) i.trim()];
  final rawOrder = '${p['RouteOrder'] ?? ''}'.trim().toLowerCase();
  final order = (_validOrders.contains(rawOrder) ? rawOrder : 'block-proxy-direct').split('-');
  const keyOf = {'block': 'Block', 'direct': 'Direct', 'proxy': 'Proxy'};
  final fallback = p['GlobalProxy'] == null || p['GlobalProxy'] == true || p['GlobalProxy'] == 'true';
  final strategy = switch ('${p['DomainStrategy'] ?? ''}'.trim()) { 'AsIs' => 'AsIs', 'IPOnDemand' => 'IPOnDemand', _ => 'IPIfNonMatch' };
  bool match(String rule) {
    if (!isAddr) {
      if (_parseFixtureList(rule) case (:final kind, :final code, inverted: _) when kind == 'sites') {
        return (_fixtureSiteEntries[code] ?? const []).any((d) => target == d.toLowerCase() || target.endsWith('.${d.toLowerCase()}'));
      }
      final c = rule.indexOf(':'), pre = c < 0 ? '' : rule.substring(0, c), val = (c < 0 ? rule : rule.substring(c + 1)).toLowerCase(), bare = val.replaceFirst(RegExp(r'^\.'), '');
      return switch (pre) { 'domain' => target == bare || target.endsWith('.$bare'), 'full' => target == val, 'keyword' => target.contains(val), _ => !_sitePrefixes.contains(pre) && target.contains(rule.toLowerCase()) };
    }
    if (_parseFixtureList(rule) case (:final kind, :final code, :final inverted) when kind == 'networks') {
      final matched = (_fixtureNetworkEntries[code] ?? const []).any((n) => _cidrContains(n, target));
      return inverted ? !matched : matched;
    }
    final inv = rule.startsWith('!'), matched = _cidrContains(rule.replaceFirst(RegExp('^!+'), ''), target);
    return inv ? !matched : matched;
  }
  Map<String, Object?>? hit;
  final also = <Map<String, Object?>>[], unchecked = <String>[], uncheckedA = <String>[], ipA = <String>[], earlierIpA = <String>[];
  for (final action in order) {
    final sites = strs('${keyOf[action]}Sites'), ips = strs('${keyOf[action]}Ip'), groupUnchecked = <String>[];
    var groupHit = false;
    for (final rule in isAddr ? ips : sites) {
      final list = _parseFixtureList(rule);
      if ((list != null && !(list.kind == 'sites' ? hasSites : hasNets)) || RegExp('^(ext|ext-ip|ext-site|ext-domain):', caseSensitive: false).hasMatch(rule.replaceFirst(RegExp('^!+'), ''))) {
        if (hit == null) groupUnchecked.add(rule);
      } else if (match(rule)) {
        groupHit = true;
        if (hit == null) { hit = {'action': action, 'rule': rule}; }
        else if (hit['action'] != action && !also.any((e) => e['action'] == action)) { also.add({'action': action, 'rule': rule}); }
        break;
      }
    }
    if (!groupHit && groupUnchecked.isNotEmpty) { unchecked.addAll(groupUnchecked); uncheckedA.add(action); }
    if (ips.isNotEmpty) { ipA.add(action); if (hit == null) earlierIpA.add(action); }
  }
  if (!isAddr && hit == null && p['ManagedSources'] is List) {
    for (final s in p['ManagedSources']! as List) {
      if (s case {'url': final String u, 'destination': final String d} when keyOf.containsKey(d) && u.trim().isNotEmpty) { unchecked.add(u.trim()); uncheckedA.add(d); }
    }
  }
  final action = hit?['action'] as String? ?? (fallback ? 'proxy' : 'direct');
  final note = isAddr || strategy == 'AsIs' ? null : hit == null && ipA.isNotEmpty ? 'addressNext' : hit != null && strategy == 'IPOnDemand' && earlierIpA.isNotEmpty ? 'addressFirst' : null;
  final uncertain = uncheckedA.any((a) => a != action) || (note == 'addressFirst' && earlierIpA.any((a) => a != action)) || (note == 'addressNext' && ipA.any((a) => a != action));
  return {'schemaVersion': 1, 'target': isAddr ? {'address': target} : {'name': target}, 'outsideVpn': false, 'action': action, 'hit': hit, 'alsoMatch': also, 'unchecked': unchecked, 'note': note, 'uncertain': uncertain};
}

/// Opt-in [RoutingExplainHandler] for editor widget tests whose edits produce
/// dynamic draft profiles/rules not present verbatim in [RoutingExplainFixture.shared].
/// Never installed by default on [FakeRoutingExplain].
Map<String, Object?>? editorDraftOverview(String operation, Map<String, Object?> payload) {
  if (operation != 'routingOverview' && RoutingExplainFixture.shared.lookup(operation, payload) != null) return null;
  final files = payload['files'] is Map ? payload['files']! as Map : const {};
  final hasSites = files['sites'] == '@sites', hasNets = files['networks'] == '@networks';
  switch (operation) {
    case 'routingLists':
      final golden = RoutingExplainFixture.shared.cases.singleWhere((c) => c.name == 'lists: read site and network files').response;
      return {'schemaVersion': 1, 'sites': hasSites ? golden['sites'] : null, 'networks': hasNets ? golden['networks'] : null};
    case 'routingEntries': return _fixtureEntries('${payload['rule'] ?? ''}', hasSites, hasNets, payload['limit'] as int? ?? 4);
    case 'routingDescribe': return _fixtureDescribe('${payload['rule'] ?? ''}', hasSites, hasNets);
    case 'routingCheck': return _fixtureCheck(payload, hasSites, hasNets);
    case 'routingOverview': break;
    default: return null;
  }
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
        'list': {'kind': 'sites', 'code': code, 'count': hasSites ? _fixtureSiteEntries[code]?.length : null},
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
        'list': {'kind': 'networks', 'code': code, 'count': hasNets ? _fixtureNetworkEntries[code]?.length : null},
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
  // A resolver's view, as routing_explain.rs words it.
  Map<String, Object?>? view(String rawType, String url, String ip, bool first, String answers,
      List<Map<String, Object?>> sites, List<String> lists) {
    final type = rawType.toLowerCase() == 'dou' ? 'DoU' : 'DoH';
    final addr = type == 'DoH' ? url : ip;
    if (addr.isEmpty && ip.isEmpty) return null;
    final host = type == 'DoH' ? (Uri.tryParse(addr)?.host ?? addr) : ip;
    final forced = first && type == 'DoU' && udp;
    final route = forced
        ? 'proxy'
        : (host == '77.88.8.8' || ip == '77.88.8.8') && directHasList && hasNets
        ? 'direct'
        : fallback ? 'proxy' : 'direct';
    return {
      'type': type, 'address': addr.isEmpty ? ip : addr, 'host': host.isEmpty ? ip : host, 'route': route,
      'forced': forced, 'answers': answers, 'sites': sites, 'lists': lists,
    };
  }
  final resolvers = <Map<String, Object?>>[];
  Map<String, Object?>? system;
  if (p['DnsLookups'] case {'Resolvers': final List rows} && final Map lookups) {
    final ids = <String, String>{
      if (p['ManagedSources'] case final List sources)
        for (final s in sources)
          if (s case {'id': final String id, 'url': final String url, 'destination': 'dns'}) id: url.trim(),
    };
    for (final (index, row) in rows.whereType<Map>().indexed) {
      final domains = row['Domains'] is List ? [for (final d in row['Domains'] as List) '$d'] : null;
      final named = [for (final id in (row['Lists'] as List? ?? const [])) ?ids['$id']];
      if (view('${row['Type'] ?? ''}', '${row['Url'] ?? ''}'.trim(), '${row['IP'] ?? ''}'.trim(), index == 0,
          domains == null ? 'all' : domains.isEmpty && named.isEmpty ? 'none' : 'sites',
          [for (final d in domains ?? const <String>[]) siteView(d)], named) case final v?) {
        resolvers.add(v);
      }
    }
    if (lookups['SystemDomains'] case final List names) system = {'names': [for (final n in names) '$n']};
  } else {
    String ip(String role) => '${p['${role}DNSIP'] ?? p['${role}DNSIp'] ?? p['${role}Dns'] ?? ''}'.trim();
    final explicitDns = p['DomesticDNSDomains'] is List;
    final dnsSites = explicitDns ? [for (final s in strs('DomesticDNSDomains')) siteView(s)] : <Map<String, Object?>>[];
    final secondAnswers = dnsSites.isNotEmpty || dnsLists.isNotEmpty ? 'sites' : explicitDns ? 'none' : 'all';
    if (view('${p['RemoteDNSType'] ?? ''}', '${p['RemoteDNSDomain'] ?? ''}'.trim(), ip('Remote'), true, 'all',
        const [], const []) case final r?) {
      resolvers.add(r);
    }
    if (view('${p['DomesticDNSType'] ?? ''}', '${p['DomesticDNSDomain'] ?? ''}'.trim(), ip('Domestic'), false,
        secondAnswers, dnsSites, secondAnswers == 'sites' ? dnsLists : const []) case final d?) {
      resolvers.add(d);
    }
  }
  final hosts = <Map<String, Object?>>[
    if (p['DnsHosts'] case final Map h)
      for (final k in h.keys.map((e) => '$e').toList()..sort((a, b) => a.toLowerCase().compareTo(b.toLowerCase())))
        if (k.trim().isNotEmpty && '${h[k]}'.trim().isNotEmpty)
          {'name': k.trim().toLowerCase(), 'address': '${h[k]}'.trim(), 'wildcard': k.trim().startsWith('*.')},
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
      'system': system,
      'hosts': hosts,
      'fakeDns': p['FakeDNS'] == true || p['FakeDNS'] == 'true' || p['FakeDns'] == true || p['FakeDns'] == 'true',
    },
  };
}
