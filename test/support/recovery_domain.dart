import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';

typedef RecoveryFixtureCase = ({
  String name,
  String operation,
  CatalogMap payload,
  CatalogMap response,
});

/// Golden fixture loader backed by
/// `native/elarni-domain/tests/fixtures/recovery_decisions.json`.
final class RecoveryDecisionsFixture {
  RecoveryDecisionsFixture._(this.cases, this._byKey);

  static final RecoveryDecisionsFixture shared = RecoveryDecisionsFixture.load();

  factory RecoveryDecisionsFixture.load([
    String path = 'native/elarni-domain/tests/fixtures/recovery_decisions.json',
  ]) {
    final decoded = jsonDecode(File(path).readAsStringSync()) as Map<String, Object?>;
    if (decoded['schemaVersion'] != 1) {
      throw FormatException('Unsupported fixture schemaVersion: ${decoded['schemaVersion']}');
    }
    final cases = <RecoveryFixtureCase>[];
    final byKey = <String, RecoveryFixtureCase>{};
    for (final raw in decoded['cases']! as List<Object?>) {
      final item = raw! as Map<String, Object?>;
      final entry = (
        name: item['name']! as String,
        operation: item['operation']! as String,
        payload: Map<String, Object?>.from(item['payload']! as Map),
        response: Map<String, Object?>.from(item['response']! as Map),
      );
      final key = canonicalRecoveryKey(entry.operation, entry.payload);
      if (byKey.containsKey(key)) {
        throw StateError('Duplicate fixture key: ${entry.name}');
      }
      cases.add(entry);
      byKey[key] = entry;
    }
    return RecoveryDecisionsFixture._(List.unmodifiable(cases), byKey);
  }

  final List<RecoveryFixtureCase> cases;
  final Map<String, RecoveryFixtureCase> _byKey;

  CatalogMap call(String operation, CatalogMap payload) =>
      _byKey[canonicalRecoveryKey(operation, payload)]?.response ??
      (throw StateError('Unexpected recoveryDecision request: $operation ${jsonEncode(payload)}'));
}

String canonicalRecoveryKey(String operation, CatalogMap payload) =>
    jsonEncode([operation, _canonicalize(payload)]);

Object? _canonicalize(Object? value) => switch (value) {
  final Map map => {
    for (final k in map.keys.map((k) => '$k').toList()..sort())
      k: _canonicalize(map[k]),
  },
  final List list => [for (final item in list) _canonicalize(item)],
  final int n => n.toDouble(),
  _ => value,
};

/// Golden fixture loader backed by
/// `native/elarni-domain/tests/fixtures/recovery_lifecycle.json`.
final class RecoveryLifecycleFixture {
  RecoveryLifecycleFixture._(this.cases, this._byKey);

  static final RecoveryLifecycleFixture shared = RecoveryLifecycleFixture.load();

  factory RecoveryLifecycleFixture.load([
    String path = 'native/elarni-domain/tests/fixtures/recovery_lifecycle.json',
  ]) {
    final decoded = jsonDecode(File(path).readAsStringSync()) as Map<String, Object?>;
    if (decoded['schemaVersion'] != 1) {
      throw FormatException('Unsupported fixture schemaVersion: ${decoded['schemaVersion']}');
    }
    final cases = <RecoveryFixtureCase>[];
    final byKey = <String, RecoveryFixtureCase>{};
    for (final raw in decoded['cases']! as List<Object?>) {
      final item = raw! as Map<String, Object?>;
      final entry = (
        name: item['name']! as String,
        operation: item['operation']! as String,
        payload: Map<String, Object?>.from(item['payload']! as Map),
        response: Map<String, Object?>.from(item['response']! as Map),
      );
      final key = canonicalRecoveryKey(entry.operation, entry.payload);
      if (byKey.containsKey(key)) {
        throw StateError('Duplicate fixture key: ${entry.name}');
      }
      cases.add(entry);
      byKey[key] = entry;
    }
    return RecoveryLifecycleFixture._(List.unmodifiable(cases), byKey);
  }

  final List<RecoveryFixtureCase> cases;
  final Map<String, RecoveryFixtureCase> _byKey;

  CatalogMap call(String operation, CatalogMap payload) =>
      _byKey[canonicalRecoveryKey(operation, payload)]?.response ??
      (throw StateError('Unexpected recoveryLifecycle request: $operation ${jsonEncode(payload)}'));
}

/// Pure-Dart stand-in for `recoveryDecision` and `recoveryLifecycle` used in
/// Flutter widget/unit tests when no compiled native `elarni_domain` library is
/// present (e.g. `scripts/check-tests flutter` running before `cargo build`).
/// Pinned 100% against `recovery_decisions.json` and `recovery_lifecycle.json`;
/// integration suites run live Rust FFI.
CatalogMap recoveryTestDomain(String operation, CatalogMap payload) {
  if (operation == 'recoveryLifecycle') {
    return switch (payload['op']) {
      'scheduleRetry' => _scheduleRetry(payload),
      'beginRetry' => _beginRetry(payload),
      'classifyHealth' => _classifyHealth(payload),
      'transition' => _transition(payload),
      final op => throw FormatException('Unknown recoveryLifecycle op: $op'),
    };
  }
  if (operation != 'recoveryDecision') {
    throw StateError('Unexpected operation for recoveryTestDomain: $operation');
  }
  return switch (payload['op']) {
    'round' => _round(payload),
    'observe' => _observe(payload),
    'recoveryOrder' => _recoveryOrder(payload),
    'recoveryCandidates' => _recoveryCandidates(payload),
    'choose' => _choose(payload),
    'tcp443' => _tcp443(payload),
    'planEditor' => _planEditor(payload),
    final op => throw FormatException('Unknown recoveryDecision op: $op'),
  };
}

CatalogMap _round(CatalogMap req) {
  final nodes = (req['nodes']! as List).cast<String>();
  final current = req['current'] as String?;
  final now = (req['now']! as num).toDouble();
  final cooldown = {
    for (final e in (req['cooldown']! as Map).entries)
      e.key as String: (e.value! as num).toDouble(),
  };
  final invalid = ((req['invalid'] as List?) ?? const []).cast<String>().toSet();
  final rotation = (req['rotation']! as num).toInt();
  final resumeAt = req['resumeAt'] as String?;
  final eligible = [
    for (final id in nodes)
      if (!invalid.contains(id) && (cooldown[id] ?? 0.0) <= now) id,
  ];
  final rest = [for (final id in eligible) if (id != current) id];
  final resume = resumeAt == null ? -1 : rest.indexOf(resumeAt);
  final offset = rest.isEmpty
      ? 0
      : resume >= 0
      ? resume
      : rotation % rest.length;
  final hasCurrent = current != null && eligible.contains(current);
  final selected = <String>[
    if (hasCurrent) current,
    ...rest.skip(offset),
    ...rest.take(offset),
  ].take(10).toList();
  final nextRotation = rest.isEmpty
      ? rotation
      : (offset + selected.length - (hasCurrent ? 1 : 0)) % rest.length;
  return {
    'schemaVersion': 1,
    'selected': selected,
    'nextRotation': nextRotation,
    'nextResumeAt': null,
  };
}

CatalogMap _observe(CatalogMap req) {
  final nodeId = req['nodeId']! as String;
  final passed = req['passed']! as bool;
  final russianEntry = req['russianEntry']! as bool;
  var whitelist = req['whitelist']! as bool;
  final failures = (req['foreignFailures']! as List).cast<String>().toSet();
  if (!russianEntry) {
    if (passed) {
      whitelist = false;
      failures.clear();
    } else {
      failures.add(nodeId);
    }
  } else if (passed && failures.length >= 2) {
    whitelist = true;
  }
  final sorted = failures.toList()..sort();
  return {
    'schemaVersion': 1,
    'whitelist': whitelist,
    'foreignFailures': sorted,
  };
}

CatalogMap _recoveryOrder(CatalogMap req) {
  final order = (req['order']! as List).cast<String>();
  final current = req['current']! as String;
  final whitelist = req['whitelist']! as bool;
  final tcp443 = (req['tcp443']! as List).cast<String>().toSet();
  final russianEntry = (req['russianEntry']! as List).cast<String>().toSet();
  int rank(String id) =>
      (whitelist && !russianEntry.contains(id) ? 2 : 0) +
      (!tcp443.contains(current) && !tcp443.contains(id) ? 1 : 0);
  return {
    'schemaVersion': 1,
    'ordered': [
      for (var bucket = 0; bucket < 4; bucket++)
        for (final id in order)
          if (rank(id) == bucket) id,
    ],
  };
}

CatalogMap _recoveryCandidates(CatalogMap req) {
  final policy = req['policy']! as String;
  if (policy == 'fixed') {
    return {'schemaVersion': 1, 'candidates': <String>[]};
  }
  final order = (req['order']! as List).cast<String>();
  final current = req['current']! as String;
  final now = (req['now']! as num).toDouble();
  final cooldown = {
    for (final e in (req['cooldown']! as Map).entries)
      e.key as String: (e.value! as num).toDouble(),
  };
  final invalid = ((req['invalid'] as List?) ?? const []).cast<String>().toSet();
  return {
    'schemaVersion': 1,
    'candidates': [
      for (final id in order)
        if (id != current && !invalid.contains(id) && (cooldown[id] ?? 0.0) <= now) id,
    ].take(10).toList(),
  };
}

CatalogMap _choose(CatalogMap req) {
  final policy = req['policy']! as String;
  final order = (req['order']! as List).cast<String>();
  final current = req['current'] as String?;
  final scores = {
    for (final e in (req['scores']! as Map).entries)
      e.key as String: (e.value! as num).toDouble(),
  };
  final healthy = req['healthy']! as bool;
  final now = (req['now']! as num).toDouble();
  final lastSwitch = (req['lastSwitch'] as num?)?.toDouble();
  final requireHealthyCurrentScore = req['requireHealthyCurrentScore'] == true;
  final excludeUnhealthyCurrent = req['excludeUnhealthyCurrent'] == true;
  double? validScore(String id) {
    final s = scores[id];
    return s != null && s.isFinite && s >= 0 ? s : null;
  }
  final eligible = [
    for (final id in order)
      if (validScore(id) != null && (!excludeUnhealthyCurrent || healthy || id != current)) id,
  ];
  if (policy == 'fixed') {
    return current != null && eligible.contains(current)
        ? {'schemaVersion': 1, 'chosen': current, 'reason': 'fixed'}
        : {'schemaVersion': 1, 'chosen': null, 'reason': 'none'};
  }
  if (policy == 'orderedFallback') {
    if (healthy &&
        current != null &&
        (!requireHealthyCurrentScore || eligible.contains(current))) {
      return {'schemaVersion': 1, 'chosen': current, 'reason': 'orderedKeepHealthy'};
    }
    return eligible.isEmpty
        ? {'schemaVersion': 1, 'chosen': null, 'reason': 'none'}
        : {'schemaVersion': 1, 'chosen': eligible.first, 'reason': 'orderedFallback'};
  }
  String? best;
  double? bestScore;
  for (final id in eligible) {
    final score = scores[id]!;
    if (best == null ||
        score < bestScore! ||
        (score == bestScore && id == current && best != current)) {
      best = id;
      bestScore = score;
    }
  }
  if (best == null) {
    return {'schemaVersion': 1, 'chosen': null, 'reason': 'none'};
  }
  if (healthy && current != null && best != current) {
    final old = validScore(current);
    if (old == null) {
      return order.contains(current)
          ? {'schemaVersion': 1, 'chosen': current, 'reason': 'lowestLatencyKeepMissingBaseline'}
          : {'schemaVersion': 1, 'chosen': best, 'reason': 'lowestLatencySwitch'};
    }
    if (lastSwitch != null && now - lastSwitch < 60.0) {
      return {'schemaVersion': 1, 'chosen': current, 'reason': 'lowestLatencyKeepCooldown'};
    }
    final improvement = old - bestScore!;
    if (improvement < 20.0 || improvement < old * 0.2) {
      return {'schemaVersion': 1, 'chosen': current, 'reason': 'lowestLatencyKeepThreshold'};
    }
  }
  return {'schemaVersion': 1, 'chosen': best, 'reason': 'lowestLatencySwitch'};
}

CatalogMap _tcp443(CatalogMap req) {
  final root = req['config']! as Map;
  Map? outbound;
  if (root.containsKey('outbounds')) {
    final outbounds = root['outbounds'];
    if (outbounds is List && outbounds.isNotEmpty && outbounds.first is Map) {
      outbound = outbounds.first as Map;
    } else {
      return {'schemaVersion': 1, 'tcp443': false};
    }
  } else {
    outbound = root;
  }
  final proto = outbound['protocol'];
  if (proto is! String ||
      proto.isEmpty ||
      const {'hysteria', 'tuic', 'shadowquic', 'wireguard', 'amneziawg'}.contains(proto)) {
    return {'schemaVersion': 1, 'tcp443': false};
  }
  final stream = outbound['streamSettings'] is Map ? outbound['streamSettings'] as Map : const {};
  if (const {'kcp', 'mkcp', 'quic', 'hysteria'}.contains(stream['network'])) {
    return {'schemaVersion': 1, 'tcp443': false};
  }
  final tls = stream['tlsSettings'] is Map ? stream['tlsSettings'] as Map : const {};
  final alpn = tls['alpn'];
  if (alpn is List && alpn.length == 1 && alpn.first == 'h3') {
    return {'schemaVersion': 1, 'tcp443': false};
  }
  final settings = outbound['settings'] is Map ? outbound['settings'] as Map : null;
  if (settings == null) return {'schemaVersion': 1, 'tcp443': false};
  final servers = settings['vnext'] ?? settings['servers'];
  final port = servers is List
      ? (servers.isNotEmpty && servers.first is Map ? (servers.first as Map)['port'] : null)
      : settings['port'];
  final ok = port == 443 || port == '443';
  return {'schemaVersion': 1, 'tcp443': ok};
}

String? _targetHost(String raw) {
  final uri = Uri.tryParse(raw);
  if (uri == null || uri.host.isEmpty) return null;
  final h = uri.host.toLowerCase().replaceFirst(RegExp(r'\.$'), '');
  return h.isEmpty ? null : h;
}

bool _sameProbe(Map a, Map b) =>
    a['url'] == b['url'] &&
    a['expectedStatus'] == b['expectedStatus'] &&
    a['expectedBody'] == b['expectedBody'];

bool _areAutomatic(List<Map> saved) {
  if (saved.isEmpty) return true;
  if (saved.length > 2) return false;
  const p1 = {'url': 'https://www.gstatic.com/generate_204', 'expectedStatus': 204, 'expectedBody': ''};
  const p2 = {'url': 'https://cp.cloudflare.com/generate_204', 'expectedStatus': 204, 'expectedBody': ''};
  return _sameProbe(saved[0], p1) && (saved.length == 1 || _sameProbe(saved[1], p2));
}

bool _validTargets(List<Map> targets) {
  if (targets.length > 2) return false;
  final ids = <String>{}, hosts = <String>{};
  for (final t in targets) {
    final id = t['id'] as String? ?? '';
    final url = t['url'] as String? ?? '';
    final status = (t['expectedStatus'] as num?)?.toInt() ?? -1;
    final body = t['expectedBody'] as String? ?? '';
    if (!RegExp(r'^[A-Za-z0-9._-]{1,64}$').hasMatch(id) || !ids.add(id)) return false;
    final lower = url.toLowerCase();
    if (!(lower.startsWith('http://') || lower.startsWith('https://')) ||
        url.contains('\\')) {
      return false;
    }
    final uri = Uri.tryParse(url);
    final host = _targetHost(url);
    if (uri == null ||
        host == null ||
        utf8.encode(url).length > 4096 ||
        utf8.encode(body).length > 4096 ||
        !const {'http', 'https'}.contains(uri.scheme) ||
        uri.userInfo.isNotEmpty ||
        uri.hasFragment ||
        RegExp(r'[\x00-\x20\x7f]').hasMatch(url) ||
        status < 200 ||
        status > 299) {
      return false;
    }
    try {
      if (uri.port < 1 || uri.port > 65535) return false;
    } on FormatException {
      return false;
    }
    if (!hosts.add(host)) return false;
  }
  return true;
}

CatalogMap _planEditor(CatalogMap req) {
  final defP1Id = req['defaultPrimaryId']! as String;
  final defP2Id = req['defaultSecondaryId']! as String;
  final saved = req['saved']! as Map;
  final enabled = req['enabled']! as bool;
  final planEdited = req['planEdited']! as bool;
  final fastest = req['fastest']! as bool;
  final ownAddress = req['ownAddress']! as bool;
  final draftNodes = (req['draftNodes']! as List).cast<String>();
  final selectedId = req['selectedId'] as String?;
  final available = (req['availableIds']! as List).cast<String>().toSet();
  final typedTarget = req['typedTarget'] as Map?;
  final savedTargets = ((req['savedTargets'] as List?) ?? const []).cast<Map>();
  final preserveTargetIds = req['preserveTargetIds'] == true;
  final fallbackPrimaryId = req['fallbackPrimaryId'] as String?;
  final keepUnavailable = req['keepUnavailableSavedNodes'] == true;

  final targetsAuto = _areAutomatic(savedTargets);
  final seenBackups = <String>{if (selectedId != null) selectedId};
  final backups = [
    for (final id in draftNodes)
      if (available.contains(id) && seenBackups.add(id)) id,
  ];
  final hasBackups = backups.isNotEmpty;
  CatalogMap makeTarget(String id, String url, int status, String body) => {
    'id': id,
    'url': url,
    'expectedStatus': status,
    'expectedBody': body,
  };
  final defP1 = makeTarget(defP1Id, 'https://www.gstatic.com/generate_204', 204, '');
  final defP2 = makeTarget(defP2Id, 'https://cp.cloudflare.com/generate_204', 204, '');

  List<CatalogMap> resolvedTargets;
  String? secondHost;
  bool secondAuto;
  if (!ownAddress) {
    resolvedTargets = hasBackups ? [defP1, defP2] : [defP1];
    secondHost = null;
    secondAuto = false;
  } else {
    final rawPrimary = typedTarget != null
        ? Map<String, Object?>.from(typedTarget)
        : Map<String, Object?>.from(defP1);
    final primaryHost = _targetHost(rawPrimary['url']! as String);
    CatalogMap? second;
    final keptCandidate = !targetsAuto && savedTargets.length >= 2 ? savedTargets[1] : null;
    final keptHost = keptCandidate == null ? null : _targetHost(keptCandidate['url']! as String);
    if (keptCandidate != null && keptHost != null && keptHost != primaryHost) {
      second = makeTarget(
        preserveTargetIds ? keptCandidate['id']! as String : defP2Id,
        keptCandidate['url']! as String,
        (keptCandidate['expectedStatus']! as num).toInt(),
        keptCandidate['expectedBody']! as String,
      );
      secondHost = keptHost;
      secondAuto = false;
    } else if (hasBackups) {
      final usesGstatic = primaryHost == 'cp.cloudflare.com';
      final base = usesGstatic ? defP1 : defP2;
      second = makeTarget(
        preserveTargetIds ? base['id']! as String : defP2Id,
        base['url']! as String,
        (base['expectedStatus']! as num).toInt(),
        base['expectedBody']! as String,
      );
      secondHost = usesGstatic ? 'www.gstatic.com' : 'cp.cloudflare.com';
      secondAuto = true;
    } else {
      secondHost = null;
      secondAuto = false;
    }
    final rawId = rawPrimary['id']! as String;
    final primaryId = preserveTargetIds
        ? (rawId.isNotEmpty && rawId != second?['id'] ? rawId : (fallbackPrimaryId ?? defP1Id))
        : defP1Id;
    resolvedTargets = [
      makeTarget(
        primaryId,
        rawPrimary['url']! as String,
        (rawPrimary['expectedStatus']! as num).toInt(),
        rawPrimary['expectedBody']! as String,
      ),
      if (second != null) second,
    ];
  }

  final preserve = !enabled && !planEdited;
  final savedNodeIds = (saved['nodeIds']! as List).cast<String>();
  final savedPlanTargets = [
    for (final t in saved['targets']! as List) Map<String, Object?>.from(t as Map),
  ];
  List<String> nodeIds;
  String policy;
  List<CatalogMap> targets;
  if (preserve) {
    if (keepUnavailable) {
      nodeIds = List.of(savedNodeIds);
    } else {
      final seen = <String>{};
      nodeIds = [
        for (final id in savedNodeIds)
          if (available.contains(id) && seen.add(id)) id,
      ];
    }
    policy = saved['policy']! as String;
    targets = savedPlanTargets;
  } else {
    nodeIds = [if (selectedId != null) selectedId, ...backups];
    policy = !hasBackups
        ? 'fixed'
        : fastest
        ? 'lowestLatency'
        : 'orderedFallback';
    targets = !enabled &&
            ((ownAddress && typedTarget == null) || !_validTargets(resolvedTargets))
        ? savedPlanTargets
        : resolvedTargets;
  }
  return {
    'schemaVersion': 1,
    'targetsAreAutomatic': targetsAuto,
    'backups': backups,
    'nodeIds': nodeIds,
    'policy': policy,
    'targets': targets,
    'secondHost': secondHost,
    'secondAutomatic': secondAuto,
  };
}

const _retryDelays = [1.0, 2.0, 4.0, 8.0, 16.0, 30.0];

CatalogMap _copyState(CatalogMap req) {
  final raw = req['state']! as Map;
  return {
    'epoch': (raw['epoch']! as num).toInt(),
    'intent': raw['intent']! as bool,
    'online': raw['online']! as bool,
    'sleeping': raw['sleeping']! as bool,
    'attempts': (raw['attempts']! as num).toInt(),
    'failures': (raw['failures']! as num).toInt(),
    'exhausted': raw['exhausted']! as bool,
    'exhaustions': (raw['exhaustions']! as num).toInt(),
    'interrupted': raw['interrupted']! as bool,
    'episodeStarted': (raw['episodeStarted'] as num?)?.toDouble(),
    'retryAt': (raw['retryAt'] as num?)?.toDouble(),
    'healthAt': (raw['healthAt'] as num?)?.toDouble(),
    'status': raw['status']! as String,
  };
}

double _clampJitter(double jitter) => jitter.clamp(-1.0, 1.0).toDouble();

void _clearEpisode(CatalogMap state) {
  state['attempts'] = 0;
  state['failures'] = 0;
  state['exhausted'] = false;
  state['exhaustions'] = 0;
  state['interrupted'] = false;
  state['episodeStarted'] = null;
  state['retryAt'] = null;
}

CatalogMap _scheduleRetry(CatalogMap req) {
  final state = _copyState(req);
  final now = (req['now']! as num).toDouble();
  final jitter = (req['jitter']! as num).toDouble();
  final mode = req['exhaustionMode']! as String;
  final applyJitter = req['applyJitter']! as bool;
  final allowOffline = req['allowOffline']! as bool;
  if (state['intent'] != true ||
      !(state['online'] == true || allowOffline) ||
      state['sleeping'] == true ||
      (mode == 'stopAtExhaustion' && state['exhausted'] == true)) {
    return {'schemaVersion': 1, 'state': state, 'scheduled': false, 'retryAt': null};
  }
  if (state['retryAt'] case final double existing) {
    return {'schemaVersion': 1, 'state': state, 'scheduled': false, 'retryAt': existing};
  }
  final started = (state['episodeStarted'] as double?) ?? now;
  state['episodeStarted'] = started;
  final attempts = state['attempts']! as int;
  final withinBudget = attempts < _retryDelays.length;
  final shortDelay = withinBudget
      ? (applyJitter
            ? (_retryDelays[attempts] * (1.0 + _clampJitter(jitter) * 0.2)).clamp(0.0, 30.0).toDouble()
            : _retryDelays[attempts])
      : 60.0;
  final windowExceeded = now - started >= 120.0 || now + shortDelay >= started + 120.0;
  final budgetExhausted = state['exhausted'] == true || !withinBudget || windowExceeded;
  if (mode == 'continueSelected') {
    final delay = budgetExhausted ? 60.0 : shortDelay;
    if (budgetExhausted) {
      state['exhausted'] = true;
      state['status'] = 'exhausted';
    }
    final due = now + delay;
    state['retryAt'] = due;
    state['healthAt'] = null;
    state['interrupted'] = true;
    return {'schemaVersion': 1, 'state': state, 'scheduled': true, 'retryAt': due};
  }
  if (budgetExhausted) {
    state['exhausted'] = true;
    state['retryAt'] = null;
    state['healthAt'] = null;
    state['status'] = 'exhausted';
    return {'schemaVersion': 1, 'state': state, 'scheduled': false, 'retryAt': null};
  }
  final due = now + shortDelay;
  state['retryAt'] = due;
  state['healthAt'] = null;
  state['interrupted'] = true;
  state['status'] = 'retrying';
  return {'schemaVersion': 1, 'state': state, 'scheduled': true, 'retryAt': due};
}

CatalogMap _beginRetry(CatalogMap req) {
  final state = _copyState(req);
  final now = (req['now']! as num).toDouble();
  final mode = req['exhaustionMode']! as String;
  final allowOffline = req['allowOffline']! as bool;
  CatalogMap reply(bool proceed) => {
    'schemaVersion': 1,
    'state': state,
    'proceed': proceed,
    'backupBudgetAvailable': state['exhausted'] != true,
  };
  if (state['intent'] != true ||
      !(state['online'] == true || allowOffline) ||
      state['sleeping'] == true ||
      (mode == 'stopAtExhaustion' && state['exhausted'] == true)) {
    return reply(false);
  }
  final due = state['retryAt'] as double?;
  if (due == null || now < due) return reply(false);
  state['retryAt'] = null;
  final attempts = state['attempts']! as int;
  final started = state['episodeStarted'] as double?;
  final budgetExpired =
      attempts >= _retryDelays.length || (started != null && now >= started + 120.0);
  if (budgetExpired) {
    state['exhausted'] = true;
    state['status'] = 'exhausted';
    state['retryAt'] = null;
    state['healthAt'] = null;
    if (mode == 'stopAtExhaustion') return reply(false);
  }
  state['attempts'] = attempts + 1;
  state['interrupted'] = true;
  return reply(true);
}

CatalogMap _classifyHealth(CatalogMap req) {
  final state = _copyState(req);
  final kind = req['failureKind']! as String;
  final now = (req['now']! as num).toDouble();
  final interval = (req['healthInterval']! as num).toDouble();
  final jitter = (req['jitter']! as num).toDouble();
  final threshold = (req['failureThreshold']! as num).toInt();
  final factor = 1.0 + _clampJitter(jitter) * 0.1;
  var trigger = false;
  if (kind == 'none') {
    _clearEpisode(state);
    state['status'] = 'healthy';
    state['healthAt'] =
        state['online'] == true && state['sleeping'] != true ? now + interval * factor : null;
  } else if ((kind == 'endpointFailure' || kind == 'stall') &&
      state['online'] == true &&
      state['sleeping'] != true) {
    final failures = (state['failures']! as int) + 1;
    state['failures'] = failures;
    state['status'] = 'healthFailure';
    if (interval > 0) state['healthAt'] = now + interval * factor;
    trigger = failures >= threshold;
  } else if (kind == 'otherFailure' &&
      state['online'] == true &&
      state['sleeping'] != true) {
    state['failures'] = 0;
  }
  return {'schemaVersion': 1, 'state': state, 'triggerRecovery': trigger};
}

CatalogMap _transition(CatalogMap req) {
  final state = _copyState(req);
  final event = req['event']! as String;
  final completionEpoch = (req['completionEpoch'] as num?)?.toInt();
  final now = (req['now']! as num).toDouble();
  final switches = (req['switchCountInEvent']! as num).toInt();
  final initial = req['initial'] == true;
  final clearRetry = req['clearRetry'] == true;
  final preservePendingRetry = req['preservePendingRetry'] == true;
  final canSwitch = switches == 0;
  var accepted = true;
  var allowSwitch = false;
  switch (event) {
    case 'manualStop':
      state['intent'] = false;
      state['epoch'] = (state['epoch']! as int) + 1;
      _clearEpisode(state);
      state['healthAt'] = null;
      state['status'] = 'stopped';
    case 'manualConnect':
      state['intent'] = true;
      state['epoch'] = (state['epoch']! as int) + 1;
      _clearEpisode(state);
      state['healthAt'] = now;
    case 'staleCompletion':
      accepted = state['intent'] == true && completionEpoch == state['epoch'];
      allowSwitch = accepted && canSwitch;
    case 'offline':
      state['online'] = false;
      state['epoch'] = (state['epoch']! as int) + 1;
      state['failures'] = 0;
      state['healthAt'] = null;
      if (!preservePendingRetry) state['retryAt'] = null;
    case 'online':
      state['online'] = true;
      state['epoch'] = (state['epoch']! as int) + 1;
      state['failures'] = 0;
      if (!initial) _clearEpisode(state);
      state['healthAt'] =
          state['exhausted'] != true && state['sleeping'] != true ? now : null;
      allowSwitch = state['intent'] == true && state['sleeping'] != true && canSwitch;
    case 'networkChange':
      state['epoch'] = (state['epoch']! as int) + 1;
      state['failures'] = 0;
      if (state['online'] != true || state['exhausted'] == true) {
        state['healthAt'] = null;
      } else {
        if (clearRetry) {
          state['retryAt'] = null;
          if (state['attempts'] == 0) _clearEpisode(state);
        } else if (state['attempts'] == 0 && state['interrupted'] != true) {
          _clearEpisode(state);
        }
        state['healthAt'] = state['sleeping'] != true ? now : null;
      }
      allowSwitch =
          state['intent'] == true && state['online'] == true && state['sleeping'] != true && canSwitch;
    case 'sleep':
      state['sleeping'] = true;
      state['epoch'] = (state['epoch']! as int) + 1;
      state['failures'] = 0;
      state['healthAt'] = null;
      if (!preservePendingRetry) state['retryAt'] = null;
    case 'wake':
      state['sleeping'] = false;
      state['epoch'] = (state['epoch']! as int) + 1;
      state['failures'] = 0;
      state['healthAt'] = null;
      if (state['exhausted'] != true) {
        if (state['attempts'] == 0 &&
            (state['interrupted'] != true || !preservePendingRetry)) {
          _clearEpisode(state);
          state['healthAt'] = now;
        } else if (state['retryAt'] == null) {
          state['healthAt'] = now;
        }
      }
      allowSwitch = state['intent'] == true && state['online'] == true && canSwitch;
    case 'coreSwitch':
      state['epoch'] = (state['epoch']! as int) + 1;
      _clearEpisode(state);
      state['healthAt'] =
          state['online'] == true && state['sleeping'] != true ? now : null;
      allowSwitch =
          state['intent'] == true && state['online'] == true && state['sleeping'] != true && canSwitch;
    case 'expireEpisode':
      state['exhausted'] = true;
      state['retryAt'] = null;
      state['healthAt'] = null;
      state['status'] = 'exhausted';
    default:
      throw FormatException('Unknown lifecycle event: $event');
  }
  return {
    'schemaVersion': 1,
    'state': state,
    'accepted': accepted,
    'allowSwitch': allowSwitch,
  };
}
