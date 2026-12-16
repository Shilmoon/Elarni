import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';

import 'routing_explain_fixture.dart';

/// A stand-in for the shared subscription code (`subscriptionMerge`,
/// `subscriptionSchedule` and `sharingEligibility` in native/elarni-domain) for
/// tests of what the desktop catalog does itself: the stored fields, the
/// metadata, the links, the routing and the requests it sends. It pairs equal
/// configurations only, picks a server as the shared code does when the
/// selected one goes, and answers the schedule with fixed times. The rules
/// themselves are tested on the shared code (native/elarni-domain/tests/fixtures)
/// and with the real library in test/windows_proxy_integration.dart. Null for
/// any other operation.
CatalogMap? subscriptionDomain(String operation, CatalogMap payload) =>
    switch (operation) {
      'subscriptionMerge' => _merge(payload),
      'subscriptionSchedule' => _schedule(payload),
      'settingsPlan' => _settingsPlan(payload),
      'sharingEligibility' => _sharingEligibility(payload),
      'catalogMutation' => _catalogMutation(payload),
      'routePlan' => routePlanTestDomain(payload),
      _ => null,
    };

/// Fixture-backed `routePlan` stand-in for pure-Dart tests that exercise
/// `DesktopProxy` without testing CIDR math directly.
CatalogMap routePlanTestDomain(CatalogMap payload) {
  if (RoutePlanFixture.shared.lookup(payload) case final hit?) return hit;
  final included = List<String>.from(payload['includedRoutes'] as List? ?? const []);
  final excluded = List<String>.from(payload['excludedRoutes'] as List? ?? const []);
  if (included.isEmpty) {
    return {'schemaVersion': 1, 'ok': false, 'error': 'invalid_settings'};
  }
  return {
    'schemaVersion': 1,
    'ok': true,
    'canonicalIncluded': included,
    'canonicalExcluded': excluded,
    'effectiveV4': included.where((r) => !r.contains(':')).toList(),
    'effectiveV6': included.where((r) => r.contains(':')).toList(),
    'hasEffectiveRoutes': true,
    'hasIpv6Routes': included.any((r) => r.contains(':')),
    'coveredByExclusions': false,
    'protectedV4': const <String>[],
    'protectedV6': const <String>[],
    'discoveryDropped': false,
    'splitDefaultV4': false,
    'splitDefaultV6': false,
  };
}

CatalogMap settingsPlanDomain(String operation, CatalogMap payload) =>
    subscriptionDomain(operation, payload) ?? const {};

const _portableSettingKeys = {
  'schemaVersion',
  'socksPort',
  'httpPort',
  'httpInboundEnabled',
  'allowLAN',
  'inboundAuthEnabled',
  'subscriptionAutoUpdateHours',
  'preferredIP',
  'profilePreferredIP',
  'profileDNSMode',
  'useDNSFromJSON',
  'customDNS',
  'probeMode',
  'sniffingEnabled',
  'fragmentationEnabled',
  'fragmentPackets',
  'fragmentLength',
  'fragmentInterval',
  'muxEnabled',
  'tlsFingerprint',
  'memoryLimitMB',
  'idleTimeoutSeconds',
  'tcpMaxConnections',
  'udpMaxConnections',
  'logLevel',
  'includedRoutes',
  'excludedRoutes',
  'trustedWiFiNetworks',
};

const _portableNonRuntimeKeys = {
  'subscriptionAutoUpdateHours',
  'logLevel',
  'trustedWiFiNetworks',
  'probeMode',
};

CatalogMap _portableDefaultsReply() => <String, Object?>{
  'schemaVersion': 1,
  'socksPort': 10890,
  'httpPort': 10891,
  'httpInboundEnabled': false,
  'allowLAN': false,
  'inboundAuthEnabled': false,
  'subscriptionAutoUpdateHours': 4,
  'preferredIP': 'ipv4',
  'profilePreferredIP': 'inherit',
  'profileDNSMode': 'inherit',
  'useDNSFromJSON': true,
  'sniffingEnabled': true,
  'fragmentationEnabled': false,
  'fragmentPackets': 'tlshello',
  'fragmentLength': '100-200',
  'fragmentInterval': '0-1',
  'muxEnabled': false,
  'tlsFingerprint': 'server',
  'memoryLimitMB': 0,
  'idleTimeoutSeconds': 1800,
  'tcpMaxConnections': 2048,
  'udpMaxConnections': 1024,
  'logLevel': 'warning',
  'includedRoutes': ['0.0.0.0/0', '::/0'],
  'excludedRoutes': <String>[],
  'trustedWiFiNetworks': <String>[],
};

CatalogMap _settingsPlan(CatalogMap request) {
  if (request['op'] == 'defaults') {
    return _portableDefaultsReply();
  }
  final settings = request['settings'] is Map
      ? copyCatalog(catalogMap(request['settings']))
      : <String, Object?>{};
  for (final key in settings.keys) {
    if (!_portableSettingKeys.contains(key)) {
      throw desktopError('invalid_settings');
    }
  }
  return switch (request['op']) {
    'validate' => () {
      final normalized = copyCatalog(settings);
      if (normalized['probeMode'] case final raw?) {
        if (raw == 'activeProxy') {
          normalized['probeMode'] = 'proxy';
        } else if (!const {'proxy', 'tcp', 'icmp'}.contains(raw)) {
          return <String, Object?>{
            'schemaVersion': 1,
            'ok': false,
            'error': 'invalid_settings',
          };
        }
      }
      final mode = normalized['profileDNSMode'] as String?;
      if (mode != null) {
        normalized['useDNSFromJSON'] = mode != 'default';
      } else if (normalized['useDNSFromJSON'] == false) {
        normalized['profileDNSMode'] = 'default';
      } else {
        normalized['profileDNSMode'] = 'inherit';
        normalized['useDNSFromJSON'] = true;
      }
      return <String, Object?>{
        'schemaVersion': 1,
        'ok': true,
        'migratedMemoryLimit': false,
        'normalized': normalized,
      };
    }(),
    'runtime' => () {
      final mode = settings['profileDNSMode'] as String? ?? 'inherit';
      final projected = copyCatalog(settings)
        ..removeWhere(
          (key, _) =>
              _portableNonRuntimeKeys.contains(key) ||
              (key == 'customDNS' && mode != 'custom'),
        );
      projected['useDNSFromJSON'] = mode != 'default';
      final preferredIp = settings['preferredIP'] as String? ?? 'ipv4';
      final profileIp = settings['profilePreferredIP'] as String?;
      final nodeIp = request['nodeIpPreference'] as String?;
      final override =
          nodeIp ?? (profileIp == null || profileIp == 'inherit' ? null : profileIp);
      return <String, Object?>{
        'schemaVersion': 1,
        'effectivePreferredIp': override ?? preferredIp,
        if (override != null) 'profilePreferredIp': override,
        'runtimeSettings': projected,
        'compilerRuntime': <String, Object?>{
          'fragmentationEnabled': settings['fragmentationEnabled'] ?? false,
          'fragmentPackets': settings['fragmentPackets'] ?? 'tlshello',
          'fragmentLength': settings['fragmentLength'] ?? '100-200',
          'fragmentInterval': settings['fragmentInterval'] ?? '0-1',
          'muxEnabled': settings['muxEnabled'] ?? false,
          'tlsFingerprint': settings['tlsFingerprint'] ?? 'server',
          'preferredIp': nodeIp ?? preferredIp,
          'connectionIdleSeconds': settings['idleTimeoutSeconds'] ?? 1800,
          'sniffingEnabled': settings['sniffingEnabled'] ?? true,
          'httpInboundEnabled': settings['httpInboundEnabled'] ?? false,
          'httpPort': settings['httpPort'] ?? 10891,
          'allowLan': settings['allowLAN'] ?? false,
          'useDnsFromJson': mode != 'default',
          'profileDnsMode': mode,
          if (mode == 'custom' && settings['customDNS'] != null)
            'customDns': settings['customDNS'],
        },
      };
    }(),
    _ => throw StateError('${request['op']}'),
  };
}

CatalogMap _merge(CatalogMap request) {
  final previous = catalogList(request['previous']);
  // The shared code refuses a request with repeated or empty previous IDs
  // (status 1), which the desktop reads as its own error (review #18).
  final ids = [for (final node in previous) node['id']];
  if (ids.toSet().length != ids.length ||
      ids.any((id) => id is! String || id.isEmpty)) {
    throw desktopError('invalid_profile');
  }
  final imported = catalogList(request['imported']);
  final selected = request['selected'];
  final skipped = catalogMap(request['importSkipped'] ?? const {});
  var count = skipped['count'] as int? ?? 0;
  final kinds = <String>[
    for (final kind in skipped['kinds'] as List? ?? const [])
      if (kind is String) kind,
  ];
  final accepted = <CatalogMap>[];
  for (final node in imported) {
    if (node['refused'] != true) {
      accepted.add(node);
      continue;
    }
    count++;
    final outbounds = catalogMap(node['config'])['outbounds'];
    kinds.add(
      outbounds is List && outbounds.isNotEmpty
          ? (outbounds.first as Map)['protocol'] as String
          : 'xray',
    );
  }
  if (accepted.isEmpty && imported.isNotEmpty) {
    throw desktopError('unsupported_profile');
  }
  final available = [
    ...previous.where((node) => node['id'] == selected),
    ...previous.where((node) => node['id'] != selected),
  ];
  final nodes = <CatalogMap>[];
  for (final (position, node) in accepted.indexed) {
    final index = available.indexWhere(
      (old) =>
          old['format'] == node['format'] &&
          jsonEncode(old['config']) == jsonEncode(node['config']),
    );
    final old = index < 0 ? null : available.removeAt(index);
    nodes.add({
      'position': position,
      'previousId': old?['id'],
      'unchanged': old != null,
      'hidden': old?['hidden'] == true,
    });
  }
  final usable = [
    for (final node in nodes)
      if (node['hidden'] != true &&
          accepted[node['position']! as int]['format'] == 'xrayProfile')
        node,
  ];
  CatalogMap selection(
    String action, [
    List<CatalogMap> candidates = const [],
  ]) => {'action': action, 'candidates': candidates};
  CatalogMap choose() {
    if (selected == null) {
      return request['explicitImport'] == true && usable.isNotEmpty
          ? selection('select', [
              {'position': usable.first['position']},
            ])
          : selection('keep');
    }
    if (!previous.any((node) => node['id'] == selected) ||
        nodes.any((node) => node['previousId'] == selected)) {
      return selection('keep');
    }
    final candidates = <CatalogMap>[];
    void add(CatalogMap candidate) {
      if (!candidates.any(
        (other) => jsonEncode(other) == jsonEncode(candidate),
      )) {
        candidates.add(candidate);
      }
    }

    final automation = catalogMap(request['automation'] ?? const {});
    if (automation['enabled'] == true) {
      final elsewhere = {...?automation['eligibleElsewhere'] as List?};
      for (final id in automation['nodeIDs'] as List? ?? const []) {
        final here = usable
            .where((node) => node['previousId'] == id)
            .firstOrNull;
        if (here != null) {
          add({'position': here['position']});
        } else if (elsewhere.contains(id)) {
          add({'id': id});
        }
      }
    }
    for (final node in usable) {
      add({'position': node['position']});
    }
    return selection('replace', candidates);
  }

  return {
    'nodes': nodes,
    'selection': choose(),
    'skipped': {'count': count, 'kinds': kinds.toSet().take(5).toList()},
  };
}

CatalogMap _schedule(CatalogMap request) {
  final state = catalogMap(request['state'] ?? const {});
  final now = request['now']! as num;
  return switch (request['op']) {
    'success' => {
      'state': {
        ...state,
        'status': 'ready',
        'failures': 0,
        'refreshError': null,
        'lastSuccessfulFetch': now,
        'refreshInterval': 3600,
        'nextRefreshAt': now + 3600,
      },
    },
    'failure' => {
      'state': {
        ...state,
        'status': 'failed',
        'refreshError': request['code'],
        'failures': (state['failures'] as int? ?? 0) + 1,
        'nextRefreshAt': now + 60,
      },
    },
    'approval' => {
      'state': {
        ...state,
        'status': 'needsApproval',
        'failures': 0,
        'nextRefreshAt': now + 7200,
      },
    },
    'next' => {'at': state['nextRefreshAt'] ?? now},
    'due' => {'due': request['at'] is num && (request['at']! as num) <= now},
    _ => throw StateError('${request['op']}'),
  };
}

// Derived from the Rust-pinned fixture so test stand-ins never hardcode a
// duplicate protocol list.
final Set<String> _linkableProtocols = () {
  final doc =
      jsonDecode(
            File(
              'native/elarni-domain/tests/fixtures/sharing_eligibility.json',
            ).readAsStringSync(),
          )
          as Map<String, Object?>;
  for (final item in doc['cases']! as List<Object?>) {
    final entry = item! as Map<String, Object?>;
    final payload = entry['payload']! as Map<String, Object?>;
    if (payload['action'] == 'linkableNodes' &&
        (entry['name']! as String).contains('all nine')) {
      return {
        for (final node in payload['nodes']! as List<Object?>)
          if ((node! as Map<String, Object?>)['protocol'] case final String p) p,
      };
    }
  }
  throw StateError('sharing_eligibility.json missing linkableNodes protocol fixture');
}();

CatalogMap _sharingEligibility(CatalogMap request) {
  bool isLinkable(CatalogMap node) =>
      node['hideUrl'] != true &&
      (node['format'] == 'telegram' ||
          (node['outboundCount'] == 1 &&
              _linkableProtocols.contains(node['protocol'])));

  switch (request['action']) {
    case 'shareSubscription':
      final source = catalogMap(request['source']);
      final reason = source['metadataHideUrl'] == true
          ? 'sharing_disabled'
          : source['isLocal'] != true && source['metadataHideUrl'] == null
          ? 'sharing_refresh_required'
          : source['isLocal'] == true
          ? 'invalid_profile'
          : null;
      return {'schemaVersion': 1, 'allowed': reason == null, 'reason': reason};
    case 'shareNode':
      final source = catalogMap(request['source']);
      final node = catalogMap(request['node']);
      final reason = source['metadataHideUrl'] == true
          ? 'sharing_disabled'
          : source['isLocal'] != true && source['metadataHideUrl'] == null
          ? 'sharing_refresh_required'
          : node['hideUrl'] == true
          ? 'sharing_disabled'
          : null;
      return {'schemaVersion': 1, 'allowed': reason == null, 'reason': reason};
    case 'nodeConfig':
      final source = catalogMap(request['source']);
      final node = catalogMap(request['node']);
      final formatFirst = request['formatFirst'] == true;
      final reason = formatFirst && node['format'] != 'xrayProfile'
          ? 'unsupported_profile'
          : source['metadataHideUrl'] == true || node['hideUrl'] == true
          ? 'sharing_disabled'
          : source['isLocal'] != true && source['metadataHideUrl'] == null
          ? 'sharing_refresh_required'
          : !formatFirst && node['format'] != 'xrayProfile'
          ? 'unsupported_profile'
          : null;
      return {'schemaVersion': 1, 'allowed': reason == null, 'reason': reason};
    case 'shareLinks':
      final source = catalogMap(request['source']);
      final nodes = catalogList(request['nodes']);
      final checkLinkable = request['checkLinkable'] == true;
      if (source['isLocal'] != true) {
        return {
          'schemaVersion': 1,
          'allowed': false,
          'reason': 'invalid_profile',
          'nodeId': null,
          'nodeName': null,
          'linkableIds': <String>[],
        };
      }
      if (source['metadataHideUrl'] == true) {
        return {
          'schemaVersion': 1,
          'allowed': false,
          'reason': 'sharing_disabled',
          'nodeId': null,
          'nodeName': null,
          'linkableIds': <String>[],
        };
      }
      final linkableIds = [
        for (final node in nodes)
          if (isLinkable(node)) node['id']! as String,
      ];
      if (nodes.isEmpty) {
        return {
          'schemaVersion': 1,
          'allowed': false,
          'reason': 'invalid_profile',
          'nodeId': null,
          'nodeName': null,
          'linkableIds': <String>[],
        };
      }
      for (final node in nodes) {
        if (node['hideUrl'] == true) {
          return {
            'schemaVersion': 1,
            'allowed': false,
            'reason': 'sharing_disabled',
            'nodeId': node['id'],
            'nodeName': node['name'] ?? '',
            'linkableIds': linkableIds,
          };
        }
        if (node['format'] != 'telegram' &&
            (node['outboundCount'] != 1 ||
                (checkLinkable && !_linkableProtocols.contains(node['protocol'])))) {
          return {
            'schemaVersion': 1,
            'allowed': false,
            'reason': 'no_share_link',
            'nodeId': node['id'],
            'nodeName': node['name'] ?? '',
            'linkableIds': linkableIds,
          };
        }
      }
      return {
        'schemaVersion': 1,
        'allowed': true,
        'reason': null,
        'nodeId': null,
        'nodeName': null,
        'linkableIds': linkableIds,
      };
    case 'linkableNodes':
      return {
        'schemaVersion': 1,
        'linkableIds': [
          for (final node in catalogList(request['nodes']))
            if (isLinkable(node)) node['id']! as String,
        ],
      };
    case 'backup':
      final includedIds = <String>[];
      final excludedIds = <String>{};
      final excluded = <CatalogMap>[];
      for (final source in catalogList(request['sources'])) {
        final reason =
            source['metadataHideUrl'] == true || source['hasHiddenNode'] == true
            ? 'sharing_disabled'
            : source['isLocal'] != true && source['metadataHideUrl'] == null
            ? 'sharing_refresh_required'
            : null;
        if (reason != null) {
          final id = source['id']! as String;
          excludedIds.add(id);
          excluded.add({
            'id': id,
            'name': source['name'] ?? '',
            'reason': reason,
          });
        } else {
          includedIds.add(source['id']! as String);
        }
      }
      final keptRoutes = (request['routeProviderIds'] as List? ?? const [])
          .where((id) => id is! String || id.isEmpty || !excludedIds.contains(id))
          .length;
      final emptyRefusal =
          excluded.isNotEmpty && includedIds.isEmpty && keptRoutes == 0
          ? excluded.first['reason']! as String
          : null;
      return {
        'schemaVersion': 1,
        'allowed': emptyRefusal == null,
        'reason': emptyRefusal,
        'includedIds': includedIds,
        'excluded': excluded,
      };
    default:
      throw StateError('${request['action']}');
  }
}


CatalogMap _catalogMutation(CatalogMap request) => switch (request['op']) {
  'refreshPlan' => _refreshPlan(request),
  'deleteNodes' => _deleteNodes(request),
  'showNode' => _showNode(request),
  'reconcileCatalog' => _reconcileCatalog(request),
  _ => throw StateError('${request['op']}'),
};

CatalogMap _refreshPlan(CatalogMap request) {
  final outcome = request['outcome'] as String?;
  final expectedRev = request['expectedRevision'] as int?;
  final currentRev = request['currentRevision'] as int?;
  if (outcome == 'cancelled') {
    return {'schemaVersion': 1, 'action': 'discardCancelled', 'apply': false};
  }
  if (outcome == 'staleRevision' || expectedRev != currentRev) {
    return {'schemaVersion': 1, 'action': 'discardStale', 'apply': false};
  }
  if (outcome == 'approvalRequired') {
    return {'schemaVersion': 1, 'action': 'awaitApproval', 'apply': false};
  }
  if (outcome == 'allRefused') {
    return {
      'schemaVersion': 1,
      'action': 'rejectAllRefused',
      'apply': false,
      'error': 'unsupported_profile',
    };
  }
  if (outcome == 'emptyFeed') {
    return {
      'schemaVersion': 1,
      'action': 'rejectEmpty',
      'apply': false,
      'error': 'unsupported_profile',
    };
  }
  final feed = catalogMap(request['feed']);
  final importedCount = feed['importedCount']! as int;
  final notices = List<String>.from(feed['notices']! as List);
  final mergedRaw = catalogList(feed['mergedNodes'])
    ..sort((a, b) => (a['position']! as int).compareTo(b['position']! as int));
  if (mergedRaw.isEmpty && notices.isEmpty) {
    return {
      'schemaVersion': 1,
      'action': importedCount > 0 ? 'rejectAllRefused' : 'rejectEmpty',
      'apply': false,
      'error': 'unsupported_profile',
    };
  }
  final previous = catalogList(feed['previousNodes']);
  final prevById = {for (final n in previous) n['id']! as String: n};
  final newIds = List<String>.from(feed['newNodeIds']! as List);
  var newIdx = 0;
  final nodePlans = <CatalogMap>[];
  final idByPosition = <String>[];
  for (final m in mergedRaw) {
    final prevId = m['previousId'] as String?;
    final prev = prevId == null ? null : prevById[prevId];
    final id = prev != null ? prev['id']! as String : newIds[newIdx++];
    idByPosition.add(id);
    final name = m['name']! as String;
    nodePlans.add({
      'position': m['position'],
      'id': id,
      'previousId': prevId,
      'feedIndex': m['position'],
      'hidden': m['hidden'] == true,
      'keepRevision':
          prev != null &&
          m['unchanged'] == true &&
          prev['format'] == m['format'],
      'favorite': prev?['favorite'] == true,
      'groupOverrides': prev?['groupOverrides'],
      'ipPreference': prev?['ipPreference'],
      'manualName': prev?['manualName'],
      'providerName': name.isNotEmpty
          ? name
          : (prev?['providerName'] as String? ?? ''),
      'lastSuccessAt': prev?['lastSuccessAt'],
      'lastSuccessRevision': prev?['lastSuccessRevision'],
      'lastSuccessSession': prev?['lastSuccessSession'],
    });
  }
  final prevShown = {
    for (final n in previous)
      if (n['hidden'] != true) n['id']! as String,
  };
  final shownHere = {
    for (final p in nodePlans)
      if (p['hidden'] != true) p['id']! as String,
  };
  final mergeSelection = catalogMap(feed['mergeSelection']);
  final selAtMerge = feed['selectionAtMerge'] as String?;
  final currentSel = feed['currentSelected'] as String?;
  final recompute =
      selAtMerge != currentSel ||
      (currentSel != null &&
          prevShown.contains(currentSel) &&
          !shownHere.contains(currentSel) &&
          mergeSelection['action'] != 'replace');
  String selectedAction;
  String? selectedNodeId;
  List<String> candidates;
  if (!recompute) {
    final mapped = <String>[];
    final seen = <String>{};
    for (final c in catalogList(mergeSelection['candidates'])) {
      final id = c.containsKey('id')
          ? c['id']! as String
          : idByPosition[c['position']! as int];
      if (seen.add(id)) mapped.add(id);
    }
    selectedAction = mergeSelection['action']! as String;
    if (selectedAction == 'keep') {
      selectedNodeId = currentSel;
      candidates = const [];
    } else {
      selectedNodeId = mapped.firstOrNull;
      candidates = mapped;
    }
  } else {
    final usableHere = [
      for (var i = 0; i < nodePlans.length; i++)
        if (nodePlans[i]['hidden'] != true &&
            mergedRaw[i]['format'] == 'xrayProfile')
          nodePlans[i]['id']! as String,
    ];
    if (currentSel == null) {
      if (feed['explicitImport'] == true && usableHere.isNotEmpty) {
        selectedAction = 'select';
        selectedNodeId = usableHere.first;
        candidates = [usableHere.first];
      } else {
        selectedAction = 'keep';
        selectedNodeId = null;
        candidates = const [];
      }
    } else if (!prevShown.contains(currentSel) ||
        shownHere.contains(currentSel)) {
      selectedAction = 'keep';
      selectedNodeId = currentSel;
      candidates = const [];
    } else {
      final hereSet = usableHere.toSet();
      final rec = catalogMap(feed['recovery']);
      final elsewhereSet = Set<String>.from(rec['eligibleElsewhere']! as List);
      final out = <String>[];
      final seen = <String>{};
      if (rec['enabled'] == true) {
        for (final id in List<String>.from(rec['nodeIds']! as List)) {
          if ((hereSet.contains(id) || elsewhereSet.contains(id)) &&
              seen.add(id)) {
            out.add(id);
          }
        }
      }
      for (final id in usableHere) {
        if (seen.add(id)) out.add(id);
      }
      selectedAction = 'replace';
      selectedNodeId = out.firstOrNull;
      candidates = out;
    }
  }
  final skipped = catalogMap(feed['skipped']);
  final skipCount = skipped['count']! as int;
  final skipKinds = <String>[];
  if (skipCount > 0) {
    for (final k in List<String>.from(skipped['kinds']! as List)) {
      if (k.isNotEmpty && !skipKinds.contains(k) && skipKinds.length < 5) {
        skipKinds.add(k);
      }
    }
  }
  final migrated = feed['migratedUrl'] as String?;
  CatalogMap filterLinks(Object? raw) {
    final m = catalogMap(raw ?? const {});
    return {
      for (final k in const ['raw', 'json', 'clash'])
        if (m[k] case final String v when v.isNotEmpty) k: v,
    };
  }

  final formatLinks = migrated != null && migrated.isNotEmpty
      ? <String, Object?>{}
      : () {
          final f = filterLinks(feed['feedFormatLinks']);
          return f.isNotEmpty ? f : filterLinks(feed['previousFormatLinks']);
        }();
  return {
    'schemaVersion': 1,
    'action': 'apply',
    'apply': true,
    'nodePlans': nodePlans,
    'selectedAction': selectedAction,
    'selectedNodeId': selectedNodeId,
    'replacementCandidates': candidates,
    'endedSelection': selectedAction == 'replace' && selectedNodeId == null,
    'hideURL': feed['providerHideURL'] == true || feed['previousHideURL'] == true,
    'skippedServers': skipCount > 0 ? skipCount : null,
    'skippedKinds': skipCount > 0 ? skipKinds.join(', ') : null,
    'formatLinks': formatLinks,
  };
}

CatalogMap _deleteNodes(CatalogMap request) {
  final subs = catalogList(request['subscriptions']);
  final rawTargets = List<String>.from(request['targetIds']! as List);
  if (rawTargets.isEmpty) {
    return {'schemaVersion': 1, 'ok': false, 'error': 'emptyTargets'};
  }
  final targets = <String>[];
  final targetSet = <String>{};
  for (final t in rawTargets) {
    if (targetSet.add(t)) targets.add(t);
  }
  final selected = request['selectedNodeId'] as String?;
  if (selected != null && targetSet.contains(selected)) {
    return {'schemaVersion': 1, 'ok': false, 'error': 'cannotDeleteSelected'};
  }
  final owner = <String, int>{};
  for (var i = 0; i < subs.length; i++) {
    for (final id in List<String>.from(subs[i]['nodeIds']! as List)) {
      owner[id] = i;
    }
  }
  final bySub = <int, List<String>>{};
  for (final t in targets) {
    final idx = owner[t];
    if (idx == null) {
      return {'schemaVersion': 1, 'ok': false, 'error': 'notFound'};
    }
    (bySub[idx] ??= []).add(t);
  }
  for (final entry in bySub.entries) {
    if ((subs[entry.key]['nodeIds']! as List).length <= entry.value.length) {
      return {
        'schemaVersion': 1,
        'ok': false,
        'error': 'cannotDeleteLastNode',
      };
    }
  }
  final subPlans = <CatalogMap>[];
  for (final idx in bySub.keys.toList()..sort()) {
    final sub = subs[idx];
    final tList = bySub[idx]!;
    final tSet = tList.toSet();
    final remaining = [
      for (final id in List<String>.from(sub['nodeIds']! as List))
        if (!tSet.contains(id)) id,
    ];
    final prevHidden = List<String>.from(sub['hiddenNodeIds']! as List);
    final isLocal = sub['isLocal'] == true;
    final nextHidden = isLocal
        ? prevHidden
        : [...prevHidden, for (final id in tList) if (!prevHidden.contains(id)) id];
    subPlans.add({
      'id': sub['id'],
      'hideIds': isLocal ? const <String>[] : tList,
      'removeIds': isLocal ? tList : const <String>[],
      'nodeIds': remaining,
      'hiddenNodeIds': nextHidden,
    });
  }
  final known = <String>{
    for (final sub in subs)
      for (final id in List<String>.from(sub['nodeIds']! as List))
        if (!targetSet.contains(id)) id,
  };
  final perApp = catalogMap(request['perAppTargets']);
  final remapped = <String, Object?>{
    for (final e in perApp.entries)
      e.key:
          e.value is String &&
              (e.value! as String).startsWith('node:') &&
              targetSet.contains((e.value! as String).substring(5))
          ? 'routing'
          : e.value,
  };
  final auto = catalogMap(request['automation']);
  final keptAuto = [
    for (final id in List<String>.from(auto['nodeIds']! as List))
      if (known.contains(id)) id,
  ];
  final keptRu = [
    for (final id in List<String>.from(auto['russianEntryNodeIds']! as List))
      if (keptAuto.contains(id)) id,
  ];
  return {
    'schemaVersion': 1,
    'ok': true,
    'selectedNodeId': selected != null && known.contains(selected)
        ? selected
        : null,
    'subscriptions': subPlans,
    'remappedPerAppTargets': remapped,
    'automation': {
      'enabled': auto['enabled'] == true && keptAuto.isNotEmpty,
      'nodeIds': keptAuto,
      'russianEntryNodeIds': keptRu,
    },
  };
}

CatalogMap _showNode(CatalogMap request) {
  final nodeId = request['nodeId']! as String;
  for (final sub in catalogList(request['subscriptions'])) {
    final hidden = List<String>.from(sub['hiddenNodeIds']! as List);
    if (!hidden.contains(nodeId)) continue;
    final shown = List<String>.from(sub['nodeIds']! as List);
    if (!shown.contains(nodeId)) shown.add(nodeId);
    return {
      'schemaVersion': 1,
      'ok': true,
      'subscriptionId': sub['id'],
      'nodeIds': shown,
      'hiddenNodeIds': [for (final id in hidden) if (id != nodeId) id],
    };
  }
  return {'schemaVersion': 1, 'ok': false, 'error': 'notFound'};
}

CatalogMap _reconcileCatalog(CatalogMap request) {
  final removed = request['removedSourceId'] as String?;
  final known = <String>[];
  final knownSet = <String>{};
  final removedNodes = <String>{};
  for (final sub in catalogList(request['subscriptions'])) {
    if (sub['id'] == removed) {
      removedNodes.addAll(List<String>.from(sub['nodeIds']! as List));
      continue;
    }
    for (final id in List<String>.from(sub['nodeIds']! as List)) {
      if (knownSet.add(id)) known.add(id);
    }
  }
  final selected = request['selectedNodeId'] as String?;
  final auto = catalogMap(request['automation']);
  final keptAuto = [
    for (final id in List<String>.from(auto['nodeIds']! as List))
      if (knownSet.contains(id)) id,
  ];
  final keptRu = [
    for (final id in List<String>.from(auto['russianEntryNodeIds']! as List))
      if (keptAuto.contains(id)) id,
  ];
  final perApp = catalogMap(request['perAppTargets']);
  bool shouldRemap(Object? value) {
    if (value is! String || !value.startsWith('node:')) return false;
    final id = value.substring(5);
    return removed != null ? removedNodes.contains(id) : !knownSet.contains(id);
  }
  final remapped = <String, Object?>{
    for (final e in perApp.entries)
      e.key: shouldRemap(e.value) ? 'routing' : e.value,
  };
  final assignments = catalogMap(request['assignments']);
  return {
    'schemaVersion': 1,
    'knownNodeIds': known,
    'selectedNodeId': selected != null && knownSet.contains(selected)
        ? selected
        : null,
    'automation': {
      'enabled': auto['enabled'] == true && keptAuto.isNotEmpty,
      'nodeIds': keptAuto,
      'russianEntryNodeIds': keptRu,
    },
    'perAppTargets': remapped,
    'assignments': {
      for (final e in assignments.entries)
        if (e.key != removed) e.key: e.value,
    },
  };
}
