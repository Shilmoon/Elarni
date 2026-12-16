import 'dart:convert';

import 'package:elarni/desktop_catalog.dart';

/// A stand-in for the shared subscription code (`subscriptionMerge` and
/// `subscriptionSchedule` in native/elarni-domain) for tests of what the
/// desktop catalog does itself: the stored fields, the metadata, the links,
/// the routing and the requests it sends. It pairs equal configurations
/// only, picks a server as the shared code does when the selected one goes,
/// and answers the schedule with fixed times. The rules themselves are
/// tested on the shared code (native/elarni-domain/tests/fixtures) and with
/// the real library in test/windows_proxy_integration.dart. Null for any
/// other operation.
CatalogMap? subscriptionDomain(String operation, CatalogMap payload) =>
    switch (operation) {
      'subscriptionMerge' => _merge(payload),
      'subscriptionSchedule' => _schedule(payload),
      'settingsPlan' => _settingsPlan(payload),
      _ => null,
    };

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
