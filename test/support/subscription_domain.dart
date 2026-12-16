import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';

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
      'sharingEligibility' => _sharingEligibility(payload),
      _ => null,
    };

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
