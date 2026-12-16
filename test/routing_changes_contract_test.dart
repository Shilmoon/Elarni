import 'dart:convert';
import 'dart:io';

import 'package:elarni/routing_overview.dart';
import 'package:elarni/routing_rules_editor.dart';
import 'package:elarni/strings.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, dynamic> _asMap(Object? value) =>
    Map<String, dynamic>.from(value! as Map);

Object? _canonicalJson(Object? value) => switch (value) {
  final Map map => {
    for (final key in map.keys.map((k) => '$k').toList()..sort())
      key: _canonicalJson(map[key]),
  },
  final List list => [for (final item in list) _canonicalJson(item)],
  _ => value,
};

RuleAction _actionOf(String name) => RuleAction.values.byName(name);

String _destinationLabel(String value) => switch (value) {
  'block' => actionName(RuleAction.block),
  'direct' => actionName(RuleAction.direct),
  'proxy' => actionName(RuleAction.proxy),
  _ => l10n.directDns,
};

String _settingLabelForId(String settingId) => switch (settingId) {
  'profileName' => l10n.profileName,
  'remoteDns' => l10n.remoteDns,
  'directDns' => l10n.directDns,
  'domainsUsingDirectDns' => l10n.domainsUsingDirectDns,
  'dnsLookups' => l10n.routingDnsLookups,
  'keepDomainIdentity' => l10n.keepDomainIdentity,
  'staticDnsHosts' => l10n.staticDnsHosts,
  'resolveDomainsForRouting' => l10n.resolveDomainsForRouting,
  'reduceRoutingDataSize' => l10n.reduceRoutingDataSize,
  'geoipUrl' => l10n.geoipUrl,
  'geositeUrl' => l10n.geositeUrl,
  _ => settingId,
};

String _formatExpectedChange(
  Map<String, dynamic> change, {
  required String Function(String rule, {bool network}) nameOf,
}) {
  final sign = change['sign']! as String;
  final text = switch (change['kind']! as String) {
    'ruleAdded' => l10n.changeAdded(
      nameOf(change['rule']! as String, network: change['network']! as bool),
      actionName(_actionOf(change['to']! as String)),
    ),
    'ruleMoved' => l10n.changeMoved(
      nameOf(change['rule']! as String, network: change['network']! as bool),
      actionName(_actionOf(change['from']! as String)),
      actionName(_actionOf(change['to']! as String)),
    ),
    'ruleRemoved' => l10n.changeRemoved(
      nameOf(change['rule']! as String, network: change['network']! as bool),
      actionName(_actionOf(change['from']! as String)),
    ),
    'sourceAdded' => l10n.changeAdded(
      change['host']! as String,
      _destinationLabel(change['to']! as String),
    ),
    'sourceMoved' => l10n.changeMoved(
      change['host']! as String,
      _destinationLabel(change['from']! as String),
      _destinationLabel(change['to']! as String),
    ),
    'sourceEdited' => l10n.changeSetting(change['host']! as String),
    'sourceRemoved' => l10n.changeRemoved(
      change['host']! as String,
      _destinationLabel(change['from']! as String),
    ),
    'managedSourcesOrder' => l10n.changeManagedOrder,
    'order' => l10n.changeOrder(
      (change['order']! as List)
          .cast<String>()
          .map((item) => actionName(_actionOf(item)))
          .join(' → '),
    ),
    'fallback' => l10n.changeFallback(
      (change['proxy']! as bool) ? l10n.useProxy : l10n.connectDirectly,
    ),
    'setting' => l10n.changeSetting(
      change['rawKey'] == true
          ? change['settingId']! as String
          : _settingLabelForId(change['settingId']! as String),
    ),
    final other => throw StateError('Unexpected change kind: $other'),
  };
  return '$sign $text';
}

void main() {
  final raw = jsonDecode(
    File('native/elarni-domain/tests/fixtures/routing_changes.json')
        .readAsStringSync(),
  ) as Map<String, Object?>;
  final cases = (raw['cases']! as List<Object?>)
      .map(_asMap)
      .toList(growable: false);

  final describeCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'describe')
      .toList(growable: false);
  final undoCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'undo')
      .toList(growable: false);
  final normalizeCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'normalize')
      .toList(growable: false);
  final matchPendingCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'matchPending')
      .toList(growable: false);

  // Known pre-cutover Dart differences in lib/routing_rules_editor.dart that
  // Step 2 cutover to Rust `routingDraft` will unify:
  // - lines 1965 & 2065: key-order-sensitive `jsonEncode` equality and strict
  //   bool-vs-string inequality on `UseChunkFiles`/`FakeDNS`/`FakeDns`.
  // - line 1713: `_settingLabel` maps `'FakeDNS'` but not legacy `'FakeDns'`.
  // - line 2063: iterates `{...before.keys, ...after.keys}` (so keys added only
  //   in `after`, like `DnsLookups`, follow keys present in `before` like `Name`),
  //   whereas Rust and Swift iterate the sorted union of keys.
  const preCutoverDescribeDiffs = <String, List<String>>{
    'describe: no change on key-reordered nested objects and managed sources': [
      '~ lists.example changed',
      '~ Static DNS hosts changed',
      '~ ProviderNote changed',
    ],
    'describe: no change on bool vs string decoder flags': [
      '~ Keep domain identity for routing changed',
      '~ FakeDns changed',
      '~ Reduce routing-data size changed',
    ],
    'describe: legacy FakeDns value change maps to keepDomainIdentity': [
      '~ FakeDns changed',
    ],
    'describe: DnsLookups collapses all eight DNS keys into one change': [
      '~ Profile name changed',
      '~ Lookups changed',
    ],
  };

  test('routing_changes.json covers all four routingDraft sub-operations', () {
    expect(normalizeCases, isNotEmpty);
    expect(describeCases, isNotEmpty);
    expect(undoCases, isNotEmpty);
    expect(matchPendingCases, isNotEmpty);
  });

  group('routing_changes.json describe parity against Dart describeChanges', () {
    String taggedRuleName(String rule, {bool network = false}) =>
        '${network ? 'ip' : 'site'}:$rule';

    for (final entry in describeCases) {
      final name = entry['name']! as String;
      test(name, () {
        final payload = _asMap(entry['payload']);
        final before = _asMap(payload['before']);
        final after = _asMap(payload['after']);
        final response = _asMap(entry['response']);
        final actual = describeChanges(before, after, taggedRuleName)
            .map((line) => '$line')
            .toList();

        if (preCutoverDescribeDiffs.containsKey(name)) {
          expect(actual, preCutoverDescribeDiffs[name]);
          return;
        }

        final expected = (response['changes']! as List<Object?>)
            .map((c) => _formatExpectedChange(_asMap(c), nameOf: taggedRuleName))
            .toList();
        expect(actual, expected);
      });
    }
  });

  group('routing_changes.json undo parity against Dart revert()', () {
    // Map each fixture undo case's changeId to its formatted ChangeLine label
    // via a fresh `describe` reference from the same fixture corpus.
    String expectedLabelForUndo(Map<String, dynamic> entry) {
      final payload = _asMap(entry['payload']);
      final changeId = payload['changeId']! as String;
      // Find matching change metadata from a describe case with the same
      // (before, after), or derive directly from the deterministic changeId.
      final beforeKey = jsonEncode(_canonicalJson(payload['before']));
      final afterKey = jsonEncode(_canonicalJson(payload['after']));
      for (final desc in describeCases) {
        final descPayload = _asMap(desc['payload']);
        if (jsonEncode(_canonicalJson(descPayload['before'])) == beforeKey &&
            jsonEncode(_canonicalJson(descPayload['after'])) == afterKey) {
          final changes = (_asMap(desc['response'])['changes']! as List)
              .map(_asMap);
          for (final change in changes) {
            if (change['id'] == changeId) {
              return _formatExpectedChange(
                change,
                nameOf: (rule, {network = false}) => rule,
              );
            }
          }
        }
      }
      if (changeId == 'source:order') return '~ ${l10n.changeManagedOrder}';
      if (changeId.startsWith('rule:add:')) {
        final parts = changeId.split(':');
        final key = parts[2];
        final rule = parts.sublist(3).join(':');
        final action = key.startsWith('Block')
            ? RuleAction.block
            : key.startsWith('Direct')
            ? RuleAction.direct
            : RuleAction.proxy;
        return '+ ${l10n.changeAdded(rule, actionName(action))}';
      }
      if (changeId.startsWith('source:add:')) {
        final sources = (_asMap(payload['after'])['ManagedSources']! as List)
            .map(_asMap);
        final id = changeId.substring('source:add:'.length);
        final source = sources.firstWhere((s) => s['id'] == id);
        final host = Uri.tryParse('${source['url']}')?.host ?? '${source['url']}';
        return '+ ${l10n.changeAdded(host, _destinationLabel('${source['destination']}'))}';
      }
      if (changeId.startsWith('source:remove:')) {
        final sources = (_asMap(payload['before'])['ManagedSources']! as List)
            .map(_asMap);
        final id = changeId.substring('source:remove:'.length);
        final source = sources.firstWhere((s) => s['id'] == id);
        final host = Uri.tryParse('${source['url']}')?.host ?? '${source['url']}';
        return '− ${l10n.changeRemoved(host, _destinationLabel('${source['destination']}'))}';
      }
      throw StateError('Unhandled undo changeId in contract test: $changeId');
    }

    for (final entry in undoCases) {
      final name = entry['name']! as String;
      test(name, () {
        final payload = _asMap(entry['payload']);
        final before = _asMap(payload['before']);
        final after = _asMap(payload['after']);
        final expectedProfile = _asMap(_asMap(entry['response'])['profile']);
        final label = expectedLabelForUndo(entry);
        final line = describeChanges(before, after)
            .singleWhere((c) => '$c' == label);
        final reverted = line.revert();

        if (name == 'undo: duplicate rule add removes all copies cleanly') {
          // Pre-cutover Dart `drop` (routing_rules_editor.dart:1775) removes
          // only the first occurrence; Rust removes all copies cleanly.
          expect(reverted['DirectSites'], [
            'domain:keep.example',
            'domain:new.example',
          ]);
          return;
        }

        expect(
          jsonEncode(_canonicalJson(reverted)),
          jsonEncode(_canonicalJson(expectedProfile)),
        );
      });
    }
  });

  test('normalize fixture routeOrder matches Dart routeOrder', () {
    for (final entry in normalizeCases) {
      final payload = _asMap(entry['payload']);
      final response = _asMap(entry['response']);
      final expectedOrder = (response['routeOrder']! as List).cast<String>();
      final actualOrder = routeOrder(_asMap(payload['profile']))
          .map((action) => action.name)
          .toList();
      expect(actualOrder, expectedOrder, reason: entry['name']! as String);
    }
  });

  test('matchPending fixture never assigns one previous index twice', () {
    for (final entry in matchPendingCases) {
      final payload = _asMap(entry['payload']);
      final previous = payload['previous']! as List;
      final next = payload['next']! as List;
      final matches = (_asMap(entry['response'])['matches']! as List);
      expect(matches.length, next.length, reason: entry['name']! as String);
      final seen = <int>{};
      for (final match in matches) {
        if (match == null) continue;
        final idx = match as int;
        expect(idx, inInclusiveRange(0, previous.length - 1));
        expect(seen.add(idx), isTrue, reason: '${entry['name']}: duplicate $idx');
      }
    }
  });
}
