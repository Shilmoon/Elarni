import 'dart:convert';
import 'dart:io';

import 'package:elarni/desktop_catalog.dart';
import 'package:elarni/desktop_proxy.dart';
import 'package:elarni/domain_ffi.dart';
import 'package:elarni/routing_explain.dart';
import 'package:elarni/routing_overview.dart';
import 'package:elarni/routing_policy.dart';
import 'package:elarni/routing_rules_editor.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fake_tunnel_control.dart';

Map<String, Object?> _asMap(Object? value) =>
    Map<String, Object?>.from(value! as Map);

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

RoutingDraftState _state(Map<String, Object?> payload, String side) => (
  profile: _asMap(payload[side]),
  policy: _policyOf(payload['${side}Policy']),
);

RoutingPolicy? _policyOf(Object? value) => value == null
    ? null
    : RoutingPolicy.fromMap(Map<String, dynamic>.from(value as Map));

/// The server or group a change names, or what the profile itself can say.
String _end(Map<String, Object?> change, String side) =>
    switch (change['${side}Target']) {
      null => _destinationLabel(change[side]! as String),
      final Object target => _targetName(
        PolicyTarget.fromMap(Map<String, dynamic>.from(target as Map)),
      ),
    };

String _targetName(PolicyTarget target) =>
    'target:${target.groupId ?? target.server?.nodeId ?? target.kind}';

String _customName(Map<String, Object?> change) =>
    (change['matchers']! as List).take(2).join(', ');

String _formatExpectedChange(
  Map<String, Object?> change, {
  required String Function(String rule, {bool network}) nameOf,
}) {
  final policyMove =
      change['fromTarget'] != null && change['toTarget'] != null;
  final sign = policyMove ? '~' : change['sign']! as String;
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
      _end(change, 'to'),
    ),
    'sourceMoved' when policyMove => l10n.policyChangeTargetChanged(
      l10n.routingManagedList(change['host']! as String),
      _end(change, 'from'),
      _end(change, 'to'),
    ),
    'sourceMoved' => l10n.changeMoved(
      change['host']! as String,
      _end(change, 'from'),
      _end(change, 'to'),
    ),
    'sourceEdited' => l10n.changeSetting(change['host']! as String),
    'sourceRemoved' => l10n.changeRemoved(
      change['host']! as String,
      _end(change, 'from'),
    ),
    'managedSourcesOrder' => l10n.changeManagedOrder,
    'customAdded' => l10n.policyChangeCustomAdded(_end(change, 'to')),
    'customMoved' => l10n.policyChangeTargetChanged(
      _customName(change),
      _end(change, 'from'),
      _end(change, 'to'),
    ),
    'customEdited' => l10n.changeSetting(_customName(change)),
    'customRemoved' => l10n.policyChangeCustomRemoved(_end(change, 'from')),
    'ruleOrder' => l10n.policyChangeRuleOrder,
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

  final normalizeCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'normalize')
      .toList(growable: false);
  final describeCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'describe')
      .toList(growable: false);
  final undoCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'undo')
      .toList(growable: false);
  final matchPendingCases = cases
      .where((c) => _asMap(c['payload'])['op'] == 'matchPending')
      .toList(growable: false);

  test('routing_changes.json covers all 40 cases across all four sub-operations', () {
    expect(cases.length, 40);
    expect(normalizeCases, isNotEmpty);
    expect(describeCases, isNotEmpty);
    expect(undoCases, isNotEmpty);
    expect(matchPendingCases, isNotEmpty);
  });

  group('routing_changes.json normalize parity via RoutingExplainClient', () {
    for (final entry in normalizeCases) {
      final name = entry['name']! as String;
      test(name, () async {
        final payload = _asMap(entry['payload']);
        final response = _asMap(entry['response']);
        final client = RoutingExplainClient(FakeTunnelControl());

        final result = await client.routingDraftNormalize(_asMap(payload['profile']));
        expect(
          jsonEncode(_canonicalJson(result.profile)),
          jsonEncode(_canonicalJson(response['profile'])),
        );
        expect(
          result.routeOrder.map((action) => action.name).toList(),
          (response['routeOrder']! as List).cast<String>(),
        );
        expect(result.proxyFallback, response['proxyFallback']);
        expect(client.peekDraftNormalize(_asMap(payload['profile'])), result);
      });
    }
  });

  group('routing_changes.json describe parity via RoutingExplainClient + formatRoutingDraftChanges', () {
    String taggedRuleName(String rule, {bool network = false}) =>
        '${network ? 'ip' : 'site'}:$rule';

    for (final entry in describeCases) {
      final name = entry['name']! as String;
      test(name, () async {
        final payload = _asMap(entry['payload']);
        final before = _state(payload, 'before');
        final after = _state(payload, 'after');
        final response = _asMap(entry['response']);
        final client = RoutingExplainClient(FakeTunnelControl());

        final described = await client.routingDraftDescribe(
          before: before,
          after: after,
        );
        final actual = formatRoutingDraftChanges(
          described.changes,
          taggedRuleName,
          _targetName,
        ).map((line) => '$line').toList();
        final expected = (response['changes']! as List<Object?>)
            .map((c) => _formatExpectedChange(_asMap(c), nameOf: taggedRuleName))
            .toList();
        expect(actual, expected);
        expect(
          described.changes.map((c) => c.id).toList(),
          (response['changes']! as List<Object?>).map((c) => _asMap(c)['id']).toList(),
        );
        expect(client.peekDraftDescribe(before: before, after: after), described);
      });
    }
  });

  group('routing_changes.json undo parity via RoutingExplainClient', () {
    for (final entry in undoCases) {
      final name = entry['name']! as String;
      test(name, () async {
        final payload = _asMap(entry['payload']);
        final before = _state(payload, 'before');
        final after = _state(payload, 'after');
        final changeId = payload['changeId']! as String;
        final expectedProfile = _asMap(_asMap(entry['response'])['profile']);
        final client = RoutingExplainClient(FakeTunnelControl());

        final undone = await client.routingDraftUndo(
          before: before,
          after: after,
          changeId: changeId,
        );
        expect(
          jsonEncode(_canonicalJson(undone.profile)),
          jsonEncode(_canonicalJson(expectedProfile)),
        );
        expect(
          jsonEncode(_canonicalJson(undone.policy?.toMap())),
          jsonEncode(
            _canonicalJson(
              _policyOf(_asMap(entry['response'])['policy'])?.toMap(),
            ),
          ),
        );
        // Cloning prevents mutating cached undo results.
        final copy = undone.cloneProfile()..['__mutated__'] = true;
        expect(copy.containsKey('__mutated__'), isTrue);
        expect(
          client
              .peekDraftUndo(before: before, after: after, changeId: changeId)!
              .profile
              .containsKey('__mutated__'),
          isFalse,
        );
      });
    }
  });

  group('routing_changes.json matchPending parity via RoutingExplainClient', () {
    for (final entry in matchPendingCases) {
      final name = entry['name']! as String;
      test(name, () async {
        final payload = _asMap(entry['payload']);
        final previous = [
          for (final item in payload['previous']! as List)
            PendingResolverRow.fromMap(_asMap(item)),
        ];
        final next = [
          for (final item in payload['next']! as List)
            PendingResolverRow.fromMap(_asMap(item)),
        ];
        final expectedMatches = (_asMap(entry['response'])['matches']! as List)
            .map((e) => e as int?)
            .toList();
        final client = RoutingExplainClient(FakeTunnelControl());

        final result = await client.routingDraftMatchPending(
          previous: previous,
          next: next,
        );
        expect(result.matches, expectedMatches);
        final seen = <int>{};
        for (final idx in result.matches) {
          if (idx == null) continue;
          expect(idx, inInclusiveRange(0, previous.length - 1));
          expect(seen.add(idx), isTrue, reason: '$name: duplicate $idx');
        }
      });
    }
  });

  test('formatRoutingDraftChange respects rawKey: true for colliding provider keys', () {
    for (final key in const ['dnsLookups', 'profileName', 'remoteDns']) {
      final raw = RoutingDraftChange.fromMap({
        'id': 'setting:raw:$key',
        'sign': '~',
        'kind': 'setting',
        'settingId': key,
        'rawKey': true,
      });
      final builtIn = RoutingDraftChange.fromMap({
        'id': 'setting:$key',
        'sign': '~',
        'kind': 'setting',
        'settingId': key,
      });
      expect('${formatRoutingDraftChange(raw)}', '~ ${l10n.changeSetting(key)}');
      expect(
        '${formatRoutingDraftChange(builtIn)}',
        '~ ${l10n.changeSetting(_settingLabelForId(key))}',
      );
      expect(
        '${formatRoutingDraftChange(raw)}',
        isNot('${formatRoutingDraftChange(builtIn)}'),
      );
    }
  });

  test('routingDraft DTO decoders reject unsupported schemaVersion and malformed payloads', () {
    for (final badVersion in const <Object?>[null, 0, 2, '1', true, 1.0, 1.5]) {
      expect(
        () => RoutingDraftNormalizeData.fromMap({
          'schemaVersion': badVersion,
          'profile': <String, Object?>{},
          'routeOrder': const ['block', 'proxy', 'direct'],
          'proxyFallback': true,
        }),
        throwsFormatException,
      );
      expect(
        () => RoutingDraftDescribeData.fromMap({
          'schemaVersion': badVersion,
          'changes': const <Object?>[],
        }),
        throwsFormatException,
      );
      expect(
        () => RoutingDraftUndoData.fromMap({
          'schemaVersion': badVersion,
          'profile': <String, Object?>{},
        }),
        throwsFormatException,
      );
      expect(
        () => RoutingDraftMatchPendingData.fromMap({
          'schemaVersion': badVersion,
          'matches': const <Object?>[],
        }),
        throwsFormatException,
      );
    }
    expect(
      () => RoutingDraftNormalizeData.fromMap({
        'schemaVersion': 1,
        'profile': <String, Object?>{},
        'routeOrder': const ['block', 'block', 'direct'],
        'proxyFallback': true,
      }),
      throwsFormatException,
    );
    expect(
      () => RoutingDraftChange.fromMap({
        'id': 'x',
        'sign': '~',
        'kind': 'futureKind',
      }),
      throwsFormatException,
    );
    expect(
      () => RoutingDraftMatchPendingData.fromMap({
        'schemaVersion': 1,
        'matches': const ['0'],
      }),
      throwsFormatException,
    );
    expect(
      () => RoutingDraftDescribePage.fromMap({
        'schemaVersion': 1,
        'changes': const <Object?>[],
        'total': -1,
        'hasMore': false,
      }),
      throwsFormatException,
    );
    expect(
      () => RoutingDraftDescribePage.fromMap({
        'schemaVersion': 1,
        'changes': const <Object?>[],
        'total': 1.0,
        'hasMore': false,
      }),
      throwsFormatException,
    );
  });

  test('NativeTunnelControl.routingDraftDescribe falls back to paged describe on response_too_large', () async {
    final calls = <Map<String, Object?>>[];
    final control = NativeTunnelControl(
      invoke: (method, [arguments]) async {
        expect(method, 'routingDraft');
        final payload = (arguments! as Map).cast<String, Object?>();
        calls.add(Map<String, Object?>.of(payload));
        final limit = payload['limit'] as int?;
        final offset = payload['offset'] as int? ?? 0;
        if (limit == null || limit > 2) {
          throw PlatformException(code: 'response_too_large');
        }
        final all = [
          {
            'id': 'rule:add:direct:site:a.example',
            'sign': '+',
            'kind': 'ruleAdded',
            'rule': 'a.example',
            'to': 'direct',
            'network': false,
          },
          {
            'id': 'rule:add:direct:site:b.example',
            'sign': '+',
            'kind': 'ruleAdded',
            'rule': 'b.example',
            'to': 'direct',
            'network': false,
          },
          {
            'id': 'rule:add:direct:site:c.example',
            'sign': '+',
            'kind': 'ruleAdded',
            'rule': 'c.example',
            'to': 'direct',
            'network': false,
          },
        ];
        final end = (offset + limit).clamp(0, all.length);
        return {
          'schemaVersion': 1,
          'changes': all.sublist(offset, end),
          'total': all.length,
          'hasMore': end < all.length,
        };
      },
    );
    final described = await control.routingDraftDescribe(
      before: (profile: const {'DirectSites': <String>[]}, policy: null),
      after: (profile: const {'DirectSites': ['a.example', 'b.example', 'c.example']}, policy: null),
    );
    expect(described.changes.map((c) => c.rule).toList(), [
      'a.example',
      'b.example',
      'c.example',
    ]);
    expect(calls.first.containsKey('limit'), isFalse);
    expect(calls.last['offset'], 2);
  });

  test('DesktopProxy preserves response_too_large on routingDraft so large diffs paginate', () async {
    expect(
      domainFailureCode('routingDraft', const ElarniDomainFailure(4, 'too large')),
      'response_too_large',
    );
    expect(
      domainFailureCode('routingDraft', const ElarniDomainFailure(2, 'bad')),
      'native_unavailable',
    );
    final calls = <Map<String, Object?>>[];
    final proxy = DesktopProxy(
      corePath: 'unused-core',
      domainPath: 'unused-domain',
      catalogIO: (_, _) async => const {},
      platformIO: (_, _) async => const {},
      domainIO: (op, payload) async {
        expect(op, 'routingDraft');
        calls.add(Map<String, Object?>.of(payload));
        final limit = payload['limit'] as int?;
        final offset = payload['offset'] as int? ?? 0;
        if (limit == null || limit > 1) {
          throw desktopError(
            domainFailureCode(
              op,
              const ElarniDomainFailure(4, 'response too large'),
            ),
          );
        }
        final all = [
          {
            'id': 'rule:add:direct:site:a.example',
            'sign': '+',
            'kind': 'ruleAdded',
            'rule': 'a.example',
            'to': 'direct',
            'network': false,
          },
          {
            'id': 'rule:add:direct:site:b.example',
            'sign': '+',
            'kind': 'ruleAdded',
            'rule': 'b.example',
            'to': 'direct',
            'network': false,
          },
        ];
        final end = (offset + limit).clamp(0, all.length);
        return {
          'schemaVersion': 1,
          'changes': all.sublist(offset, end),
          'total': all.length,
          'hasMore': end < all.length,
        };
      },
    );
    addTearDown(proxy.dispose);
    final described = await proxy.control.routingDraftDescribe(
      before: (profile: const {'DirectSites': <String>[]}, policy: null),
      after: (profile: const {'DirectSites': ['a.example', 'b.example']}, policy: null),
    );
    expect(described.changes.map((c) => c.rule).toList(), ['a.example', 'b.example']);
    expect(calls.first.containsKey('limit'), isFalse);
    expect(calls.last['limit'], 1);
  });
}
