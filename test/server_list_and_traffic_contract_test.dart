import 'dart:convert';
import 'dart:io';
import 'dart:ui';

import 'package:elarni/elarni_app.dart';
import 'package:elarni/server_locations.dart';
import 'package:elarni/strings.dart';
import 'package:elarni/tunnel_channel.dart';
import 'package:flutter_test/flutter_test.dart';

String _fnv1a32(List<String> ids) {
  var hash = 0x811c9dc5;
  for (final byte in utf8.encode(ids.join(','))) {
    hash = ((hash ^ byte) * 0x01000193) & 0xffffffff;
  }
  return hash.toRadixString(16).padLeft(8, '0');
}

String _dartSort(String order) => order == 'name' ? 'alphabet' : order;

typedef _OrderedServerList = ({
  List<({SubscriptionGroup group, List<OrderedCountryGroup> countries})>
  sources,
  List<OrderedCountryGroup> countries,
  List<ServerEntry> visible,
});

_OrderedServerList _orderDesktopServerList(
  List<SubscriptionGroup> subscriptions, {
  required String filter,
  required String sort,
  required bool favoritesFirst,
  required Set<String> pinned,
  required Map<String, PingResult> pingResults,
  required DateTime now,
}) {
  int latencyOf(SubscriptionNode node) =>
      serverLatencyScore(node, pingResults, now);
  List<SubscriptionNode> nodesOf(SubscriptionGroup group) =>
      orderSubscriptionNodes(
        group,
        [
          for (final node in group.nodes)
            if (filter != 'favorites' || node.favorite) node,
        ],
        sort: sort,
        favoritesFirst: favoritesFirst,
        latencyOf: latencyOf,
      );
  final orderedGroups = orderSubscriptionGroups(subscriptions, pinned);
  if (filter == 'favorites') {
    final entries = <ServerEntry>[
      for (final group in orderedGroups)
        for (final node in nodesOf(group)) (node: node, group: group),
    ];
    sortServerEntries(
      entries,
      sort: sort,
      favoritesFirst: favoritesFirst,
      pinned: pinned,
      latencyOf: latencyOf,
    );
    return (sources: const [], countries: const [], visible: entries);
  }
  if (filter == 'country') {
    final countries = groupServersByCountry(
      orderedGroups,
      owner: '',
      nodesOf: nodesOf,
      sort: sort,
      favoritesFirst: favoritesFirst,
      pinned: pinned,
      latencyOf: latencyOf,
    );
    return (
      sources: const [],
      countries: countries,
      visible: [for (final country in countries) ...country.nodes],
    );
  }
  final sources = [
    for (final group in orderedGroups)
      (
        group: group,
        countries: groupServersByCountry(
          [group],
          owner: group.id,
          nodesOf: nodesOf,
          sort: sort,
          favoritesFirst: favoritesFirst,
          pinned: pinned,
          latencyOf: latencyOf,
        ),
      ),
  ];
  return (
    sources: sources,
    countries: const [],
    visible: [
      for (final source in sources)
        for (final country in source.countries) ...country.nodes,
    ],
  );
}

void main() {
  final fixture =
      jsonDecode(
            File(
              'test/fixtures/server_list_and_traffic.json',
            ).readAsStringSync(),
          )
          as Map<String, Object?>;
  final now = DateTime.fromMillisecondsSinceEpoch(
    1700000000 * 1000,
    isUtc: true,
  );
  final nowSec = now.millisecondsSinceEpoch / 1000;

  setUp(() {
    ServerLocation.clearCache();
    appLocale = const Locale('en');
  });

  tearDown(() {
    ServerLocation.clearCache();
    appLocale = const Locale('en');
  });

  group('server list ordering and grouping contract', () {
    final catalogs = fixture['catalogs']! as Map<String, Object?>;
    for (final raw in fixture['serverListCases']! as List<Object?>) {
      final item = raw! as Map<String, Object?>;
      test(item['name']! as String, () {
        final catalog =
            catalogs[item['catalog']! as String]! as Map<String, Object?>;
        final subscriptions = <SubscriptionGroup>[];
        final revisions = <String, String>{};
        for (final subRaw in catalog['subscriptions']! as List<Object?>) {
          final sub = subRaw! as Map<String, Object?>;
          final nodes = <SubscriptionNode>[];
          for (final nodeRaw in sub['nodes']! as List<Object?>) {
            final n = nodeRaw! as Map<String, Object?>;
            final id = n['id']! as String;
            final name = n['name']! as String;
            final rev = n['revision'] as String?;
            final omitLocation = n['omitLocation'] == true;
            final node = SubscriptionNode(
              id: id,
              name: name,
              protocol: 'VLESS',
              transport: 'tcp',
              security: 'tls',
              selected: false,
              favorite: n['favorite'] == true,
              configurationRevision: rev,
              location: omitLocation
                  ? null
                  : ParsedServerLocation(
                      code: n['locationCode'] as String?,
                      displayName: name,
                    ),
            );
            revisions[id] = node.revision;
            nodes.add(node);
          }
          subscriptions.add(
            SubscriptionGroup(
              id: sub['id']! as String,
              name: sub['name']! as String,
              status: 'ready',
              nodes: nodes,
              notices: [
                for (final line in sub['notices']! as List<Object?>)
                  line! as String,
              ],
            ),
          );
        }

        final probes = <String, PingResult>{};
        for (final entry
            in (catalog['probes']! as Map<String, Object?>).entries) {
          final p = entry.value! as Map<String, Object?>;
          probes[entry.key] = PingResult(
            nodeId: entry.key,
            status: p['status']! as String,
            latencyMs: (p['latencyMs'] as num?)?.toInt() ?? -1,
            timestamp: nowSec - (p['ageSec']! as num).toDouble(),
            configurationRevision:
                p['revision'] as String? ?? revisions[entry.key],
          );
        }

        final result = _orderDesktopServerList(
          subscriptions,
          filter: item['filter']! as String,
          sort: _dartSort(item['order']! as String),
          favoritesFirst: item['favoritesFirst']! as bool,
          pinned: {
            for (final id in item['pinned']! as List<Object?>) id! as String,
          },
          pingResults: probes,
          now: now,
        );

        final expected = item['expected']! as Map<String, Object?>;
        final expectedSources =
            (expected['sourceIdsByHost'] as Map<String, Object?>?)?['dart'] ??
            expected['sourceIds'];
        if (expectedSources != null) {
          expect(
            result.sources.map((s) => s.group.id).toList(),
            expectedSources,
          );
        }
        if (expected['sourceGroupKeys'] case final Map<String, Object?> map) {
          for (final entry in map.entries) {
            final source = result.sources.firstWhere(
              (s) => s.group.id == entry.key,
            );
            expect(
              source.countries.map((c) => c.key).toList(),
              entry.value,
              reason: 'source ${entry.key}',
            );
          }
        }
        if (expected['countryGroupKeys'] case final List<Object?> keys) {
          expect(result.countries.map((c) => c.key).toList(), keys);
        }
        final expectedVisible =
            (expected['visibleIdsByHost'] as Map<String, Object?>?)?['dart'] ??
            expected['visibleIds'];
        expect(result.visible.map((e) => e.node.id).toList(), expectedVisible);
      });
    }

    test('large catalog (>= 200 servers) deterministic stability', () {
      final spec = fixture['largeCatalog']! as Map<String, Object?>;
      final subCount = spec['subscriptionCount']! as int;
      final perSub = spec['serversPerSubscription']! as int;
      final pinned = {
        for (final id in spec['pinned']! as List<Object?>) id! as String,
      };
      final countryCycle = [
        for (final c in spec['countryCycle']! as List<Object?>) c as String?,
      ];
      final favEvery = spec['favoriteEvery']! as int;
      final latencyBuckets = [
        for (final v in spec['latencyBucketsMs']! as List<Object?>)
          (v as num?)?.toInt(),
      ];
      final staleEvery = spec['staleEvery']! as int;
      final nameBuckets = [
        for (final n in spec['nameBuckets']! as List<Object?>) n! as String,
      ];

      final subscriptions = <SubscriptionGroup>[];
      final probes = <String, PingResult>{};
      for (var s = 0; s < subCount; s++) {
        final sid = 'sub-$s';
        final nodes = <SubscriptionNode>[];
        for (var i = 0; i < perSub; i++) {
          final g = s * perSub + i;
          final nid = 's${s}_n${i.toString().padLeft(2, '0')}';
          final code = countryCycle[g % countryCycle.length];
          final name =
              '${nameBuckets[g % nameBuckets.length]} ${code ?? 'Other'}';
          final omitLocation = code == null && s.isEven;
          final node = SubscriptionNode(
            id: nid,
            name: name,
            protocol: 'VLESS',
            transport: 'tcp',
            security: 'tls',
            selected: false,
            favorite: g % favEvery == 0,
            location: omitLocation
                ? null
                : ParsedServerLocation(code: code, displayName: name),
          );
          nodes.add(node);
          final bucket = latencyBuckets[g % latencyBuckets.length];
          if (bucket != null) {
            probes[nid] = PingResult(
              nodeId: nid,
              status: bucket < 0 ? 'failed' : 'success',
              latencyMs: bucket,
              timestamp:
                  nowSec - (bucket >= 0 && g % staleEvery == 0 ? 360 : 15),
              configurationRevision: node.revision,
            );
          }
        }
        subscriptions.add(
          SubscriptionGroup(
            id: sid,
            name: 'Sub $s',
            status: 'ready',
            nodes: nodes,
          ),
        );
      }

      for (final raw in spec['combos']! as List<Object?>) {
        final combo = raw! as Map<String, Object?>;
        final filter = combo['filter']! as String;
        final order = combo['order']! as String;
        final favFirst = combo['favoritesFirst']! as bool;
        final label = '$filter/$order/fav=$favFirst';
        final result = _orderDesktopServerList(
          subscriptions,
          filter: filter,
          sort: _dartSort(order),
          favoritesFirst: favFirst,
          pinned: pinned,
          pingResults: probes,
          now: now,
        );
        final ids = [for (final entry in result.visible) entry.node.id];
        expect(ids.length, combo['count'], reason: label);
        expect(ids.toSet().length, ids.length, reason: label);
        final expectedHash =
            (combo['fnv1a32ByHost'] as Map<String, Object?>?)?['dart'] ??
            combo['fnv1a32'];
        expect(_fnv1a32(ids), expectedHash, reason: label);
        expect(ids.take(5).toList(), combo['firstIds'], reason: label);
        expect(
          ids.skip(ids.length - 5).toList(),
          combo['lastIds'],
          reason: label,
        );
        if (filter == 'all') {
          expect(
            result.sources.map((s) => s.group.id).toList(),
            spec['expectedSourceIds'],
            reason: label,
          );
          for (final source in result.sources) {
            expect(
              source.countries.map((c) => c.key).toList(),
              [
                for (final key in spec['expectedCountryKeys']! as List<Object?>)
                  '${source.group.id}$key',
              ],
              reason: '$label/${source.group.id}',
            );
          }
        } else if (filter == 'country') {
          expect(
            result.countries.map((c) => c.key).toList(),
            spec['expectedCountryKeys'],
            reason: label,
          );
        } else {
          expect(result.sources, isEmpty, reason: label);
          expect(result.countries, isEmpty, reason: label);
        }
      }
    });
  });

  group('traffic rate contract', () {
    for (final raw in fixture['trafficRateCases']! as List<Object?>) {
      final item = raw! as Map<String, Object?>;
      final hosts = item['hosts'] as List<Object?>?;
      if (hosts != null && !hosts.contains('dart')) continue;
      test(item['name']! as String, () {
        TrafficSample? sample;
        for (final stepRaw in item['steps']! as List<Object?>) {
          final step = stepRaw! as Map<String, Object?>;
          if (step['reset'] == true) sample = null;
          final next = computeTrafficRate(
            sample,
            down: step['down'] as num?,
            up: step['up'] as num?,
            at: DateTime.fromMillisecondsSinceEpoch(
              step['atMs']! as int,
              isUtc: true,
            ),
          );
          sample = next.sample;
          final expected = step['dartSwift'] as Map<String, Object?>?;
          if (expected == null) {
            expect(next.rate, isNull);
          } else {
            expect(next.rate, isNotNull);
            expect(
              next.rate!.down,
              closeTo((expected['down']! as num).toDouble(), 1e-9),
            );
            expect(
              next.rate!.up,
              closeTo((expected['up']! as num).toDouble(), 1e-9),
            );
          }
        }
      });
    }
  });
}
