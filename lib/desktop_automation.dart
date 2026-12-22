import 'dart:convert';
import 'dart:io' show File, Platform;
import 'dart:math';
import 'desktop_catalog.dart';
import 'domain_ffi.dart';
import 'routing_policy.dart';
import 'tunnel_channel.dart';

/// Test-only override for [defaultRecoveryDomain], and for DesktopProxy's
/// `settingsPlan` calls without a library file, when running pure-Dart tests
/// without a compiled native library. Production always invokes Rust FFI.
DomainRequest? recoveryDomainOverride;

ElarniDomainFfi? _defaultRecoveryFfi;

ElarniDomainFfi _openDefaultRecoveryFfi() {
  if (Platform.isMacOS) return ElarniDomainFfi.openProcess();
  if (Platform.isLinux) {
    return ElarniDomainFfi.openLibrary(
      File(Platform.resolvedExecutable).parent.uri
          .resolve('lib/libelarni_domain.so')
          .toFilePath(),
    );
  }
  if (Platform.isWindows) {
    return ElarniDomainFfi.openLibrary(
      File(Platform.resolvedExecutable).parent.uri
          .resolve('elarni_domain.dll')
          .toFilePath(),
    );
  }
  return ElarniDomainFfi.openProcess();
}

/// Default synchronous domain dispatcher (Rust FFI), for recovery decisions
/// and DesktopIntegration's `settingsPlan` calls.
CatalogMap defaultRecoveryDomain(String operation, CatalogMap payload) {
  if (recoveryDomainOverride case final override?) {
    return override(operation, payload);
  }
  final ffi = _defaultRecoveryFfi ??= _openDefaultRecoveryFfi();
  return ffi.request({
    'schemaVersion': 1,
    'operation': operation,
    'payload': payload,
  });
}

/// Calls Rust `"recoveryDecision"` through [domain] (defaulting to Rust FFI)
/// and verifies `schemaVersion == 1` on the reply.
CatalogMap recoveryDecision(CatalogMap payload, {DomainRequest? domain}) {
  final reply = (domain ?? defaultRecoveryDomain)('recoveryDecision', payload);
  final version = reply['schemaVersion'];
  if (version is! int || version != 1) {
    throw FormatException(
      'Unsupported recoveryDecision schemaVersion: $version.',
    );
  }
  return reply;
}

/// Calls Rust `"recoveryLifecycle"` through [domain] (defaulting to Rust FFI)
/// and verifies `schemaVersion == 1` on the reply.
CatalogMap recoveryLifecycle(CatalogMap payload, {DomainRequest? domain}) {
  final reply = (domain ?? defaultRecoveryDomain)('recoveryLifecycle', payload);
  final version = reply['schemaVersion'];
  if (version is! int || version != 1) {
    throw FormatException(
      'Unsupported recoveryLifecycle schemaVersion: $version.',
    );
  }
  return reply;
}

/// Canonical geodata requirements computed by `elarni-domain`'s v1
/// `geodataRequirements` operation.
typedef GeodataRequirements = ({
  List<String> selectors,
  List<String> optional,
  List<String> lists,
  bool hasExternal,
  String digest,
});

// Monotonic policy state; the owning backend serializes I/O and persists episodes.
final class DesktopAutomation {
  static bool physicalInterface(String name, {bool linux = false}) =>
      !name.toLowerCase().startsWith('elarni-') &&
      !(linux && RegExp(r'^rv[0-9a-f]{12}$').hasMatch(name));

  DesktopAutomation(CatalogMap saved, {DomainRequest? domain})
    : _domain = domain {
    // A saved episode that cannot be read or carries an out-of-range count is no episode.
    attempts = switch (saved['attempts']) {
      final int count when count >= 0 => min(count, 0x7fffffff),
      _ => 0,
    };
    exhausted =
        saved['exhausted'] == true ||
        saved['interrupted'] == true ||
        attempts > 0;
    _interrupted = saved['interrupted'] == true || attempts > 0;
  }
  final DomainRequest? _domain;
  bool intent = false, online = false, sleeping = false, exhausted = false;
  bool _interrupted = false;
  int epoch = 0, attempts = 0, failures = 0, rotation = 0;
  // Exhausted episodes since the last passing check or user action.
  int exhaustions = 0;
  String status = 'disabled', path = '';
  double? episodeStarted, retryAt, healthAt, lastSwitch, lastOptimization;
  double? _unattendedRearmAt;
  double? get unattendedRearmAt => _unattendedRearmAt;
  bool _pathKnown = false;
  int _sleepTicks = 0;
  final Map<String, double> cooldown = {};
  final Map<String, ({double score, double at, int epoch, String reference})>
  measurements = {};
  // Mobile whitelists pass Russian addresses only: set when a Russian-entry
  // server passes after two foreign-entry ones failed, cleared by a foreign pass.
  bool whitelist = false;
  final Set<String> _foreignFailures = {};

  // Backups may come from any subscription; subscriptionID names the
  // selected server's, as older readers expect.
  static void validate(CatalogMap config, DesktopCatalog catalog) {
    try {
      final ids = (config['nodeIDs']! as List).cast<String>();
      final russian = (config['russianEntryNodeIDs'] as List? ?? [])
          .cast<String>();
      final targets = catalogList(config['targets']);
      final sourceID = config['subscriptionID']! as String;
      if (config['schemaVersion'] != 1 ||
          !russian.every(ids.contains) ||
          config['enabled'] is! bool ||
          !{
            'fixed',
            'lowestLatency',
            'orderedFallback',
          }.contains(config['policy']) ||
          sourceID.length > 128 ||
          ids.length > 1000 ||
          ids.toSet().length != ids.length ||
          ids.any((id) => id.isEmpty || id.length > 128) ||
          targets.length > 2 ||
          targets.map((t) => t['id']).toSet().length != targets.length ||
          config['enabled'] == true &&
              (sourceID.isEmpty || ids.isEmpty || targets.isEmpty)) {
        throw const FormatException();
      }
      final hosts = <String>{};
      for (final target in targets) {
        final id = target['id']! as String, url = target['url']! as String;
        final uri = Uri.parse(url);
        final status = target['expectedStatus']! as int;
        if (!RegExp(r'^[A-Za-z0-9._-]{1,64}$').hasMatch(id) ||
            utf8.encode(url).length > 4096 ||
            RegExp(r'[\x00-\x20\x7f]').hasMatch(url) ||
            !{'http', 'https'}.contains(uri.scheme) ||
            uri.host.isEmpty ||
            uri.userInfo.isNotEmpty ||
            uri.hasFragment ||
            uri.port < 1 ||
            uri.port > 65535 ||
            status < 200 ||
            status > 299 ||
            utf8.encode(target['expectedBody']! as String).length > 4096 ||
            !hosts.add(
              uri.host.toLowerCase().replaceFirst(RegExp(r'\.$'), ''),
            )) {
          throw const FormatException();
        }
      }
      if (config['enabled'] == true) {
        final nodes = catalog.sources
            .expand((source) => catalogList(source['nodes']))
            .toList();
        if (!ids.contains(catalog.selected) ||
            ids.any(
              (id) => !nodes.any(
                (node) => node['id'] == id && node['format'] == 'xrayProfile',
              ),
            )) {
          throw const FormatException();
        }
      }
    } on Object {
      throw desktopError('invalid_automation');
    }
  }

  // The core changes servers by itself, without a restart, among the servers
  // it was started with (Vendor/libXray/xray/failover.go). These say which
  // ones, what it is told about them, and what its status tells the app.

  /// The servers a core runs, by their IDs, each with the routing profile
  /// that is on for it.
  static Map<String, ({CatalogMap node, CatalogMap? route})> _coreRunnable(
    DesktopCatalog catalog,
  ) {
    final on = {
      for (final route in catalog.routes)
        if (route['enabled'] == true) route['id']: route,
    };
    final assignments = catalog.data['assignments'];
    return {
      for (final source in catalog.sources)
        for (final node in catalogList(source['nodes']))
          if (node case {'format': 'xrayProfile', 'id': final String id})
            id: (
              node: node,
              route: assignments is Map ? on[assignments[source['id']]] : null,
            ),
    };
  }

  /// The links a routing profile takes its geofiles from; a server without a
  /// profile that is on has none.
  static List<Object?> geofileLinks(CatalogMap? route) => [
    for (final key in ['Geoipurl', 'Geositeurl'])
      (route?['profile'] is Map ? (route!['profile']! as Map)[key] : null) ??
          '',
  ];

  static CatalogMap _routeModelForGeodata(CatalogMap route) {
    final model = catalogMap(route['routeModel'] ?? const <String, Object?>{});
    if (route['policy'] is! Map) return model;
    final policy = RoutingPolicy.fromMap(catalogMap(route['policy']));
    final extraRules = <CatalogMap>[];
    for (final rule in policy.rules) {
      if (rule.kind != 'custom') continue;
      final kind = rule.target?.kind;
      final action = (kind == 'direct' || kind == 'block') ? kind! : 'proxy';
      if (rule.domains.isNotEmpty || rule.ips.isNotEmpty) {
        extraRules.add({
          'action': action,
          if (rule.domains.isNotEmpty) 'domains': rule.domains,
          if (rule.ips.isNotEmpty) 'ips': rule.ips,
        });
      }
    }
    if (extraRules.isEmpty) return model;
    return {
      ...model,
      'rules': [...catalogList(model['rules']), ...extraRules],
    };
  }

  static List<Object?> _assignedServers(
    DesktopCatalog catalog,
    CatalogMap route,
  ) {
    final routeId = route['id'];
    final servers = <Object?>[];
    final seen = <String>{};
    final assignments = catalog.data['assignments'];
    if (assignments is Map) {
      for (final source in catalog.sources) {
        if (assignments[source['id']] == routeId) {
          for (final node in catalogList(source['nodes'])) {
            if (node['format'] == 'xrayProfile' && node['config'] != null) {
              final key = '${source['id']}:${node['id']}';
              if (seen.add(key)) servers.add(node['config']);
            }
          }
        }
      }
    }
    if (route['policy'] is Map) {
      final policy = RoutingPolicy.fromMap(catalogMap(route['policy']));
      final refServers = <ServerRef>{...policy.referencedServers};
      final groupById = {
        for (final g in catalog.policyGroups) g['id'] as String: g,
      };
      for (final gid in policy.referencedGroups) {
        final g = groupById[gid];
        if (g == null) continue;
        for (final m in catalogList(g['members'])) {
          if (m['server'] is Map) {
            refServers.add(ServerRef.fromMap(catalogMap(m['server'])));
          }
        }
      }
      for (final srv in refServers) {
        final found = catalog.findServer(srv);
        if (found != null && found.node['config'] != null) {
          final key = '${srv.subscriptionId}:${srv.nodeId}';
          if (seen.add(key)) servers.add(found.node['config']);
        }
      }
    }
    return servers;
  }

  /// Builds the v1 `geodataRequirements` domain payload for [route].
  static CatalogMap geodataRequirementsPayload(
    DesktopCatalog catalog,
    CatalogMap route, {
    bool includeRelated = false,
  }) {
    final enabled = route['enabled'] == true;
    final withRelated = includeRelated && enabled;
    final links = withRelated ? jsonEncode(geofileLinks(route)) : null;
    return {
      'routeModel': _routeModelForGeodata(route),
      'servers': enabled ? _assignedServers(catalog, route) : const <Object?>[],
      'relatedProfiles': withRelated
          ? [
              for (final other in catalog.routes)
                if (other['enabled'] == true &&
                    other['id'] != route['id'] &&
                    jsonEncode(geofileLinks(other)) == links)
                  {
                    'routeModel': _routeModelForGeodata(other),
                    'servers': _assignedServers(catalog, other),
                  },
            ]
          : const <CatalogMap>[],
      'includeRelated': withRelated,
      'includeRelatedExternal': true,
      'preserveExternalCase': true,
    };
  }

  /// Decodes and validates a v1 `geodataRequirements` domain response.
  static GeodataRequirements decodeGeodataRequirements(CatalogMap response) {
    if (response['schemaVersion'] != 1) {
      throw desktopError('invalid_configuration');
    }
    List<String> strings(String key) {
      final raw = response[key];
      if (raw is! List || raw.any((item) => item is! String)) {
        throw desktopError('invalid_configuration');
      }
      return List<String>.from(raw);
    }

    final hasExternal = response['hasExternal'];
    final digest = response['digest'];
    if (hasExternal is! bool || digest is! String || digest.isEmpty) {
      throw desktopError('invalid_configuration');
    }
    return (
      selectors: strings('selectors'),
      optional: strings('optional'),
      lists: strings('lists'),
      hasExternal: hasExternal,
      digest: digest,
    );
  }

  /// Computes canonical geodata requirements for [route] via `elarni-domain`.
  static GeodataRequirements geodataRequirements(
    DesktopCatalog catalog,
    CatalogMap route, {
    bool includeRelated = false,
  }) => decodeGeodataRequirements(
    catalog.domain(
      'geodataRequirements',
      geodataRequirementsPayload(
        catalog,
        route,
        includeRelated: includeRelated,
      ),
    ),
  );

  /// The most the servers a core is given besides the selected one may weigh
  /// together, as the compiler's request writes them ([coreCandidates]). A
  /// routing profile with managed lists is megabytes, and the request writes
  /// it again for each server under it; the compiler reads 64 MiB at most.
  static const coreServersBytes = 8 * 1024 * 1024;

  /// The servers the core may move to when the selected one fails: the
  /// allowed ones, in the user's order. Each is compiled as its own tunnel
  /// ([coreCandidates]), and the compiler takes the first eight whose tunnel
  /// can share a core with the selected server's. One whose config and
  /// routing profile do not fit [budget] beside the ones before it is passed
  /// over: recovery reaches it by a restart.
  static List<String> coreBackups(
    CatalogMap config,
    DesktopCatalog catalog, {
    int budget = coreServersBytes,
  }) {
    final selected = catalog.selected, ids = config['nodeIDs'];
    if (config['enabled'] != true ||
        config['policy'] == 'fixed' ||
        selected == null ||
        ids is! List ||
        !ids.contains(selected))
      return const [];
    final runnable = _coreRunnable(catalog);
    if (!runnable.containsKey(selected)) return const [];
    // A profile is encoded once, whichever of the servers run under it.
    final sizes = Map<Object, int>.identity();
    int size(Object? value) =>
        value == null ? 0 : sizes[value] ??= jsonEncode(value).length;
    final backups = <String>[];
    var left = budget;
    for (final id in ids.whereType<String>()) {
      final server = runnable[id];
      if (id == selected || server == null) continue;
      // Its own start would be refused.
      if (server.route case final route? when listsMissing(route)) continue;
      final weight =
          size(server.node['config']) +
          size(server.route?['routeModel']) +
          size(server.route?['policy']);
      if (weight > left) continue;
      left -= weight;
      backups.add(id);
      if (backups.length == 16) break;
    }
    return backups;
  }

  /// A provider's reserve group (docs/PROVIDERS.md) for the selected server:
  /// its subscription's policy when the selected server is the group's
  /// automatic entry, every member is still one of that subscription's shown
  /// Xray servers, and the user's own recovery is off. Null otherwise: any
  /// other server, the anchor's group after a member was hidden or deleted,
  /// and every server while the user's recovery is on connect as before.
  static ({String subscription, List<String> primary, List<String> reserve})?
  providerGroup(DesktopCatalog catalog) {
    final selected = catalog.selected;
    if (selected == null ||
        catalogMap(catalog.data['automation'] ?? const {})['enabled'] == true)
      return null;
    for (final source in catalog.sources) {
      final policy = catalogMap(source['reserve'] ?? const {});
      List<String> ids(Object? list) => [
        for (final id in list is List ? list : const [])
          if (id is String) id,
      ];
      final primary = ids(policy['primary']), reserve = ids(policy['reserve']);
      if (primary.firstOrNull != selected || reserve.isEmpty) continue;
      final shown = {
        for (final node in catalogList(source['nodes']))
          if (node['format'] == 'xrayProfile') node['id'],
      };
      if (![...primary, ...reserve].every(shown.contains)) return null;
      return (
        subscription: source['id']! as String,
        primary: primary,
        reserve: reserve,
      );
    }
    return null;
  }

  /// What the core's failover is built from: the user's recovery when it is
  /// on; else a provider's reserve group, checked by the app's own [targets];
  /// else the saved recovery, which asks for none. The saved one is never
  /// changed: the group is derived each time.
  static CatalogMap coreConfig(
    DesktopCatalog catalog,
    List<CatalogMap> targets,
  ) {
    final group = providerGroup(catalog);
    if (group == null)
      return catalogMap(catalog.data['automation'] ?? const {});
    return {
      'schemaVersion': 1,
      'enabled': true,
      'policy': 'orderedFallback',
      'subscriptionID': group.subscription,
      'nodeIDs': [...group.primary, ...group.reserve],
      'targets': targets,
      'reserveNodeIDs': group.reserve,
    };
  }

  /// The SHA-256 digests of the original downloaded geofiles for each link
  /// configured on [route] (`geoip`, `geosite`); null if any configured link
  /// has no recorded digest (so its contents cannot be verified equal across
  /// different asset revisions).
  static Map<String, String>? geofileDigests(CatalogMap? route) {
    final links = geofileLinks(route);
    final names = const ['geoip', 'geosite'];
    final wanted = <String>[
      for (var i = 0; i < names.length; i++)
        if (links[i] is String && (links[i]! as String).isNotEmpty) names[i],
    ];
    if (wanted.isEmpty) return const {};
    final byName = <String, String>{};
    for (final file in catalogList(route?['geofiles'])) {
      if (file case {'name': final String name, 'originalSha256': final String digest}
          when digest.isNotEmpty) {
        byName[name] = digest;
      }
    }
    final result = <String, String>{};
    for (final name in wanted) {
      final digest = byName[name];
      if (digest == null) return null;
      result[name] = digest;
    }
    return result;
  }

  /// Whether a managed list of the policy of [route] was never downloaded.
  static bool listsMissing(CatalogMap route) {
    if (route['policy'] is! Map) return false;
    final lists = catalogMap(route['lists'] ?? const <String, Object?>{});
    return catalogList(
      catalogMap(route['profile'])['ManagedSources'],
    ).any((source) => !lists.containsKey(source['id']));
  }

  /// The routing profiles with a policy that are on for [backups], each once.
  static List<CatalogMap> backupPolicies(
    DesktopCatalog catalog,
    List<String> backups,
  ) {
    if (backups.isEmpty) return const [];
    final runnable = _coreRunnable(catalog);
    return [
      ...{
        for (final id in backups)
          if (runnable[id]?.route case final route? when route['policy'] is Map)
            route['id']: route,
      }.values,
    ];
  }

  /// What the compiler is given of each of [backups], its request's
  /// "failoverCandidates": the server, and what its own start would compile
  /// it under, the routing profile that is on for it and its IP preference.
  /// A backup whose tunnel has other rules or another DNS than the selected
  /// server's brings them as a rule set, which the core changes to with the
  /// server (native/elarni-domain/src/rule_sets.rs). The core holds the
  /// geofiles of the selected server's profile: "sameGeofiles" says that the
  /// backup's own tunnel reads the same lists there. Those are the lists of
  /// its own profile when both take them from the same links with matching
  /// downloaded file digests, its own preparation found the ones it needs, and
  /// each list its rules name is in both profiles' files or in neither: the
  /// held files keep its lists (DesktopProxy._assetSelectors), with an empty
  /// one for a list the link's file lacked, where a rule matches nothing and a
  /// negated one everything.
  ///
  /// [own] is the profile that is on for the tunnel's own server, which is no
  /// longer the selected one once the core moved to a backup. [routesV2] are
  /// the rules of [own] and of the profiles with a policy, by profile, when
  /// any has one.
  static List<CatalogMap> coreCandidates(
    DesktopCatalog catalog,
    List<String> backups, {
    required CatalogMap? own,
    Map<Object?, Object?> routesV2 = const {},
  }) {
    final runnable = _coreRunnable(catalog);
    final inherited = TunnelSettings.fromMap(
      catalogMap(catalog.data['settings'] ?? const <String, Object?>{}),
    ).profilePreferredIP;
    final held = jsonEncode(geofileLinks(own));
    final ownDigests = geofileDigests(own);
    Set<Object?> empty(CatalogMap? route) => {
      ...?(route?['skippedGeodata'] as List?),
    };
    bool sameLists(CatalogMap? route) {
      if (route?['id'] == own?['id']) return true;
      if (jsonEncode(geofileLinks(route)) != held) return false;
      if (route == null) return true;
      if (route['geofileStatus'] != 'ready') return false;
      // Verify downloaded source-file contents match across different asset
      // revisions: two profiles over the same URL may have refreshed at
      // different times with different list contents.
      final sameRevision =
          own?['assetRevision'] is String &&
          (own!['assetRevision']! as String).isNotEmpty &&
          own['assetRevision'] == route['assetRevision'];
      if (!sameRevision) {
        final itsDigests = geofileDigests(route);
        if (ownDigests == null ||
            itsDigests == null ||
            jsonEncode(ownDigests) != jsonEncode(itsDigests)) {
          return false;
        }
      }
      // The lists only one of the two profiles' files have; without any, its
      // rules are not read, which a profile may have megabytes of.
      final there = empty(own), its = empty(route);
      final apart = {...there.difference(its), ...its.difference(there)};
      if (apart.isEmpty) return true;
      final req = geodataRequirements(catalog, route, includeRelated: false);
      return !req.lists.any(apart.contains);
    }

    return [
      for (final id in backups)
        if (runnable[id] ?? (throw desktopError('invalid_automation')) case (
          :final node,
          :final route,
        ))
          {
            'server': node['config'],
            if (routesV2.isNotEmpty && route?['id'] == own?['id'])
              'sameRoutes': true
            else if (routesV2[route?['id']] case final rules?)
              'routesV2': rules
            else if (route?['routeModel'] case final model?)
              'routes': model,
            if (node['ipPreference'] ?? inherited case final String preference
                when preference != 'inherit')
              'preferredIp': preference,
            'sameGeofiles': sameLists(route),
          },
    ];
  }

  /// Whether a tunnel whose core changes between the servers [running] starts
  /// again under [config] and [catalog]: the core keeps the servers it was
  /// started with, so one that recovery may no longer use from the selected
  /// one, or that was [revised] since, stays its server as it was until a new
  /// start. The selected one is among them once the selection followed the
  /// core, and what a new start would take need not name them all.
  static bool coreServersChanged(
    Iterable<String> running,
    CatalogMap config,
    DesktopCatalog catalog, {
    required bool Function(String id) revised,
  }) {
    final selected = catalog.selected, ids = config['nodeIDs'];
    final others = [
      for (final id in running)
        if (id != selected) id,
    ];
    if (others.isEmpty) return false;
    if (config['enabled'] != true ||
        config['policy'] == 'fixed' ||
        selected == null ||
        ids is! List ||
        !ids.contains(selected))
      return true;
    final runnable = _coreRunnable(catalog);
    return !runnable.containsKey(selected) ||
        others.any(
          (id) => !ids.contains(id) || !runnable.containsKey(id) || revised(id),
        );
  }

  /// The backup each outbound of compileProfile's "failover" ([compiled],
  /// for the [backups] it was given as candidates) is of, in the core's order.
  static Map<String, String> coreServers(
    Object? compiled,
    List<String> backups,
  ) => {
    if (compiled case {'members': final List members})
      for (final member in members.skip(1))
        if (member case {
          'tag': final String tag,
          'candidate': final int candidate,
        } when candidate >= 0 && candidate < backups.length)
          tag: backups[candidate],
  };

  /// What the core is asked to change servers by: [spec], its request's
  /// "failover", and the server each of the outbounds it names is. [compiled]
  /// is compileProfile's "failover" for the [backups] it was given as
  /// candidates, and
  /// [prepared] that config once its addresses are resolved, where a server
  /// that has none is a closed outbound. Null when there is nothing to move
  /// to, or nothing to tell a server that answers by. [reserve] are a
  /// provider group's reserve servers and [group] its other members: the core
  /// is told the reserve's outbounds, and checks the pages strictly, only
  /// while the group is [whole] (no member's name is blocked or unusable on
  /// every network) and the compiler took every member; else the reserve is
  /// left out, never an ordinary backup. A
  /// whole group keeps the members whose names had no address, the selected
  /// one too, as "missing": the core starts on another and asks for them
  /// again (docs/PROVIDERS.md).
  static ({CatalogMap spec, Map<String, String> nodes})? corePlan({
    required CatalogMap prepared,
    required Object? compiled,
    required String selected,
    required List<String> backups,
    required List<CatalogMap> targets,
    required List<CatalogMap> transfers,
    Set<String> reserve = const {},
    List<String> group = const [],
    bool whole = true,
  }) {
    if (compiled is! Map) return null;
    final balancer = compiled['balancer'], members = compiled['members'];
    final routing = prepared['routing'], outbounds = prepared['outbounds'];
    final balancers = routing is Map ? routing['balancers'] : null;
    if (balancer is! String ||
        members is! List ||
        outbounds is! List ||
        balancers is! List ||
        !balancers.any((item) => item is Map && item['tag'] == balancer))
      return null;
    final open = {
      for (final outbound in outbounds)
        if (outbound is Map && outbound['protocol'] != 'blackhole')
          outbound['tag'],
    };
    // Every server the compiler took, resolved or not, by its outbound; the
    // first is the selected server's own.
    final taken = <String, String>{};
    for (final (index, member) in members.indexed) {
      if (member is! Map) return null;
      final tag = member['tag'], server = member['candidate'];
      if (tag is! String) return null;
      if (index == 0) {
        taken[tag] = selected;
      } else if (server is int && server >= 0 && server < backups.length) {
        taken.putIfAbsent(tag, () => backups[server]);
      }
    }
    final servers = taken.values.toSet();
    final strict =
        whole &&
        reserve.isNotEmpty &&
        [selected, ...group, ...reserve].every(servers.contains) &&
        taken.keys.any(open.contains);
    final Map<String, String> nodes;
    if (strict) {
      nodes = taken;
    } else {
      // Without a whole group the tunnel does not start without the selected
      // server's own outbound, and no metered server takes the traffic.
      if (!open.contains(taken.keys.first)) return null;
      nodes = {
        for (final MapEntry(:key, :value) in taken.entries)
          if (open.contains(key) && !reserve.contains(value)) key: value,
      };
    }
    final reserveTags = [
      for (final MapEntry(:key, :value) in nodes.entries)
        if (strict && reserve.contains(value)) key,
    ];
    final missing = [
      for (final tag in nodes.keys)
        if (!open.contains(tag)) tag,
    ];
    List<CatalogMap> pages(List<CatalogMap> from, {bool expected = false}) => [
      for (final page in from.take(8))
        if (page['url'] case final String url)
          {
            'url': url,
            if (expected && page['expectedStatus'] is int)
              'expectedStatus': page['expectedStatus'],
          },
    ];
    final asked = pages(targets, expected: strict), fetched = pages(transfers);
    if (nodes.length < 2 || asked.isEmpty) return null;
    return (
      spec: {
        'balancer': balancer,
        'members': nodes.keys.toList(),
        'targets': asked,
        if (fetched.isNotEmpty) 'transfers': fetched,
        if (strict) 'reserve': reserveTags,
        if (missing.isNotEmpty) 'missing': missing,
      },
      nodes: nodes,
    );
  }

  /// What prepareConfig is told of a provider group's tunnel: the balancer
  /// the core's selector moves among, and its members by their outbounds, so
  /// the balancer stays while the selected server's name has no address.
  /// Null without a group ([reserve] empty) or without a balancer.
  static CatalogMap? preparedFailover(Object? compiled, Set<String> reserve) {
    if (reserve.isEmpty || compiled is! Map) return null;
    final balancer = compiled['balancer'], members = compiled['members'];
    if (balancer is! String || members is! List) return null;
    return {
      'balancer': balancer,
      'members': [
        for (final member in members)
          if (member is Map && member['tag'] is String) member['tag'],
      ],
    };
  }

  /// The core's failover status as the app reports it: by server, since an
  /// outbound's name is the tunnel's own. Null for a status that names none
  /// of [nodes], the servers of the running tunnel.
  static CatalogMap? coreStatus(CatalogMap status, Map<String, String> nodes) {
    final active = nodes[status['active']];
    if (active == null) return null;
    return {
      'activeNodeID': active,
      'switches': status['switches'] is int ? status['switches'] : 0,
      'exhausted': status['exhausted'] == true,
      'members': [
        for (final member in status['members'] as List? ?? const [])
          if (member is Map)
            if (nodes[member['tag']] case final node?)
              {
                'nodeID': node,
                'state': member['state'],
                if (member['reason'] is String) 'reason': member['reason'],
              },
      ],
    };
  }

  CatalogMap get episode => {
    'attempts': attempts,
    'exhausted': exhausted,
    'interrupted': retryAt != null || attempts > 0,
  };

  bool get recovering => retryAt != null || attempts > 0 || exhausted;

  CatalogMap _lifecycleState() => {
    'epoch': epoch,
    'intent': intent,
    'online': online,
    'sleeping': sleeping,
    'attempts': attempts,
    'failures': failures,
    'exhausted': exhausted,
    'exhaustions': exhaustions,
    'interrupted': _interrupted,
    'episodeStarted': episodeStarted,
    'retryAt': retryAt,
    'healthAt': healthAt,
    'status': status,
  };

  void _applyLifecycleState(CatalogMap state) {
    epoch = (state['epoch']! as num).toInt();
    intent = state['intent']! as bool;
    online = state['online']! as bool;
    sleeping = state['sleeping']! as bool;
    attempts = (state['attempts']! as num).toInt();
    failures = (state['failures']! as num).toInt();
    exhausted = state['exhausted']! as bool;
    exhaustions = (state['exhaustions']! as num).toInt();
    _interrupted = state['interrupted']! as bool;
    episodeStarted = (state['episodeStarted'] as num?)?.toDouble();
    retryAt = (state['retryAt'] as num?)?.toDouble();
    healthAt = (state['healthAt'] as num?)?.toDouble();
    status = state['status']! as String;
  }

  void _clearTransient() {
    measurements.clear();
    lastOptimization = null;
    _coreWaitFrom = null;
  }

  CatalogMap _transition(
    String event, {
    required double now,
    int? completionEpoch,
    int switchCountInEvent = 0,
    bool initial = false,
    bool clearRetry = false,
    bool preservePendingRetry = false,
  }) {
    final reply = recoveryLifecycle({
      'op': 'transition',
      'state': _lifecycleState(),
      'event': event,
      'completionEpoch': completionEpoch,
      'now': now,
      'switchCountInEvent': switchCountInEvent,
      if (initial) 'initial': true,
      if (clearRetry) 'clearRetry': true,
      if (preservePendingRetry) 'preservePendingRetry': true,
    }, domain: _domain);
    _applyLifecycleState(catalogMap(reply['state']));
    return reply;
  }

  void invalidate() {
    epoch++;
    _clearTransient();
    healthAt = null;
    failures = 0;
  }

  void rearm(double now) {
    final hadIntent = intent;
    _unattendedRearmAt = null;
    _clearTransient();
    _transition('manualConnect', now: now);
    intent = hadIntent;
  }

  void manualConnect(double now) {
    _unattendedRearmAt = null;
    _clearTransient();
    _transition('manualConnect', now: now);
  }

  void manualStop() {
    _unattendedRearmAt = null;
    _clearTransient();
    try {
      _transition('manualStop', now: 0);
    } catch (_) {
      // Stop is mandatory even if the lifecycle bridge rejects or returns a malformed reply.
      intent = false;
      epoch++;
      attempts = failures = exhaustions = 0;
      exhausted = _interrupted = false;
      episodeStarted = retryAt = healthAt = null;
      status = 'stopped';
      rethrow;
    }
  }

  void expireEpisode(double now) {
    _transition('expireEpisode', now: now);
  }

  bool coreSwitch(double now, {int switchCountInEvent = 0}) {
    _unattendedRearmAt = null;
    _clearTransient();
    final reply = _transition(
      'coreSwitch',
      now: now,
      switchCountInEvent: switchCountInEvent,
    );
    return reply['allowSwitch']! as bool;
  }

  ({bool accepted, bool allowSwitch}) acceptCompletion(
    int completionEpoch,
    double now, {
    int switchCountInEvent = 0,
  }) {
    final reply = _transition(
      'staleCompletion',
      now: now,
      completionEpoch: completionEpoch,
      switchCountInEvent: switchCountInEvent,
    );
    return (
      accepted: reply['accepted']! as bool,
      allowSwitch: reply['allowSwitch']! as bool,
    );
  }

  bool rearmUnattended(double now) {
    if (!intent || !exhausted || !online || sleeping) {
      _unattendedRearmAt = null;
      return false;
    }
    // TSPU freezes an SNI for about 120 s after a burst of handshakes, so
    // each unattended episode starts past that, and later ones wait longer.
    _unattendedRearmAt ??= now + const [150, 300, 600][min(exhaustions, 2)];
    if (now < _unattendedRearmAt!) return false;
    final count = exhaustions + 1;
    rearm(now);
    exhaustions = count;
    return true;
  }

  void pathChanged(String signature, bool available, double now) {
    if (signature == path && available == online) return;
    final initial = !_pathKnown, returned = available && !online;
    _pathKnown = true;
    path = signature;
    _clearTransient();
    if (!available) {
      _transition('offline', now: now);
    } else if (initial || returned) {
      if (!initial) _unattendedRearmAt = null;
      _transition('online', now: now, initial: initial);
    } else {
      final resetUnspent = attempts == 0 && !exhausted;
      if (resetUnspent) _unattendedRearmAt = null;
      _transition('networkChange', now: now, clearRetry: resetUnspent);
    }
  }

  // The core found its network path changed, which the addresses read here
  // may not show (a new gateway). Checks in flight measured the old path, so
  // they are dropped, and the path is checked again, as after an address change.
  void corePathChanged(double now) {
    _clearTransient();
    if (!_pathKnown || !online) {
      _transition('networkChange', now: now);
      return;
    }
    final resetUnspent = attempts == 0 && !exhausted;
    if (resetUnspent) _unattendedRearmAt = null;
    _transition('networkChange', now: now, clearRetry: resetUnspent);
  }

  void sleepChanged(bool value, double now) {
    if (sleeping == value) return;
    _sleepTicks = 0;
    _clearTransient();
    if (value) {
      _transition('sleep', now: now, preservePendingRetry: true);
    } else {
      if (!exhausted && attempts == 0) _unattendedRearmAt = null;
      _transition('wake', now: now, preservePendingRetry: true);
    }
  }

  // Ticks run only while the machine is awake, so a minute of them ends a
  // sleep whose wake event never came.
  bool stillSleeping(double now) {
    if (!sleeping) return false;
    if (++_sleepTicks < 60) return true;
    sleepChanged(false, now);
    return false;
  }

  void healthy(double now) {
    _coreWaitFrom = null;
    classifyHealth('none', now, healthInterval: 30);
  }

  bool classifyHealth(
    String failureKind,
    double now, {
    double healthInterval = 30.0,
    double jitter = 0.0,
    int failureThreshold = 3,
  }) {
    final reply = recoveryLifecycle({
      'op': 'classifyHealth',
      'state': _lifecycleState(),
      'failureKind': failureKind,
      'now': now,
      'healthInterval': healthInterval,
      'jitter': jitter,
      'failureThreshold': failureThreshold,
    }, domain: _domain);
    _applyLifecycleState(catalogMap(reply['state']));
    return reply['triggerRecovery']! as bool;
  }

  static const recheckSeconds = 10;

  /// A lowest-latency round times this many samples over one probe's
  /// connection, after a warm-up request.
  static const roundSamples = 3;

  /// How long a probe of [samples] requests may take: its warm-up and each
  /// sample keep [timeout] seconds each, as separate probes did.
  static int probeSeconds(int timeout, int samples) =>
      timeout * (max(samples, 0) + 1);

  /// How long a core probe may take in all: [probeSeconds], plus the 500 ms
  /// inter-dial gap when [mode] is `double` without [samples].
  static Duration probeLimit(
    int timeout,
    int samples, {
    String mode = 'default',
  }) =>
      Duration(seconds: probeSeconds(timeout, samples)) +
      (samples <= 0 && mode == 'double'
          ? const Duration(milliseconds: 500)
          : Duration.zero);

  /// Whether a round's sampled probe of [timeout] started at [now] can end
  /// by [deadline].
  static bool sampledProbeFits(double now, double deadline, int timeout) =>
      now + probeSeconds(timeout, roundSamples) <= deadline;

  // How long failed checks are left to a core that changes servers by
  // itself, from the first one in a row.
  static const coreWaitSeconds = 60;
  double? _coreWaitFrom;

  // Whether this failed check is left to the core that changes servers by
  // itself, and only reports: the core has seen the same traffic fail and is
  // moving, or found the server alive by its own probe. That probe goes out
  // through the server, while this check comes in through the tunnel, so a
  // minute of failed checks with the core where it was (a pass, or a move the
  // selection followed, starts the wait over) is this controller's to repair.
  bool leftToCore(double now, {int? recheck}) {
    _coreWaitFrom ??= now;
    if (now - _coreWaitFrom! >= coreWaitSeconds) return false;
    failures = 0;
    healthAt = now + (recheck ?? recheckSeconds);
    status = 'healthFailure';
    return true;
  }

  // True when this failed check fails over: the third in a row, or a retry's.
  // The next check comes sooner than after a pass, so a dead server is left
  // within about 50 s of its first failed check, not 90 s.
  bool checkFailed(
    double now, {
    required bool retrying,
    int? recheck,
    bool stall = false,
  }) => classifyHealth(
    stall ? 'stall' : 'endpointFailure',
    now,
    healthInterval: (recheck ?? recheckSeconds).toDouble(),
    failureThreshold: retrying ? 1 : 3,
  );

  double? score(String id, String reference, double now) {
    final item = measurements[id];
    return item != null &&
            item.epoch == epoch &&
            item.reference == reference &&
            now >= item.at &&
            now - item.at < 300
        ? item.score
        : null;
  }

  // The selected server is retried while intent holds, then every minute.
  // Exhausted ends only the failover budget: backups are tried in the first
  // 120 s and six attempts of an episode.
  void scheduleRetry(double now) {
    final reply = recoveryLifecycle({
      'op': 'scheduleRetry',
      'state': _lifecycleState(),
      'now': now,
      'jitter': 0.0,
      'exhaustionMode': 'continueSelected',
      'applyJitter': false,
      'allowOffline': false,
    }, domain: _domain);
    _applyLifecycleState(catalogMap(reply['state']));
  }

  bool beginRetry(double now) {
    final reply = recoveryLifecycle({
      'op': 'beginRetry',
      'state': _lifecycleState(),
      'now': now,
      'exhaustionMode': 'continueSelected',
      'allowOffline': false,
    }, domain: _domain);
    _applyLifecycleState(catalogMap(reply['state']));
    return reply['proceed']! as bool;
  }

  List<String> round(List<String> nodes, String? current, double now) {
    final reply = recoveryDecision({
      'op': 'round',
      'nodes': nodes,
      'current': current,
      'now': now,
      'cooldown': cooldown,
      'rotation': rotation,
      if (_resumeAt != null) 'resumeAt': _resumeAt,
    }, domain: _domain);
    rotation = (reply['nextRotation']! as num).toInt();
    _resumeAt = reply['nextResumeAt'] as String?;
    return (reply['selected']! as List).cast<String>().toList();
  }

  String? _resumeAt;

  /// The last round ended before measuring [id]: the next starts with it, so
  /// servers after a deadline's cut are not left out round after round.
  void roundStopped(String id) => _resumeAt = id;

  // DPI cuts UDP transports and unusual ports first; TCP 443 looks like HTTPS.
  static bool tcp443(CatalogMap config, {DomainRequest? domain}) {
    final reply = recoveryDecision({
      'op': 'tcp443',
      'config': config,
    }, domain: domain);
    return reply['tcp443']! as bool;
  }

  void observe(String id, bool passed, bool russianEntry) {
    final reply = recoveryDecision({
      'op': 'observe',
      'nodeId': id,
      'passed': passed,
      'russianEntry': russianEntry,
      'whitelist': whitelist,
      'foreignFailures': _foreignFailures.toList(),
    }, domain: _domain);
    whitelist = reply['whitelist']! as bool;
    _foreignFailures
      ..clear()
      ..addAll((reply['foreignFailures']! as List).cast<String>());
  }

  // Russian entries first in whitelist mode, then TCP 443 servers when the
  // failing one is not; otherwise the user's order.
  List<String> recoveryOrder(
    List<String> order,
    String current,
    Set<String> tcp443,
    Set<String> russianEntry,
  ) {
    final reply = recoveryDecision({
      'op': 'recoveryOrder',
      'order': order,
      'current': current,
      'whitelist': whitelist,
      'tcp443': tcp443.toList(),
      'russianEntry': russianEntry.toList(),
    }, domain: _domain);
    return (reply['ordered']! as List).cast<String>().toList();
  }

  List<String> recoveryCandidates(
    String policy,
    List<String> order,
    String current,
    double now,
  ) {
    final reply = recoveryDecision({
      'op': 'recoveryCandidates',
      'policy': policy,
      'order': order,
      'current': current,
      'now': now,
      'cooldown': cooldown,
    }, domain: _domain);
    return (reply['candidates']! as List).cast<String>().toList();
  }

  String? choose(
    String policy,
    List<String> order,
    String? current,
    Map<String, double> scores,
    bool healthy,
    double now,
  ) {
    final reply = recoveryDecision({
      'op': 'choose',
      'policy': policy,
      'order': order,
      'current': current,
      'scores': scores,
      'healthy': healthy,
      'now': now,
      if (lastSwitch != null) 'lastSwitch': lastSwitch,
      'requireHealthyCurrentScore': false,
      'excludeUnhealthyCurrent': true,
    }, domain: _domain);
    return reply['chosen'] as String?;
  }
}

/// Starts toward one SNI or server address at least 500 ms apart: TSPU freezes
/// an SNI after more than 3 near-simultaneous handshakes. Times are
/// milliseconds of a monotonic clock.
final class ProbeSpacing {
  static const gap = 500;
  final _starts = <String, int>{};

  int earliestStart(Set<String> keys, int now) {
    _starts.removeWhere((_, start) => now - start >= gap);
    return keys.fold(
      now,
      (latest, key) => max(latest, (_starts[key] ?? now - gap) + gap),
    );
  }

  void started(Set<String> keys, int now) {
    for (final key in keys) {
      _starts[key] = now;
    }
  }
}
