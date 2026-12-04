import 'dart:convert';
import 'dart:math';

import 'connection_diagnostics.dart' show wintunFailure;
import 'platform_services.dart';

import 'tunnel_channel.dart';

typedef CatalogMap = Map<String, Object?>;
typedef DesktopRequest = Future<CatalogMap> Function(String, CatalogMap);
typedef DomainRequest = CatalogMap Function(String, CatalogMap);

CatalogMap catalogMap(Object? value) =>
    Map<String, Object?>.from(value! as Map);
List<CatalogMap> catalogList(Object? value) =>
    (value as List? ?? []).map(catalogMap).toList();
CatalogMap copyCatalog(CatalogMap value) =>
    catalogMap(jsonDecode(jsonEncode(value)));
final _secureRandom = Random.secure();
String desktopID() => List.generate(
  32,
  (_) => _secureRandom.nextInt(256),
).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

/// [listener]: the local proxy port that could not be bound, and why
/// ('reserved', 'taken' or 'unavailable'). The window words it from the port
/// in details and the reason in message.
PlatformException desktopError(
  String code, {
  Object? missing,
  ({int port, String reason})? listener,
}) => PlatformException(
  code: code,
  // The port a listener failure names, or the per-app rules whose server is
  // gone or connects through another server, which the window names.
  details:
      listener?.port ??
      (const {'per_app_target_missing', 'per_app_target_chained'}.contains(code)
          ? missing
          : null),
  message: switch (code) {
    _ when listener != null => listener.reason,
    'missing_geodata' =>
      'Proxy rules and servers need codes the geofiles lack: '
          '${(missing as List? ?? []).join(', ')}. '
          'Fix the profile or its geofile links.',
    'assets_missing' =>
      'The routing profile’s geofiles are missing. Use Refresh routing data, then connect again.',
    'storage_busy' => 'Elarni is already open for this user.',
    'catalog_limit' =>
      'Elarni keeps up to 1,024 subscriptions and 256 routing profiles. Delete some, then retry.',
    'storage_corrupt' =>
      'The saved catalog cannot be read. It has been preserved.',
    'storage_conflict' =>
      'The catalog changed in another process. Restart Elarni.',
    'storage_unavailable' => 'The encrypted catalog could not be saved.',
    'busy' => 'Another operation is in progress.',
    'listener_unavailable' =>
      'A local proxy port is occupied or not allowed. Close the app that uses it or change the port in Connection settings.',
    'cancelled' => 'The operation was cancelled.',
    'elevation_denied' => 'Administrator permission was cancelled.',
    'elevation_failed' => 'The system could not start the VPN helper.',
    'connection_failed' =>
      'The connection failed. Check the selected profile and try again.',
    'native_unavailable' =>
      'The native components are unavailable. Reinstall Elarni.',
    'rollback_failed' =>
      'The change failed and recovery is incomplete. Restart Elarni.',
    'invalid_settings' => 'The connection settings are invalid.',
    'per_app_target_missing' =>
      'An app in Per-app routing uses a server that no longer exists. Choose another target for it in Per-app routing.',
    'per_app_target_chained' =>
      "An app in Per-app routing is routed through a server that connects through another server. Such a server cannot be an app's target. Choose another server for that app in Per-app routing.",
    'invalid_configuration' => 'The connection configuration is invalid.',
    'approval_required' =>
      'This source needs approval before it can be contacted.',
    'sharing_disabled' => 'A provider has disabled sharing and backups.',
    'sharing_refresh_required' =>
      'Refresh every subscription before sharing or creating a backup.',
    'vpn_firewall_unavailable' =>
      'The VPN needs nftables. Install the nft command, then retry.',
    'vpn_guard_busy' =>
      'Another Elarni VPN is connected on this computer, by another user or the system service. Disconnect it, then retry.',
    'vpn_guard_stale' =>
      'DNS is blocked by a crashed tunnel. Use Repair VPN setup to remove the block.',
    _ when wintunFailure(code) =>
      'The Windows network driver (Wintun) could not be loaded, or its network adapter could not be created. '
          'Antivirus software or a device installation policy can cause this. Reinstall Elarni, or use System proxy mode.',
    'invalid_backup_password' => 'Backup passwords need 12 to 1024 characters.',
    'invalid_backup' =>
      'The backup could not be opened. Check the password and the file.',
    'backup_unsupported' =>
      'This catalog cannot be backed up: a restore accepts at most 4,096 servers and names up to 1,024 bytes.',
    'recording_empty' =>
      'Nothing is recorded yet. Turn on Record connection diagnostics, reproduce the problem, then export.',
    'recording_failed' => 'The connection recording could not be saved.',
    'recording_destination_required' =>
      'Give an absolute path for the new recording ZIP.',
    'invalid_url' => 'Enter a valid http or https URL.',
    'unencrypted_server' =>
      'This server has no encryption: no TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network.',
    // A download failure says whose fault it is, so provider outages are not reported as app bugs.
    _ when subscriptionFailures.containsKey(code) =>
      subscriptionFailures[code]!.$2,
    'import_too_large' => 'The import is too large.',
    'input_too_large' =>
      'The input exceeds the supported size. Use a smaller file or profile.',
    'no_selected_subscription' =>
      'Select a server first. This routing link turns its profile on for the selected server’s subscription.',
    _ => 'The operation failed. Endpoint details were redacted.',
  },
);

/// Whether one of the endpoints at [paths] ("/outbounds/<index>/...", as
/// profileEndpoints names them) of a compiled [config] belongs to a server or
/// proxy that only per-app routing uses. The compiler adds those outbounds as
/// "elarni-app-N", or as "elarni-app-<16 hex digits>" with "-N" after a name
/// that would repeat; "elarniN-" replaces "elarni-" beside a profile's own
/// "elarni-" tags. Only its rules for listed apps, "elarni-per-app-listed-N",
/// send to them.
bool perAppOnlyEndpoint(CatalogMap config, Iterable<String> paths) {
  final routing = config['routing'], outbounds = config['outbounds'];
  final rules = routing is Map ? routing['rules'] : null;
  if (rules is! List || outbounds is! List) return false;
  final appTag = RegExp(r'^elarni\d*-app-[0-9a-f]+(-\d+)?$');
  final tags = {
    for (final rule in rules)
      if (rule
          case {
            'ruleTag': final String ruleTag,
            'outboundTag': final String tag,
          }
          when ruleTag.startsWith('elarni-per-app-listed-') &&
              appTag.hasMatch(tag))
        tag,
  };
  return paths.any((path) {
    final index = int.tryParse(path.split('/').elementAtOrNull(2) ?? '');
    return index != null &&
        index >= 0 &&
        index < outbounds.length &&
        outbounds[index] is Map &&
        tags.contains((outbounds[index] as Map)['tag']);
  });
}

// The encrypted catalog is a value: edit a copy, validate it, then publish it.
// Runtime and storage ownership remain in DesktopProxy.
final class DesktopCatalog {
  DesktopCatalog(
    this.data,
    this.native,
    this.domain, {
    DateTime Function()? clock,
  }) : clock = clock ?? DateTime.now;
  final CatalogMap data;
  final DesktopRequest native;
  final DomainRequest domain;
  // Tests move the refresh schedule's clock instead of waiting for it.
  final DateTime Function() clock;
  static CatalogMap empty() => {
    'version': 1,
    'installationID': desktopID(),
    'selectedNodeId': null,
    // Other local apps must not reach the listeners without a login (v2rayNG #5457).
    'settings': const TunnelSettings(
      xrayTunEnabled: true,
      memoryLimitMB: 0,
      inboundAuthEnabled: true,
    ).toMap(),
    'inboundCredentials': {
      'username': desktopID().substring(0, 32),
      'password': desktopID().substring(0, 32),
    },
    'sessionLimitsMigrated': true,
    'subscriptions': <Object?>[],
    'profiles': <Object?>[],
    'assignments': <String, Object?>{},
  };
  DesktopCatalog copy() =>
      DesktopCatalog(copyCatalog(data), native, domain, clock: clock);

  /// What a compile of one server reads: that server alone in its
  /// subscription, the routing profile assigned to it, and this catalog's
  /// other values with [overrides] in their place. The server, the profile and
  /// those values are this catalog's own objects, so the result is only read.
  DesktopCatalog only(String nodeId, CatalogMap overrides) {
    for (final Map source in data['subscriptions'] as List? ?? const []) {
      for (final Map node in source['nodes'] as List? ?? const []) {
        if (node['id'] != nodeId) continue;
        final route = (data['assignments'] as Map?)?[source['id']];
        return DesktopCatalog(
          {
            ...data,
            'subscriptions': [
              {
                ...catalogMap(source),
                'nodes': [node],
                'hiddenNodes': const <Object?>[],
              },
            ],
            'profiles': [
              for (final Map profile in data['profiles'] as List? ?? const [])
                if (profile['id'] == route) profile,
            ],
            ...overrides,
          },
          native,
          domain,
          clock: clock,
        );
      }
    }
    throw desktopError('invalid_profile');
  }

  /// The backup [document], without the subscriptions a backup may not hold,
  /// which [excluded] names with the reason: their provider forbids sharing
  /// (`sharing_disabled`), or they were downloaded and never refreshed, so
  /// whether it allows it is unknown (`sharing_refresh_required`). Nothing of
  /// such a subscription is saved: not its servers, not its provider's routing
  /// profiles, not the assignments or the selection that point at them. When
  /// that leaves nothing to save, the first refusal stands.
  ({CatalogMap document, List<CatalogMap> excluded}) backup() {
    final included = <CatalogMap>[], excluded = <CatalogMap>[];
    final left = <Object?>{};
    for (final source in sources) {
      final metadata = catalogMap(source['metadata'] ?? {});
      final reason =
          metadata['hideURL'] == true ||
              catalogList(
                source['nodes'],
              ).any((node) => node['hideURL'] == true)
          ? 'sharing_disabled'
          : source['url'] != null && metadata['hideURL'] == null
          ? 'sharing_refresh_required'
          : null;
      if (reason == null) {
        included.add(source);
      } else {
        left.add(source['id']);
        excluded.add({'name': source['name'], 'reason': reason});
      }
    }
    final kept = [
      for (final route in routes)
        if (!left.contains(route['providerSubscriptionId'])) route,
    ];
    if (excluded.isNotEmpty && included.isEmpty && kept.isEmpty)
      throw desktopError(excluded.first['reason']! as String);
    final keptRoutes = {for (final route in kept) route['id']};
    final document = {
      'version': 1,
      if (included.any(
        (source) =>
            catalogList(source['nodes']).any((node) => node['id'] == selected),
      ))
        'selectedNodeId': selected,
      'subscriptions': [
        for (final source in included)
          {
            for (final key in [
              'id',
              'name',
              'url',
              'shareLink',
              'fallbackHosts',
              'fetchOptions',
              'manualRouting',
            ])
              if (source[key] != null) key: source[key],
            'nodes': [
              for (final node in catalogList(source['nodes'])) backupNode(node),
            ],
            'hiddenNodes': [
              for (final node in catalogList(source['hiddenNodes'] ?? []))
                backupNode(node),
            ],
          },
      ],
      'routes': [
        for (final route in kept)
          {
            for (final key in [
              'id',
              'profile',
              'enabled',
              'edited',
              'providerSubscriptionId',
            ])
              if (route[key] != null) key: route[key],
            if (route['providerSubscriptionId'] != null)
              'providerProfile': route['original'],
          },
      ],
      'assignments': {
        for (final MapEntry(:key, :value) in assignments.entries)
          if (!left.contains(key) && keptRoutes.contains(value)) key: value,
      },
    };
    return (document: document, excluded: excluded);
  }

  // A renamed server carries the provider's name beside the user's.
  static CatalogMap backupNode(CatalogMap node) => {
    for (final key in [
      'id',
      'format',
      'config',
      'groupOverrides',
      'ipPreference',
    ])
      if (node[key] != null) key: node[key],
    'name': node['manualName'] ?? node['name'],
    if (node['manualName'] != null) 'providerName': node['name'],
    if (node['favorite'] == true) 'favorite': true,
  };

  void restoreBackup(CatalogMap backup) {
    final sourceIDs = <String, String>{},
        nodeIDs = <String, String>{},
        routeIDs = <String, String>{};
    // A per-app target can name a server of this catalog that the backup
    // holds under another ID; its configuration finds it again below.
    final previous = [
      for (final source in sources) ...[
        ...catalogList(source['nodes']),
        ...catalogList(source['hiddenNodes'] ?? []),
      ],
    ];
    data['subscriptions'] = <Object?>[];
    data['profiles'] = <Object?>[];
    data['assignments'] = <String, Object?>{};
    data['selectedNodeId'] = null;
    for (final source in catalogList(backup['subscriptions'])) {
      final id = sourceIDs[source['id']! as String] = desktopID();
      // Hidden servers restore with the rest, then leave the list below.
      final hiddenCount = catalogList(source['hiddenNodes'] ?? []).length;
      final rawNodes = [
        ...catalogList(source['nodes']),
        ...catalogList(source['hiddenNodes'] ?? []),
      ];
      final nodes = rawNodes.isEmpty
          ? <CatalogMap>[]
          : parseNodes({'profiles': rawNodes}, []);
      for (var index = 0; index < nodes.length; index++) {
        final raw = rawNodes[index], node = nodes[index];
        nodeIDs[raw['id']! as String] = node['id']! as String;
        node
          ..remove('providerName')
          ..['favorite'] = raw['favorite'] == true;
        if (raw['providerName'] case final String provider) {
          node
            ..['manualName'] = raw['name']
            ..['name'] = provider;
        }
      }
      final local = source['url'] == null;
      putSource({
        ...source,
        'id': id,
        'manualName': source['name'],
        'nodes': nodes,
        'hiddenNodes': <Object?>[],
        'format': 'source',
        'status': local ? 'ready' : 'needsApproval',
        'metadata': local ? {'hideURL': false} : <String, Object?>{},
        'approvedChain': <String>[],
        'links': {if (!local) 'source': source['url']},
      });
      for (var index = 0; index < nodes.length; index++) {
        for (final choice in catalogMap(
          rawNodes[index]['groupOverrides'] ?? {},
        ).entries) {
          try {
            selectGroup(
              nodes[index]['id']! as String,
              choice.key,
              choice.value! as String,
            );
          } on PlatformException catch (error) {
            // Overrides outlive provider group edits; a stale one must not
            // make the whole backup unrestorable.
            if (error.code != 'invalid_group') rethrow;
          }
        }
      }
      if (hiddenCount > 0) {
        final restored = sources.firstWhere((item) => item['id'] == id);
        final all = catalogList(restored['nodes']);
        putSource({
          ...restored,
          'nodes': all.sublist(0, all.length - hiddenCount),
          'hiddenNodes': all.sublist(all.length - hiddenCount),
        });
      }
    }
    for (final route in catalogList(backup['routes'])) {
      final decoded = catalogMap(
        domain('decodeRouting', {
          'content': jsonEncode(route['profile']),
        })['import'],
      );
      final profile = catalogMap(decoded['profile']);
      CatalogMap? original;
      if (route['providerProfile'] != null) {
        original = catalogMap(
          catalogMap(
            domain('decodeRouting', {
              'content': jsonEncode(route['providerProfile']),
            })['import'],
          )['profile'],
        );
      }
      final id = routeIDs[route['id']! as String] = desktopID();
      putRoute({
        'id': id,
        'name': display(profile['Name']) ?? 'Routing profile',
        'profile': profile,
        'original': original ?? profile,
        'providerSubscriptionId': sourceIDs[route['providerSubscriptionId']],
        'source': original == null ? 'local' : 'provider',
        'edited': route['edited'],
        'enabled': route['enabled'],
        'lists': <String, Object?>{},
        'routeModel': domain('mergeManagedRouting', {
          'profile': profile,
          'lists': <String, Object?>{},
        })['routeModel'],
        'geofileStatus':
            [
              'Geoipurl',
              'Geositeurl',
            ].any((key) => (profile[key] as String? ?? '').isNotEmpty)
            ? 'pending'
            : 'ready',
        'geofiles': <Object?>[],
        'reductionStatus': profile['UseChunkFiles'] == 'true'
            ? 'pending'
            : 'disabled',
        // Backups hold no lists or assets; schedule them as an import would.
        'nextManagedRefreshAt': catalogList(profile['ManagedSources']).isEmpty
            ? null
            : now,
        'nextGeoRefreshAt':
            [
              'Geoipurl',
              'Geositeurl',
            ].any((key) => (profile[key] as String? ?? '').isNotEmpty)
            ? now
            : null,
      });
    }
    data['assignments'] = {
      for (final entry in catalogMap(backup['assignments']).entries)
        sourceIDs[entry.key]!: routeIDs[entry.value]!,
    };
    data['selectedNodeId'] = nodeIDs[backup['selectedNodeId']];
    // Per-app server targets name servers by ID, which the restore renumbered.
    final settings = catalogMap(data['settings'] ?? {});
    if (settings['perAppTargets'] case final Map targets) {
      // A server's identity, or null where the core refuses its
      // configuration: such a server matches none, and the restore goes on.
      String? identity(CatalogMap node) {
        try {
          return catalogIdentity(node);
        } on PlatformException {
          return null;
        }
      }

      // Each restored configuration's first shown server. A hidden one is no
      // target: per-app routing compiles only shown servers, so every
      // Connect would fail for it. Built only when a target needs it.
      Map<String, String>? restored;
      String? sameServer(String id) {
        final old = previous.where((node) => node['id'] == id).firstOrNull;
        final key = old == null ? null : identity(old);
        if (key == null) return null;
        if (restored == null) {
          final found = restored = <String, String>{};
          for (final source in sources)
            for (final node in catalogList(source['nodes']))
              if (identity(node) case final same?)
                found.putIfAbsent(same, () => node['id']! as String);
        }
        return restored![key];
      }

      // A target that names no restored server follows the routing rules, as
      // after a delete: with none, Bypass would send its app around the VPN.
      String placed(String id) => switch (nodeIDs[id] ?? sameServer(id)) {
        final String found => 'node:$found',
        null => 'routing',
      };
      settings['perAppTargets'] = {
        for (final MapEntry(:key, :value) in targets.entries)
          key: value is String && value.startsWith('node:')
              ? placed(value.substring(5))
              : value,
      };
      data['settings'] = settings;
    }
    data.remove('automation');
    data.remove('automationEpisode');
    data['connectionIntent'] = false;
  }

  /// The core's per-app targets for these settings, with each server's profile.
  /// A server that is gone fails them; the error's details name its rules.
  List<CatalogMap> perAppTargets(TunnelSettings settings) {
    final missing = missingPerAppTargets(settings);
    if (missing.isNotEmpty)
      throw desktopError('per_app_target_missing', missing: missing);
    return [
      if (settings.perAppMode != 'off')
        for (final MapEntry(key: process, :value)
            in settings.perAppTargets.entries)
          if (value.startsWith('node:'))
            {
              'process': process,
              'target': 'server',
              'server': _perAppServer(value)!,
            }
          else if (value.startsWith('proxy:'))
            {'process': process, 'target': 'proxy', 'proxy': value.substring(6)}
          else
            {'process': process, 'target': value},
    ];
  }

  /// The per-app rules whose server is gone, in the settings' order. Off
  /// sends no target, so none is missing then.
  List<String> missingPerAppTargets(TunnelSettings settings) => [
    if (settings.perAppMode != 'off')
      for (final MapEntry(key: process, :value)
          in settings.perAppTargets.entries)
        if (value.startsWith('node:') && _perAppServer(value) == null) process,
  ];

  /// The rules among the core's per-app [targets] whose server connects
  /// through another one, in their order. The compiler refuses such a server
  /// as a target, as one whose first outbound names a dialerProxy, but does
  /// not say for which rule.
  static List<String> chainedPerAppTargets(Iterable<CatalogMap> targets) => [
    for (final target in targets)
      if (target['target'] == 'server' && _dialsThrough(target['server']))
        target['process']! as String,
  ];

  static bool _dialsThrough(Object? server) {
    final outbounds = server is Map ? server['outbounds'] : null;
    final outbound = outbounds == null
        ? server
        : outbounds is List && outbounds.isNotEmpty
        ? outbounds.first
        : null;
    final stream = outbound is Map ? outbound['streamSettings'] : null;
    final sockopt = stream is Map ? stream['sockopt'] : null;
    // Any value but null, as the compiler judges it.
    return sockopt is Map && sockopt['dialerProxy'] != null;
  }

  /// The per-app rules whose server [before] had and this catalog lacks.
  List<String> perAppTargetsGoneSince(DesktopCatalog before) {
    final missing = before.missingPerAppTargets(before.settings);
    return [
      for (final rule in missingPerAppTargets(settings))
        if (!missing.contains(rule)) rule,
    ];
  }

  Object? _perAppServer(String target) => sources
      .expand((source) => catalogList(source['nodes']))
      .where((node) => node['id'] == target.substring(5))
      .firstOrNull?['config'];

  List<CatalogMap> get sources => catalogList(data['subscriptions']);
  List<CatalogMap> get routes => catalogList(data['profiles']);
  CatalogMap get assignments => catalogMap(data['assignments']);
  String? get selected => data['selectedNodeId'] as String?;
  TunnelSettings get settings => TunnelSettings.fromMap({
    ...catalogMap(data['settings']),
    'inboundCredentialsConfigured': data['inboundCredentials'] is Map,
  });
  CatalogMap settingsSnapshot() => {
    ...settings.toMap(),
    'inboundCredentialsConfigured': data['inboundCredentials'] is Map,
  };
  double get now => clock().millisecondsSinceEpoch / 1000;

  // The old 256 TCP / 128 UDP defaults refuse new TUN flows under daily load.
  // Raise them once; a value the user picks afterwards is kept.
  bool migrateSessionLimits() {
    if (data['sessionLimitsMigrated'] == true) return false;
    final value = settings;
    data['settings'] = value
        .copyWith(
          tcpMaxConnections: value.tcpMaxConnections == 256 ? 2048 : null,
          udpMaxConnections: value.udpMaxConnections == 128 ? 1024 : null,
        )
        .toMap();
    data['sessionLimitsMigrated'] = true;
    return true;
  }

  void validate() {
    // Edits reach the limits; only an unreadable catalog is corrupt.
    if (sources.length > 1024 || routes.length > 256)
      throw desktopError('catalog_limit');
    try {
      if (data['version'] != 1 ||
          (data['installationID'] as String).length != 64)
        throw const FormatException();
      final sourceIDs = <String>{}, nodeIDs = <String>{}, routeIDs = <String>{};
      for (final source in sources) {
        if (!sourceIDs.add(source['id'] as String) ||
            source['name'] is! String ||
            (source['url'] != null && safeURL(source['url']) == null))
          throw const FormatException();
        for (final node in catalogList(source['nodes'])) {
          if (!nodeIDs.add(node['id'] as String) ||
              (node['ipPreference'] != null &&
                  (node['format'] != 'xrayProfile' ||
                      !{
                        'automatic',
                        'ipv4',
                        'ipv6',
                      }.contains(node['ipPreference']))) ||
              node['name'] is! String ||
              (node['manualName'] != null && node['manualName'] is! String) ||
              !{'xrayProfile', 'telegram'}.contains(node['format']) ||
              node['config'] is! Map ||
              node['format'] == 'telegram' &&
                  !(catalogMap(node['config'])['url'] as String).startsWith(
                    'tg://proxy?',
                  ))
            throw const FormatException();
        }
      }
      for (final route in routes) {
        if (!routeIDs.add(route['id'] as String) ||
            route['profile'] is! Map ||
            route['routeModel'] is! Map)
          throw const FormatException();
      }
      if (selected != null && !nodeIDs.contains(selected) ||
          assignments.entries.any(
            (entry) =>
                !sourceIDs.contains(entry.key) ||
                !routeIDs.contains(entry.value),
          ))
        throw const FormatException();
      settings.toMap();
    } on Object {
      throw desktopError('storage_corrupt');
    }
  }

  CatalogMap source(String id) => sources.firstWhere(
    (item) => item['id'] == id,
    orElse: () => throw desktopError('invalid_profile'),
  );

  /// What the core needs to name the X-HWID a refresh of [id] sends.
  CatalogMap deviceIdentity(String id) {
    final current = source(id);
    if (current['url'] == null) throw desktopError('invalid_profile');
    final host = catalogMap(current['fetchOptions'] ?? {})['httpHost'];
    // The URL a refresh fetches: the chosen format's link, if not the original.
    final format = current['format'] as String? ?? 'source';
    return {
      'url': format == 'source'
          ? current['url']
          : catalogMap(current['links'] ?? {})[format],
      'installationId': data['installationID'],
      if (current['deviceSalt'] is String) 'deviceSalt': current['deviceSalt'],
      if (host is String && host.isNotEmpty) 'httpHost': host,
    };
  }

  // Lookups copy the one item they return, not every item they pass.
  CatalogMap route(String id) {
    for (final Map route in data['profiles'] as List? ?? const []) {
      if (route['id'] == id) return catalogMap(route);
    }
    throw desktopError('invalid_routing');
  }

  CatalogMap node(String id) {
    for (final Map source in data['subscriptions'] as List? ?? const []) {
      for (final Map node in source['nodes'] as List? ?? const []) {
        if (node['id'] == id) return catalogMap(node);
      }
    }
    throw desktopError('invalid_profile');
  }

  void putSource(CatalogMap value) {
    final items = sources;
    final index = items.indexWhere((item) => item['id'] == value['id']);
    if (index < 0) {
      items.add(value);
    } else {
      items[index] = value;
    }
    data['subscriptions'] = items;
  }

  void putRoute(CatalogMap value) {
    final items = routes;
    final index = items.indexWhere((item) => item['id'] == value['id']);
    if (index < 0) {
      items.add(value);
    } else {
      items[index] = value;
    }
    data['profiles'] = items;
  }

  CatalogMap snapshot() => {
    'selectedNodeId': selected,
    'subscriptions': [
      for (final source in sources)
        {
          for (final key in [
            'id',
            'name',
            'status',
            'riskCodes',
            'lastSuccessfulFetch',
            'refreshError',
            'metadata',
            'format',
            'fallbackHosts',
            'fetchOptions',
            'notices',
          ])
            key: source[key],
          'isLocal': source['url'] == null,
          'nextRefreshAt': nextSubscriptionRefresh(source),
          'actions': catalogMap(
            source['links'] ?? {},
          ).keys.where((key) => key != 'source').toList()..sort(),
          'nodes': [
            for (final node in catalogList(source['nodes']))
              {
                'id': node['id'],
                'name': node['manualName'] ?? node['name'],
                ..._nodeDisplay(node),
                'format': node['format'],
                'ipPreference': node['ipPreference'],
                'selected': node['id'] == selected,
                'favorite': node['favorite'] == true,
                'configurationRevision':
                    node['configurationRevision'] ?? node['id'],
                'lastSuccessAt': node['lastSuccessAt'],
                'lastSuccessCurrent':
                    node['lastSuccessRevision'] != null &&
                    node['lastSuccessRevision'] ==
                        (node['configurationRevision'] ?? node['id']),
                'groups': catalogMap(node['config'])['elarniGroups'] ?? [],
              },
          ],
          'hiddenNodes': [
            for (final node in catalogList(source['hiddenNodes'] ?? []))
              {'id': node['id'], 'name': node['manualName'] ?? node['name']},
          ],
        },
    ],
  };

  CatalogMap _nodeDisplay(CatalogMap node) {
    if (node['format'] == 'telegram') {
      return {
        'protocol': 'MTProto',
        'transport': 'Telegram',
        'security': 'MTProto',
      };
    }
    final outbounds = catalogList(catalogMap(node['config'])['outbounds']);
    final outbound = outbounds.first;
    final protocol = outbound['protocol']! as String;
    final stream = catalogMap(outbound['streamSettings'] ?? {});
    final wireguard = {'wireguard', 'amneziawg'}.contains(protocol);
    final quic = {'tuic', 'shadowquic'}.contains(protocol);
    return {
      'protocol': outbounds.length > 1
          ? 'Xray profile'
          : const {
                  'vless': 'VLESS',
                  'vmess': 'VMess',
                  'trojan': 'Trojan',
                  'shadowsocks': 'Shadowsocks',
                  'socks': 'SOCKS',
                  'http': 'HTTP',
                  'hysteria': 'Hysteria2',
                  'tuic': 'TUIC',
                  'shadowquic': 'ShadowQUIC',
                  'wireguard': 'WireGuard',
                  'amneziawg': 'AmneziaWG',
                }[protocol] ??
                protocol,
      'transport': quic
          ? 'QUIC'
          : display(stream['network']) ?? (wireguard ? 'UDP' : protocol),
      'security': quic
          ? 'TLS'
          : display(stream['security']) ?? (wireguard ? 'encrypted' : 'none'),
      'probeKeys': probeLanes(node).toList()..sort(),
    };
  }

  /// The lanes a probe of [node] uses: the hosts the device dials (the
  /// physical endpoints profileEndpoints names: a chain's first hop, each
  /// WireGuard peer, never an interface address) and the SNI their handshakes
  /// send. TSPU counts handshakes per SNI and per server, so tests that share
  /// a lane start at least 500 ms apart and at most two run at a time.
  Set<String> probeLanes(CatalogMap node) {
    final config = node['config'];
    if (config is! Map) return const {};
    return _probeLanes[config] ??= () {
      try {
        return probeLanesOf(
          catalogList(config['outbounds']),
          catalogList(
            domain('profileEndpoints', {
              'config': catalogMap(config),
            })['endpoints'],
          ),
        );
      } on Object {
        // A profile the domain rejects is not probed either.
        return const <String>{};
      }
    }();
  }

  // Snapshots ask for every server's lanes; a server's config map is replaced
  // whenever it changes.
  static final _probeLanes = Expando<Set<String>>();

  /// [probeLanes] for [endpoints] as profileEndpoints returns them for
  /// [outbounds].
  static Set<String> probeLanesOf(
    List<CatalogMap> outbounds,
    List<CatalogMap> endpoints,
  ) {
    final lanes = <String>{};
    final root = {'outbounds': outbounds};
    for (final endpoint in endpoints) {
      final host = endpoint['host'];
      if (endpoint['physical'] != true || host is! String || host.isEmpty)
        continue;
      lanes.add(host.toLowerCase());
      for (final address in endpoint['addresses'] as List? ?? const []) {
        if (address is String && address.isNotEmpty) {
          lanes.add(address.toLowerCase());
        }
      }
      final streamPath = endpoint['streamPath'];
      final stream = streamPath is String && streamPath.isNotEmpty
          ? _jsonPointer(root, streamPath)
          : null;
      final index = int.tryParse(
        RegExp(
              r'^/outbounds/(\d+)/',
            ).firstMatch('${endpoint['addressPath']}')?.group(1) ??
            '',
      );
      final outbound = index != null && index < outbounds.length
          ? outbounds[index]
          : null;
      if (_probeName(outbound, stream, host) case final name?) lanes.add(name);
    }
    return lanes;
  }

  static Object? _jsonPointer(Object? root, String path) {
    if (!path.startsWith('/')) return null;
    var current = root;
    for (final raw in path.substring(1).split('/')) {
      final token = raw.replaceAll('~1', '/').replaceAll('~0', '~');
      if (current is Map) {
        current = current[token];
      } else if (current is List) {
        final index = int.tryParse(token);
        if (index == null || index < 0 || index >= current.length) return null;
        current = current[index];
      } else {
        return null;
      }
    }
    return current;
  }

  // The SNI a handshake on [stream] to [host] sends: TLS without a name sends
  // the address; ShadowQUIC keeps its name in its own settings.
  static String? _probeName(CatalogMap? outbound, Object? stream, String host) {
    Object? field(Object? map, String key) => map is Map ? map[key] : null;
    final settings = outbound?['settings'];
    final name =
        [
          field(field(stream, 'realitySettings'), 'serverName'),
          field(field(stream, 'tlsSettings'), 'serverName'),
          if (outbound?['protocol'] == 'shadowquic')
            field(settings, 'serverName'),
        ].whereType<String>().where((name) => name.isNotEmpty).firstOrNull ??
        ({'tls', 'reality'}.contains(field(stream, 'security')) ? host : null);
    return name?.toLowerCase();
  }

  CatalogMap routingSnapshot() => {
    'assignments': assignments,
    'profiles': [
      for (final item in routes)
        {
          for (final key in [
            'id',
            'name',
            'source',
            'edited',
            'enabled',
            'geofileStatus',
            'geofileError',
            'geofileErrorCode',
            'geofiles',
            'reductionStatus',
            'skippedGeodata',
            'providerSubscriptionId',
          ])
            key: item[key],
          'json': jsonEncode(item['profile']),
          if (item['managedError'] case final String code) ...{
            'managedError': desktopError(code).message,
            'managedErrorCode': code,
          },
        },
    ],
  };

  // Canonical identities omit only root display fields. Matching
  // exact identities first preserves selection when a provider reorders nodes.
  static String identity(Object? value) {
    Object? canonical(Object? item) {
      if (item is List) return item.map(canonical).toList();
      if (item is Map) {
        final keys = item.keys.cast<String>().toList()..sort();
        return {for (final key in keys) key: canonical(item[key])};
      }
      return item;
    }

    final root = value is Map ? catalogMap(value) : value;
    if (root is Map) {
      root.remove('name');
      root.remove('remarks');
    }
    return jsonEncode(canonical(root));
  }

  /// What two servers share when they are the same server: their format and
  /// the core's identity of their configuration. A profile import skips a
  /// server it already has by it, and a restore finds an app's server by it.
  String catalogIdentity(CatalogMap node) =>
      '${node['format']}\n'
      '${domain('catalogIdentity', catalogMap(node['config']))['identity']! as String}';

  List<CatalogMap> parseNodes(CatalogMap imported, List<CatalogMap> previous) {
    final keys =
        Map<CatalogMap, (Object?, Object?, Object?, Object?)>.identity();
    (Object?, Object?, Object?, Object?) logicalKey(CatalogMap node) =>
        keys[node] ??= () {
          final display = _nodeDisplay(node);
          return (
            node['name'],
            display['protocol'],
            display['transport'],
            display['security'],
          );
        }();
    Map<Object?, int> counts(Iterable<Object?> values) {
      final counts = <Object?, int>{};
      for (final value in values) {
        counts.update(value, (count) => count + 1, ifAbsent: () => 1);
      }
      return counts;
    }

    // Each node's identity is computed once, not once per candidate pair.
    final identities = Map<CatalogMap, String>.identity();
    String nodeIdentity(CatalogMap node) => identities[node] ??=
        domain('catalogIdentity', catalogMap(node['config']))['identity']!
            as String;
    final parsed = catalogList(imported['profiles'])
        .map(
          (item) => item['format'] == 'telegram' && item['url'] is String
              ? <String, Object?>{
                  ...item,
                  'config': {'url': item['url']},
                }
              : item,
        )
        .toList();
    if (parsed.isEmpty) throw desktopError('unsupported_profile');
    final available = [...previous]
      ..sort(
        (a, b) => a['id'] == selected
            ? -1
            : b['id'] == selected
            ? 1
            : 0,
      );
    // Reserve all exact matches before attempting a same-name replacement.
    // Otherwise an earlier replacement can steal a later unchanged node's ID.
    final matches = <int, CatalogMap>{};
    for (var i = 0; i < parsed.length; i++) {
      final index = available.indexWhere(
        (old) =>
            old['format'] == parsed[i]['format'] &&
            nodeIdentity(old) == nodeIdentity(parsed[i]),
      );
      if (index >= 0) matches[i] = available.removeAt(index);
    }
    // 3x-ui picks a REALITY server's shortId and serverName per fetch and
    // writes the traffic left into the remark, which defeats the stages before
    // and after this one. Without those values a still unmatched identity that
    // occurs as often on both sides pairs (see pairByStableIdentity); other
    // counts are left to the name stages.
    final unmatched = [
      for (var i = 0; i < parsed.length; i++)
        if (!matches.containsKey(i)) i,
    ];
    if (unmatched.isNotEmpty && available.isNotEmpty) {
      String stableKey(CatalogMap node) =>
          '${node['format']}\n${domain('catalogStableIdentity', catalogMap(node['config']))['identity']}';
      final left = Set<CatalogMap>.identity()..addAll(available);
      final paired = pairByStableIdentity(
        [
          for (final i in unmatched)
            (position: i, key: stableKey(parsed[i]), name: parsed[i]['name']),
        ],
        [
          // A server stored before feedIndex keeps its place in the list.
          for (final (index, old) in previous.indexed)
            if (left.contains(old))
              (
                value: old,
                key: stableKey(old),
                name: old['name'],
                order: old['feedIndex'] is int
                    ? old['feedIndex']! as int
                    : index,
              ),
        ],
      );
      matches.addAll(paired);
      final taken = Set<CatalogMap>.identity()..addAll(paired.values);
      available.removeWhere(taken.contains);
    }
    final parsedKeys = counts(parsed.map(logicalKey)),
        parsedNames = counts(parsed.map((item) => item['name'])),
        previousNames = counts(previous.map((item) => item['name']));
    final result = <CatalogMap>[];
    for (var i = 0; i < parsed.length; i++) {
      final item = parsed[i];
      if (!{'xrayProfile', 'telegram'}.contains(item['format']) ||
          item['config'] is! Map)
        throw desktopError('unsupported_profile');
      var old = matches[i];
      if (old == null &&
          parsedKeys[logicalKey(item)] == 1 &&
          available
                  .where(
                    (old) =>
                        logicalKey(old) == logicalKey(item) &&
                        old['format'] == item['format'],
                  )
                  .length ==
              1) {
        old = available.removeAt(
          available.indexWhere(
            (old) =>
                logicalKey(old) == logicalKey(item) &&
                old['format'] == item['format'],
          ),
        );
      }
      // A unique provider name remains a stable identity when its transport or
      // profile representation changes. The separate revision invalidates health.
      if (old == null &&
          parsedNames[item['name']] == 1 &&
          previousNames[item['name']] == 1) {
        final index = available.indexWhere(
          (other) =>
              other['name'] == item['name'] &&
              other['format'] == item['format'],
        );
        if (index >= 0) old = available.removeAt(index);
      }
      var config = catalogMap(item['config']);
      final groups = catalogList(config['elarniGroups']);
      for (final group in groups) {
        final choice = catalogMap(old?['groupOverrides'] ?? {})[group['name']];
        if ((group['options'] as List).contains(choice))
          group['selected'] = choice;
      }
      if (config.containsKey('elarniGroups')) config['elarniGroups'] = groups;
      final oldIdentity = old == null ? null : identity(old['config']);
      var unchanged = oldIdentity == identity(config);
      // 3x-ui sends one of a server's REALITY shortIds and serverNames at
      // random per fetch; that alone must not restart the running core.
      if (old != null && !unchanged && old['lastSuccessAt'] != null) {
        config = catalogMap(
          domain('keepShortIds', {
            'previous': old['config'],
            'config': config,
            'lastSuccessAt': old['lastSuccessAt'],
            'now': now,
          })['config'],
        );
        unchanged = oldIdentity == identity(config);
      }
      result.add({
        ...item,
        'id': old?['id'] ?? desktopID(),
        // Its place in this feed, the order the next refresh pairs in.
        'feedIndex': i,
        'config': config,
        'favorite': old?['favorite'] == true,
        'configurationRevision': old != null && unchanged
            ? old['configurationRevision'] ?? old['id']
            : desktopID(),
        if (old?['lastSuccessAt'] != null)
          'lastSuccessAt': old!['lastSuccessAt'],
        if (old?['lastSuccessRevision'] != null)
          'lastSuccessRevision': old!['lastSuccessRevision'],
        if (old?['groupOverrides'] != null)
          'groupOverrides': old!['groupOverrides'],
        if (old != null) 'ipPreference': old['ipPreference'],
        if (old?['manualName'] != null) 'manualName': old!['manualName'],
      });
    }
    return result;
  }

  /// Pairs a refresh's unmatched [fresh] positions with [stale] stored servers
  /// by their stable identity key: a key that occurs as often on both sides
  /// pairs, any other count is left to the later stages. Within a key, a name
  /// that occurs once on each side pairs first: a provider that lists one
  /// server twice, with two SNIs, names the copies apart and may swap them.
  /// The rest pair in feed order, the stored servers in the order of the feed
  /// they came from ([order]), not the order of the visible and hidden lists.
  static Map<int, T> pairByStableIdentity<T>(
    List<({int position, String key, Object? name})> fresh,
    List<({T value, String key, Object? name, int order})> stale,
  ) {
    final ordered = [...stale.indexed]
      ..sort(
        (a, b) => a.$2.order != b.$2.order
            ? a.$2.order.compareTo(b.$2.order)
            : a.$1.compareTo(b.$1),
      );
    final olds = <String, List<({T value, Object? name})>>{};
    for (final (_, old) in ordered) {
      (olds[old.key] ??= []).add((value: old.value, name: old.name));
    }
    final news = <String, List<({int position, Object? name})>>{};
    for (final item in fresh) {
      (news[item.key] ??= []).add((position: item.position, name: item.name));
    }
    Map<Object?, int> counts(Iterable<Object?> names) {
      final counts = <Object?, int>{};
      for (final name in names) {
        counts.update(name, (count) => count + 1, ifAbsent: () => 1);
      }
      return counts;
    }

    final matches = <int, T>{};
    for (final MapEntry(:key, value: items) in news.entries) {
      final same = olds[key];
      if (same == null || same.length != items.length) continue;
      final newNames = counts(items.map((item) => item.name)),
          oldNames = counts(same.map((old) => old.name));
      final byName = <Object?, int>{
        for (var k = 0; k < same.length; k++)
          if (oldNames[same[k].name] == 1) same[k].name: k,
      };
      final taken = <int>{};
      final rest = <int>[];
      for (final item in items) {
        final k = newNames[item.name] == 1 ? byName[item.name] : null;
        if (k == null) {
          rest.add(item.position);
        } else {
          matches[item.position] = same[k].value;
          taken.add(k);
        }
      }
      final left = [
        for (var k = 0; k < same.length; k++)
          if (!taken.contains(k)) same[k].value,
      ];
      for (var k = 0; k < rest.length; k++) {
        matches[rest[k]] = left[k];
      }
    }
    return matches;
  }

  /// The selected server and a subscription's last one stay. A provider's
  /// server is hidden instead, so that its next refresh keeps it out.
  void deleteNode(String id) {
    if (id == selected) throw desktopError('invalid_profile');
    for (final source in sources) {
      final nodes = catalogList(source['nodes']);
      if (!nodes.any((node) => node['id'] == id)) continue;
      if (nodes.length == 1) throw desktopError('invalid_profile');
      putSource({
        ...source,
        'nodes': [
          for (final node in nodes)
            if (node['id'] != id) node,
        ],
        if (source['url'] != null)
          'hiddenNodes': [
            ...catalogList(source['hiddenNodes'] ?? []),
            nodes.firstWhere((node) => node['id'] == id),
          ],
      });
      reconcileSelection();
      return;
    }
    throw desktopError('invalid_profile');
  }

  void showNode(String id) {
    for (final source in sources) {
      final hidden = catalogList(source['hiddenNodes'] ?? []);
      final node = hidden.where((node) => node['id'] == id).firstOrNull;
      if (node == null) continue;
      putSource({
        ...source,
        'nodes': [...catalogList(source['nodes']), node],
        'hiddenNodes': [
          for (final other in hidden)
            if (other['id'] != id) other,
        ],
      });
      return;
    }
    throw desktopError('invalid_profile');
  }

  void updateNode(String id, CatalogMap fields) {
    for (final source in sources) {
      final nodes = catalogList(source['nodes']);
      final index = nodes.indexWhere((node) => node['id'] == id);
      if (index < 0) continue;
      nodes[index] = {...nodes[index], ...fields};
      putSource({...source, 'nodes': nodes});
      return;
    }
    throw desktopError('invalid_profile');
  }

  /// A hand edit must still parse as one Xray server; the provider's next
  /// refresh replaces it like any other change.
  Future<void> replaceNodeConfig(String id, String content) async {
    final current = node(id);
    if (current['hideURL'] == true ||
        sources.any(
          (source) =>
              catalogMap(source['metadata'] ?? {})['hideURL'] == true &&
              catalogList(source['nodes']).any((node) => node['id'] == id),
        ))
      throw desktopError('sharing_disabled');
    if (current['format'] != 'xrayProfile')
      throw desktopError('unsupported_profile');
    final profiles = catalogList(
      (await native('importClientProfiles', {'text': content}))['profiles'],
    );
    if (profiles.length != 1 || profiles.single['format'] != 'xrayProfile')
      throw desktopError('unsupported_profile');
    updateNode(id, {'config': catalogMap(profiles.single['config'])});
  }

  void recordSuccess(String id) {
    final current = node(id);
    updateNode(id, {
      'lastSuccessAt': now,
      'lastSuccessRevision': current['configurationRevision'] ?? current['id'],
    });
  }

  /// Whether the selection moved off [previous] because that server is gone.
  bool replacedSelection(String? previous) =>
      previous != null &&
      selected != null &&
      selected != previous &&
      !sources.any(
        (source) =>
            catalogList(source['nodes']).any((node) => node['id'] == previous),
      );

  void reconcileSelection() {
    final known = {
      for (final source in sources)
        for (final node in catalogList(source['nodes'])) node['id'],
    };
    if (!known.contains(selected)) data['selectedNodeId'] = null;
    // Automation checks every listed server; keep it working with the rest,
    // and off rather than invalid once none is left.
    if (data['automation'] case {'nodeIDs': final List ids}) {
      final kept = [
        for (final id in ids)
          if (known.contains(id)) id,
      ];
      final russian = catalogMap(data['automation'])['russianEntryNodeIDs'];
      data['automation'] = {
        ...catalogMap(data['automation']),
        'nodeIDs': kept,
        if (russian is List)
          'russianEntryNodeIDs': russian.where(kept.contains).toList(),
        if (kept.isEmpty) 'enabled': false,
      };
    }
  }

  /// Local imports join one group and skip servers it already has; the
  /// result names the group and the servers this import added to it. Hidden
  /// imports keep their own group so their sharing limit doesn't spread to
  /// other servers.
  Future<({String id, List<CatalogMap> added})> importLocal(
    String content,
  ) async {
    final imported = await native('importClientProfiles', {'text': content});
    final group = imported['hideURL'] == true
        ? null
        : sources
              .where(
                (source) =>
                    source['url'] == null &&
                    !catalogList(
                      source['nodes'],
                    ).any((node) => node['hideURL'] == true),
              )
              .firstOrNull;
    final id = group?['id'] as String? ?? desktopID();
    final kept = catalogList(group?['nodes']);
    final known = {for (final node in kept) catalogIdentity(node): node};
    final added = <CatalogMap>[];
    for (final node in parseNodes(imported, [])) {
      known.putIfAbsent(catalogIdentity(node), () {
        added.add(node..['hideURL'] = imported['hideURL'] == true);
        return node;
      });
    }
    putSource({
      ...?group,
      'id': id,
      'name': group?['name'] ?? 'Local profiles',
      'status': 'ready',
      'format': 'source',
      'nodes': [...kept, ...added],
      // As after a refresh, the count is of the latest import.
      if (group?['metadata'] != null || _skipped(imported).isNotEmpty)
        'metadata': catalogMap(group?['metadata'] ?? const {})
          ..remove('skippedServers')
          ..remove('skippedKinds')
          ..addAll(_skipped(imported)),
    });
    importProviderRouting(
      addressedRouting([
        ...(imported['directives'] as List? ?? []).cast<String>().where(
          isRoutingLink,
        ),
      ]),
      id,
    );
    reconcileSelection();
    return (id: id, added: added);
  }

  /// Imports [provider]'s routing links. One that Elarni refuses is left out
  /// and costs none of the provider's servers; returns whether any was.
  bool importProviderRouting(List<String> directives, String provider) {
    var refused = false;
    for (final directive in directives) {
      try {
        importRouting(directive, provider: provider);
      } on PlatformException catch (error) {
        if (error.code != 'invalid_routing') rethrow;
        refused = true;
      }
    }
    return refused;
  }

  static String? safeURL(Object? value) {
    if (value is! String ||
        value.length > 16384 ||
        value.contains(RegExp(r'[\x00-\x20\x7f]')))
      return null;
    final url = Uri.tryParse(value);
    return url != null &&
            {'http', 'https'}.contains(url.scheme) &&
            url.host.isNotEmpty &&
            url.userInfo.isEmpty &&
            !url.hasFragment
        ? value
        : null;
  }

  static bool isRoutingLink(String value) => [
    'happ://routing/',
    'incy://routing/',
    'elarni://routing/',
  ].any(value.startsWith);

  // Panels such as 3x-ui send their Happ routing to every client
  // (3x-ui #5999), so links addressed to Elarni win when a feed has any.
  static List<String> addressedRouting(List<String> links) {
    final own = links
        .where((link) => link.startsWith('elarni://routing/'))
        .toList();
    return own.isEmpty ? links : own;
  }

  // Classification uses the strict, shared parser without changing the catalog.
  // A mixed feed falls through to the client parser regardless of line order.
  bool isRoutingInput(String value) {
    try {
      domain('decodeRouting', {'content': value});
      return true;
    } on Object {
      return false;
    }
  }

  String? display(Object? value) {
    if (value is! String || utf8.encode(value).length > 16384) return null;
    if (value.toLowerCase().startsWith('base64:')) {
      try {
        value =
            domain('decodeBase64Text', {'text': value.substring(7)})['text']!
                as String;
      } on Object {
        return null;
      }
    }
    return value.isNotEmpty &&
            !value.contains(RegExp(r'[\x00-\x08\x0b-\x1f\x7f]'))
        ? value
        : null;
  }

  String addSource(String url) {
    if (safeURL(url) == null) throw desktopError('invalid_url');
    final normalized = Uri.parse(url);
    final duplicate = sources
        .where(
          (item) =>
              item['url'] is String &&
              Uri.parse(item['url']! as String) == normalized,
        )
        .firstOrNull;
    if (duplicate != null) return duplicate['id']! as String;
    final id = desktopID();
    putSource({
      'id': id,
      'name': Uri.parse(url).host,
      'url': url,
      'format': 'source',
      'status': 'pending',
      'nodes': <Object?>[],
      'links': {'source': url},
    });
    return id;
  }

  Future<CatalogMap?> refresh(
    String id, {
    List<String>? approval,
    String? format,
  }) async {
    final current = source(id);
    if (current['url'] == null) throw desktopError('invalid_profile');
    final targetFormat = format ?? current['format'] as String? ?? 'source';
    if (!{'source', 'raw', 'json', 'clash'}.contains(targetFormat))
      throw desktopError('invalid_format');
    final links = catalogMap(current['links'] ?? {});
    final url = targetFormat == 'source' ? current['url'] : links[targetFormat];
    if (url is! String) throw desktopError('invalid_format');
    final feed = await native('fetchSubscription', {
      'url': url,
      'installationID': data['installationID'],
      if (current['deviceSalt'] is String) 'deviceSalt': current['deviceSalt'],
      'fallbackHosts': current['fallbackHosts'] ?? <String>[],
      // The provider's backup URL stands in for its main URL, not for other formats.
      if (targetFormat == 'source' && current['fallbackURL'] is String)
        'fallbackURL': current['fallbackURL'],
      ...catalogMap(current['fetchOptions'] ?? {})..remove('refreshHours'),
      'approvedChain':
          approval ??
          (targetFormat == current['format']
              ? current['approvedChain'] ?? []
              : []),
    });
    if (feed['warning'] case final Map warning) {
      // A captive portal or a redirect may be gone in two hours; the scheduled
      // retry applies nothing over a chain the user did not approve.
      putSource({
        ...current,
        'status': 'needsApproval',
        'riskCodes': warning['riskCodes'],
        'nextRefreshAt':
            now + min(7200, refreshHours(current).clamp(1, 168) * 3600),
      });
      return {
        ...catalogMap(warning),
        'subscriptionId': id,
        'format': targetFormat,
      };
    }
    final body = feed['body']! as String;
    final headers = catalogMap(feed['headers']);
    final imported = await native('importClientProfiles', {
      'text': body,
      'sourceURL': url,
      'migrationHeaders': {
        for (final key in ['new-url', 'new-domain', 'fallback-url'])
          if (headers[key] is String) key: headers[key],
      },
    });
    final migratedURL = imported['newSourceURL'] as String?;
    // The core takes a public feed's message lines ("📊 10GB left", "Device
    // limit reached") out of its servers and returns the ones to show.
    final profiles = catalogList(imported['profiles']);
    final notices = [
      for (final notice in imported['notices'] as List? ?? const [])
        if (notice is String) notice,
    ];
    // Hidden servers match like the rest, and stay hidden while the provider lists them.
    final hidden = {
      for (final node in catalogList(current['hiddenNodes'] ?? [])) node['id'],
    };
    // A feed of messages alone leaves the subscription without servers.
    final merged = profiles.isEmpty && notices.isNotEmpty
        ? <CatalogMap>[]
        : parseNodes(imported, [
            ...catalogList(current['nodes']),
            ...catalogList(current['hiddenNodes'] ?? []),
          ]);
    final nodes = [
      for (final node in merged)
        if (!hidden.contains(node['id'])) node,
    ];
    final metadata = <String, Object?>{};
    if ((imported['directives'] as List? ?? []).any(
      (value) => !isRoutingLink(value as String),
    ))
      metadata['directiveNotice'] = 'Unsupported provider directives';
    metadata.addAll(_skipped(imported));
    if (imported['systemResolverDNS'] == true)
      metadata['dnsNotice'] =
          "The provider's DNS asks this device's resolver, outside the tunnel. "
          'Elarni uses its own DNS for these servers.';
    metadata['hideURL'] = headers.containsKey('hide-url')
        ? {
            '1',
            'true',
            'yes',
          }.contains((headers['hide-url'] as String).trim().toLowerCase())
        : imported['hideURL'] == true;
    final seen = <String>{};
    for (final part
        in (headers['subscription-userinfo'] as String? ?? '').split(';')) {
      final pair = part.split('=').map((item) => item.trim()).toList();
      if (pair.length != 2 ||
          !{'upload', 'download', 'total', 'expire'}.contains(pair.first))
        continue;
      if (!seen.add(pair.first)) {
        metadata.remove(pair.first);
        continue;
      }
      final number = RegExp(r'^\d+$').hasMatch(pair.last)
          ? int.tryParse(pair.last)
          : null;
      if (number != null && number >= 0) metadata[pair.first] = number;
    }
    // 3x-ui's Profile-Update-Interval is a whole number of hours.
    final providerHours = headers['profile-update-interval'] is String
        ? RegExp(
            r'^\s*(\d{1,6})\s*$',
          ).firstMatch(headers['profile-update-interval']! as String)?.group(1)
        : null;
    if (providerHours != null && int.parse(providerHours) > 0)
      metadata['updateIntervalHours'] = int.parse(providerHours).clamp(1, 168);
    metadata['announcement'] = display(headers['announce']);
    metadata['bannerText'] = display(headers['banner-text']);
    metadata['bannerButtonText'] = display(headers['banner-button-text']);
    for (final entry in {
      'routingEnabled': 'routing-enable',
      'hideSettings': 'hide-settings',
      'deviceRegistered': 'x-hwid-active',
    }.entries) {
      metadata[entry.key] = switch ((headers[entry.value] as String?)
          ?.toLowerCase()) {
        '1' || 'true' => true,
        '0' || 'false' => false,
        _ => null,
      };
    }
    final newLinks = <String, Object?>{'source': feed['url']};
    for (final entry in {
      'support': 'support-url',
      'account': 'profile-web-page-url',
      'banner': 'banner-button-url',
    }.entries) {
      final link = safeURL(headers[entry.value]);
      if (link != null) newLinks[entry.key] = link;
    }
    final premiumURL = safeURL(headers['premium-url']);
    if (premiumURL != null) newLinks['banner'] = premiumURL;
    Object? jsonBody;
    try {
      jsonBody = jsonDecode(body);
    } on Object {
      /* Other supported feed formats. */
    }
    final info = jsonBody is Map && jsonBody['info'] is Map
        ? catalogMap(jsonBody['info'])
        : <String, Object?>{};
    for (final entry in {'enabled': 'enabled', 'online': 'isOnline'}.entries) {
      if (info[entry.value] is bool) metadata[entry.key] = info[entry.value];
    }
    metadata['announcement'] ??= display(info['announce']);
    if (info['hide_url'] == true) metadata['hideURL'] = true;
    for (final key in ['upload', 'download', 'total']) {
      final number = info['${key}Byte'];
      if (metadata[key] == null && number is int && number >= 0)
        metadata[key] = number;
    }
    for (final entry in {
      'raw': 'subUrl',
      'json': 'subJsonUrl',
      'clash': 'subClashUrl',
      'support': 'subSupportUrl',
    }.entries) {
      final link = safeURL(info[entry.value]);
      if (link != null) newLinks[entry.key] = link;
    }
    // Only the default format's response names the other formats; a refresh
    // in one of them keeps the names it has.
    if (targetFormat != 'source') {
      for (final format in ['raw', 'json', 'clash']) {
        newLinks[format] ??= links[format];
      }
      newLinks.removeWhere((_, link) => link == null);
    }
    final hours = refreshHours({...current, 'metadata': metadata});
    final interval = _refreshSeconds(
      hours,
      0.9 + Random.secure().nextDouble() * 0.2,
    );
    if (migratedURL != null) {
      for (final format in ['raw', 'json', 'clash']) {
        newLinks.remove(format);
      }
    }
    final providerName =
        display(headers['profile-title']) ??
        current['importedName'] ??
        current['providerName'] ??
        Uri.parse(feed['url']! as String).host;
    putSource({
      // Each refresh replaces the messages; a feed without any leaves none.
      for (final MapEntry(:key, :value) in current.entries)
        if (key != 'notices') key: value,
      if (notices.isNotEmpty) 'notices': notices,
      if (migratedURL != null) ...{
        'url': migratedURL,
        'shareLink': migratedURL,
      },
      if (targetFormat == 'source' && imported['fallbackURL'] is String)
        'fallbackURL': imported['fallbackURL'],
      'nodes': nodes,
      'hiddenNodes': [
        for (final node in merged)
          if (hidden.contains(node['id'])) node,
      ],
      'metadata': metadata,
      'links': newLinks,
      'providerName': providerName,
      'name': current['manualName'] ?? providerName,
      'status': 'ready',
      'riskCodes': <Object?>[],
      'refreshError': null,
      'failures': 0,
      'format': migratedURL == null ? targetFormat : 'source',
      'approvedChain': migratedURL == null ? feed['approvedChain'] : <String>[],
      'lastSuccessfulFetch': now,
      'refreshInterval': hours * 3600,
      'nextRefreshAt': now + interval,
    });
    if (metadata['routingEnabled'] != false) {
      final directives = addressedRouting([
        if (headers['routing'] is String &&
            (headers['routing']! as String).isNotEmpty)
          headers['routing']! as String,
        ...(imported['directives'] as List? ?? []).cast<String>().where(
          isRoutingLink,
        ),
      ]);
      if (importProviderRouting(directives, id))
        putSource({
          ...source(id),
          'metadata': {
            ...metadata,
            'directiveNotice': 'Unsupported provider directives',
          },
        });
    }
    _selectAfterRefresh(nodes);
    return null;
  }

  // As on Android, a running tunnel moves to this provider's first server,
  // or to the next one automation checks so that it stays valid.
  void _selectAfterRefresh(List<CatalogMap> nodes) {
    reconcileSelection();
    data['selectedNodeId'] ??=
        switch (data['automation']) {
          {'enabled': true, 'nodeIDs': [final next, ...]} => next,
          _ => null,
        } ??
        nodes
            .where((node) => node['format'] == 'xrayProfile')
            .firstOrNull?['id'];
  }

  /// Takes the servers of [id] that the compiler refuses out of a refresh or
  /// a local import and counts them with those the import passed over. A
  /// local import names the servers it [added]: only those may go, and one of
  /// them must stay. False when none is refused or none would be left: the
  /// refresh or import then fails.
  bool dropRefused(String id, Set<String> refused, {Set<String>? added}) {
    final current = source(id);
    final nodes = catalogList(current['nodes']);
    bool mayDrop(CatalogMap node) => added?.contains(node['id']) ?? true;
    bool dropped(CatalogMap node) =>
        mayDrop(node) && refused.contains(node['id']);
    final kept = [
      for (final node in nodes)
        if (!dropped(node)) node,
    ];
    if (!kept.any(mayDrop) || kept.length == nodes.length) return false;
    final metadata = catalogMap(current['metadata'] ?? const {});
    final kinds = {
      if (metadata['skippedKinds'] case final String kinds)
        ...kinds.split(', '),
      for (final node in nodes)
        if (dropped(node))
          catalogList(
            catalogMap(node['config'])['outbounds'],
          ).firstOrNull?['protocol'],
    }.whereType<String>().where((kind) => kind.isNotEmpty);
    putSource({
      ...current,
      'nodes': kept,
      'metadata': {
        ...metadata,
        'skippedServers':
            (metadata['skippedServers'] as int? ?? 0) +
            nodes.length -
            kept.length,
        'skippedKinds': kinds.take(5).join(', '),
      },
    });
    // A refresh moves to a server it kept; an import selects nothing.
    if (added == null) {
      _selectAfterRefresh(kept);
    } else {
      reconcileSelection();
    }
    return true;
  }

  // Servers the import passed over, which the details name by kind.
  static CatalogMap _skipped(CatalogMap imported) =>
      switch (imported['skippedCount']) {
        final int count when count > 0 => {
          'skippedServers': count,
          'skippedKinds': [
            for (final item in imported['skipped'] as List? ?? const [])
              if (item is Map && item['kind'] is String && item['kind'] != '')
                item['kind']! as String,
          ].toSet().take(5).join(', '),
        },
        _ => {},
      };

  // Whether a scheduled refresh is due. [longest] is the furthest ahead its
  // schedule writes a time; one further away than that (and an hour, for a
  // clock corrected by minutes) was written under a clock that has since been
  // set back, and waiting for it could take years.
  bool refreshDue(Object? at, num longest) =>
      at is num && (at <= now || at > now + longest + 3600);

  // A subscription is scheduled its interval ahead, give or take a tenth.
  bool subscriptionRefreshDue(CatalogMap source) => refreshDue(
    nextSubscriptionRefresh(source),
    _refreshSeconds(refreshHours(source), 1.1),
  );

  static num _refreshSeconds(int hours, double jitter) =>
      (hours.clamp(1, 168) * 3600 * jitter).clamp(900, 604800);

  num? nextSubscriptionRefresh(CatalogMap source) {
    if (source['url'] == null) return null;
    final scheduled = source['nextRefreshAt'] as num?;
    // One waiting for approval is tried again; older versions saved no time
    // for it and never tried.
    if (source['status'] == 'needsApproval') return scheduled ?? now;
    final last = source['lastSuccessfulFetch'] as num?;
    // Failed refreshes retain their backoff. After a device reply older
    // versions saved none; it waits an interval, as it does now.
    if (source['refreshError'] != null ||
        (source['failures'] as int? ?? 0) > 0) {
      if (scheduled != null || !_deviceReplies.contains(source['refreshError']))
        return scheduled;
      return last == null
          ? now
          : last + refreshHours(source).clamp(1, 168) * 3600;
    }
    final interval = refreshHours(source) * 3600;
    if (last != null && source['refreshInterval'] != interval)
      return last + interval;
    return scheduled;
  }

  // The user's override, else the provider's Profile-Update-Interval, else the
  // app setting.
  int refreshHours(CatalogMap source) =>
      int.tryParse(
        catalogMap(source['fetchOptions'] ?? {})['refreshHours'] as String? ??
            '',
      ) ??
      catalogMap(source['metadata'] ?? {})['updateIntervalHours'] as int? ??
      settings.subscriptionAutoUpdateHours;

  // Every failed refresh, scheduled or not, retries after this many seconds.
  static int retryDelay(int failures) =>
      const [60, 300, 1800][(failures - 1).clamp(0, 2)];

  // A provider that wants this device registered, or has too many, answers the
  // same until the user acts on its site: it is asked again at the regular
  // interval, not after the short retries.
  static const _deviceReplies = {'hwid_required', 'hwid_limit'};

  void refreshFailed(String id, String code) {
    final current = source(id);
    final failures = (current['failures'] as int? ?? 0) + 1;
    putSource({
      ...current,
      'status': 'failed',
      'refreshError': code,
      'failures': failures,
      'nextRefreshAt': _deviceReplies.contains(code)
          ? now + refreshHours(current).clamp(1, 168) * 3600
          : now + retryDelay(failures),
    });
  }

  // The message is for the headless output and older readers; the window
  // words the code.
  void geofilesFailed(String id, PlatformException error) {
    final current = route(id);
    final failures = (current['geoFailures'] as int? ?? 0) + 1;
    putRoute({
      ...current,
      'geofileStatus': 'failed',
      'geofileError': error.message,
      'geofileErrorCode': error.code,
      'geoFailures': failures,
      'nextGeoRefreshAt': now + retryDelay(failures),
    });
  }

  void setNodeIPPreference(String nodeID, Object? preference) {
    if (preference != null &&
        !{'automatic', 'ipv4', 'ipv6'}.contains(preference)) {
      throw desktopError('invalid_settings');
    }
    for (final source in sources) {
      final nodes = catalogList(source['nodes']);
      final index = nodes.indexWhere((item) => item['id'] == nodeID);
      if (index < 0) continue;
      if (nodes[index]['format'] != 'xrayProfile')
        throw desktopError('unsupported_profile');
      nodes[index]['ipPreference'] = preference;
      putSource({...source, 'nodes': nodes});
      return;
    }
    throw desktopError('invalid_profile');
  }

  void selectGroup(String nodeID, String groupName, String choice) {
    for (final source in sources) {
      final nodes = catalogList(source['nodes']);
      final index = nodes.indexWhere((item) => item['id'] == nodeID);
      if (index < 0) continue;
      final node = nodes[index], config = catalogMap(nodes[index]['config']);
      final groups = catalogList(config['elarniGroups']);
      final group = groups.firstWhere(
        (item) => item['name'] == groupName,
        orElse: () => throw desktopError('invalid_group'),
      );
      if (!(group['options'] as List).contains(choice))
        throw desktopError('invalid_group');
      group['selected'] = choice;
      config['elarniGroups'] = groups;
      nodes[index] = {
        ...node,
        'config': config,
        'groupOverrides': {
          ...catalogMap(node['groupOverrides'] ?? {}),
          groupName: choice,
        },
      };
      putSource({...source, 'nodes': nodes});
      return;
    }
    throw desktopError('invalid_profile');
  }

  // Once the user assigns a subscription's routing, the provider's directives
  // no longer change it; refreshes still update the provider's own profile.
  void assignRouting(String sourceID, String? routeID, {bool byUser = true}) {
    final current = source(sourceID);
    if (!byUser && current['manualRouting'] == true) return;
    data['assignments'] = routeID == null
        ? (assignments..remove(sourceID))
        : (assignments..[sourceID] = routeID);
    if (byUser) putSource({...current, 'manualRouting': true});
  }

  String? importRouting(String content, {String? provider, String? update}) {
    final parsed = catalogMap(
      domain('decodeRouting', {'content': content})['import'],
    );
    final target =
        provider ??
        sources
                .where(
                  (source) => catalogList(
                    source['nodes'],
                  ).any((node) => node['id'] == selected),
                )
                .firstOrNull?['id']
            as String?;
    if (parsed['action'] == 'off') {
      if (target == null) throw desktopError('no_selected_subscription');
      assignRouting(target, null, byUser: provider == null);
      return null;
    }
    final profile = catalogMap(parsed['profile']);
    final previous = update != null
        ? route(update)
        : provider == null
        ? routes
              .where(
                (item) =>
                    item['providerSubscriptionId'] == null &&
                    item['name'] ==
                        (display(profile['Name']) ?? 'Routing profile'),
              )
              .firstOrNull
        : routes
              .where((item) => item['providerSubscriptionId'] == provider)
              .firstOrNull;
    final id = previous?['id'] as String? ?? desktopID();
    if (parsed['activate'] == true && target == null)
      throw desktopError('no_selected_subscription');
    // The assignment waits until the profile merged: a refused one must not
    // leave a subscription assigned to a profile that was never stored.
    void activate() {
      if (parsed['activate'] == true)
        assignRouting(target!, id, byUser: provider == null);
    }

    if (provider != null && previous?['edited'] == true) {
      activate();
      putRoute({...previous!, 'original': profile});
      return id;
    }
    final managed = catalogList(profile['ManagedSources']);
    final oldSources = catalogList(
      catalogMap(previous?['profile'] ?? {})['ManagedSources'],
    );
    final oldLists = catalogMap(previous?['lists'] ?? {});
    final retained = <String, Object?>{};
    for (final item in managed) {
      if (oldSources.any(
            (old) => [
              'id',
              'destination',
              'matchMode',
            ].every((key) => old[key] == item[key]),
          ) &&
          oldLists.containsKey(item['id']))
        retained[item['id']! as String] = oldLists[item['id']];
    }
    final hasGeo = ['Geoipurl', 'Geositeurl'].any(
      (key) => profile[key] is String && (profile[key] as String).isNotEmpty,
    );
    final routeModel = domain('mergeManagedRouting', {
      'profile': profile,
      'lists': retained,
    })['routeModel'];
    activate();
    putRoute({
      if (previous != null) ...previous,
      'id': id,
      'name': display(profile['Name']) ?? 'Routing profile',
      'source': provider == null
          ? (previous?['source'] ?? 'local')
          : 'provider',
      'providerSubscriptionId': provider ?? previous?['providerSubscriptionId'],
      'edited': update != null,
      'enabled': previous?['enabled'] ?? true,
      'profile': profile,
      'original': provider != null ? profile : previous?['original'] ?? profile,
      'lists': retained,
      'routeModel': routeModel,
      'geofileStatus':
          previous?['geofileStatus'] ?? (hasGeo ? 'pending' : 'ready'),
      'geofiles': previous?['geofiles'] ?? [],
      'reductionStatus':
          previous?['reductionStatus'] ??
          (profile['UseChunkFiles'] == 'true' ? 'pending' : 'disabled'),
      'nextManagedRefreshAt': managed.isEmpty
          ? null
          : jsonEncode(managed) == jsonEncode(oldSources)
          ? (previous?['nextManagedRefreshAt'] ?? now)
          : now,
    });
    return id;
  }

  // Each list refreshes on its own: a failed one keeps its last download, and
  // the route records the first error and retries on the shared schedule.
  // Only [sourceId], when given; its success says nothing of the other lists,
  // so it leaves the route's error and schedule as they were. Returns the
  // error this refresh recorded. [fetch], when given, downloads instead of
  // [native]: Connect bounds its downloads.
  Future<String?> refreshManaged(
    String id, {
    String? sourceId,
    String? proxy,
    DesktopRequest? fetch,
  }) async {
    final item = route(id), profile = catalogMap(item['profile']);
    final sources = catalogList(profile['ManagedSources']);
    if (sourceId != null && !sources.any((source) => source['id'] == sourceId))
      throw desktopError('not_found');
    final previous = catalogMap(item['lists'] ?? {});
    final lists = <String, Object?>{
      for (final source in sources)
        if (previous.containsKey(source['id']))
          source['id']! as String: previous[source['id']],
    };
    String? error;
    for (final source in sources) {
      if (sourceId != null && source['id'] != sourceId) continue;
      try {
        final feed = await (fetch ?? native)('fetchSubscription', {
          'url': source['url'],
          if (proxy != null) 'proxy': proxy,
        });
        if (feed['warning'] != null) throw desktopError('approval_required');
        lists[source['id']! as String] = domain('parseManagedDomains', {
          'text': feed['body'],
          'matchMode': source['matchMode'],
        })['domains'];
      } on PlatformException catch (failure) {
        if (failure.code == 'cancelled') rethrow;
        error ??= failure.code;
      }
    }
    Object? routeModel;
    try {
      routeModel = domain('mergeManagedRouting', {
        'profile': profile,
        'lists': lists,
      })['routeModel'];
    } on PlatformException catch (failure) {
      // The merged lists are unusable, for example over the routing limits,
      // so the route keeps its previous lists.
      error = failure.code;
    }
    final failures = error == null
        ? 0
        : (item['managedFailures'] as int? ?? 0) + 1;
    putRoute({
      ...item,
      if (routeModel != null) ...{'lists': lists, 'routeModel': routeModel},
      if (sourceId == null || error != null) ...{
        'nextManagedRefreshAt':
            now + (error == null ? 86400 : retryDelay(failures)),
        'managedError': error,
        'managedFailures': failures,
      },
    });
    return error;
  }
}
