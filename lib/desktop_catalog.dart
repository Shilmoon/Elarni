import 'dart:convert';
import 'dart:math';

import 'connection_diagnostics.dart' show wintunFailure;
import 'desktop_automation.dart';
import 'platform_services.dart';
import 'routing_policy.dart';

import 'tunnel_channel.dart';

typedef CatalogMap = Map<String, Object?>;
typedef DesktopRequest = Future<CatalogMap> Function(String, CatalogMap);
typedef DomainRequest = CatalogMap Function(String, CatalogMap);
typedef PerAppTargetEligibility = ({
  List<String> chained,
  List<String> missing,
  List<String> chainedServers,
});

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
  Object? details,
  ({int port, String reason})? listener,
}) => PlatformException(
  code: code,
  // The port a listener failure names, or the per-app rules whose server is
  // gone or connects through another server, which the window names.
  details:
      details ??
      listener?.port ??
      (const {
        'per_app_target_missing',
        'per_app_target_chained',
        'per_app_proxy_own_port',
      }.contains(code)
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
    'per_app_proxy_own_port' =>
      "An app in Per-app routing uses a local proxy on that port. Choose another port, or change that app's target first.",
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
    'policy_invalid' => 'The routing policy is invalid.',
    'policy_reference_missing' =>
      'A server or server group referenced by routing rules is unavailable.',
    'policy_identity_changed' =>
      'A referenced server changed its identity and requires confirmation.',
    'policy_target_chained' =>
      'A server that connects through another server cannot be a routing policy target.',
    'policy_target_ambiguous' =>
      'This server profile has an ambiguous outbound and cannot be a routing policy target.',
    'policy_group_cycle' => 'Server groups cannot reference each other in a cycle.',
    'policy_group_empty' => 'A server group must contain at least one server.',
    'policy_group_in_use' =>
      'This server group is referenced by routing rules. Choose a replacement or Block first.',
    'policy_member_unavailable' => 'The selected server group member is unavailable.',
    'policy_strategy_unsupported' =>
      'This server group strategy is not supported for this operation.',
    'policy_budget_exceeded' =>
      'The routing policy exceeds the supported resource limits.',
    'policy_assets_missing' =>
      'Required routing assets for this policy are missing.',
    'policy_dns_conflict' =>
      'The profile DNS settings are incompatible with a routing policy target.',
    'policy_runtime_unsupported' =>
      'The installed runtime does not support this routing policy version.',
    'policy_revision_conflict' =>
      'The catalog changed meanwhile. Refresh and try again.',
    'policy_session_changed' =>
      'The active connection session changed. Retry on the current session.',
    'routing_export_not_representable' =>
      'This routing profile cannot be safely projected to a portable Happ profile.',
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
    CatalogMap? portableDefaults,
    int policyGroupImportVersion = policyGroupImportDisabled,
    this.releaseCheckpoint = hostPolicyReleaseCheckpoint,
  }) : clock = clock ?? DateTime.now,
       _portableDefaults = portableDefaults,
       policyGroupImportVersion = _checkedImportCap(policyGroupImportVersion);

  static int _checkedImportCap(int version) {
    if (version != policyGroupImportDisabled &&
        version != policyGroupImportV1) {
      throw desktopError('policy_runtime_unsupported');
    }
    return version;
  }
  final CatalogMap data;
  final DesktopRequest native;
  final DomainRequest domain;
  // Tests move the refresh schedule's clock instead of waiting for it.
  final DateTime Function() clock;
  final CatalogMap? _portableDefaults;
  CatalogMap? get portableDefaults => _portableDefaults;
  // Host-computed trusted F7 capability (0 while disabled); never read from
  // YAML, JSON, headers, remote directives, or CLI payloads.
  final int policyGroupImportVersion;
  // Build-time release checkpoint enforced unconditionally on mutations and
  // backup activation (constructor injection is strictly for deterministic tests).
  final PolicyReleaseCheckpoint releaseCheckpoint;

  static CatalogMap empty({CatalogMap? portableDefaults}) {
    final defaults = TunnelSettings.fromMap({
      ...?portableDefaults,
      'xrayTunEnabled': true,
      // Other local apps must not reach the listeners without a login (v2rayNG #5457).
      'inboundAuthEnabled': true,
    });
    return {
      'version': catalogVersionV1,
      'installationID': desktopID(),
      'selectedNodeId': null,
      'settings': defaults.toMap(),
      'inboundCredentials': {
        'username': desktopID().substring(0, 32),
        'password': desktopID().substring(0, 32),
      },
      'sessionLimitsMigrated': true,
      'subscriptions': <Object?>[],
      'profiles': <Object?>[],
      'assignments': <String, Object?>{},
    };
  }
  DesktopCatalog copy() => DesktopCatalog(
    copyCatalog(data),
    native,
    domain,
    clock: clock,
    portableDefaults: _portableDefaults,
    policyGroupImportVersion: policyGroupImportVersion,
    releaseCheckpoint: releaseCheckpoint,
  );

  /// What a compile of one server reads: that server alone in its
  /// subscription, the routing profile assigned to it, and this catalog's
  /// other values with [overrides] in their place. When
  /// [includePolicyDependencies] is true (default), minimal cross-source
  /// visible nodes and reachable policy groups referenced by the assigned
  /// enabled policy are retained so compilation succeeds without deep copying
  /// unrelated nodes; when false (standalone probe cores), policy state is
  /// stripped so the probed server compiles cleanly without policy markers.
  DesktopCatalog only(
    String nodeId,
    CatalogMap overrides, {
    bool includePolicyDependencies = true,
  }) {
    final allSources = data['subscriptions'] as List? ?? const [];
    final allProfiles = data['profiles'] as List? ?? const [];
    for (final Map source in allSources) {
      for (final Map node in source['nodes'] as List? ?? const []) {
        if (node['id'] != nodeId) continue;
        final sourceId = source['id'];
        final routeId = (data['assignments'] as Map?)?[sourceId];
        Map? matchedProfile;
        for (final Map profile in allProfiles) {
          if (profile['id'] == routeId) {
            matchedProfile = profile;
            break;
          }
        }
        if (!includePolicyDependencies) {
          final strippedProfile = matchedProfile == null
              ? null
              : matchedProfile['policy'] is Map
              ? (catalogMap(matchedProfile)..remove('policy'))
              : matchedProfile;
          final sliced = <String, Object?>{
            ...data,
            'version': catalogVersionV1,
            'subscriptions': [
              {
                ...catalogMap(source),
                'nodes': [node],
                'hiddenNodes': const <Object?>[],
              },
            ],
            'profiles': [if (strippedProfile != null) strippedProfile],
            ...overrides,
          };
          sliced.remove('policyGroups');
          sliced.remove('policyBindings');
          return DesktopCatalog(
            sliced,
            native,
            domain,
            clock: clock,
            portableDefaults: _portableDefaults,
            policyGroupImportVersion: policyGroupImportVersion,
            releaseCheckpoint: releaseCheckpoint,
          );
        }
        final keptSubscriptions = <CatalogMap>[];
        final keptGroupIds = <String>{};
        final neededNodesBySource = <Object?, Set<Object?>>{
          sourceId: {nodeId},
        };
        if (matchedProfile != null &&
            matchedProfile['enabled'] == true &&
            matchedProfile['policy'] is Map) {
          final rawPolicy = matchedProfile['policy'] as Map;
          final allGroups = data['policyGroups'] as List? ?? const [];
          final groupById = <String, Map>{
            for (final g in allGroups)
              if (g is Map && g['id'] is String) g['id']! as String: g,
          };
          void keepServerRef(Object? ref) {
            if (ref is Map &&
                ref['subscriptionId'] != null &&
                ref['nodeId'] != null) {
              (neededNodesBySource[ref['subscriptionId']] ??= <Object?>{}).add(
                ref['nodeId'],
              );
            }
          }

          for (final rule in rawPolicy['rules'] as List? ?? const []) {
            if (rule is! Map || rule['target'] is! Map) continue;
            final target = rule['target'] as Map;
            if (target['kind'] == 'server') {
              keepServerRef(target['server']);
            } else if (target['kind'] == 'group' &&
                target['groupId'] is String) {
              final gid = target['groupId']! as String;
              if (keptGroupIds.add(gid)) {
                final group = groupById[gid];
                if (group != null) {
                  for (final member in group['members'] as List? ?? const []) {
                    if (member is Map) keepServerRef(member['server']);
                  }
                }
              }
            }
          }
        }
        for (final Map candidateSource in allSources) {
          final sid = candidateSource['id'];
          final needed = neededNodesBySource[sid];
          if (needed == null) continue;
          final keptNodes = <Object?>[
            for (final Map item in candidateSource['nodes'] as List? ?? const [])
              if (needed.contains(item['id'])) item,
          ];
          if (keptNodes.isEmpty) continue;
          keptSubscriptions.add({
            ...catalogMap(candidateSource),
            'nodes': keptNodes,
            'hiddenNodes': const <Object?>[],
          });
        }
        final keptGroups = keptGroupIds.isEmpty
            ? null
            : [
                for (final g in data['policyGroups'] as List? ?? const [])
                  if (g is Map && keptGroupIds.contains(g['id'])) g,
              ];
        return DesktopCatalog(
          {
            ...data,
            'subscriptions': keptSubscriptions,
            'profiles': [if (matchedProfile != null) matchedProfile],
            if (keptGroups != null) 'policyGroups': keptGroups,
            ...overrides,
          },
          native,
          domain,
          clock: clock,
          portableDefaults: _portableDefaults,
          policyGroupImportVersion: policyGroupImportVersion,
          releaseCheckpoint: releaseCheckpoint,
        );
      }
    }
    throw desktopError('invalid_profile');
  }

  static CatalogMap sharingSourceSummary(CatalogMap source) {
    final metadata = catalogMap(source['metadata'] ?? const {});
    final hideUrl = metadata['hideURL'];
    return {
      'id': source['id']! as String,
      'name': source['name'] as String? ?? '',
      'isLocal': source['url'] == null,
      'metadataHideUrl': hideUrl is bool ? hideUrl : null,
      'hasHiddenNode': catalogList(
        source['nodes'],
      ).any((node) => node['hideURL'] == true),
    };
  }

  static CatalogMap sharingNodeSummary(CatalogMap node) {
    final format = node['format'] as String? ?? '';
    int? outboundCount;
    String? protocol;
    if (format != 'telegram') {
      final config = node['config'];
      if (config is Map) {
        final outbounds = catalogList(config['outbounds']);
        outboundCount = outbounds.length;
        if (outboundCount == 1 && outbounds.single['protocol'] is String) {
          final value = outbounds.single['protocol']! as String;
          if (value.isNotEmpty) protocol = value;
        }
      }
    }
    return {
      'id': node['id']! as String,
      'name': (node['manualName'] ?? node['name']) as String? ?? '',
      'format': format,
      'hideUrl': node['hideURL'] == true,
      'outboundCount': outboundCount,
      'protocol': protocol,
    };
  }

  CatalogMap sharingEligibility(CatalogMap payload) =>
      domain('sharingEligibility', payload);

  CatalogMap _catalogBackup(CatalogMap payload) {
    final reply = domain('catalogBackup', payload);
    if (reply['schemaVersion'] is! int || reply['schemaVersion'] != 1 || reply['ok'] is! bool) {
      throw desktopError('invalid_backup');
    }
    return reply;
  }

  static List<String> _backupStrings(CatalogMap map, String key) {
    final v = map[key];
    if (v is! List || v.any((e) => e is! String)) throw desktopError('invalid_backup');
    return List<String>.from(v);
  }

  static Map<String, String> _backupStringMap(CatalogMap map, String key) {
    final v = map[key];
    if (v is! Map || v.entries.any((e) => e.key is! String || e.value is! String)) {
      throw desktopError('invalid_backup');
    }
    return Map<String, String>.from(v);
  }

  static String? _backupOptString(CatalogMap map, String key) {
    final v = map[key];
    if (v != null && v is! String) throw desktopError('invalid_backup');
    return v as String?;
  }

  /// Helper descriptors modeling the DNS outbounds, rules, and platform
  /// inbounds appended by `WindowsTunnelConfig` (and `linuxTunnelConfig`) so
  /// post-TUN-DNS `routingPolicyBudget` rechecks match elevated TUN insertion.
  static List<CatalogMap> desktopTunBudgetHelpers(
    CatalogMap preparedConfig, {
    required bool linux,
  }) {
    final dnsRuleInboundTags = linux
        ? const ['elarni-tun', 'elarni-linux-dns0', 'elarni-linux-dns1']
        : const ['elarni-tun'];
    final dnsOutboundTag = linux ? 'elarni-linux-dns' : 'elarni-windows-dns';
    final dnsHelperPayload = <Object?>[
      const {
        'tag': 'elarni-windows-dns-forward',
        'protocol': 'dns',
        'settings': {'nonIPQuery': 'skip'},
      },
      {
        'tag': dnsOutboundTag,
        'protocol': 'dns',
        'settings': {'nonIPQuery': 'skip'},
      },
      {
        'type': 'field',
        'inboundTag': dnsRuleInboundTags,
        'ip': const ['198.51.100.254', 'fd76:6f75:7465::2'],
        'port': '53',
        'network': 'tcp,udp',
        'outboundTag': dnsOutboundTag,
      },
    ];
    final ruleSets = preparedConfig['elarniRuleSets'];
    if (ruleSets is Map && ruleSets['sets'] is List) {
      for (final _ in ruleSets['sets'] as List) {
        dnsHelperPayload.add({
          'dnsOutbounds': {
            dnsOutboundTag: {'nonIPQuery': 'skip'},
          },
          'rule': {
            'type': 'field',
            'inboundTag': dnsRuleInboundTags,
            'ip': const ['198.51.100.254', 'fd76:6f75:7465::2'],
            'port': '53',
            'network': 'tcp,udp',
            'outboundTag': dnsOutboundTag,
          },
        });
      }
    }
    final dnsBytes = utf8.encode(jsonEncode(dnsHelperPayload)).length;
    final helpers = <CatalogMap>[
      {
        'kind': 'dns',
        'outbounds': 2,
        'payload': {'kind': 'measuredBytes', 'bytes': dnsBytes},
      },
    ];
    if (linux) {
      const linuxInbounds = [
        {
          'tag': 'elarni-linux-dns0',
          'protocol': 'dokodemo-door',
          'listen': '127.0.0.1',
          'port': 5353,
          'settings': {
            'address': '198.51.100.254',
            'port': 53,
            'network': 'tcp,udp',
          },
        },
        {
          'tag': 'elarni-linux-dns1',
          'protocol': 'dokodemo-door',
          'listen': '::1',
          'port': 5353,
          'settings': {
            'address': '198.51.100.254',
            'port': 53,
            'network': 'tcp,udp',
          },
        },
      ];
      final linuxBytes = utf8.encode(jsonEncode(linuxInbounds)).length;
      helpers.add({
        'kind': 'platform',
        'outbounds': 0,
        'payload': {'kind': 'measuredBytes', 'bytes': linuxBytes},
      });
    }
    return helpers;
  }

  String? _backupExclusionReason(CatalogMap source) {
    final metadata = catalogMap(source['metadata'] ?? {});
    if (metadata['hideURL'] == true ||
        catalogList(source['nodes']).any((node) => node['hideURL'] == true) ||
        catalogList(
          source['hiddenNodes'] ?? const [],
        ).any((node) => node['hideURL'] == true)) {
      return 'sharing_disabled';
    }
    if (source['url'] != null && metadata['hideURL'] == null) {
      return 'sharing_refresh_required';
    }
    if (source['url'] != null &&
        const {'pending', 'needsApproval'}.contains(source['status'])) {
      return 'unconfirmed';
    }
    return null;
  }

  bool _sourceIsRestrictedForBackup(CatalogMap source) =>
      _backupExclusionReason(source) != null;

  /// The backup [document], without the subscriptions a backup may not hold,
  /// which [excluded] names with the reason: their provider forbids sharing
  /// (`sharing_disabled`), they were downloaded and never refreshed
  /// (`sharing_refresh_required`), or remain unconfirmed (`unconfirmed`).
  /// Nothing of such a subscription is saved: not its servers, not its
  /// provider's routing profiles or derived copies, not the assignments or
  /// the selection that point at them. When that leaves nothing to save,
  /// the first refusal stands.
  ({CatalogMap document, List<CatalogMap> excluded}) backup() {
    final reply = _catalogBackup({
      'op': 'exportPlan',
      'subscriptions': [
        for (final source in sources)
          () {
            final meta = catalogMap(source['metadata'] ?? const {});
            final shown = catalogList(source['nodes']);
            final hidden = catalogList(source['hiddenNodes'] ?? const []);
            return <String, Object?>{
              'id': source['id']! as String,
              'name': source['name'] as String? ?? '',
              'isLocal': source['url'] == null,
              'hideUrl': meta['hideURL'] is bool ? meta['hideURL'] : null,
              'hasHiddenLocalNode': shown.any((n) => n['hideURL'] == true) || hidden.any((n) => n['hideURL'] == true),
              'shownNodeIds': [for (final n in shown) n['id']! as String],
            };
          }(),
      ],
      'routes': [
        for (final r in routes)
          {'id': r['id']! as String, 'providerSubscriptionId': r['providerSubscriptionId'] as String?},
      ],
      'assignments': {for (final e in assignments.entries) if (e.value is String) e.key: e.value},
      'selectedNodeId': selected,
    });
    if (reply['ok'] != true) {
      final err = _backupOptString(reply, 'error');
      throw desktopError(err != null && err.isNotEmpty ? err : 'invalid_backup');
    }
    final rawExcluded = reply['excluded'];
    if (rawExcluded is! List) throw desktopError('invalid_backup');
    final excluded = <CatalogMap>[];
    final excludedIds = <Object?>{};
    for (final item in rawExcluded) {
      if (item is! Map || item['id'] is! String || item['name'] is! String || item['reason'] is! String) {
        throw desktopError('invalid_backup');
      }
      excludedIds.add(item['id']);
      excluded.add({'name': item['name'], 'reason': item['reason']});
    }
    final sourcesById = {for (final s in sources) s['id']! as String: s};
    final routesById = {for (final r in routes) r['id']! as String: r};
    final included = <CatalogMap>[];
    for (final id in _backupStrings(reply, 'includedSourceIds')) {
      final source = sourcesById[id];
      if (source == null) continue;
      if (source['url'] != null &&
          const {'pending', 'needsApproval'}.contains(source['status'])) {
        excludedIds.add(id);
        excluded.add({'name': source['name'] as String? ?? '', 'reason': 'unconfirmed'});
      } else {
        included.add(source);
      }
    }
    final includedIds = {for (final s in included) s['id']};
    bool routeRestricted(CatalogMap route) {
      if (route['hideURL'] == true) return true;
      if (excludedIds.contains(route['providerSubscriptionId'])) return true;
      if (route['derivedFromSubscriptionIds'] case final List deps) {
        for (final dep in deps) {
          if (excludedIds.contains(dep) || !includedIds.contains(dep)) return true;
        }
      }
      return false;
    }

    final kept = [
      for (final id in _backupStrings(reply, 'keptRouteIds'))
        if (routesById[id] case final r? when !routeRestricted(r)) r,
    ];
    final hadRestrictedRoute = routes.any(routeRestricted);
    if ((excluded.isNotEmpty || hadRestrictedRoute) &&
        included.isEmpty &&
        kept.isEmpty) {
      final first = excluded.isNotEmpty
          ? excluded.first['reason']! as String
          : 'sharing_disabled';
      throw desktopError(first == 'unconfirmed' ? 'approval_required' : first);
    }
    final keptRouteIds = {for (final r in kept) r['id']};
    final keptAssignments = {
      for (final entry in _backupStringMap(reply, 'keptAssignments').entries)
        if (includedIds.contains(entry.key) && keptRouteIds.contains(entry.value))
          entry.key: entry.value,
    };
    final keptShownNodes = {
      for (final source in included)
        for (final node in catalogList(source['nodes'])) node['id'],
    };
    final rawSelected = _backupOptString(reply, 'selectedNodeId');
    final keptSelected = rawSelected != null && keptShownNodes.contains(rawSelected)
        ? rawSelected
        : null;
    final document = {
      'version': 1,
      if (keptSelected != null) 'selectedNodeId': keptSelected,
      'subscriptions': [
        for (final source in included)
          {
            for (final key in ['id', 'name', 'url', 'shareLink', 'fallbackHosts', 'fetchOptions', 'manualRouting'])
              if (source[key] != null) key: source[key],
            'nodes': [for (final node in catalogList(source['nodes'])) backupNode(node)],
            'hiddenNodes': [for (final node in catalogList(source['hiddenNodes'] ?? [])) backupNode(node)],
          },
      ],
      'routes': [
        for (final route in kept)
          {
            for (final key in ['id', 'profile', 'enabled', 'edited', 'providerSubscriptionId'])
              if (route[key] != null) key: route[key],
            if (route['providerSubscriptionId'] != null) 'providerProfile': route['original'],
          },
      ],
      'assignments': <String, Object?>{...keptAssignments},
    };
    return (document: document, excluded: excluded);
  }

  /// Recursively removes explicit `null` properties from JSON objects so
  /// Go-emitted Xray configs pass Rust's strict closed-schema v2 backup check.
  static Object? _stripJsonNulls(Object? value) {
    if (value is Map) {
      return <String, Object?>{
        for (final MapEntry(:key, :value) in value.entries)
          if (key is String && value != null) key: _stripJsonNulls(value),
      };
    }
    if (value is List) {
      return [for (final item in value) _stripJsonNulls(item)];
    }
    return value;
  }

  /// Pre-sanitization backup v2 catalog input carrying local sharing/eligibility
  /// metadata for Rust `sanitizeCatalogBackupV2`. Never includes private
  /// credentials, approvals, bindings, runtime choices, or downloaded assets.
  CatalogMap backupV2Input() {
    final presentSourceIds = {
      for (final source in sources)
        if (source['id'] case final String sid) sid,
    };
    CatalogMap backupNodeV2(CatalogMap node) {
      final base = backupNode(node);
      if (base['config'] case final Map cfg) {
        base['config'] = _stripJsonNulls(cfg);
      }
      if (node['hideURL'] == true) base['hideURL'] = true;
      return base;
    }

    return {
      'version': catalogBackupVersionV2,
      if (selected != null) 'selectedNodeId': selected,
      'subscriptions': [
        for (final source in sources)
          () {
            final metadata = catalogMap(source['metadata'] ?? const {});
            final reason = _backupExclusionReason(source);
            final rawFetch = source['fetchOptions'];
            final fetchOptions = rawFetch is Map
                ? <String, String>{
                    for (final MapEntry(:key, :value) in rawFetch.entries)
                      if (key is String && value != null) key: '$value',
                  }
                : const <String, String>{};
            return <String, Object?>{
              for (final key in [
                'id',
                'name',
                'url',
                'shareLink',
                'fallbackHosts',
                'manualRouting',
              ])
                if (source[key] != null) key: source[key],
              if (fetchOptions.isNotEmpty) 'fetchOptions': fetchOptions,
              'nodes': [
                for (final node in catalogList(source['nodes']))
                  backupNodeV2(node),
              ],
              if (catalogList(source['hiddenNodes'] ?? const []).isNotEmpty)
                'hiddenNodes': [
                  for (final node in catalogList(
                    source['hiddenNodes'] ?? const [],
                  ))
                    backupNodeV2(node),
                ],
              if (metadata['hideURL'] == true) 'hideURL': true,
              'sharingStatus': reason ?? 'eligible',
              'confirmed': reason == null,
            };
          }(),
      ],
      'routes': [
        for (final route in routes)
          () {
            final rawDeps = route['derivedFromSubscriptionIds'] is List
                ? [
                    for (final dep
                        in route['derivedFromSubscriptionIds'] as List)
                      if (dep is String && dep.isNotEmpty) dep,
                  ]
                : const <String>[];
            final presentDeps = [
              for (final dep in rawDeps)
                if (presentSourceIds.contains(dep)) dep,
            ];
            final hideUrl =
                route['hideURL'] == true ||
                rawDeps.any((dep) => !presentSourceIds.contains(dep));
            return <String, Object?>{
              'id': route['id'],
              'profile': sanitizeHappProfileMap(catalogMap(route['profile'])),
              'enabled': route['enabled'] == true,
              'edited': route['edited'] == true,
              if (route['providerSubscriptionId'] != null)
                'providerSubscriptionId': route['providerSubscriptionId'],
              if (route['providerSubscriptionId'] != null &&
                  route['original'] != null)
                'providerProfile': sanitizeHappProfileMap(
                  catalogMap(route['original']),
                ),
              if (route['policy'] is Map) 'policy': route['policy'],
              if (hideUrl) 'hideURL': true,
              if (presentDeps.isNotEmpty)
                'derivedFromSubscriptionIds': presentDeps,
            };
          }(),
      ],
      'assignments': {
        for (final MapEntry(:key, :value) in assignments.entries)
          if (value is String) key: value,
      },
      'policyGroups': [for (final group in policyGroups) copyCatalog(group)],
    };
  }

  /// Produces a v1 backup when the catalog has no v2 policy state, or a
  /// Rust-sanitized, normalized v2 backup DTO plus local exclusion reports
  /// when v2 policy groups or profile policies are present.
  ({
    int version,
    CatalogMap document,
    List<CatalogMap> excluded,
    CatalogMap? exclusionCounts,
  })
  backupAuto() {
    if (!hasV2Features) {
      final v1 = backup();
      return (
        version: catalogVersionV1,
        document: v1.document,
        excluded: v1.excluded,
        exclusionCounts: null,
      );
    }
    final excluded = <CatalogMap>[];
    for (final source in sources) {
      final reason = _backupExclusionReason(source);
      if (reason != null) {
        excluded.add({'name': source['name'], 'reason': reason});
      }
    }
    final sanitized = RoutingPolicyBridge.sanitizeCatalogBackupV2(
      domain,
      catalog: backupV2Input(),
      policyGroupImportVersion: policyGroupImportVersion,
    );
    final normalized = catalogMap(sanitized['catalog']);
    final counts = catalogMap(sanitized['excluded']);
    final hadRestrictedRoute = routes.any((r) => r['hideURL'] == true);
    if ((excluded.isNotEmpty || hadRestrictedRoute) &&
        catalogList(normalized['subscriptions']).isEmpty &&
        catalogList(normalized['routes']).isEmpty) {
      final first = excluded.isNotEmpty
          ? excluded.first['reason']! as String
          : 'sharing_disabled';
      throw desktopError(
        first == 'unconfirmed' ? 'approval_required' : first,
      );
    }
    return (
      version: catalogBackupVersionV2,
      document: normalized,
      excluded: excluded,
      exclusionCounts: counts,
    );
  }

  /// Restores a validated backup v2 DTO using fresh IDs (never recovering lost
  /// targets by local server name, and never transferring OS credentials,
  /// approvals, runtime choices, or downloaded assets).
  CatalogMap restoreBackupV2(
    CatalogMap validatedCatalog, {
    CatalogMap? remap,
    CatalogMap? repair,
  }) {
    final result = RoutingPolicyBridge.validateCatalogBackupV2(
      domain,
      catalog: validatedCatalog,
      policyGroupImportVersion: policyGroupImportVersion,
      remapIds: remap == null,
    );
    final normalized = catalogMap(result['catalog']);
    enforcePolicyCheckpointForBackupActivation(
      checkpoint: releaseCheckpoint,
      backupCatalog: normalized,
      policyGroupImportVersion: policyGroupImportVersion,
    );
    final effectiveRemap = remap ?? catalogMap(result['remap']);
    final effectiveRepair = repair ?? catalogMap(result['repair']);
    final priorRevision = revision;
    final previous = [
      for (final source in sources) ...[
        ...catalogList(source['nodes']),
        ...catalogList(source['hiddenNodes'] ?? const []),
      ],
    ];
    final restoredGroups = catalogList(normalized['policyGroups']);
    final restoredRoutes = catalogList(normalized['routes']);
    final hasPolicy =
        restoredGroups.isNotEmpty ||
        restoredRoutes.any((r) => r['policy'] is Map);

    data['subscriptions'] = <Object?>[];
    data['profiles'] = <Object?>[];
    data['assignments'] = <String, Object?>{};
    data['selectedNodeId'] = null;
    if (hasPolicy) {
      data['version'] = catalogVersionV2;
      data['revision'] = priorRevision + 1;
      data['policyGroups'] = <Object?>[];
      data['policyBindings'] = <Object?>[];
    } else {
      data['version'] = catalogVersionV1;
      data.remove('revision');
      data.remove('policyGroups');
      data.remove('policyBindings');
    }

    final nodeRemap = catalogMap(effectiveRemap['nodes'] ?? const {});
    for (final source in catalogList(normalized['subscriptions'])) {
      final id = source['id']! as String;
      final shownRaw = catalogList(source['nodes']);
      final hiddenRaw = catalogList(source['hiddenNodes'] ?? const []);
      for (final item in [...shownRaw, ...hiddenRaw]) {
        validateImportedPolicyGroups(
          item['config'],
          policyGroupImportVersion: policyGroupImportVersion,
        );
      }
      List<CatalogMap> buildNodes(List<CatalogMap> rawItems) => [
        for (final (index, raw) in rawItems.indexed)
          <String, Object?>{
            'id': raw['id']! as String,
            'name': raw['providerName'] ?? raw['name'],
            if (raw['providerName'] != null) 'manualName': raw['name'],
            'format': raw['format'],
            'config': catalogMap(raw['config']),
            if (raw['ipPreference'] != null)
              'ipPreference': raw['ipPreference'],
            if (raw['groupOverrides'] != null)
              'groupOverrides': catalogMap(raw['groupOverrides']),
            'favorite': raw['favorite'] == true,
            'feedIndex': index,
            'configurationRevision': desktopID(),
          },
      ];
      final shown = buildNodes(shownRaw);
      final hidden = buildNodes(hiddenRaw);
      final local = source['url'] == null;
      putSource({
        ...source,
        'id': id,
        'manualName': source['name'],
        'nodes': [...shown, ...hidden],
        'hiddenNodes': <Object?>[],
        'format': 'source',
        'status': local ? 'ready' : 'needsApproval',
        'metadata': local ? {'hideURL': false} : <String, Object?>{},
        'approvedChain': <String>[],
        'links': {if (!local) 'source': source['url']},
      });
      final allRaw = [...shownRaw, ...hiddenRaw];
      for (final raw in allRaw) {
        for (final choice in catalogMap(
          raw['groupOverrides'] ?? const {},
        ).entries) {
          try {
            selectGroup(
              raw['id']! as String,
              choice.key,
              choice.value! as String,
            );
          } on PlatformException catch (error) {
            if (error.code != 'invalid_group' &&
                error.code != 'policy_strategy_unsupported') {
              rethrow;
            }
          }
        }
      }
      if (hidden.isNotEmpty) {
        final restored = this.source(id);
        final all = catalogList(restored['nodes']);
        putSource({
          ...restored,
          'nodes': all.sublist(0, all.length - hidden.length),
          'hiddenNodes': all.sublist(all.length - hidden.length),
        });
      }
    }

    for (final route in restoredRoutes) {
      final decoded = catalogMap(
        domain('decodeRouting', {
          'content': jsonEncode(route['profile']),
          'keepSystemDns': true,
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
      if (route['policy'] is Map) {
        final restoredPolicy = RoutingPolicy.fromMap(
          catalogMap(route['policy']),
        );
        profile['RouteOrder'] = restoredPolicy.routeOrder;
        syncManagedDestinations(profile, restoredPolicy);
      }
      putRoute({
        'id': route['id']! as String,
        'name': display(profile['Name']) ?? 'Routing profile',
        'profile': profile,
        'original': original ?? profile,
        'providerSubscriptionId': route['providerSubscriptionId'],
        'source': original == null ? 'local' : 'provider',
        'edited': route['edited'] == true,
        'enabled': route['enabled'] == true,
        if (route['policy'] is Map)
          'policy': copyCatalog(catalogMap(route['policy'])),
        'lists': <String, Object?>{},
        'managedRevisions': <String, Object?>{},
        'routeModel': domain('mergeManagedRouting', {
          'profile': profile,
          'lists': <String, Object?>{},
        })['routeModel'],
        'geofileStatus':
            ['Geoipurl', 'Geositeurl'].any(
              (key) => (profile[key] as String? ?? '').isNotEmpty,
            )
            ? 'pending'
            : 'ready',
        'geofiles': <Object?>[],
        'reductionStatus': profile['UseChunkFiles'] == 'true'
            ? 'pending'
            : 'disabled',
        'nextManagedRefreshAt': catalogList(profile['ManagedSources']).isEmpty
            ? null
            : now,
        'nextGeoRefreshAt':
            ['Geoipurl', 'Geositeurl'].any(
              (key) => (profile[key] as String? ?? '').isNotEmpty,
            )
            ? now
            : null,
      });
    }

    data['assignments'] = catalogMap(normalized['assignments']);
    data['selectedNodeId'] = normalized['selectedNodeId'];
    CatalogMap? budgetPreview;
    if (hasPolicy) {
      data['policyGroups'] = [for (final g in restoredGroups) copyCatalog(g)];
      rebuildPolicyBindings();
      final unactivatableRoutes = <CatalogMap>[];
      for (final item in routes) {
        if (item['enabled'] != true || item['policy'] is! Map) continue;
        final routeBudget = policyBudget(routeId: item['id']! as String);
        if (routeBudget['admitted'] != true) {
          unactivatableRoutes.add({
            'profileId': item['id']! as String,
            'name': item['name'],
            if (routeBudget['code'] != null) 'code': routeBudget['code'],
            if (routeBudget['rejected'] != null)
              'rejected': routeBudget['rejected'],
            if (routeBudget['counts'] != null) 'counts': routeBudget['counts'],
            if (routeBudget['limits'] != null) 'limits': routeBudget['limits'],
          });
        }
      }
      final selectedBudget = selected != null
          ? policyBudget(selectedNodeId: selected)
          : null;
      budgetPreview = {
        'admitted':
            (selectedBudget == null || selectedBudget['admitted'] == true) &&
            unactivatableRoutes.isEmpty,
        if (selectedBudget != null) 'selected': selectedBudget,
        'unactivatableRoutes': unactivatableRoutes,
      };
    }
    final visibleNodeIds = {
      for (final source in sources)
        for (final node in catalogList(source['nodes'])) node['id']! as String,
    };
    _remapPerAppAfterRestore(previous, {
      for (final MapEntry(:key, :value) in nodeRemap.entries)
        if (value is String && visibleNodeIds.contains(value)) key: value,
    });
    data.remove('automation');
    data.remove('automationEpisode');
    data['connectionIntent'] = false;
    return {
      'version': catalogBackupVersionV2,
      'remap': effectiveRemap,
      'repair': effectiveRepair,
      if (budgetPreview != null) 'budget': budgetPreview,
    };
  }

  // A renamed server carries the provider's name beside the user's.
  static CatalogMap backupNode(CatalogMap node) => {
    for (final key in ['id', 'format', 'config', 'groupOverrides', 'ipPreference'])
      if (node[key] != null) key: node[key],
    'name': node['manualName'] ?? node['name'],
    if (node['manualName'] != null) 'providerName': node['name'],
    if (node['favorite'] == true) 'favorite': true,
  };

  void restoreBackup(CatalogMap backup) {
    final previous = [
      for (final s in sources) ...[...catalogList(s['nodes']), ...catalogList(s['hiddenNodes'] ?? [])],
    ];
    final rawSources = catalogList(backup['subscriptions']), rawRoutes = catalogList(backup['routes']);
    final rawAssignments = catalogMap(backup['assignments'] ?? const {});
    if (rawAssignments.values.any((v) => v is! String) || (backup['selectedNodeId'] != null && backup['selectedNodeId'] is! String)) {
      throw desktopError('invalid_backup');
    }
    final settings = catalogMap(data['settings'] ?? const {});
    final rawTargets = settings['perAppTargets'] is Map
        ? {for (final e in (settings['perAppTargets']! as Map).entries) if (e.key is String && e.value is String) e.key as String: e.value as String}
        : null;
    final perAppProcesses = settings['perAppProcesses'] is List
        ? [for (final item in settings['perAppProcesses']! as List) if (item is String) item]
        : null;
    final referenced = <String>{
      if (rawTargets != null)
        for (final v in rawTargets.values) if (v.startsWith('node:') && v.length > 5) v.substring(5),
    };
    final shownBackupXray = <String>{
      for (final s in rawSources)
        for (final n in catalogList(s['nodes'])) if (n['format'] == 'xrayProfile' && n['id'] is String) n['id']! as String,
    };
    String? nodeIdentity(CatalogMap node) {
      if (node['format'] != 'xrayProfile') return null;
      try {
        return domain('catalogIdentity', catalogMap(node['config']))['identity'] as String?;
      } on PlatformException {
        return null;
      }
    }

    final prevIdentities = <String, String?>{};
    final unresolved = referenced.difference(shownBackupXray);
    if (unresolved.isNotEmpty) {
      for (final n in previous) {
        final id = n['id'];
        if (id is String && unresolved.contains(id) && !prevIdentities.containsKey(id)) {
          prevIdentities[id] = nodeIdentity(n);
        }
      }
    }
    final needBackupIdentities = prevIdentities.values.any((v) => v != null && v.isNotEmpty);
    final plan = _catalogBackup({
      'op': 'restorePlan',
      'subscriptions': [
        for (final s in rawSources)
          {
            'id': s['id']! as String,
            'isLocal': s['url'] == null,
            'manualRouting': s['manualRouting'] == true,
            'nodes': [
              for (final n in catalogList(s['nodes']))
                {'id': n['id']! as String, 'format': n['format']! as String, 'identity': needBackupIdentities ? nodeIdentity(n) : null},
            ],
            'hiddenNodes': [
              for (final n in catalogList(s['hiddenNodes'] ?? const []))
                {'id': n['id']! as String, 'format': n['format']! as String, 'identity': null},
            ],
          },
      ],
      'routes': [for (final r in rawRoutes) {'id': r['id']! as String, 'providerSubscriptionId': r['providerSubscriptionId'] as String?}],
      'assignments': Map<String, String>.from(rawAssignments),
      'selectedNodeId': backup['selectedNodeId'] as String?,
      'hostIds': {
        'sourceIds': [for (final _ in rawSources) desktopID()],
        'nodeIds': [for (final s in rawSources) for (final _ in [...catalogList(s['nodes']), ...catalogList(s['hiddenNodes'] ?? const [])]) desktopID()],
        'routeIds': [for (final _ in rawRoutes) desktopID()],
      },
      'previousNodes': [
        for (final n in previous)
          if (n['id'] is String &&
              unresolved.contains(n['id']) &&
              const {'xrayProfile', 'telegram'}.contains(n['format']))
            {'id': n['id']! as String, 'format': n['format']! as String, 'identity': prevIdentities[n['id']! as String]},
      ],
      if (rawTargets != null) 'perAppTargets': rawTargets,
      if (perAppProcesses != null) 'perAppProcesses': perAppProcesses,
    });
    if (plan['ok'] != true) {
      final err = _backupOptString(plan, 'error');
      throw desktopError(err != null && err.isNotEmpty ? err : 'invalid_backup');
    }
    final sourceIDs = _backupStringMap(plan, 'sourceIdMap');
    final allNodeIDs = _backupStringMap(plan, 'allNodeIdMap');
    final routeIDs = _backupStringMap(plan, 'routeIdMap');
    final routeProviderMap = _backupStringMap(plan, 'routeProviderMap');
    final plannedAssignments = _backupStringMap(plan, 'assignments');
    final manualSources = _backupStrings(plan, 'manualRoutingSourceIds').toSet();
    final plannedSelected = _backupOptString(plan, 'selectedNodeId');
    final remappedTargets = _backupStringMap(plan, 'remappedPerAppTargets');

    data['version'] = catalogVersionV1;
    data.remove('revision');
    data.remove('policyGroups');
    data.remove('policyBindings');
    data['subscriptions'] = <Object?>[];
    data['profiles'] = <Object?>[];
    data['assignments'] = <String, Object?>{};
    data['selectedNodeId'] = null;
    for (final source in rawSources) {
      final id = sourceIDs[source['id']! as String]!;
      final hiddenCount = catalogList(source['hiddenNodes'] ?? []).length;
      final rawNodes = [...catalogList(source['nodes']), ...catalogList(source['hiddenNodes'] ?? [])];
      final nodes = rawNodes.isEmpty ? <CatalogMap>[] : freshNodes({'profiles': rawNodes});
      for (var index = 0; index < nodes.length; index++) {
        final raw = rawNodes[index], node = nodes[index];
        node
          ..['id'] = allNodeIDs[raw['id']! as String]!
          ..remove('providerName')
          ..['favorite'] = raw['favorite'] == true;
        if (raw['providerName'] case final String provider) {
          node..['manualName'] = raw['name']..['name'] = provider;
        }
      }
      final local = source['url'] == null;
      putSource({
        ...source,
        'id': id, 'manualName': source['name'], if (manualSources.contains(id)) 'manualRouting': true,
        'nodes': nodes, 'hiddenNodes': <Object?>[], 'format': 'source',
        'status': local ? 'ready' : 'needsApproval',
        'metadata': local ? {'hideURL': false} : <String, Object?>{},
        'approvedChain': <String>[], 'links': {if (!local) 'source': source['url']},
      });
      for (var index = 0; index < nodes.length; index++) {
        for (final choice in catalogMap(rawNodes[index]['groupOverrides'] ?? {}).entries) {
          try {
            selectGroup(nodes[index]['id']! as String, choice.key, choice.value! as String);
          } on PlatformException catch (error) {
            if (error.code != 'invalid_group' &&
                error.code != 'policy_strategy_unsupported') {
              rethrow;
            }
          }
        }
      }
      if (hiddenCount > 0) {
        final restored = sources.firstWhere((item) => item['id'] == id);
        final all = catalogList(restored['nodes']);
        putSource({...restored, 'nodes': all.sublist(0, all.length - hiddenCount), 'hiddenNodes': all.sublist(all.length - hiddenCount)});
      }
    }
    for (final route in rawRoutes) {
      final decoded = catalogMap(domain('decodeRouting', {'content': jsonEncode(route['profile']), 'keepSystemDns': true})['import']);
      final profile = catalogMap(decoded['profile']);
      final original = route['providerProfile'] == null
          ? null
          : catalogMap(catalogMap(domain('decodeRouting', {'content': jsonEncode(route['providerProfile'])})['import'])['profile']);
      final id = routeIDs[route['id']! as String]!;
      final hasGeo = ['Geoipurl', 'Geositeurl'].any((k) => (profile[k] as String? ?? '').isNotEmpty);
      putRoute({
        'id': id, 'name': display(profile['Name']) ?? 'Routing profile', 'profile': profile, 'original': original ?? profile,
        'providerSubscriptionId': routeProviderMap[id], 'source': original == null ? 'local' : 'provider',
        'edited': route['edited'], 'enabled': route['enabled'], 'lists': <String, Object?>{},
        'routeModel': domain('mergeManagedRouting', {'profile': profile, 'lists': <String, Object?>{}})['routeModel'],
        'geofileStatus': hasGeo ? 'pending' : 'ready', 'geofiles': <Object?>[],
        'reductionStatus': profile['UseChunkFiles'] == 'true' ? 'pending' : 'disabled',
        'nextManagedRefreshAt': catalogList(profile['ManagedSources']).isEmpty ? null : now,
        'nextGeoRefreshAt': hasGeo ? now : null,
      });
    }
    data['assignments'] = <String, Object?>{...plannedAssignments};
    data['selectedNodeId'] = plannedSelected;
    if (rawTargets != null) {
      settings['perAppTargets'] = <String, Object?>{...remappedTargets};
      data['settings'] = settings;
    }
    data..remove('automation')..remove('automationEpisode')..['connectionIntent'] = false;
  }

  void _remapPerAppAfterRestore(
    List<CatalogMap> previous,
    Map<String, String> nodeIDs,
  ) {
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

  static PerAppTargetEligibility decodePerAppTargetEligibility(
    CatalogMap reply,
  ) {
    if (reply['schemaVersion'] != 1) {
      throw desktopError('invalid_configuration');
    }
    List<String> stringList(String key) {
      final raw = reply[key];
      if (raw is! List) throw desktopError('invalid_configuration');
      return [
        for (final item in raw)
          if (item is String)
            item
          else
            throw desktopError('invalid_configuration'),
      ];
    }

    return (
      chained: stringList('chained'),
      missing: stringList('missing'),
      chainedServers: stringList('chainedServers'),
    );
  }

  static PerAppTargetEligibility perAppTargetEligibility({
    required CatalogMap servers,
    required List<CatalogMap> rules,
    required DomainRequest domain,
  }) {
    if (rules.isEmpty) {
      return const (
        chained: <String>[],
        missing: <String>[],
        chainedServers: <String>[],
      );
    }
    return decodePerAppTargetEligibility(
      domain('perAppTargetEligibility', {'servers': servers, 'rules': rules}),
    );
  }

  /// The rules among the core's per-app [targets] whose server connects
  /// through another one, in their order. The compiler refuses such a server
  /// as a target, as one whose first outbound names a dialerProxy, but does
  /// not say for which rule.
  static List<String> chainedPerAppTargets(
    Iterable<CatalogMap> targets, {
    required DomainRequest domain,
  }) {
    final servers = <String, Object?>{};
    final rules = <CatalogMap>[];
    final ids = Map<Object?, String>.identity();
    for (final target in targets) {
      if (target['target'] != 'server') continue;
      final server = target['server'];
      final serverId = ids.putIfAbsent(server, () {
        final id = 's${servers.length}';
        servers[id] = server;
        return id;
      });
      rules.add({'id': target['process']! as String, 'serverId': serverId});
    }
    if (rules.isEmpty) return const [];
    return perAppTargetEligibility(
      servers: servers,
      rules: rules,
      domain: domain,
    ).chained;
  }

  /// The per-app rules whose server dials through another one, in the
  /// settings' order. Off sends no target, so none is chained then.
  List<String> chainedPerAppTargetRules(TunnelSettings settings) {
    if (settings.perAppMode == 'off' || settings.perAppTargets.isEmpty) {
      return const [];
    }
    final servers = <String, Object?>{};
    final rules = <CatalogMap>[];
    Map<String, Object?>? configs;
    for (final MapEntry(key: process, :value)
        in settings.perAppTargets.entries) {
      if (!value.startsWith('node:')) continue;
      final nodeId = value.substring(5);
      if (configs == null) {
        configs = <String, Object?>{};
        for (final source in sources) {
          for (final node in catalogList(source['nodes'])) {
            if (node['id'] case final String id) {
              configs.putIfAbsent(id, () => node['config']);
            }
          }
        }
      }
      final config = configs[nodeId];
      if (config == null) continue;
      servers.putIfAbsent(nodeId, () => config);
      rules.add({'id': process, 'serverId': nodeId});
    }
    if (rules.isEmpty) return const [];
    return perAppTargetEligibility(
      servers: servers,
      rules: rules,
      domain: domain,
    ).chained;
  }

  /// The per-app rules whose server [before] had and this catalog lacks.
  List<String> perAppTargetsGoneSince(DesktopCatalog before) {
    final missing = before.missingPerAppTargets(before.settings);
    return [
      for (final rule in missingPerAppTargets(settings))
        if (!missing.contains(rule)) rule,
    ];
  }

  /// The per-app rules whose effective chained server assignment is new or
  /// changed since [before].
  List<String> perAppTargetsChainedSince(DesktopCatalog before) {
    final current = chainedPerAppTargetRules(settings);
    if (current.isEmpty) return const [];
    final chained = {
      for (final rule in before.chainedPerAppTargetRules(before.settings))
        rule: before.settings.perAppTargets[rule],
    };
    return [
      for (final rule in current)
        if (chained[rule] != settings.perAppTargets[rule]) rule,
    ];
  }

  Object? _perAppServer(String target) => sources
      .expand((source) => catalogList(source['nodes']))
      .where((node) => node['id'] == target.substring(5))
      .firstOrNull?['config'];

  /// Whether [server] dials through another outbound (`dialerProxy` on main
  /// sockopt, ECH sockopt, any XHTTP/SplitHTTP downloadSettings path, or legacy
  /// `proxySettings.tag`), matching Rust `check_fixed_outbound_unchained`.
  static bool _outboundIsChained(Map<Object?, Object?> outbound) {
    if (outbound['protocol'] == 'loopback') return true;
    final proxySettings = outbound['proxySettings'];
    if (proxySettings is Map &&
        proxySettings['tag'] is String &&
        (proxySettings['tag']! as String).isNotEmpty) {
      return true;
    }
    final stream = outbound['streamSettings'];
    if (stream is! Map) return false;
    bool chained(Object? sockopt) =>
        sockopt is Map &&
        sockopt['dialerProxy'] is String &&
        (sockopt['dialerProxy']! as String).isNotEmpty;
    if (chained(stream['sockopt'])) return true;
    final tls = stream['tlsSettings'];
    if (tls is Map && chained(tls['echSockopt'])) return true;
    for (final transportKey in const ['xhttpSettings', 'splithttpSettings']) {
      final transport = stream[transportKey];
      if (transport is! Map) continue;
      for (final container in [transport, transport['extra']]) {
        if (container is! Map) continue;
        final download = container['downloadSettings'];
        if (download is! Map) continue;
        if (chained(download['sockopt'])) return true;
        final dlTls = download['tlsSettings'];
        if (dlTls is Map && chained(dlTls['echSockopt'])) return true;
      }
    }
    return false;
  }

  /// Resolves static `elarniGroups` `select` indirection starting at [startTag].
  /// Returns `(outbound, cycle, missing)` where [outbound] is the final
  /// concrete outbound (or null if missing/cycle).
  static ({CatalogMap? outbound, bool cycle}) _resolveStaticSelectChain(
    String startTag,
    Map<String, CatalogMap> byTag,
    Map<String, CatalogMap> groupsByName,
  ) {
    final visited = <String>{};
    var current = startTag;
    while (groupsByName.containsKey(current)) {
      if (!visited.add(current)) {
        return (outbound: null, cycle: true);
      }
      final group = groupsByName[current]!;
      final rawSelected = group['selected'];
      String? next = rawSelected is String && rawSelected.isNotEmpty
          ? rawSelected
          : null;
      if (next == null && group['options'] is List) {
        final opts = group['options']! as List;
        if (opts.isNotEmpty && opts.first is String) {
          next = opts.first as String;
        }
      }
      if (next == null || next.isEmpty) {
        return (outbound: null, cycle: false);
      }
      current = next;
    }
    return (outbound: byTag[current], cycle: false);
  }

  static bool isChainedServer(Object? server) {
    if (server is! Map) return false;
    if (!server.containsKey('outbounds')) {
      return _outboundIsChained(server);
    }
    final outbounds = catalogList(server['outbounds']);
    if (outbounds.isEmpty) return false;
    final first = outbounds.first;
    final groups = catalogList(server['elarniGroups']);
    if (groups.isEmpty) return _outboundIsChained(first);
    final byTag = <String, CatalogMap>{
      for (final ob in outbounds)
        if (ob['tag'] case final String t when t.isNotEmpty) t: ob,
    };
    final groupsByName = <String, CatalogMap>{
      for (final g in groups)
        if (g['name'] case final String n when n.isNotEmpty) n: g,
    };
    final firstTag = first['tag'] as String?;
    if (firstTag != null && groupsByName.containsKey(firstTag)) {
      final resolved = _resolveStaticSelectChain(firstTag, byTag, groupsByName);
      return resolved.outbound != null && _outboundIsChained(resolved.outbound!);
    }
    if (_outboundIsChained(first)) return true;
    for (final g in groups) {
      if (g['type'] != null && g['type'] != 'select') continue;
      final name = g['name'] as String?;
      if (name == null || name.isEmpty) continue;
      final resolved = _resolveStaticSelectChain(name, byTag, groupsByName);
      if (resolved.outbound != null && _outboundIsChained(resolved.outbound!)) {
        return true;
      }
    }
    return false;
  }

  /// Policy-target eligibility of a catalog server node, matching Rust
  /// `NodeEligibility` (`eligible`, `ineligible`, `chained`, `ambiguous`,
  /// `groupCycle`).
  static String nodeEligibility(CatalogMap node) {
    if (node['format'] != 'xrayProfile' || node['config'] is! Map) {
      return 'ineligible';
    }
    final config = catalogMap(node['config']);
    final outbounds = catalogList(config['outbounds']);
    if (outbounds.isEmpty) return 'ineligible';
    final routing = config['routing'];
    if (routing is Map && catalogList(routing['balancers']).isNotEmpty) {
      return 'ambiguous';
    }
    final groups = catalogList(config['elarniGroups']);
    if (groups.any((g) => g['type'] != null && g['type'] != 'select')) {
      return 'ambiguous';
    }
    if (groups.isNotEmpty) {
      final byTag = <String, CatalogMap>{
        for (final ob in outbounds)
          if (ob['tag'] case final String t when t.isNotEmpty) t: ob,
      };
      final groupsByName = <String, CatalogMap>{
        for (final g in groups)
          if (g['name'] case final String n when n.isNotEmpty) n: g,
      };
      final firstTag = outbounds.first['tag'] as String?;
      if (firstTag != null && groupsByName.containsKey(firstTag)) {
        final resolved = _resolveStaticSelectChain(
          firstTag,
          byTag,
          groupsByName,
        );
        if (resolved.cycle) return 'groupCycle';
        final target = resolved.outbound;
        if (target == null) return 'ineligible';
        final targetProto = target['protocol'] as String? ?? '';
        if (targetProto.isEmpty ||
            const {'freedom', 'blackhole'}.contains(targetProto)) {
          return 'ineligible';
        }
        return _outboundIsChained(target) ? 'chained' : 'eligible';
      }
      for (final g in groups) {
        final name = g['name'] as String?;
        if (name == null || name.isEmpty) continue;
        final resolved = _resolveStaticSelectChain(name, byTag, groupsByName);
        if (resolved.cycle) return 'groupCycle';
        if (resolved.outbound != null &&
            _outboundIsChained(resolved.outbound!)) {
          return 'chained';
        }
      }
    }
    final protocol = outbounds.first['protocol'] as String? ?? '';
    if (protocol.isEmpty ||
        const {'freedom', 'blackhole'}.contains(protocol)) {
      return 'ineligible';
    }
    if (isChainedServer(config)) return 'chained';
    if (outbounds.length > 1 && groups.isEmpty) {
      final proxyCount = outbounds
          .where(
            (o) => !const {'freedom', 'blackhole'}.contains(o['protocol']),
          )
          .length;
      if (proxyCount > 1) return 'ambiguous';
    }
    return 'eligible';
  }

  List<CatalogMap> get sources => catalogList(data['subscriptions']);
  List<CatalogMap> get routes => catalogList(data['profiles']);
  CatalogMap get assignments => catalogMap(data['assignments']);
  String? get selected => data['selectedNodeId'] as String?;
  int get catalogVersion =>
      data['version'] is int ? data['version']! as int : catalogVersionV1;
  bool get isV2 => catalogVersion == catalogVersionV2;
  int get revision => data['revision'] is int ? data['revision']! as int : 0;
  List<CatalogMap> get policyGroups =>
      catalogList(data['policyGroups'] ?? const []);
  List<CatalogMap> get policyBindings =>
      catalogList(data['policyBindings'] ?? const []);
  bool get hasV2Features =>
      isV2 ||
      policyGroups.isNotEmpty ||
      routes.any((route) => route['policy'] is Map);

  void checkExpectedRevision(int? expectedRevision) {
    if (expectedRevision != null && expectedRevision != revision) {
      throw desktopError(
        'policy_revision_conflict',
        details: {
          'expectedRevision': expectedRevision,
          'currentRevision': revision,
        },
      );
    }
  }

  void _ensureV2() {
    data['version'] = catalogVersionV2;
    data.putIfAbsent('revision', () => 0);
    data.putIfAbsent('policyGroups', () => <Object?>[]);
    data.putIfAbsent('policyBindings', () => <Object?>[]);
  }

  /// Monotonically advances the catalog revision when v2 is active.
  int bumpRevision() {
    if (!isV2) return 0;
    final next = revision + 1;
    data['revision'] = next;
    return next;
  }

  TunnelSettings get settings {
    final stored = catalogMap(data['settings']);
    final merged = <String, Object?>{
      ...?_portableDefaults,
      ...stored,
      'inboundCredentialsConfigured': data['inboundCredentials'] is Map,
    };
    if (stored['profileDNSMode'] == null &&
        stored['useDNSFromJSON'] == false) {
      merged.remove('profileDNSMode');
    }
    return TunnelSettings.fromMap(merged);
  }
  CatalogMap settingsSnapshot() => {
    ...settings.toMap(),
    'inboundCredentialsConfigured': data['inboundCredentials'] is Map,
  };
  double get now => clock().millisecondsSinceEpoch / 1000;

  // The old 256 TCP / 128 UDP defaults refuse new TUN flows under daily load.
  // Raise them once; a value the user picks afterwards is kept.
  /// Names the original of each geofile of a route prepared before the core
  /// named them, where the core keeps it: `<root>/<revision>/<name>.original.dat`
  /// in the asset folder [root]. True when one was named.
  bool backfillOriginals(String root, String separator) {
    var changed = false;
    for (final route in data['profiles'] as List? ?? const []) {
      if (route is! Map) continue;
      final revision = route['assetRevision'];
      // The core names a revision by 32 random bytes in hex.
      if (revision is! String || !RegExp(r'^[0-9a-f]{64}$').hasMatch(revision))
        continue;
      for (final file in route['geofiles'] as List? ?? const []) {
        if (file is! Map || file['original'] != null) continue;
        if (file['name'] case final String name
            when name == 'geoip' || name == 'geosite') {
          file['original'] = [
            root,
            revision,
            '$name.original.dat',
          ].join(separator);
          changed = true;
        }
      }
    }
    return changed;
  }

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
      final version = data['version'];
      if ((version != catalogVersionV1 && version != catalogVersionV2) ||
          (data['installationID'] as String).length != 64) {
        throw const FormatException();
      }
      if (version == catalogVersionV1) {
        if (data.containsKey('revision') ||
            data.containsKey('policyGroups') ||
            data.containsKey('policyBindings') ||
            routes.any((route) => route['policy'] != null)) {
          throw const FormatException();
        }
      } else {
        if (data['revision'] is! int || (data['revision']! as int) < 0) {
          throw const FormatException();
        }
        if (data['policyGroups'] != null && data['policyGroups'] is! List) {
          throw const FormatException();
        }
        if (data['policyBindings'] != null && data['policyBindings'] is! List) {
          throw const FormatException();
        }
      }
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
      final validatedGroups = version == catalogVersionV2
          ? validatePolicyGroups(
              policyGroups,
              PolicyValidationMode.trustedRepair,
            )
          : const <PolicyGroup>[];
      final groupIDs = {for (final g in validatedGroups) g.id};
      if (version == catalogVersionV2 && data['policyBindings'] != null) {
        validateTrackedBindings(policyBindings);
      }
      for (final route in routes) {
        if (!routeIDs.add(route['id'] as String) ||
            route['profile'] is! Map ||
            route['routeModel'] is! Map)
          throw const FormatException();
        if (version == catalogVersionV2 && route['policy'] != null) {
          final parsedPolicy = RoutingPolicy.fromMap(
            catalogMap(route['policy']),
          );
          final routingManagedIds = <String>{}, dnsManagedIds = <String>{};
          for (final src in catalogList(
            catalogMap(route['profile'])['ManagedSources'],
          )) {
            if (src['id'] case final String sid) {
              if (src['destination'] == 'dns') {
                dnsManagedIds.add(sid);
              } else {
                routingManagedIds.add(sid);
              }
            }
          }
          parsedPolicy.validate(
            PolicyValidationMode.trustedRepair,
            groupIds: groupIDs,
            routingManagedIds: routingManagedIds,
            dnsManagedIds: dnsManagedIds,
          );
        }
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

  final _locations = <String, CatalogMap>{};

  Map<String, CatalogMap> _parsedLocations(Iterable<String> names) {
    final unique = <String>{...names};
    final result = <String, CatalogMap>{};
    final missing = <String>[];
    for (final name in unique) {
      if (_locations[name] case final cached?) {
        result[name] = cached;
      } else {
        missing.add(name);
      }
    }
    if (missing.isNotEmpty) {
      try {
        for (var start = 0; start < missing.length; start += 4096) {
          final end = start + 4096 < missing.length
              ? start + 4096
              : missing.length;
          final batch = missing.sublist(start, end);
          final reply = domain('serverLocation', {'names': batch});
          final entries = reply['locations'];
          if (entries is List && entries.length == batch.length) {
            if (_locations.length + batch.length > 8192) _locations.clear();
            for (var i = 0; i < batch.length; i++) {
              if (entries[i] is Map) {
                final entry = catalogMap(entries[i]);
                final parsed = <String, Object?>{
                  'code': entry['code'],
                  'russianEntry': entry['russianEntry'] == true,
                  'displayName': entry['displayName'],
                };
                result[batch[i]] = parsed;
                _locations[batch[i]] = parsed;
              }
            }
          }
        }
      } on Object {
        // Pure Dart unit tests stub domain without serverLocation.
      }
    }
    return result;
  }

  CatalogMap snapshot() {
    final locations = _parsedLocations([
      for (final source in sources)
        for (final node in catalogList(source['nodes']))
          if ((node['manualName'] ?? node['name']) case final String name) name,
    ]);
    return {
      'selectedNodeId': selected,
      if (isV2) ...{
        'catalogVersion': catalogVersion,
        'revision': revision,
        'policyGroups': policyGroupsSnapshot(),
      },
      'subscriptions': [
        for (final source in sources)
          {
            'id': source['id'],
            'name': source['name'],
            'status': source['status'] is String
                ? canonicalDesktopSubscriptionStatus(
                    source['status']! as String,
                    source['refreshError'],
                  )
                : source['status'],
            'riskCodes': source['riskCodes'] ?? const <Object?>[],
            'lastSuccessfulFetch': source['lastSuccessfulFetch'],
            'nextRefreshAt': nextSubscriptionRefresh(source),
            'refreshError': source['refreshError'],
            'metadata': source['metadata'],
            'actions': catalogMap(
              source['links'] ?? {},
            ).keys.where((key) => key != 'source').toList()..sort(),
            'format': source['format'] ?? 'source',
            'isLocal': source['url'] == null,
            'fallbackHosts': source['fallbackHosts'] ?? const <Object?>[],
            'fetchOptions': source['fetchOptions'] ?? const <String, Object?>{},
            'hiddenNodes': [
              for (final node in catalogList(source['hiddenNodes'] ?? []))
                {'id': node['id'], 'name': node['manualName'] ?? node['name']},
            ],
            'notices': source['notices'] ?? const <Object?>[],
            'nodes': [
              for (final node in catalogList(source['nodes']))
                () {
                  final elig = nodeEligibility(node);
                  return {
                    'id': node['id'],
                    'name': node['manualName'] ?? node['name'],
                    'location': locations[node['manualName'] ?? node['name']],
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
                    'eligibility': elig,
                    'policyEligible': elig == 'eligible',
                    if (elig != 'eligible') 'policyIneligibleReason': elig,
                  };
                }(),
            ],
          },
      ],
    };
  }

  CatalogMap _nodeDisplay(CatalogMap node) {
    if (node['format'] == 'telegram') {
      return {
        'serverRouting': false,
        'protocol': 'MTProto',
        'transport': 'Telegram',
        'security': 'MTProto',
        'probeKeys': const <String>[],
      };
    }
    final outbounds = catalogList(catalogMap(node['config'])['outbounds']);
    final outbound = outbounds.first;
    final protocol = outbound['protocol']! as String;
    final stream = catalogMap(outbound['streamSettings'] ?? {});
    final wireguard = {'wireguard', 'amneziawg'}.contains(protocol);
    final quic = {'tuic', 'shadowquic'}.contains(protocol);
    final routing = catalogMap(catalogMap(node['config'])['routing'] ?? {});
    final hasRules = catalogList(routing['rules']).isNotEmpty;
    return {
      'serverRouting':
          hasRules ||
          outbounds.length > 1 ||
          protocol == 'freedom' ||
          protocol == 'blackhole',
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
        final lanes = domain('profileEndpoints', {
          'config': catalogMap(config),
        })['probeLanes'];
        return {
          for (final lane in lanes as List? ?? const [])
            if (lane is String && lane.isNotEmpty) lane,
        };
      } on Object {
        // A profile the domain rejects is not probed either.
        return const <String>{};
      }
    }();
  }

  // Snapshots ask for every server's lanes; a server's config map is replaced
  // whenever it changes.
  static final _probeLanes = Expando<Set<String>>();

  static List<CatalogMap> _managedStatus(CatalogMap item, String? managedCode) {
    final profile = item['profile'] is Map
        ? catalogMap(item['profile'])
        : const <String, Object?>{};
    final approvals = managedApprovalRequired(item);
    final recorded = <String, Map<Object?, Object?>>{
      for (final entry in item['managedStatus'] as List? ?? const [])
        if (entry is Map && entry['id'] is String)
          entry['id']! as String: entry,
    };
    final nonApprovalError =
        managedCode != null && managedCode != 'approval_required';
    return [
      for (final source in catalogList(profile['ManagedSources']))
        if (source['id'] case final String id)
          {
            'id': id,
            'lastSuccessfulFetch':
                (recorded[id]?['lastSuccessfulFetch'] as num?)?.toDouble(),
            'error': approvals.contains(source['url'])
                ? 'authorization'
                : nonApprovalError
                ? 'refresh'
                : null,
          },
    ];
  }

  CatalogMap routingSnapshot() => {
    'assignments': assignments,
    if (isV2) ...{
      'catalogVersion': catalogVersion,
      'revision': revision,
      'policyGroups': policyGroupsSnapshot(),
    },
    'profiles': [
      for (final item in routes)
        () {
          final rawManaged = item['managedError'];
          final managedCode = switch (rawManaged) {
            'approval_required' => 'approval_required',
            final String text when text.isNotEmpty => 'fetch_failed',
            _ => null,
          };
          return {
            'id': item['id'],
            'name': item['name'],
            'source': canonicalDesktopRoutingSource(
              item['source'],
              providerSubscriptionId: item['providerSubscriptionId'],
            ),
            'providerSubscriptionId': item['providerSubscriptionId'],
            'edited': item['edited'] == true,
            'enabled': item['enabled'] != false,
            'geofileStatus': item['geofileStatus'] ?? 'ready',
            'geofileError': item['geofileError'],
            'geofileErrorCode': item['geofileErrorCode'],
            'geofiles': item['geofiles'] ?? const <Object?>[],
            'reductionStatus': item['reductionStatus'] ?? 'disabled',
            'skippedGeodata': item['skippedGeodata'] ?? const <Object?>[],
            'json': jsonEncode(item['profile']),
            if (item['policy'] is Map)
              'policy': copyCatalog(catalogMap(item['policy'])),
            if (_snapshotManagedLists(item) case final managed
                when managed.isNotEmpty)
              'managedLists': managed,
            if (_snapshotManagedRevisions(item) case final revs
                when revs.isNotEmpty)
              'managedRevisions': revs,
            'managedStatus': _managedStatus(item, managedCode),
            'managedError': managedCode == null
                ? null
                : desktopError(managedCode).message,
            'managedErrorCode': managedCode,
          };
        }(),
    ],
  };

  static Map<String, List<String>> _snapshotManagedLists(CatalogMap item) {
    final rawLists = item['lists'];
    if (rawLists is! Map || rawLists.isEmpty) return const {};
    final profile = item['profile'];
    if (profile is! Map) return const {};
    final out = <String, List<String>>{};
    for (final src in catalogList(profile['ManagedSources'])) {
      final sid = src['id'];
      if (sid is String && rawLists[sid] is List) {
        out[sid] = [
          for (final d in rawLists[sid] as List)
            if (d is String) d,
        ];
      }
    }
    return out;
  }

  static Map<String, String> _snapshotManagedRevisions(CatalogMap item) {
    final rawRevs = item['managedRevisions'];
    if (rawRevs is! Map || rawRevs.isEmpty) return const {};
    final profile = item['profile'];
    if (profile is! Map) return const {};
    final out = <String, String>{};
    for (final src in catalogList(profile['ManagedSources'])) {
      final sid = src['id'];
      if (sid is String && rawRevs[sid] is String) {
        out[sid] = rawRevs[sid] as String;
      }
    }
    return out;
  }

  List<CatalogMap> policyGroupsSnapshot() => [
    for (final group in policyGroups) copyCatalog(group),
  ];

  /// Looks up a visible or hidden server node by `(subscriptionId, nodeId)`.
  ({String subscriptionId, CatalogMap node, bool hidden})? findServer(
    ServerRef server,
  ) {
    for (final source in sources) {
      if (source['id'] != server.subscriptionId) continue;
      for (final item in catalogList(source['nodes'])) {
        if (item['id'] == server.nodeId) {
          return (
            subscriptionId: server.subscriptionId,
            node: item,
            hidden: false,
          );
        }
      }
      for (final item in catalogList(source['hiddenNodes'] ?? const [])) {
        if (item['id'] == server.nodeId) {
          return (
            subscriptionId: server.subscriptionId,
            node: item,
            hidden: true,
          );
        }
      }
      return null;
    }
    return null;
  }

  /// Looks up a visible or hidden server node across all subscriptions by ID.
  ({String subscriptionId, CatalogMap node, bool hidden})? findNodeById(
    String nodeId,
  ) {
    for (final source in sources) {
      final subId = source['id']! as String;
      for (final item in catalogList(source['nodes'])) {
        if (item['id'] == nodeId) {
          return (subscriptionId: subId, node: item, hidden: false);
        }
      }
      for (final item in catalogList(source['hiddenNodes'] ?? const [])) {
        if (item['id'] == nodeId) {
          return (subscriptionId: subId, node: item, hidden: true);
        }
      }
    }
    return null;
  }

  Map<ServerRef, ({bool hidden, String eligibility})> catalogNodeIndex() {
    final index = <ServerRef, ({bool hidden, String eligibility})>{};
    for (final source in sources) {
      final subId = source['id']! as String;
      for (final item in catalogList(source['nodes'])) {
        index[ServerRef(subscriptionId: subId, nodeId: item['id']! as String)] =
            (hidden: false, eligibility: nodeEligibility(item));
      }
      for (final item in catalogList(source['hiddenNodes'] ?? const [])) {
        index[ServerRef(subscriptionId: subId, nodeId: item['id']! as String)] =
            (hidden: true, eligibility: nodeEligibility(item));
      }
    }
    return index;
  }

  /// Secret-free `ExplainServerMeta` list for Rust policy validation/overview.
  List<CatalogMap> explainServerMetadata() => [
    for (final source in sources) ...[
      for (final item in catalogList(source['nodes']))
        {
          'server': {
            'subscriptionId': source['id']! as String,
            'nodeId': item['id']! as String,
          },
          'label': (item['manualName'] ?? item['name'] ?? '') as String,
          if (source['name'] is String) 'sourceLabel': source['name'],
          'hidden': false,
          'eligibility': nodeEligibility(item),
          'carriesUdp': true,
        },
      for (final item in catalogList(source['hiddenNodes'] ?? const []))
        {
          'server': {
            'subscriptionId': source['id']! as String,
            'nodeId': item['id']! as String,
          },
          'label': (item['manualName'] ?? item['name'] ?? '') as String,
          if (source['name'] is String) 'sourceLabel': source['name'],
          'hidden': true,
          'eligibility': nodeEligibility(item),
          'carriesUdp': true,
        },
    ],
  ];

  /// Secret-free `ReconcileCatalogNode` list for Rust `reconcileRoutingPolicy`.
  List<CatalogMap> reconcileCatalogNodes({
    Map<ServerRef, CatalogMap> mergeEvidenceByServer = const {},
    Map<ServerRef, ({String identityDigest, String stableIdentityDigest})>
        digestsByServer = const {},
  }) {
    CatalogMap entry(CatalogMap source, CatalogMap item, bool hidden) {
      final ref = ServerRef(
        subscriptionId: source['id']! as String,
        nodeId: item['id']! as String,
      );
      final digests =
          digestsByServer[ref] ??
          computeNodeIdentityDigests(domain, catalogMap(item['config']));
      final label = (item['manualName'] ?? item['name']) as String?;
      final merge = mergeEvidenceByServer[ref];
      return {
        'server': ref.toMap(),
        'hidden': hidden,
        'eligibility': nodeEligibility(item),
        'identityDigest': digests.identityDigest,
        'stableIdentityDigest': digests.stableIdentityDigest,
        if (label != null && label.isNotEmpty) 'label': label,
        if (merge != null) 'mergeEvidence': merge,
      };
    }

    return [
      for (final source in sources) ...[
        for (final item in catalogList(source['nodes']))
          entry(source, item, false),
        for (final item in catalogList(source['hiddenNodes'] ?? const []))
          entry(source, item, true),
      ],
    ];
  }

  CatalogMap _makeBindingEvidence(ServerRef server) {
    final found = findServer(server);
    if (found == null) {
      return {
        'server': server.toMap(),
        'identityDigest': '0' * 64,
        'stableIdentityDigest': '0' * 64,
      };
    }
    final digests = computeNodeIdentityDigests(
      domain,
      catalogMap(found.node['config']),
    );
    final label = (found.node['manualName'] ?? found.node['name']) as String?;
    return {
      'server': server.toMap(),
      'identityDigest': digests.identityDigest,
      'stableIdentityDigest': digests.stableIdentityDigest,
      if (label != null && label.isNotEmpty) 'label': label,
    };
  }

  static String _locatorKey(CatalogMap locator) => switch (locator['kind']) {
    'customRule' => 'custom:${locator['profileId']}:${locator['ruleId']}',
    'managedRule' => 'managed:${locator['profileId']}:${locator['sourceId']}',
    'groupMember' => 'member:${locator['groupId']}:${locator['memberId']}',
    _ => '',
  };

  /// Rebuilds `policyBindings` from current policies and groups while
  /// preserving existing trusted evidence and pending confirmations for
  /// unchanged locators. Absent member bindings are dropped for any group in
  /// [dropAbsentMembersForGroups] or specific locator keys in
  /// [dropAbsentMemberKeys] so intentional user removals never resurface on
  /// reconciliation.
  void rebuildPolicyBindings({
    Set<String> dropAbsentMembersForGroups = const {},
    Set<String> dropAbsentMemberKeys = const {},
  }) {
    if (!isV2) return;
    final existing = <String, CatalogMap>{
      for (final b in policyBindings) _locatorKey(catalogMap(b['locator'])): b,
    };
    final updated = <CatalogMap>[];
    void record(
      CatalogMap locator,
      ServerRef server, {
      bool wasSelected = false,
      int? memberIndex,
    }) {
      final key = _locatorKey(locator);
      final prior = existing[key];
      final priorServer = prior != null && prior['evidence'] is Map
          ? ServerRef.fromMap(catalogMap(catalogMap(prior['evidence'])['server']))
          : null;
      final evidence = priorServer == server
          ? copyCatalog(catalogMap(prior!['evidence']))
          : _makeBindingEvidence(server);
      updated.add({
        'locator': locator,
        'evidence': evidence,
        if (priorServer == server && prior?['pending'] is Map)
          'pending': copyCatalog(catalogMap(prior!['pending'])),
        if (wasSelected) 'wasSelected': true,
        if (memberIndex != null) 'memberIndex': memberIndex,
      });
    }

    for (final route in routes) {
      if (route['policy'] is! Map) continue;
      final pid = route['id']! as String;
      final policy = RoutingPolicy.fromMap(catalogMap(route['policy']));
      for (final rule in policy.rules) {
        final target = rule.target;
        if (target == null) continue;
        final locator = switch (rule.kind) {
          'custom' => {
            'kind': 'customRule',
            'profileId': pid,
            'ruleId': rule.id!,
          },
          'managed' => {
            'kind': 'managedRule',
            'profileId': pid,
            'sourceId': rule.sourceId!,
          },
          _ => null,
        };
        if (locator == null) continue;
        if (target.kind == 'server') {
          record(locator, target.server!);
        } else if (target.kind == 'unavailable') {
          final prior = existing[_locatorKey(locator)];
          if (prior != null) updated.add(copyCatalog(prior));
        }
      }
    }
    for (final rawGroup in policyGroups) {
      final group = PolicyGroup.fromMap(rawGroup);
      for (var i = 0; i < group.members.length; i++) {
        final member = group.members[i];
        record(
          {
            'kind': 'groupMember',
            'groupId': group.id,
            'memberId': member.id,
          },
          member.server,
          wasSelected: group.selectedMemberId == member.id,
          memberIndex: i,
        );
      }
      // Keep unavailable/removed member bindings that still track genuine
      // repair state, but never retain members intentionally removed by user edits.
      if (!dropAbsentMembersForGroups.contains(group.id)) {
        for (final b in policyBindings) {
          final loc = catalogMap(b['locator']);
          if (loc['kind'] == 'groupMember' &&
              loc['groupId'] == group.id &&
              !group.members.any((m) => m.id == loc['memberId']) &&
              !dropAbsentMemberKeys.contains(_locatorKey(loc))) {
            updated.add(copyCatalog(b));
          }
        }
      }
    }
    data['policyBindings'] = updated;
  }

  void _pruneBindingsForProfile(String profileId) {
    if (!isV2) return;
    data['policyBindings'] = [
      for (final b in policyBindings)
        if (catalogMap(b['locator'])['profileId'] != profileId) b,
    ];
  }

  void _pruneBindingsForGroup(String groupId) {
    if (!isV2) return;
    data['policyBindings'] = [
      for (final b in policyBindings)
        if (catalogMap(b['locator'])['groupId'] != groupId) b,
    ];
  }

  /// Evaluates cross-source dependency impact via Rust `routingPolicyImpact`.
  CatalogMap policyImpact(CatalogMap mutation) {
    final perApp = <CatalogMap>[];
    final currentSettings = settings;
    if (currentSettings.perAppMode != 'off') {
      for (final MapEntry(key: appId, :value)
          in currentSettings.perAppTargets.entries) {
        if (!value.startsWith('node:')) continue;
        final found = findNodeById(value.substring(5));
        if (found != null) {
          perApp.add({
            'appId': appId,
            'server': {
              'subscriptionId': found.subscriptionId,
              'nodeId': found.node['id']! as String,
            },
          });
        }
      }
    }
    return RoutingPolicyBridge.routingPolicyImpact(
      domain,
      revision: revision,
      policyGroups: policyGroups,
      profiles: [
        for (final r in routes)
          {
            'id': r['id']! as String,
            'enabled': r['enabled'] == true,
            if (r['providerSubscriptionId'] case final String subId)
              'subscriptionId': subId,
            if (r['policy'] is Map) 'policy': r['policy'],
          },
      ],
      perAppTargets: perApp,
      sourceAssignments: [
        for (final MapEntry(:key, :value) in assignments.entries)
          if (value is String) {'subscriptionId': key, 'profileId': value},
      ],
      mutation: mutation,
    );
  }

  /// Evaluates a batch of destructive [mutations] cumulatively at the current
  /// catalog revision on a cloned in-memory catalog without persisting or
  /// mutating `this`.
  CatalogMap policyBatchImpact(List<CatalogMap> mutations) {
    if (mutations.isEmpty) {
      return {
        'policyVersion': routingPolicyVersion,
        'revision': revision,
        'hasImpact': false,
        'requiresResolution': false,
        'affectedProfiles': const <Object?>[],
        'affectedGroups': const <Object?>[],
        'affectedPerApp': const <Object?>[],
        'affectedAssignments': const <Object?>[],
      };
    }
    if (mutations.length == 1) return policyImpact(mutations.single);

    const groupSeverity = <String, int>{
      'continuesWithRemainingMembers': 1,
      'selectedMemberLostBlocked': 2,
      'becomesEmptyBlocked': 3,
    };
    const ruleSeverity = <String, int>{
      'groupMembershipChanged': 1,
      'groupBecomesBlocked': 2,
      'requiresReplacementOrBlock': 3,
    };

    final sim = copy();
    final baseRevision = revision;
    var hasImpact = false;
    var requiresResolution = false;
    String? blockingError;
    final profilesById = <String, CatalogMap>{};
    final profileRulesByKey = <String, Map<String, CatalogMap>>{};
    final groupsById = <String, CatalogMap>{};
    final perAppByKey = <String, CatalogMap>{};
    final assignmentsByKey = <String, CatalogMap>{};

    String ruleIdentityKey(CatalogMap rule) {
      final server = rule['server'];
      return canonicalJsonEncode({
        'ruleKind': rule['ruleKind'],
        'position': rule['position'],
        'ruleId': rule['ruleId'],
        'sourceId': rule['sourceId'],
        'referenceKind': rule['referenceKind'],
        'groupId': rule['groupId'],
        'server': server,
      });
    }

    void advanceSimulation(CatalogMap mutation) {
      final kind = mutation['kind'] as String?;
      final removedRefs = <ServerRef>{};
      String? removedSubId;
      String? removedGroupId;
      if ((kind == 'deleteServer' || kind == 'hideServer') &&
          mutation['server'] is Map) {
        final ref = ServerRef.fromMap(catalogMap(mutation['server']));
        removedRefs.add(ref);
        final hide = kind == 'hideServer';
        for (final src in sim.sources) {
          if (src['id'] != ref.subscriptionId) continue;
          final nodes = catalogList(src['nodes']);
          final removed = nodes
              .where((n) => n['id'] == ref.nodeId)
              .firstOrNull;
          if (removed == null) break;
          sim.putSource({
            ...src,
            'nodes': [
              for (final n in nodes)
                if (n['id'] != ref.nodeId) n,
            ],
            if (hide)
              'hiddenNodes': [
                ...catalogList(src['hiddenNodes'] ?? []),
                removed,
              ],
          });
          break;
        }
      } else if (kind == 'removeSubscription' &&
          mutation['subscriptionId'] is String) {
        removedSubId = mutation['subscriptionId']! as String;
        sim.data['subscriptions'] = sim.sources
            .where((s) => s['id'] != removedSubId)
            .toList();
      } else if (kind == 'deleteGroup' && mutation['groupId'] is String) {
        removedGroupId = mutation['groupId']! as String;
        sim.data['policyGroups'] = [
          for (final g in sim.policyGroups)
            if (g['id'] != removedGroupId) g,
        ];
      }
      if (removedRefs.isNotEmpty || removedSubId != null) {
        bool matches(ServerRef s) =>
            removedRefs.contains(s) ||
            (removedSubId != null && s.subscriptionId == removedSubId);
        final nextGroups = <CatalogMap>[];
        for (final rawGroup in sim.policyGroups) {
          final group = PolicyGroup.fromMap(rawGroup);
          final nextMembers = [
            for (final m in group.members)
              if (!matches(m.server)) m,
          ];
          if (nextMembers.length == group.members.length) {
            nextGroups.add(rawGroup);
            continue;
          }
          String? nextSelected = group.selectedMemberId;
          String? nextBlocked = group.blockedReason;
          if (nextMembers.isEmpty) {
            nextSelected = null;
            nextBlocked = 'missing';
          } else if (group.strategy == 'select' &&
              (nextSelected == null ||
                  !nextMembers.any((m) => m.id == nextSelected))) {
            nextSelected = null;
            nextBlocked = 'missing';
          }
          nextGroups.add(
            PolicyGroup(
              id: group.id,
              name: group.name,
              strategy: group.strategy,
              members: nextMembers,
              selectedMemberId: nextSelected,
              blockedReason: nextBlocked,
            ).toMap(),
          );
        }
        sim.data['policyGroups'] = nextGroups;
      }
    }

    for (final mutation in mutations) {
      final step = sim.policyImpact(mutation);
      if (step['hasImpact'] == true) hasImpact = true;
      if (step['requiresResolution'] == true) requiresResolution = true;
      if (step['blockingError'] case final String err when err.isNotEmpty) {
        blockingError ??= err;
      }
      for (final rawPerApp in catalogList(step['affectedPerApp'])) {
        final key = canonicalJsonEncode(rawPerApp);
        perAppByKey[key] = copyCatalog(rawPerApp);
      }
      for (final rawAssign in catalogList(step['affectedAssignments'])) {
        final key = canonicalJsonEncode(rawAssign);
        assignmentsByKey[key] = copyCatalog(rawAssign);
      }
      for (final rawProfile in catalogList(step['affectedProfiles'])) {
        final pid = rawProfile['profileId'] as String?;
        if (pid == null || pid.isEmpty) continue;
        final existing = profilesById[pid];
        final rulesMap = profileRulesByKey.putIfAbsent(
          pid,
          () => <String, CatalogMap>{},
        );
        for (final rawRule in catalogList(rawProfile['affectedRules'])) {
          final key = ruleIdentityKey(rawRule);
          final prevRule = rulesMap[key];
          if (prevRule == null) {
            rulesMap[key] = copyCatalog(rawRule);
          } else {
            final prevCons = prevRule['consequence'] as String? ?? '';
            final nextCons = rawRule['consequence'] as String? ?? '';
            final bestCons =
                (ruleSeverity[nextCons] ?? 0) >= (ruleSeverity[prevCons] ?? 0)
                ? nextCons
                : prevCons;
            rulesMap[key] = {
              ...prevRule,
              ...rawRule,
              'requiresDecision':
                  prevRule['requiresDecision'] == true ||
                  rawRule['requiresDecision'] == true,
              'consequence': bestCons,
            };
          }
        }
        profilesById[pid] = {
          ...(existing ?? rawProfile),
          'profileId': pid,
          'ownedByRemovedSubscription':
              existing?['ownedByRemovedSubscription'] == true ||
              rawProfile['ownedByRemovedSubscription'] == true,
          'affectedRules': rulesMap.values.toList(),
        };
      }
      for (final rawGroup in catalogList(step['affectedGroups'])) {
        final gid = rawGroup['groupId'] as String?;
        if (gid == null || gid.isEmpty) continue;
        final prev = groupsById[gid];
        if (prev == null) {
          groupsById[gid] = copyCatalog(rawGroup);
        } else {
          final prevCons = prev['consequence'] as String? ?? '';
          final nextCons = rawGroup['consequence'] as String? ?? '';
          final bestCons =
              (groupSeverity[nextCons] ?? 0) >= (groupSeverity[prevCons] ?? 0)
              ? nextCons
              : prevCons;
          final prevRem = prev['remainingMemberCount'] as int?;
          final nextRem = rawGroup['remainingMemberCount'] as int?;
          final minRem = switch ((prevRem, nextRem)) {
            (final int a, final int b) => a < b ? a : b,
            (final int a, null) => a,
            (null, final int b) => b,
            _ => null,
          };
          final mergedMemberIds = <String>[
            for (final id in prev['affectedMemberIds'] as List? ?? const [])
              if (id is String) id,
          ];
          for (final id in rawGroup['affectedMemberIds'] as List? ?? const []) {
            if (id is String && !mergedMemberIds.contains(id)) {
              mergedMemberIds.add(id);
            }
          }
          final selectedAffected =
              prev['selectedMemberAffected'] == true ||
              rawGroup['selectedMemberAffected'] == true;
          final wouldEmpty =
              prev['wouldEmptyGroup'] == true ||
              rawGroup['wouldEmptyGroup'] == true ||
              minRem == 0;
          final wouldBlock =
              prev['wouldBlockGroup'] == true ||
              rawGroup['wouldBlockGroup'] == true ||
              bestCons == 'becomesEmptyBlocked' ||
              bestCons == 'selectedMemberLostBlocked';
          groupsById[gid] = {
            ...prev,
            ...rawGroup,
            if (mergedMemberIds.isNotEmpty)
              'affectedMemberIds': mergedMemberIds,
            'selectedMemberAffected': selectedAffected,
            if (minRem != null) 'remainingMemberCount': minRem,
            'wouldEmptyGroup': wouldEmpty,
            'wouldBlockGroup': wouldBlock,
            'consequence': bestCons,
          };
        }
      }
      advanceSimulation(mutation);
    }

    for (final g in groupsById.values) {
      if (g['wouldBlockGroup'] == true ||
          g['consequence'] == 'becomesEmptyBlocked' ||
          g['consequence'] == 'selectedMemberLostBlocked') {
        requiresResolution = true;
      }
    }
    if (groupsById.isNotEmpty ||
        profilesById.isNotEmpty ||
        perAppByKey.isNotEmpty ||
        assignmentsByKey.isNotEmpty) {
      hasImpact = true;
    }

    return {
      'policyVersion': routingPolicyVersion,
      'revision': baseRevision,
      'hasImpact': hasImpact,
      'requiresResolution': requiresResolution,
      if (blockingError != null) 'blockingError': blockingError,
      'affectedProfiles': profilesById.values.toList(),
      'affectedGroups': groupsById.values.toList(),
      'affectedPerApp': perAppByKey.values.toList(),
      'affectedAssignments': assignmentsByKey.values.toList(),
    };
  }

  /// Computes policy budget admission via Rust `routingPolicyBudget`.
  CatalogMap policyBudget({
    String? routeId,
    String? selectedNodeId,
    String deviceClass = 'desktop',
  }) {
    final activeNodeId = selectedNodeId ?? selected;
    CatalogMap? activeRoute;
    CatalogMap? baseConfig;
    if (activeNodeId != null) {
      final found = findNodeById(activeNodeId);
      if (found != null) {
        baseConfig = catalogMap(found.node['config']);
        if (routeId == null) {
          final assignedId = assignments[found.subscriptionId] as String?;
          if (assignedId != null) activeRoute = route(assignedId);
        }
      }
    }
    if (routeId != null) {
      activeRoute = route(routeId);
    }
    final budgetBaseConfig = baseConfig == null
        ? null
        : <String, Object?>{'kind': 'json', 'value': baseConfig};
    final primaryConfig = baseConfig == null
        ? null
        : <String, Object?>{
            'payload': {'kind': 'json', 'value': baseConfig},
          };
    if (activeRoute == null ||
        activeRoute['enabled'] != true ||
        activeRoute['policy'] is! Map) {
      return RoutingPolicyBridge.routingPolicyBudget(
        domain,
        deviceClass: deviceClass,
        policyActive: false,
        primaryConfig: primaryConfig,
        baseConfig: budgetBaseConfig,
      );
    }
    final policy = RoutingPolicy.fromMap(catalogMap(activeRoute['policy']));
    final groupById = {
      for (final g in policyGroups) g['id']! as String: PolicyGroup.fromMap(g),
    };
    // Match Rust `policy_budget.rs:1551-1590`: exclude managed rules backed by
    // a verified empty list (`[]`), while conservatively counting unfetched/missing lists.
    final lists = catalogMap(activeRoute['lists'] ?? const {});
    final directServers = <ServerRef>[];
    final seenGroups = <String>{};
    final refGroups = <PolicyGroup>[];
    for (final rule in policy.rules) {
      if (rule.kind == 'managed') {
        final sid = rule.sourceId;
        if (sid != null &&
            lists.containsKey(sid) &&
            lists[sid] is List &&
            (lists[sid]! as List).isEmpty) {
          continue;
        }
      }
      final target = rule.target;
      if (target == null) continue;
      if (target.kind == 'server' && target.server != null) {
        directServers.add(target.server!);
      } else if (target.kind == 'group' && target.groupId != null) {
        final gid = target.groupId!;
        if (seenGroups.add(gid)) {
          if (groupById[gid] case final g?) refGroups.add(g);
        }
      }
    }
    final allServers = <ServerRef>{
      ...directServers,
      for (final g in refGroups) ...g.members.map((m) => m.server),
    };
    final effectiveRouteModel = activeRoute['routeModel'] is Map
        ? <String, Object?>{
            'payload': {
              'kind': 'json',
              'value': catalogMap(activeRoute['routeModel']),
            },
          }
        : null;
    return RoutingPolicyBridge.routingPolicyBudget(
      domain,
      deviceClass: deviceClass,
      policyActive: true,
      primaryConfig: primaryConfig,
      effectiveRouteModel: effectiveRouteModel,
      directPolicyServers: [for (final s in directServers) s.toMap()],
      reachableGroups: [
        for (final g in refGroups)
          {
            'groupId': g.id,
            'members': [for (final m in g.members) m.server.toMap()],
          },
      ],
      policyServers: [
        for (final s in allServers)
          if (findServer(s) case final found?)
            {
              'server': s.toMap(),
              'config': {
                'payload': {
                  'kind': 'json',
                  'value': catalogMap(found.node['config']),
                },
              },
            },
      ],
      baseConfig: budgetBaseConfig,
    );
  }

  /// Creates a shared policy server group, lazily migrating v1 -> v2.
  CatalogMap createPolicyGroup({
    required String name,
    String strategy = 'select',
    required List<CatalogMap> members,
    String? selectedMemberId,
    int? expectedRevision,
  }) {
    enforcePolicyCheckpointForMutation(
      checkpoint: releaseCheckpoint,
      requiresPolicyGroups: true,
    );
    checkExpectedRevision(expectedRevision);
    final id = desktopID();
    final builtMembers = [
      for (final m in members)
        <String, Object?>{
          'id': (m['id'] as String?) ?? desktopID(),
          'server': m['server'] is Map
              ? catalogMap(m['server'])
              : {
                  'subscriptionId': m['subscriptionId'],
                  'nodeId': m['nodeId'],
                },
        },
    ];
    final effectiveSelected =
        selectedMemberId ??
        (strategy == 'select' && builtMembers.isNotEmpty
            ? builtMembers.first['id'] as String?
            : null);
    final rawGroup = <String, Object?>{
      'id': id,
      'name': name,
      'strategy': strategy,
      'members': builtMembers,
      if (effectiveSelected != null) 'selectedMemberId': effectiveSelected,
    };
    final candidateGroups = [...policyGroups, rawGroup];
    final siblingIds = {
      for (final g in policyGroups)
        if (g['id'] case final String gid) gid,
    };
    final validated = validatePolicyGroups(
      candidateGroups,
      PolicyValidationMode.userEdit,
      nodes: catalogNodeIndex(),
      trustedRepairGroupIds: siblingIds,
    );
    _ensureV2();
    data['policyGroups'] = [for (final g in validated) g.toMap()];
    rebuildPolicyBindings();
    bumpRevision();
    return validated.last.toMap();
  }

  /// Updates an existing shared policy server group.
  CatalogMap updatePolicyGroup(
    String groupId, {
    String? name,
    String? strategy,
    List<CatalogMap>? members,
    String? selectedMemberId,
    bool clearSelectedMember = false,
    int? expectedRevision,
  }) {
    enforcePolicyCheckpointForMutation(
      checkpoint: releaseCheckpoint,
      requiresPolicyGroups: true,
    );
    checkExpectedRevision(expectedRevision);
    final groups = policyGroups;
    final index = groups.indexWhere((g) => g['id'] == groupId);
    if (index < 0) throw desktopError('policy_reference_missing');
    final current = catalogMap(groups[index]);
    final currentMembers = catalogList(current['members']);
    final nextMembers = members == null
        ? currentMembers
        : [
            for (final m in members)
              <String, Object?>{
                'id': (m['id'] as String?) ?? desktopID(),
                'server': m['server'] is Map
                    ? catalogMap(m['server'])
                    : {
                        'subscriptionId': m['subscriptionId'],
                        'nodeId': m['nodeId'],
                      },
              },
          ];
    if (members != null && nextMembers.isEmpty) {
      throw desktopError('policy_group_empty');
    }
    final currentStrategy = current['strategy']! as String;
    final nextStrategy = strategy ?? currentStrategy;
    Object? nextSelected = clearSelectedMember
        ? null
        : (selectedMemberId ?? current['selectedMemberId']);
    if (nextSelected is String &&
        !nextMembers.any((m) => m['id'] == nextSelected)) {
      nextSelected = nextStrategy == 'select' && nextMembers.isNotEmpty
          ? nextMembers.first['id']
          : null;
    }
    final currentBlocked = current['blockedReason'] as String?;
    final preserveBlocked =
        currentBlocked != null &&
        nextStrategy == currentStrategy &&
        selectedMemberId == null &&
        !clearSelectedMember &&
        (nextMembers.isEmpty ||
            (nextStrategy == 'select' && nextSelected == null));
    final nextGroup = <String, Object?>{
      'id': groupId,
      'name': name ?? current['name'],
      'strategy': nextStrategy,
      'members': nextMembers,
      if (nextSelected is String) 'selectedMemberId': nextSelected,
      if (preserveBlocked) 'blockedReason': currentBlocked,
    };
    final candidateGroups = [
      for (var i = 0; i < groups.length; i++) i == index ? nextGroup : groups[i],
    ];
    final siblingIds = {
      for (var i = 0; i < groups.length; i++)
        if (i != index && groups[i]['id'] is String) groups[i]['id']! as String,
    };
    final validated = validatePolicyGroups(
      candidateGroups,
      preserveBlocked
          ? PolicyValidationMode.trustedRepair
          : PolicyValidationMode.userEdit,
      nodes: catalogNodeIndex(),
      trustedRepairGroupIds: siblingIds,
    );
    final oldMemberIds = {
      for (final m in currentMembers)
        if (m['id'] case final String mid) mid,
    };
    final newMemberIds = {
      for (final m in nextMembers)
        if (m['id'] case final String mid) mid,
    };
    final removedMemberKeys = <String>{
      if (members != null)
        for (final mid in oldMemberIds)
          if (!newMemberIds.contains(mid)) 'member:$groupId:$mid',
    };
    _ensureV2();
    data['policyGroups'] = [for (final g in validated) g.toMap()];
    rebuildPolicyBindings(dropAbsentMemberKeys: removedMemberKeys);
    bumpRevision();
    return validated[index].toMap();
  }

  /// Changes the active member of a `select` policy group.
  CatalogMap selectPolicyMember(
    String groupId,
    String memberId, {
    int? expectedRevision,
  }) {
    enforcePolicyCheckpointForMutation(
      checkpoint: releaseCheckpoint,
      requiresPolicyGroups: true,
    );
    checkExpectedRevision(expectedRevision);
    final groups = policyGroups;
    final index = groups.indexWhere((g) => g['id'] == groupId);
    if (index < 0) throw desktopError('policy_reference_missing');
    final group = PolicyGroup.fromMap(groups[index]);
    if (group.strategy != 'select') {
      throw desktopError('policy_strategy_unsupported');
    }
    final member = group.members
        .where((m) => m.id == memberId)
        .firstOrNull;
    if (member == null) throw desktopError('policy_member_unavailable');
    final nodeState = catalogNodeIndex()[member.server];
    if (nodeState == null ||
        nodeState.hidden ||
        nodeState.eligibility != 'eligible') {
      throw desktopError('policy_member_unavailable');
    }
    final updated = PolicyGroup(
      id: group.id,
      name: group.name,
      strategy: group.strategy,
      members: group.members,
      selectedMemberId: memberId,
      blockedReason: null,
    );
    updated.validate(PolicyValidationMode.trustedRepair, nodes: catalogNodeIndex());
    final next = [
      for (var i = 0; i < groups.length; i++)
        i == index ? updated.toMap() : groups[i],
    ];
    _ensureV2();
    data['policyGroups'] = next;
    rebuildPolicyBindings();
    bumpRevision();
    return updated.toMap();
  }

  /// Deletes a shared policy group. Refuses with `policy_group_in_use` when
  /// referenced by any profile unless an explicit [resolution] is supplied.
  CatalogMap deletePolicyGroup(
    String groupId, {
    int? expectedRevision,
    CatalogMap? resolution,
  }) {
    enforcePolicyCheckpointForMutation(
      checkpoint: releaseCheckpoint,
      requiresPolicyGroups: true,
    );
    checkExpectedRevision(expectedRevision);
    if (!policyGroups.any((g) => g['id'] == groupId)) {
      throw desktopError('policy_reference_missing');
    }
    final impact = policyImpact({'kind': 'deleteGroup', 'groupId': groupId});
    if (impact['requiresResolution'] == true ||
        impact['blockingError'] == 'policy_group_in_use') {
      if (resolution == null) {
        throw desktopError('policy_group_in_use', details: impact);
      }
      _applyImpactResolution(
        impact,
        resolution,
        deletedGroupId: groupId,
      );
    }
    data['policyGroups'] = [
      for (final g in policyGroups)
        if (g['id'] != groupId) g,
    ];
    _pruneBindingsForGroup(groupId);
    bumpRevision();
    return impact;
  }

  /// Synchronizes non-DNS `ManagedSources[].destination` on [profile] with
  /// [policy]'s managed rule targets (`direct` -> `direct`, `proxy` -> `proxy`,
  /// and `block` / `server` / `group` / `unavailable` -> fail-closed `block`),
  /// matching Rust `portable_managed_destination`. Returns whether any source
  /// destination changed.
  static bool syncManagedDestinations(
    CatalogMap profile,
    RoutingPolicy policy,
  ) {
    final managed = catalogList(profile['ManagedSources']);
    if (managed.isEmpty) return false;
    final targetBySourceId = <String, PolicyTarget>{
      for (final rule in policy.rules)
        if (rule.kind == 'managed' &&
            rule.sourceId != null &&
            rule.target != null)
          rule.sourceId!: rule.target!,
    };
    var changed = false;
    final updated = <CatalogMap>[];
    for (final src in managed) {
      final copy = copyCatalog(src);
      final dest = copy['destination'] as String?;
      final sid = copy['id'] as String?;
      if (dest != 'dns' && sid != null) {
        final target = targetBySourceId[sid];
        if (target != null) {
          final nextDest = switch (target.kind) {
            'direct' => 'direct',
            'proxy' => 'proxy',
            _ => 'block',
          };
          if (copy['destination'] != nextDest) {
            copy['destination'] = nextDest;
            changed = true;
          }
        }
      }
      updated.add(copy);
    }
    if (changed) {
      profile['ManagedSources'] = updated;
    }
    return changed;
  }

  /// Saves a validated profile-local [RoutingPolicy], lazily migrating v1 -> v2.
  /// Unchanged previously trusted sibling repair rules on [routeId] are
  /// preserved while any new or edited rule is strictly validated under
  /// `PolicyValidationMode.userEdit`.
  CatalogMap updateRoutingPolicy(
    String routeId,
    CatalogMap rawPolicy, {
    int? expectedRevision,
    RoutingPolicy? previousPolicyOverride,
  }) {
    enforcePolicyCheckpointForMutation(
      checkpoint: releaseCheckpoint,
      requiresFixedTargets: true,
      requiresPolicyGroups: policyDocumentUsesGroups(rawPolicy),
    );
    checkExpectedRevision(expectedRevision);
    final item = route(routeId);
    final priorPolicy =
        previousPolicyOverride ??
        (item['policy'] is Map
            ? RoutingPolicy.fromMap(catalogMap(item['policy']))
            : null);
    final profile = copyCatalog(catalogMap(item['profile']));
    final policy = RoutingPolicy.fromMap(rawPolicy);
    final groups = validatePolicyGroups(
      policyGroups,
      PolicyValidationMode.trustedRepair,
    );
    final lists = catalogMap(item['lists'] ?? const {});
    final revs = catalogMap(item['managedRevisions'] ?? const {});
    profile['RouteOrder'] = policy.routeOrder;
    syncManagedDestinations(profile, policy);
    final managedInput = <String, CatalogMap>{
      for (final src in catalogList(profile['ManagedSources']))
        if (src['id'] case final String sid)
          sid: lists[sid] is List
              ? {
                  'state': 'ready',
                  'domains': lists[sid],
                  if (revs[sid] is String) 'revision': revs[sid],
                }
              : const {'state': 'missing'},
    };
    final validation = RoutingPolicyBridge.validateRoutingPolicy(
      domain,
      profile: profile,
      policy: policy,
      servers: explainServerMetadata(),
      groups: groups,
      managedLists: managedInput,
      mode: PolicyValidationMode.userEdit,
      previousPolicy: priorPolicy,
    );
    final routeModel = domain('mergeManagedRouting', {
      'profile': profile,
      'lists': lists,
    })['routeModel'];
    _ensureV2();
    putRoute({
      ...item,
      'profile': profile,
      'routeModel': routeModel,
      'policy': policy.toMap(),
      'edited': true,
    });
    // Protect subscriptions currently assigned to this policy-bearing route
    // from silent removal or replacement by background provider directives.
    for (final src in sources) {
      final sid = src['id'] as String?;
      if (sid != null &&
          assignments[sid] == routeId &&
          src['manualRouting'] != true) {
        putSource({...src, 'manualRouting': true});
      }
    }
    rebuildPolicyBindings();
    bumpRevision();
    return {
      ...validation,
      'revision': revision,
      'profileId': routeId,
    };
  }

  /// Atomically updates or creates a portable Happ routing profile together
  /// with an optional local [policy] in a single in-memory transaction. Any
  /// decoding or policy validation failure leaves `this` catalog, prior
  /// policy, revision, and bindings completely untouched.
  CatalogMap saveRoutingProfileWithPolicy(
    String content, {
    String? updateId,
    bool asNew = false,
    CatalogMap? policy,
    bool overwritePolicy = false,
    bool discardPolicy = false,
    int? expectedRevision,
  }) {
    if (policy != null) {
      enforcePolicyCheckpointForMutation(
        checkpoint: releaseCheckpoint,
        requiresFixedTargets: true,
        requiresPolicyGroups: policyDocumentUsesGroups(policy),
      );
    }
    checkExpectedRevision(expectedRevision);
    final draft = copy();
    final existing = updateId != null ? draft.route(updateId) : null;
    final priorBindings = policy != null
        ? [for (final b in draft.policyBindings) copyCatalog(b)]
        : null;
    final priorPolicy = existing != null && existing['policy'] is Map
        ? RoutingPolicy.fromMap(catalogMap(existing['policy']))
        : null;
    final oldSources = catalogList(
      catalogMap(existing?['profile'] ?? {})['ManagedSources'],
    );
    final oldLists = catalogMap(existing?['lists'] ?? {});
    final oldRevs = catalogMap(existing?['managedRevisions'] ?? {});

    final id = draft.importRouting(
      content,
      update: updateId,
      asNew: asNew,
      overwritePolicy: overwritePolicy,
      discardPolicy: policy != null ? true : discardPolicy,
    );
    if (id == null) {
      throw desktopError('invalid_profile');
    }
    if (policy != null) {
      // Preserve verified managed list contents & digests when only a non-DNS
      // source's portable destination changed due to policy target binding.
      final imported = draft.route(id);
      final importedProfile = catalogMap(imported['profile']);
      final nextLists = copyCatalog(catalogMap(imported['lists'] ?? {}));
      final nextRevs = copyCatalog(
        catalogMap(imported['managedRevisions'] ?? {}),
      );
      var restoredLists = false;
      for (final src in catalogList(importedProfile['ManagedSources'])) {
        final sid = src['id'] as String?;
        if (sid == null || src['destination'] == 'dns') continue;
        if (nextLists.containsKey(sid) || !oldLists.containsKey(sid)) continue;
        final sameSource = oldSources.any(
          (old) =>
              old['id'] == sid &&
              old['url'] == src['url'] &&
              old['matchMode'] == src['matchMode'] &&
              old['destination'] != 'dns',
        );
        if (sameSource) {
          nextLists[sid] = oldLists[sid];
          if (oldRevs[sid] is String) {
            nextRevs[sid] = oldRevs[sid];
          } else if (oldLists[sid] is List) {
            nextRevs[sid] = managedListRevision(oldLists[sid]! as List);
          }
          restoredLists = true;
        }
      }
      if (restoredLists) {
        draft.putRoute({
          ...imported,
          'lists': nextLists,
          if (nextRevs.isNotEmpty) 'managedRevisions': nextRevs,
        });
      }
      if (priorBindings != null && priorBindings.isNotEmpty) {
        draft.data['policyBindings'] = priorBindings;
      }
      draft.updateRoutingPolicy(
        id,
        policy,
        previousPolicyOverride: priorPolicy,
      );
    } else if (draft.isV2) {
      draft.bumpRevision();
    }

    data
      ..clear()
      ..addAll(draft.data);
    return {
      ...routingSnapshot(),
      if (asNew) 'createdId': id,
    };
  }

  void _applyImpactResolution(
    CatalogMap impact,
    CatalogMap resolution, {
    ServerRef? server,
    bool hidden = false,
    String? removedSubscriptionId,
    String? deletedGroupId,
  }) {
    final action = resolution['action'] as String?;
    if (!const {'block', 'repair', 'replaceWith'}.contains(action)) {
      throw desktopError('policy_invalid');
    }
    PolicyTarget? replacement;
    if (action == 'replaceWith') {
      final rawTarget = resolution['target'];
      if (rawTarget is! Map) throw desktopError('policy_invalid');
      replacement = PolicyTarget.fromMap(catalogMap(rawTarget));
      if (replacement.kind != 'server' && replacement.kind != 'group') {
        throw desktopError('policy_invalid');
      }
      if (replacement.kind == 'server') {
        final targetSrv = replacement.server!;
        if (targetSrv == server ||
            (removedSubscriptionId != null &&
                targetSrv.subscriptionId == removedSubscriptionId)) {
          throw desktopError('policy_invalid');
        }
        final state = catalogNodeIndex()[targetSrv];
        if (state == null || state.hidden || state.eligibility != 'eligible') {
          throw desktopError('policy_member_unavailable');
        }
      } else if (replacement.kind == 'group') {
        final gid = replacement.groupId!;
        if (gid == deletedGroupId ||
            !policyGroups.any((g) => g['id'] == gid)) {
          throw desktopError('policy_reference_missing');
        }
      }
    }
    PolicyTarget resolvedRuleTarget() => switch (action) {
      'block' => const PolicyTarget(kind: 'block'),
      'replaceWith' => replacement!,
      _ => const PolicyTarget(kind: 'unavailable', reason: 'missing'),
    };

    bool matchesServer(ServerRef candidate) =>
        (server != null && candidate == server) ||
        (removedSubscriptionId != null &&
            candidate.subscriptionId == removedSubscriptionId);

    // Update affected profiles.
    final affectedProfileIds = {
      for (final p in catalogList(impact['affectedProfiles']))
        p['profileId'] as String,
    };
    for (final pid in affectedProfileIds) {
      final item = routes.where((r) => r['id'] == pid).firstOrNull;
      if (item == null || item['policy'] is! Map) continue;
      final policy = RoutingPolicy.fromMap(catalogMap(item['policy']));
      final newRules = <PolicyRule>[];
      for (final rule in policy.rules) {
        final target = rule.target;
        final hit =
            target != null &&
            ((target.kind == 'server' && matchesServer(target.server!)) ||
                (deletedGroupId != null &&
                    target.kind == 'group' &&
                    target.groupId == deletedGroupId));
        if (!hit) {
          newRules.add(rule);
          continue;
        }
        newRules.add(
          PolicyRule(
            kind: rule.kind,
            action: rule.action,
            id: rule.id,
            domains: rule.domains,
            ips: rule.ips,
            sourceId: rule.sourceId,
            target: resolvedRuleTarget(),
          ),
        );
      }
      final nextPolicy = RoutingPolicy(
        version: policy.version,
        rules: newRules,
      );
      final profile = copyCatalog(catalogMap(item['profile']));
      final destChanged = syncManagedDestinations(profile, nextPolicy);
      putRoute({
        ...item,
        if (destChanged) ...{
          'profile': profile,
          'routeModel': domain('mergeManagedRouting', {
            'profile': profile,
            'lists': catalogMap(item['lists'] ?? const {}),
          })['routeModel'],
        },
        'policy': nextPolicy.toMap(),
      });
    }

    // Update affected policy groups (replace member server or preserve repair
    // state when removing a referenced member).
    final dropAbsentMemberKeys = <String>{};
    if (server != null || removedSubscriptionId != null) {
      final nextGroups = <CatalogMap>[];
      for (final rawGroup in policyGroups) {
        final group = PolicyGroup.fromMap(rawGroup);
        final oldMemberIds = {for (final m in group.members) m.id};
        final nextMembers = <PolicyGroupMember>[];
        var changed = false;
        String? replacementMemberId;
        for (final m in group.members) {
          if (!matchesServer(m.server)) {
            if (!nextMembers.any((e) => e.server == m.server)) {
              nextMembers.add(m);
              if (replacement?.kind == 'server' && m.server == replacement!.server) {
                replacementMemberId = m.id;
              }
            } else {
              changed = true;
            }
            continue;
          }
          changed = true;
          if (action == 'replaceWith' && replacement?.kind == 'server') {
            if (!nextMembers.any((e) => e.server == replacement!.server)) {
              nextMembers.add(
                PolicyGroupMember(id: m.id, server: replacement!.server!),
              );
              replacementMemberId = m.id;
            }
          }
        }
        if (action != 'repair') {
          final finalMemberIds = {for (final m in nextMembers) m.id};
          for (final mid in oldMemberIds) {
            if (!finalMemberIds.contains(mid)) {
              dropAbsentMemberKeys.add(
                _locatorKey({
                  'kind': 'groupMember',
                  'groupId': group.id,
                  'memberId': mid,
                }),
              );
            }
          }
        }
        if (!changed) {
          nextGroups.add(rawGroup);
          continue;
        }
        String? nextSelected = group.selectedMemberId;
        String? blockedReason = group.blockedReason;
        if (nextSelected != null &&
            !nextMembers.any((m) => m.id == nextSelected)) {
          nextSelected = action == 'replaceWith' ? replacementMemberId : null;
        }
        if (nextMembers.isEmpty) {
          blockedReason = 'missing';
        } else if (group.strategy == 'select' && nextSelected == null) {
          blockedReason = 'missing';
        } else if (action == 'replaceWith') {
          blockedReason = null;
        }
        nextGroups.add(
          PolicyGroup(
            id: group.id,
            name: group.name,
            strategy: group.strategy,
            members: nextMembers,
            selectedMemberId: nextSelected,
            blockedReason: blockedReason,
          ).toMap(),
        );
      }
      data['policyGroups'] = nextGroups;
    }
    rebuildPolicyBindings(dropAbsentMemberKeys: dropAbsentMemberKeys);
  }

  /// Reconciles local policy bindings & shared groups via Rust
  /// `reconcileRoutingPolicy`. Never silently downgrades unavailable rules to
  /// Direct or Default Proxy.
  CatalogMap reconcilePolicies({
    Map<ServerRef, CatalogMap> mergeEvidenceByServer = const {},
    Map<ServerRef, ({String identityDigest, String stableIdentityDigest})>
        digestsByServer = const {},
    List<CatalogMap> restoreRemaps = const [],
    List<CatalogMap> confirmations = const [],
  }) {
    if (!hasV2Features) {
      return {
        'policyVersion': routingPolicyVersion,
        'revision': revision,
        'outcomes': const <Object?>[],
        'cacheInvalidated': false,
        'pendingIdentityChanges': 0,
      };
    }
    final policyProfiles = [
      for (final r in routes)
        if (r['policy'] is Map) {'id': r['id']! as String, 'policy': r['policy']},
    ];
    if (policyProfiles.isEmpty && policyGroups.isEmpty) {
      data['policyBindings'] = <Object?>[];
      return {
        'policyVersion': routingPolicyVersion,
        'revision': revision,
        'outcomes': const <Object?>[],
        'cacheInvalidated': false,
        'pendingIdentityChanges': 0,
      };
    }
    final reply = RoutingPolicyBridge.reconcileRoutingPolicy(
      domain,
      revision: revision,
      catalogNodes: reconcileCatalogNodes(
        mergeEvidenceByServer: mergeEvidenceByServer,
        digestsByServer: digestsByServer,
      ),
      profiles: policyProfiles,
      policyGroups: policyGroups,
      bindings: policyBindings,
      restoreRemaps: restoreRemaps,
      confirmations: confirmations,
    );
    final updatedById = {
      for (final p in catalogList(reply['profiles']))
        p['id']! as String: catalogMap(p['policy']),
    };
    for (final r in routes) {
      final pid = r['id']! as String;
      if (updatedById.containsKey(pid)) {
        final nextPolicyMap = updatedById[pid]!;
        final nextPolicy = RoutingPolicy.fromMap(nextPolicyMap);
        final profile = copyCatalog(catalogMap(r['profile']));
        final destChanged = syncManagedDestinations(profile, nextPolicy);
        putRoute({
          ...r,
          if (destChanged) ...{
            'profile': profile,
            'routeModel': domain('mergeManagedRouting', {
              'profile': profile,
              'lists': catalogMap(r['lists'] ?? const {}),
            })['routeModel'],
          },
          'policy': nextPolicyMap,
        });
      }
    }
    data['policyGroups'] = catalogList(reply['policyGroups']);
    data['policyBindings'] = catalogList(reply['bindings']);
    return reply;
  }

  /// Applies explicit revision-bound confirmations for pending identity changes.
  CatalogMap confirmRoutingTargets(
    List<CatalogMap> confirmations, {
    int? expectedRevision,
  }) {
    checkExpectedRevision(expectedRevision);
    if (confirmations.isEmpty) throw desktopError('policy_invalid');
    final reply = reconcilePolicies(confirmations: confirmations);
    bumpRevision();
    return {...reply, 'revision': revision};
  }

  /// Summarizes any blocked groups, unavailable rules, or pending identity
  /// confirmations currently stored in the catalog.
  CatalogMap policyRepairSummary() {
    var unavailableRules = 0;
    var blockedGroups = 0;
    var pendingConfirmations = 0;
    final items = <CatalogMap>[];
    for (final r in routes) {
      if (r['policy'] is! Map) continue;
      final policy = RoutingPolicy.fromMap(catalogMap(r['policy']));
      for (final rule in policy.rules) {
        if (rule.target?.kind == 'unavailable') {
          unavailableRules++;
          items.add({
            'kind': rule.kind == 'custom' ? 'customRule' : 'managedRule',
            'profileId': r['id'],
            if (rule.id != null) 'ruleId': rule.id,
            if (rule.sourceId != null) 'sourceId': rule.sourceId,
            'reason': rule.target!.reason,
          });
        }
      }
    }
    for (final g in policyGroups) {
      if (g['blockedReason'] case final String reason) {
        blockedGroups++;
        items.add({
          'kind': 'group',
          'groupId': g['id'],
          'reason': reason,
        });
      }
    }
    final pendingList = <CatalogMap>[];
    for (final b in policyBindings) {
      if (b['pending'] is Map) {
        pendingConfirmations++;
        pendingList.add({
          'locator': copyCatalog(catalogMap(b['locator'])),
          'pending': copyCatalog(catalogMap(b['pending'])),
        });
      }
    }
    return {
      'revision': revision,
      'unavailableRules': unavailableRules,
      'blockedGroups': blockedGroups,
      'pendingConfirmations': pendingConfirmations,
      'needsRepair':
          unavailableRules > 0 || blockedGroups > 0 || pendingConfirmations > 0,
      'items': items,
      'pending': pendingList,
    };
  }

  /// Safe portable Happ export via Rust `exportRoutingProfile`. Never mutates
  /// catalog state and never leaks local references, labels, or restricted URLs.
  CatalogMap exportRoutingProfile(
    String routeId, {
    String mode = 'preview',
    String format = 'json',
    bool acceptLoss = false,
    bool allowManagedSnapshot = false,
  }) {
    final item = route(routeId);
    final profile = sanitizeHappProfileMap(catalogMap(item['profile']));
    final lists = catalogMap(item['lists'] ?? const {});
    final managedInput = <String, CatalogMap>{
      for (final src in catalogList(profile['ManagedSources']))
        if (src['id'] case final String sid)
          sid: lists[sid] is List
              ? {'state': 'ready', 'domains': lists[sid]}
              : const {'state': 'missing'},
    };
    var hideUrl = item['hideURL'] == true;
    final provenanceIds = <String>{
      if (item['providerSubscriptionId'] case final String pid when pid.isNotEmpty)
        pid,
      if (item['derivedFromSubscriptionIds'] case final List deps)
        for (final dep in deps)
          if (dep is String && dep.isNotEmpty) dep,
    };
    final sourceById = <String, CatalogMap>{
      for (final src in sources)
        if (src['id'] case final String sid) sid: src,
    };
    for (final pid in provenanceIds) {
      final src = sourceById[pid];
      if (src == null || _sourceIsRestrictedForBackup(src)) {
        hideUrl = true;
      }
    }
    final restrictedUrls = <String>{};
    for (final src in sources) {
      if (_sourceIsRestrictedForBackup(src)) {
        if (src['url'] case final String u when u.isNotEmpty) {
          restrictedUrls.add(u);
        }
        if (src['shareLink'] case final String s when s.isNotEmpty) {
          restrictedUrls.add(s);
        }
      }
    }
    return RoutingPolicyBridge.exportRoutingProfile(
      domain,
      profile: profile,
      policy: item['policy'] is Map ? catalogMap(item['policy']) : null,
      managedLists: managedInput,
      mode: mode,
      format: format,
      acceptLoss: acceptLoss,
      allowManagedSnapshot: allowManagedSnapshot,
      hideUrl: hideUrl,
      restrictedUrls: restrictedUrls.toList()..sort(),
    );
  }

  /// Compiled dependency digest covering a server's active route policy,
  /// managed list revisions, referenced policy groups, and every transitively
  /// referenced server across all subscriptions.
  String compiledDependencyKey(String nodeId) {
    final found = findNodeById(nodeId);
    if (found == null) return '';
    final routeId = assignments[found.subscriptionId] as String?;
    if (routeId == null) return '';
    final activeRoute = routes.where((r) => r['id'] == routeId).firstOrNull;
    return computeCompiledDependencyKey(
      route: activeRoute,
      policyGroups: policyGroups,
      sources: sources,
    );
  }

  static String _boundedCopyName(String rawBase, {int maxBytes = 128}) {
    const suffix = ' copy';
    const maxBaseBytes = 128 - 5;
    final budget = maxBytes > 5 ? maxBytes - 5 : maxBaseBytes;
    final trimmed = rawBase.trim();
    if (trimmed.isEmpty) return 'Routing profile$suffix';
    final sb = StringBuffer();
    var used = 0;
    for (final rune in trimmed.runes) {
      final ch = String.fromCharCode(rune);
      final n = utf8.encode(ch).length;
      if (used + n > budget) break;
      sb.write(ch);
      used += n;
    }
    final prefix = sb.toString().trimRight();
    return prefix.isEmpty ? 'Routing profile$suffix' : '$prefix$suffix';
  }

  /// Duplicates [id] into a new local routing profile. When the profile has a
  /// local policy, custom rule IDs are minted fresh, shared group IDs remain
  /// shared, and tracked rule bindings are cloned to the new IDs.
  CatalogMap duplicateRoute(String id) {
    final old = route(id);
    final copyId = desktopID();
    final copyName = _boundedCopyName('${old['name'] ?? ''}');
    final profile = {...copyCatalog(catalogMap(old['profile'])), 'Name': copyName};
    CatalogMap? duplicatedPolicy;
    final customRuleIdRemap = <String, String>{};
    if (old['policy'] is Map) {
      final parsed = RoutingPolicy.fromMap(catalogMap(old['policy']));
      final cloned = parsed.duplicateWithFreshIds(desktopID);
      duplicatedPolicy = cloned.policy.toMap();
      customRuleIdRemap.addAll(cloned.ruleIdMap);
      profile['RouteOrder'] = cloned.policy.routeOrder;
      syncManagedDestinations(profile, cloned.policy);
    }
    final lists = copyCatalog(catalogMap(old['lists'] ?? const {}));
    final rebuiltRouteModel =
        (duplicatedPolicy != null || old['routeModel'] is! Map)
        ? domain('mergeManagedRouting', {
            'profile': profile,
            'lists': lists,
          })['routeModel']
        : null;
    final derived = <String>{
      if (old['providerSubscriptionId'] case final String pid when pid.isNotEmpty)
        pid,
      if (old['derivedFromSubscriptionIds'] case final List deps)
        for (final dep in deps)
          if (dep is String && dep.isNotEmpty) dep,
    };
    final sourceById = <String, CatalogMap>{
      for (final src in sources)
        if (src['id'] case final String sid) sid: src,
    };
    final derivedHideUrl =
        old['hideURL'] == true ||
        derived.any((sid) {
          final src = sourceById[sid];
          return src == null || _backupExclusionReason(src) == 'sharing_disabled';
        });
    final created = <String, Object?>{
      ...copyCatalog(old),
      'id': copyId,
      'name': copyName,
      'profile': copyCatalog(profile),
      'original': copyCatalog(profile),
      'lists': lists,
      if (rebuiltRouteModel != null) 'routeModel': rebuiltRouteModel,
      'source': 'local',
      'providerSubscriptionId': null,
      'edited': false,
      if (derived.isNotEmpty)
        'derivedFromSubscriptionIds': (derived.toList()..sort()),
      if (derivedHideUrl) 'hideURL': true,
      if (duplicatedPolicy != null) 'policy': duplicatedPolicy,
    };
    putRoute(created);
    if (isV2 && duplicatedPolicy != null) {
      final clonedBindings = <CatalogMap>[];
      for (final b in policyBindings) {
        final loc = catalogMap(b['locator']);
        if (loc['profileId'] != id) continue;
        if (loc['kind'] == 'customRule') {
          final newRuleId = customRuleIdRemap[loc['ruleId']];
          if (newRuleId == null) continue;
          clonedBindings.add({
            ...copyCatalog(b),
            'locator': {
              'kind': 'customRule',
              'profileId': copyId,
              'ruleId': newRuleId,
            },
          });
        } else if (loc['kind'] == 'managedRule') {
          clonedBindings.add({
            ...copyCatalog(b),
            'locator': {
              'kind': 'managedRule',
              'profileId': copyId,
              'sourceId': loc['sourceId'],
            },
          });
        }
      }
      data['policyBindings'] = [...policyBindings, ...clonedBindings];
      rebuildPolicyBindings();
      bumpRevision();
    }
    return created;
  }

  /// Previews what resetting [id] to its provider original will discard.
  CatalogMap resetRoutePreview(String id) {
    final item = route(id);
    if (item['policy'] is! Map) {
      return {
        'id': id,
        'hasPolicy': false,
        'removedCustomRuleCount': 0,
        'removedManagedBindingCount': 0,
        'referencedGroupIds': const <String>[],
      };
    }
    final policy = RoutingPolicy.fromMap(catalogMap(item['policy']));
    return {
      'id': id,
      'hasPolicy': true,
      'removedCustomRuleCount':
          policy.rules.where((r) => r.kind == 'custom').length,
      'removedManagedBindingCount':
          policy.rules.where((r) => r.kind == 'managed').length,
      'referencedGroupIds': policy.referencedGroups.toList()..sort(),
    };
  }

  /// Resets [id] to its stored `original` profile and clears any local policy
  /// and its tracked bindings.
  CatalogMap resetRoute(String id, {int? expectedRevision}) {
    checkExpectedRevision(expectedRevision);
    final preview = resetRoutePreview(id);
    final old = route(id);
    importRouting(
      jsonEncode(old['original']),
      update: id,
      discardPolicy: true,
    );
    final reset = catalogMap(route(id))..remove('policy');
    putRoute({...reset, 'edited': false});
    _pruneBindingsForProfile(id);
    if (isV2) bumpRevision();
    return preview;
  }

  void deleteRoute(String id, {int? expectedRevision}) {
    checkExpectedRevision(expectedRevision);
    final targetId = route(id)['id']! as String;
    data['profiles'] = routes
        .where((item) => item['id'] != targetId)
        .toList();
    data['assignments'] = assignments
      ..removeWhere((_, value) => value == targetId);
    _pruneBindingsForProfile(targetId);
    if (isV2) bumpRevision();
  }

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

  /// [imported]'s servers as new ones, in its order: a local import or a
  /// restore pairs nothing with stored servers.
  List<CatalogMap> freshNodes(CatalogMap imported) {
    final nodes = [
      for (final (index, item) in catalogList(imported['profiles']).indexed)
        <String, Object?>{
          ...item,
          'id': desktopID(),
          'feedIndex': index,
          'config': item['format'] == 'telegram' && item['url'] is String
              ? {'url': item['url']}
              : item['config'] is Map
              ? catalogMap(item['config'])
              : item['config'],
          'favorite': false,
          'configurationRevision': desktopID(),
        },
    ];
    if (nodes.isEmpty ||
        nodes.any(
          (node) =>
              !{'xrayProfile', 'telegram'}.contains(node['format']) ||
              node['config'] is! Map,
        ))
      throw desktopError('unsupported_profile');
    for (final node in nodes) {
      validateImportedPolicyGroups(
        node['config'],
        policyGroupImportVersion: policyGroupImportVersion,
      );
    }
    return nodes;
  }

  CatalogMap _catalogMutation(CatalogMap payload) {
    final CatalogMap reply;
    try {
      reply = domain('catalogMutation', payload);
    } on PlatformException catch (error) {
      if (error.code == 'invalid_routing') throw desktopError('invalid_profile');
      rethrow;
    }
    if (reply['schemaVersion'] is! int || reply['schemaVersion'] != 1) {
      throw desktopError('invalid_profile');
    }
    return reply;
  }

  /// Evaluates a non-feed refresh outcome (`cancelled`, `staleRevision`,
  /// `approvalRequired`, `allRefused`, `emptyFeed`) through Rust `catalogMutation`.
  CatalogMap planRefreshOutcome(
    String outcome, {
    int expectedRevision = 0,
    int currentRevision = 0,
  }) => _catalogMutation({
    'op': 'refreshPlan',
    'outcome': outcome,
    'expectedRevision': expectedRevision,
    'currentRevision': currentRevision,
  });

  CatalogMap _automationInput() {
    final auto = catalogMap(data['automation'] ?? const {});
    return {
      'enabled': auto['enabled'] == true,
      'nodeIds': [
        for (final id in auto['nodeIDs'] as List? ?? const [])
          if (id is String) id,
      ],
      'russianEntryNodeIds': [
        for (final id in auto['russianEntryNodeIDs'] as List? ?? const [])
          if (id is String) id,
      ],
    };
  }

  Map<String, String> _perAppTargetsInput() {
    final settingsMap = catalogMap(data['settings'] ?? const {});
    final raw = settingsMap['perAppTargets'];
    if (raw is! Map) return const {};
    return {
      for (final MapEntry(:key, :value) in raw.entries)
        if (key is String && value is String) key: value,
    };
  }

  void _applyReconciledAutomation(CatalogMap reconciled) {
    if (data['automation'] case {'nodeIDs': final List _}) {
      final current = catalogMap(data['automation']);
      data['automation'] = {
        ...current,
        'nodeIDs': List<String>.from(reconciled['nodeIds']! as List),
        if (current['russianEntryNodeIDs'] is List)
          'russianEntryNodeIDs': List<String>.from(
            reconciled['russianEntryNodeIds']! as List,
          ),
        if (reconciled['enabled'] == false) 'enabled': false,
      };
    }
  }

  static Map<String, String> _stringMap(Object? raw) {
    if (raw is! Map) return const {};
    return {
      for (final MapEntry(:key, :value) in raw.entries)
        if (key is String && value is String) key: value,
    };
  }

  /// The servers of [imported] as the stored [previous] ones continue them.
  /// The shared domain code pairs them and picks the selection
  /// (`subscriptionMerge`) and plans user-field/metadata/selection preservation
  /// (`catalogMutation` `refreshPlan`). [refused] are the positions of imported
  /// servers the compiler refuses: they take no ID and count as skipped.
  /// Throws `unsupported_profile` when every server was refused or the feed is
  /// empty without notices, and `cancelled` on a cancelled or stale revision.
  /// [previousAnchor] is the automatic entry of the subscription's last
  /// reserve policy; the feed's policy ([imported]'s provider reserve) comes
  /// back as [reserve], by server ID, when it holds.
  ({
    List<CatalogMap> nodes,
    List<CatalogMap> hidden,
    CatalogMap selection,
    CatalogMap skipped,
    CatalogMap? reserve,
    bool hideURL,
    CatalogMap formatLinks,
    Map<String, CatalogMap> mergeEvidence,
    Map<String, ({String identityDigest, String stableIdentityDigest})> digests,
  })
  mergeNodes(
    CatalogMap imported,
    List<CatalogMap> previous, {
    Set<Object?> hidden = const {},
    Set<int> refused = const {},
    bool explicitImport = false,
    String? previousAnchor,
    List<String> notices = const [],
    bool providerHideURL = false,
    bool previousHideURL = false,
    CatalogMap previousFormatLinks = const {},
    CatalogMap feedFormatLinks = const {},
    String? migratedURL,
    int expectedRevision = 0,
    int currentRevision = 0,
    String outcome = 'feed',
  }) {
    if (outcome != 'feed') {
      final plan = planRefreshOutcome(
        outcome,
        expectedRevision: expectedRevision,
        currentRevision: currentRevision,
      );
      if (plan['action'] == 'discardCancelled' ||
          plan['action'] == 'discardStale') {
        throw desktopError('cancelled');
      }
      if (plan['action'] == 'rejectAllRefused' ||
          plan['action'] == 'rejectEmpty') {
        throw desktopError(
          plan['error'] as String? ?? 'unsupported_profile',
        );
      }
      throw desktopError('invalid_profile');
    }
    final parsed = [
      for (final item in catalogList(imported['profiles']))
        item['format'] == 'telegram' && item['url'] is String
            ? <String, Object?>{
                ...item,
                'config': {'url': item['url']},
              }
            : item,
    ];
    for (final item in parsed) {
      if (!{'xrayProfile', 'telegram'}.contains(item['format']) ||
          item['config'] is! Map)
        throw desktopError('unsupported_profile');
      validateImportedPolicyGroups(
        item['config'],
        policyGroupImportVersion: policyGroupImportVersion,
      );
    }
    final automation = catalogMap(data['automation'] ?? const {});
    final listed = [
      for (final id in automation['nodeIDs'] as List? ?? const [])
        if (id is String) id,
    ];
    final own = {for (final node in previous) node['id']};
    final elsewhere = {
      for (final source in sources)
        for (final node in catalogList(source['nodes']))
          if (node['format'] == 'xrayProfile' && !own.contains(node['id']))
            node['id'],
    };
    final eligibleElsewhere = listed.where(elsewhere.contains).toList();
    final usePolicyMerge = hasV2Features;
    final mergeRequest = <String, Object?>{
      if (usePolicyMerge) ...{
        'policyVersion': routingPolicyVersion,
        'policyGroupImportVersion': policyGroupImportVersion,
      },
      'previous': [
        for (final node in previous)
          {
            'id': node['id'],
            'format': node['format'],
            'config': node['config'],
            'name': node['name'] ?? '',
            'hidden': hidden.contains(node['id']),
            if (node['feedIndex'] is int) 'feedIndex': node['feedIndex'],
            if (node['lastSuccessAt'] is num)
              'lastSuccessAt': node['lastSuccessAt'],
            'groupOverrides': _stringMap(node['groupOverrides']),
          },
      ],
      'imported': [
        for (final (index, item) in parsed.indexed)
          {
            'format': item['format'],
            'config': item['config'],
            'name': item['name'] is String ? item['name'] : '',
            'refused': refused.contains(index),
          },
      ],
      'importSkipped': {
        'count': imported['skippedCount'] is int ? imported['skippedCount'] : 0,
        'kinds': [
          for (final item in imported['skipped'] as List? ?? const [])
            if (item is Map && item['kind'] is String && item['kind'] != '')
              item['kind'],
        ],
      },
      if (!usePolicyMerge || selected != null) 'selected': selected,
      'automation': {
        'enabled': automation['enabled'] == true,
        'nodeIDs': listed,
        'eligibleElsewhere': eligibleElsewhere,
      },
      'explicitImport': explicitImport,
      'now': now,
      if (catalogMap(imported['provider'] ?? const {})['reserve']
          case final Map reserve)
        'reserve': reserve,
      'previousAnchor': ?previousAnchor,
    };
    final reply = domain('subscriptionMerge', mergeRequest);
    if (usePolicyMerge) assertPolicyVersion(reply);
    final accepted = [
      for (final (index, item) in parsed.indexed)
        if (!refused.contains(index)) item,
    ];
    final mergedList = catalogList(reply['nodes']);
    final newNodeIds = [
      for (final merged in mergedList)
        if (merged['previousId'] == null) desktopID(),
    ];
    final skippedReply = catalogMap(reply['skipped']);
    final plan = _catalogMutation({
      'op': 'refreshPlan',
      'outcome': outcome,
      'expectedRevision': expectedRevision,
      'currentRevision': currentRevision,
      'feed': {
        'importedCount': parsed.length,
        'notices': notices,
        'previousNodes': [
          for (final node in previous)
            {
              'id': node['id'],
              'format': node['format'],
              'hidden': hidden.contains(node['id']),
              'favorite': node['favorite'] == true,
              'groupOverrides': node['groupOverrides'] is Map
                  ? _stringMap(node['groupOverrides'])
                  : null,
              'ipPreference': node['ipPreference'] as String?,
              'manualName': node['manualName'] as String?,
              'providerName': node['name'] is String ? node['name'] : null,
              'lastSuccessAt': node['lastSuccessAt'] is num
                  ? (node['lastSuccessAt']! as num).toDouble()
                  : null,
              'lastSuccessRevision': node['lastSuccessRevision'] as String?,
              'lastSuccessSession': node['lastSuccessSession'] as String?,
            },
        ],
        'mergedNodes': [
          for (final merged in mergedList)
            () {
              final position = merged['position']! as int;
              final item = accepted[position];
              return {
                'position': position,
                'previousId': merged['previousId'],
                'hidden': merged['hidden'] == true,
                'unchanged': merged['unchanged'] == true,
                'format': item['format'],
                'name': item['name'] is String ? item['name'] : '',
              };
            }(),
        ],
        'newNodeIds': newNodeIds,
        'mergeSelection': catalogMap(reply['selection']),
        'selectionAtMerge': selected,
        'currentSelected': selected,
        'explicitImport': explicitImport,
        'recovery': {
          'enabled': automation['enabled'] == true,
          'nodeIds': listed,
          'eligibleElsewhere': eligibleElsewhere,
        },
        'skipped': {
          'count': skippedReply['count'] is int ? skippedReply['count'] : 0,
          'kinds': [
            for (final kind in skippedReply['kinds'] as List? ?? const [])
              if (kind is String) kind,
          ],
        },
        'providerHideURL': providerHideURL,
        'previousHideURL': previousHideURL,
        'previousFormatLinks': _stringMap(previousFormatLinks),
        'feedFormatLinks': _stringMap(feedFormatLinks),
        'migratedUrl': migratedURL,
      },
    });
    final action = plan['action'] as String?;
    if (action == 'discardCancelled' || action == 'discardStale') {
      throw desktopError('cancelled');
    }
    if (action == 'rejectAllRefused' || action == 'rejectEmpty') {
      throw desktopError(plan['error'] as String? ?? 'unsupported_profile');
    }
    if (action != 'apply' || plan['apply'] != true) {
      throw desktopError('invalid_profile');
    }
    final mergedByPosition = {
      for (final merged in mergedList) merged['position']! as int: merged,
    };
    final byID = {for (final node in previous) node['id']: node};
    final nodes = <CatalogMap>[], hiddenNodes = <CatalogMap>[];
    final mergeEvidence = <String, CatalogMap>{};
    final digests =
        <String, ({String identityDigest, String stableIdentityDigest})>{};
    for (final nodePlan in catalogList(plan['nodePlans'])) {
      final position = nodePlan['position']! as int;
      final item = accepted[position];
      final merged = mergedByPosition[position]!;
      final prevId = nodePlan['previousId'];
      final old = prevId == null ? null : byID[prevId];
      final id = nodePlan['id']! as String;
      final node = <String, Object?>{
        ...item,
        'id': id,
        'name': nodePlan['providerName']! as String,
        // Its place in this feed, the order the next refresh pairs in.
        'feedIndex': nodePlan['feedIndex']! as int,
        'config': catalogMap(merged['config'] ?? item['config']),
        'favorite': nodePlan['favorite'] == true,
        'configurationRevision': nodePlan['keepRevision'] == true && old != null
            ? old['configurationRevision'] ?? old['id']
            : desktopID(),
        if (nodePlan['lastSuccessAt'] != null)
          'lastSuccessAt': nodePlan['lastSuccessAt'],
        if (nodePlan['lastSuccessRevision'] != null)
          'lastSuccessRevision': nodePlan['lastSuccessRevision'],
        if (nodePlan['groupOverrides'] != null)
          'groupOverrides': catalogMap(nodePlan['groupOverrides']),
        if (old != null) 'ipPreference': nodePlan['ipPreference'],
        if (nodePlan['manualName'] != null)
          'manualName': nodePlan['manualName'],
      };
      if (merged['matchQuality'] case final String quality) {
        mergeEvidence[id] = {
          if (merged['previousId'] case final String prevNodeId)
            'previousNodeId': prevNodeId,
          'matchQuality': quality,
          'ambiguous': merged['ambiguous'] == true,
          'unchanged': merged['unchanged'] == true,
        };
      }
      if (merged['identityDigest'] is String &&
          merged['stableIdentityDigest'] is String) {
        digests[id] = (
          identityDigest: merged['identityDigest']! as String,
          stableIdentityDigest: merged['stableIdentityDigest']! as String,
        );
      }
      (nodePlan['hidden'] == true ? hiddenNodes : nodes).add(node);
    }
    final positions = {
      for (final nodePlan in catalogList(plan['nodePlans']))
        nodePlan['position']! as int: nodePlan['id']! as String,
    };
    List<Object?> byPosition(Object? list) => [
      for (final position in list is List ? list : const [])
        positions[position],
    ];
    final group = catalogMap(reply['reserve'] ?? const {});
    final skippedServers = plan['skippedServers'] as int?;
    final skippedKinds = plan['skippedKinds'] as String?;
    return (
      nodes: nodes,
      hidden: hiddenNodes,
      selection: {
        'action': plan['selectedAction'],
        'id': plan['selectedNodeId'],
        'candidates': List<String>.from(
          plan['replacementCandidates'] as List? ?? const [],
        ),
        'ended': plan['endedSelection'] == true,
      },
      skipped: {
        'count': skippedServers ?? 0,
        'kinds': skippedKinds == null || skippedKinds.isEmpty
            ? const <String>[]
            : skippedKinds.split(', '),
        if (skippedServers != null) 'skippedServers': skippedServers,
        if (skippedKinds != null) 'skippedKinds': skippedKinds,
      },
      reserve: group.isEmpty
          ? null
          : {
              'primary': byPosition(group['primary']),
              'reserve': byPosition(group['reserve']),
            },
      hideURL: plan['hideURL'] == true,
      formatLinks: catalogMap(plan['formatLinks'] ?? const {}),
      mergeEvidence: mergeEvidence,
      digests: digests,
    );
  }

  /// Rewrites per-app server targets naming any of [nodeIds] to follow the
  /// routing rules instead, so deleted or hidden servers never leave broken
  /// targets.
  void routePerAppTargetsInstead(Iterable<String> nodeIds) {
    final ids = nodeIds.toSet();
    if (ids.isEmpty) return;
    final settingsMap = catalogMap(data['settings'] ?? const {});
    if (settingsMap['perAppTargets'] is! Map) return;
    final currentTargets = _perAppTargetsInput();
    if (currentTargets.isEmpty) return;
    final surviving = <String>{
      for (final target in currentTargets.values)
        if (target.startsWith('node:') && !ids.contains(target.substring(5)))
          target.substring(5),
    };
    final plan = _catalogMutation({
      'op': 'reconcileCatalog',
      'selectedNodeId': selected,
      'subscriptions': [
        {'id': '_surviving', 'nodeIds': surviving.toList()},
      ],
      'removedSourceId': null,
      'assignments': const <String, String>{},
      'perAppTargets': currentTargets,
      'automation': _automationInput(),
    });
    final updated = catalogMap(plan['perAppTargets']);
    if (jsonEncode(updated) != jsonEncode(settingsMap['perAppTargets'])) {
      settingsMap['perAppTargets'] = updated;
      data['settings'] = settingsMap;
    }
  }

  /// The selected server and a subscription's last one stay. A provider's
  /// server is hidden instead, so that its next refresh keeps it out.
  /// When v2 policy rules or groups reference the server, requires an explicit
  /// [policyResolution] rather than silently falling back to Direct or Proxy.
  CatalogMap? deleteNode(
    String id, {
    int? expectedRevision,
    CatalogMap? policyResolution,
  }) => deleteNodes(
    [id],
    expectedRevision: expectedRevision,
    policyResolution: policyResolution,
  );

  /// All-or-none delete/hide of [ids] planned by Rust `catalogMutation`.
  CatalogMap? deleteNodes(
    List<String> ids, {
    int? expectedRevision,
    CatalogMap? policyResolution,
  }) {
    checkExpectedRevision(expectedRevision);
    final plan = _catalogMutation({
      'op': 'deleteNodes',
      'selectedNodeId': selected,
      'subscriptions': [
        for (final source in sources)
          {
            'id': source['id'],
            'isLocal': source['url'] == null,
            'nodeIds': [
              for (final node in catalogList(source['nodes'])) node['id'],
            ],
            'hiddenNodeIds': [
              for (final node in catalogList(source['hiddenNodes'] ?? []))
                node['id'],
            ],
          },
      ],
      'targetIds': ids,
      'perAppTargets': _perAppTargetsInput(),
      'automation': _automationInput(),
    });
    if (plan['ok'] != true) throw desktopError('invalid_profile');
    CatalogMap? lastImpact;
    if (hasV2Features) {
      final pending = <({String subId, String nodeId, bool isRemote})>[];
      for (final change in catalogList(plan['subscriptions'])) {
        final subId = change['id']! as String;
        final source = this.source(subId);
        final isRemote = source['url'] != null;
        for (final hid in List<String>.from(change['hideIds']! as List)) {
          pending.add((subId: subId, nodeId: hid, isRemote: isRemote));
        }
        for (final rid in List<String>.from(change['removeIds']! as List)) {
          pending.add((subId: subId, nodeId: rid, isRemote: isRemote));
        }
      }
      for (final target in pending) {
        final impact = policyImpact({
          'kind': target.isRemote ? 'hideServer' : 'deleteServer',
          'server': {
            'subscriptionId': target.subId,
            'nodeId': target.nodeId,
          },
        });
        lastImpact = impact;
        if (impact['requiresResolution'] == true) {
          if (policyResolution == null) {
            throw desktopError('policy_reference_missing', details: impact);
          }
          _applyImpactResolution(
            impact,
            policyResolution,
            server: ServerRef(
              subscriptionId: target.subId,
              nodeId: target.nodeId,
            ),
            hidden: target.isRemote,
          );
        }
      }
    }
    for (final change in catalogList(plan['subscriptions'])) {
      final subId = change['id']! as String;
      final source = this.source(subId);
      final currentNodes = catalogList(source['nodes']);
      final byId = {for (final node in currentNodes) node['id']: node};
      final hideIds = List<String>.from(change['hideIds']! as List);
      final remainingIds = List<String>.from(change['nodeIds']! as List);
      putSource({
        ...source,
        'nodes': [for (final nid in remainingIds) byId[nid]!],
        if (source['url'] != null)
          'hiddenNodes': [
            ...catalogList(source['hiddenNodes'] ?? []),
            for (final hid in hideIds) byId[hid]!,
          ],
      });
    }
    final settingsMap = catalogMap(data['settings'] ?? const {});
    if (settingsMap['perAppTargets'] is Map) {
      final remapped = catalogMap(plan['remappedPerAppTargets']);
      if (jsonEncode(remapped) != jsonEncode(settingsMap['perAppTargets'])) {
        settingsMap['perAppTargets'] = remapped;
        data['settings'] = settingsMap;
      }
    }
    data['selectedNodeId'] = plan['selectedNodeId'];
    _applyReconciledAutomation(catalogMap(plan['automation']));
    if (hasV2Features) {
      reconcilePolicies();
      bumpRevision();
    }
    return lastImpact;
  }

  /// Removes subscription [subId], checking cross-source v2 policy impact and
  /// preserving Per-App target cleanup (`Follow routing rules`).
  CatalogMap? deleteSubscription(
    String subId, {
    int? expectedRevision,
    CatalogMap? policyResolution,
  }) {
    checkExpectedRevision(expectedRevision);
    final current = source(subId);
    final id = current['id']! as String;
    CatalogMap? impact;
    if (hasV2Features) {
      impact = policyImpact({
        'kind': 'removeSubscription',
        'subscriptionId': id,
      });
      if (impact['requiresResolution'] == true) {
        if (policyResolution == null) {
          throw desktopError('policy_reference_missing', details: impact);
        }
        _applyImpactResolution(
          impact,
          policyResolution,
          removedSubscriptionId: id,
        );
      }
    }
    final deletedRestricted = _sourceIsRestrictedForBackup(current);
    final removedRoutes = [
      for (final item in routes)
        if (item['providerSubscriptionId'] == id) item['id']! as String,
    ];
    reconcileSelection(removedSourceId: id, rewritePerAppTargets: true);
    data['subscriptions'] = sources.where((item) => item['id'] != id).toList();
    data['profiles'] = [
      for (final item in routes)
        if (item['providerSubscriptionId'] != id)
          () {
            final rawDeps = item['derivedFromSubscriptionIds'];
            if (rawDeps is! List || !rawDeps.contains(id)) return item;
            final nextDeps = [
              for (final dep in rawDeps)
                if (dep is String && dep.isNotEmpty && dep != id) dep,
            ];
            final updated = copyCatalog(item);
            if (nextDeps.isEmpty) {
              updated.remove('derivedFromSubscriptionIds');
            } else {
              updated['derivedFromSubscriptionIds'] = nextDeps;
            }
            if (deletedRestricted) {
              updated['hideURL'] = true;
            }
            return updated;
          }(),
    ];
    final validRoutes = routes.map((item) => item['id']).toSet();
    data['assignments'] = assignments
      ..removeWhere((_, value) => !validRoutes.contains(value));
    for (final pid in removedRoutes) {
      _pruneBindingsForProfile(pid);
    }
    if (hasV2Features) {
      reconcilePolicies();
      bumpRevision();
    }
    return impact;
  }

  CatalogMap? showNode(String id) {
    final plan = _catalogMutation({
      'op': 'showNode',
      'subscriptions': [
        for (final source in sources)
          {
            'id': source['id'],
            'nodeIds': [
              for (final node in catalogList(source['nodes'])) node['id'],
            ],
            'hiddenNodeIds': [
              for (final node in catalogList(source['hiddenNodes'] ?? []))
                node['id'],
            ],
          },
      ],
      'nodeId': id,
    });
    if (plan['ok'] != true) throw desktopError('invalid_profile');
    final source = this.source(plan['subscriptionId']! as String);
    final shown = catalogList(source['nodes']);
    final hidden = catalogList(source['hiddenNodes'] ?? []);
    final byId = {
      for (final node in [...shown, ...hidden]) node['id']: node,
    };
    putSource({
      ...source,
      'nodes': [
        for (final nid in plan['nodeIds']! as List) byId[nid]!,
      ],
      'hiddenNodes': [
        for (final hid in plan['hiddenNodeIds']! as List) byId[hid]!,
      ],
    });
    if (hasV2Features) {
      final summary = reconcilePolicies();
      bumpRevision();
      return summary;
    }
    return null;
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
  Future<CatalogMap?> replaceNodeConfig(String id, String content) async {
    final current = node(id);
    final source = sources.firstWhere(
      (source) => catalogList(source['nodes']).any((node) => node['id'] == id),
    );
    final eligibility = sharingEligibility({
      'action': 'nodeConfig',
      'source': sharingSourceSummary(source),
      'node': sharingNodeSummary(current),
      'formatFirst': false,
    });
    if (eligibility['allowed'] != true) {
      throw desktopError(eligibility['reason']! as String);
    }
    final profiles = catalogList(
      (await native('importClientProfiles', {
        'text': content,
        'policyGroupImportVersion': policyGroupImportVersion,
      }))['profiles'],
    );
    if (profiles.length != 1 || profiles.single['format'] != 'xrayProfile')
      throw desktopError('unsupported_profile');
    final nextConfig = catalogMap(profiles.single['config']);
    validateImportedPolicyGroups(
      nextConfig,
      policyGroupImportVersion: policyGroupImportVersion,
    );
    updateNode(id, {
      'config': nextConfig,
      'configurationRevision': desktopID(),
    });
    if (hasV2Features) {
      final summary = reconcilePolicies();
      bumpRevision();
      return summary;
    }
    return null;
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

  void reconcileSelection({
    String? removedSourceId,
    bool rewritePerAppTargets = false,
  }) {
    final currentAssignments = _stringMap(assignments);
    final plan = _catalogMutation({
      'op': 'reconcileCatalog',
      'selectedNodeId': selected,
      'subscriptions': [
        for (final source in sources)
          {
            'id': source['id'],
            'nodeIds': [
              for (final node in catalogList(source['nodes'])) node['id'],
            ],
          },
      ],
      'removedSourceId': removedSourceId,
      'assignments': currentAssignments,
      'perAppTargets': rewritePerAppTargets
          ? _perAppTargetsInput()
          : const <String, String>{},
      'automation': _automationInput(),
    });
    data['selectedNodeId'] = plan['selectedNodeId'];
    _applyReconciledAutomation(catalogMap(plan['automation']));
    if (removedSourceId != null) {
      data['assignments'] = catalogMap(plan['assignments']);
    }
    if (rewritePerAppTargets) {
      final settingsMap = catalogMap(data['settings'] ?? const {});
      if (settingsMap['perAppTargets'] is Map) {
        final updated = catalogMap(plan['perAppTargets']);
        if (jsonEncode(updated) != jsonEncode(settingsMap['perAppTargets'])) {
          settingsMap['perAppTargets'] = updated;
          data['settings'] = settingsMap;
        }
      }
    }
  }

  /// Local imports join one group and skip servers it already has; the
  /// result names the group and the servers this import added to it. Hidden
  /// imports keep their own group so their sharing limit doesn't spread to
  /// other servers.
  Future<({String id, List<CatalogMap> added})> importLocal(
    String content,
  ) async {
    final imported = await native('importClientProfiles', {
      'text': content,
      'policyGroupImportVersion': policyGroupImportVersion,
    });
    final fresh = freshNodes(imported);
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
    for (final node in fresh) {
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
    try {
      importProviderRouting(
        addressedRouting([
          ...(imported['directives'] as List? ?? []).cast<String>().where(
            isRoutingLink,
          ),
        ]),
        id,
      );
    } on PlatformException catch (error) {
      // A pasted list keeps its servers when its routing does not apply; a
      // local group has no notice to show.
      if (error.code != 'invalid_routing') rethrow;
    }
    reconcileSelection();
    return (id: id, added: added);
  }

  /// A local import is the user's explicit import (D-6): with nothing
  /// selected, it selects the first of the tunnel servers it [added] that is
  /// still there, after its refused and repeated servers left.
  void selectImported(Iterable<String> added) {
    if (selected != null) return;
    final ids = added.toSet();
    for (final source in sources) {
      for (final node in catalogList(source['nodes'])) {
        if (ids.contains(node['id']) && node['format'] == 'xrayProfile') {
          data['selectedNodeId'] = node['id'];
          return;
        }
      }
    }
  }

  /// Imports the last of [provider]'s routing links that Elarni decodes, as
  /// every platform does (N-4): applying each in turn could leave an earlier
  /// one's assignment behind. Every link is decoded, and a refused one is
  /// left out and costs none of the provider's servers; returns whether one
  /// was. A failure to apply the last decoded one is not a refused link: it
  /// fails the caller.
  bool importProviderRouting(List<String> directives, String provider) {
    var refused = false;
    String? last;
    for (final directive in directives) {
      try {
        domain('decodeRouting', {'content': directive});
        last = directive;
      } on PlatformException catch (error) {
        if (error.code != 'invalid_routing') rethrow;
        refused = true;
      }
    }
    if (last != null) importRouting(last, provider: provider);
    return refused;
  }

  /// [value] when it is a link Elarni fetches or opens. A [display] link (a
  /// provider's support, account or banner page) may have a fragment, such
  /// as a page's `/#/support` route; a feed link may not (D-9c).
  static String? safeURL(Object? value, {bool display = false}) {
    if (value is! String ||
        value.length > 16384 ||
        value.contains(RegExp(r'[\x00-\x20\x7f]')))
      return null;
    final url = Uri.tryParse(value);
    return url != null &&
            {'http', 'https'}.contains(url.scheme) &&
            url.host.isNotEmpty &&
            url.userInfo.isEmpty &&
            (display || !url.hasFragment)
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
    // The feed download refuses a port outside 1-65535: such a link is never
    // kept to retry.
    if (safeURL(url) == null ||
        Uri.parse(url).port < 1 ||
        Uri.parse(url).port > 65535)
      throw desktopError('invalid_url');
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

  /// Fetches [id]'s feed in [format] (its current one by default) and imports
  /// it without changing the catalog: `{'warning': …}` when the answer needs
  /// the user's approval (recorded here, retried on the schedule), else what
  /// [applyFeed] takes.
  Future<CatalogMap> fetchFeed(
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
      // A 3x-ui account page leads the core to the feed it names (D-4).
      'followAccountPage': true,
    });
    if (feed['warning'] case final Map warning) {
      final plan = planRefreshOutcome('approvalRequired');
      if (plan['action'] != 'awaitApproval') {
        throw desktopError('cancelled');
      }
      // A captive portal or a redirect may be gone in two hours; the scheduled
      // retry applies nothing over a chain the user did not approve.
      putSource({
        ...current,
        ..._scheduled('approval', current),
        'riskCodes': warning['riskCodes'],
      });
      return {
        'warning': {
          ...catalogMap(warning),
          'subscriptionId': id,
          'format': targetFormat,
        },
      };
    }
    final body = feed['body']! as String;
    final feedHeaders = catalogMap(feed['headers'] ?? {});
    final CatalogMap imported;
    try {
      imported = await native('importClientProfiles', {
        'text': body,
        'sourceURL': url,
        // The core reads what the provider said (headers, body directives).
        'headers': feedHeaders,
        'policyGroupImportVersion': policyGroupImportVersion,
      });
    } on PlatformException catch (error) {
      if (error.code == 'unsupported_profile' &&
          policyGroupImportVersion < policyGroupImportV1 &&
          (isDisabledClashPolicyGroupErrorMessage(error.message) ||
              looksLikeDisabledClashPolicyGroupInput(
                body,
                headers: feedHeaders,
              ))) {
        throw PlatformException(
          code: 'unsupported_profile',
          message: error.message ?? desktopError('unsupported_profile').message,
          details: policyGroupImportRefusalMarker,
        );
      }
      rethrow;
    }
    for (final item in catalogList(imported['profiles'])) {
      validateImportedPolicyGroups(
        item['config'],
        policyGroupImportVersion: policyGroupImportVersion,
      );
    }
    return {'feed': feed, 'imported': imported, 'format': targetFormat};
  }

  /// The request that asks [id]'s 3x-ui account page live (D-4): its own URL
  /// with what a refresh of it sends (device ID, connect options, the chain
  /// the user approved for it).
  CatalogMap accountInfoRequest(String id) {
    final current = source(id);
    final url = current['url'];
    if (url is! String) throw desktopError('invalid_profile');
    return {
      'url': url,
      'installationID': data['installationID'],
      if (current['deviceSalt'] is String) 'deviceSalt': current['deviceSalt'],
      ...catalogMap(current['fetchOptions'] ?? {})..remove('refreshHours'),
      'approvedChain': current['format'] == 'source'
          ? current['approvedChain'] ?? []
          : [],
    };
  }

  /// Keeps what [id]'s live account page said that lasts (D-4): the format
  /// links it names replace the stored ones, as a refresh's do (N-1), and a
  /// hide-url restriction stays (D-9b). Whether the account is on or online,
  /// and its usage, change by the minute and are not stored. Only while [id]
  /// still fetches [url], the address asked. Returns whether this changed it.
  bool learnAccountInfo(String id, String url, CatalogMap info) {
    final current = sources.where((source) => source['id'] == id).firstOrNull;
    if (current == null || current['url'] != url) return false;
    final links = catalogMap(current['links'] ?? const {});
    final metadata = catalogMap(current['metadata'] ?? const {});
    final named = {
      for (final format in ['raw', 'json', 'clash'])
        if (catalogMap(info['formatLinks'] ?? const {})[format]
            case final String link)
          format: link,
    };
    final activeFormat = current['format'] as String? ?? 'source';
    final newLinks = named.isEmpty
        ? links
        : {
            for (final MapEntry(:key, :value) in links.entries)
              // Keep the active format's stored link until the user refreshes in
              // another format so fetchFeed cannot fail with invalid_format.
              if (!const {'raw', 'json', 'clash'}.contains(key) ||
                  key == activeFormat)
                key: value,
            ...named,
          };
    final hide = info['hideURL'] == true && metadata['hideURL'] != true;
    if (!hide && jsonEncode(newLinks) == jsonEncode(links)) return false;
    putSource({
      ...current,
      'links': newLinks,
      if (hide) 'metadata': {...metadata, 'hideURL': true},
    });
    return true;
  }

  /// Applies a feed [fetchFeed] returned to [id]. [refused] are positions in
  /// the feed's server list the compiler refuses (see mergeNodes);
  /// [explicitImport] is the user's import, which selects a server when none
  /// is selected. Returns whether the selection ended: this feed removed the
  /// selected server and left none to take its place (D-5).
  bool applyFeed(
    String id,
    CatalogMap fetched, {
    Set<int> refused = const {},
    bool explicitImport = false,
    int expectedRevision = 0,
    int currentRevision = 0,
    String outcome = 'feed',
  }) {
    final current = source(id);
    final feed = catalogMap(fetched['feed']);
    final imported = catalogMap(fetched['imported']);
    final targetFormat = fetched['format']! as String;
    final links = catalogMap(current['links'] ?? {});
    final provider = catalogMap(imported['provider'] ?? const {});
    final migratedURL = imported['newSourceURL'] as String?;
    // The core takes a public feed's message lines ("📊 10GB left", "Device
    // limit reached") out of its servers and returns the ones to show.
    final notices = [
      for (final notice in imported['notices'] as List? ?? const [])
        if (notice is String) notice,
    ];
    // The entry of the subscription's group while it still runs selected: one
    // a hidden or deleted member, or the user's own recovery, ended leaves
    // the selection to the usual rules.
    final group = DesktopAutomation.providerGroup(this);
    final previousAnchor = group?.subscription == id
        ? group!.primary.first
        : null;
    // Hidden servers match like the rest, and stay hidden while the provider lists them.
    final merged = mergeNodes(
      imported,
      [
        ...catalogList(current['nodes']),
        ...catalogList(current['hiddenNodes'] ?? []),
      ],
      hidden: {
        for (final node in catalogList(current['hiddenNodes'] ?? []))
          node['id'],
      },
      refused: refused,
      explicitImport: explicitImport,
      previousAnchor: previousAnchor,
      notices: notices,
      providerHideURL: provider['hideURL'] == true,
      previousHideURL:
          catalogMap(current['metadata'] ?? const {})['hideURL'] == true,
      previousFormatLinks: links,
      feedFormatLinks: catalogMap(feed['formatLinks'] ?? const {}),
      migratedURL: migratedURL,
      expectedRevision: expectedRevision,
      currentRevision: currentRevision,
      outcome: outcome,
    );
    final usage = catalogMap(provider['usage'] ?? const {});
    final providerNotices = {...?(provider['notices'] as List?)};
    final skipped = merged.skipped;
    final metadata = <String, Object?>{
      for (final key in ['upload', 'download', 'total', 'expire'])
        if (usage[key] is int) key: usage[key],
      if (provider['updateIntervalHours'] is int)
        'updateIntervalHours': provider['updateIntervalHours'],
      for (final key in ['announcement', 'bannerText', 'bannerButtonText'])
        key: provider[key],
      for (final key in ['routingEnabled', 'hideSettings', 'deviceRegistered'])
        key: provider[key],
      // Nothing clears a known restriction (D-9b): a refresh in a format
      // whose answer omits it, or one after the account page said so.
      'hideURL': merged.hideURL,
      if (providerNotices.contains('unsupported_directives'))
        'directiveNotice': _directiveNotice,
      if (providerNotices.contains('system_resolver_dns'))
        'dnsNotice':
            "The provider's DNS asks this device's resolver, outside the tunnel. "
            'Elarni uses its own DNS for these servers.',
      if (skipped['skippedServers'] case final int count) ...{
        'skippedServers': count,
        'skippedKinds': skipped['skippedKinds'] as String? ?? '',
      },
    };
    final providerLinks = catalogMap(provider['links'] ?? const {});
    final newLinks = <String, Object?>{
      'source': feed['url'],
      for (final key in ['support', 'account', 'banner'])
        if (providerLinks[key] is String) key: providerLinks[key],
      ...merged.formatLinks,
    };
    final providerName =
        provider['title'] as String? ??
        current['importedName'] ??
        current['providerName'] ??
        Uri.parse(feed['url']! as String).host;
    putSource({
      // Each refresh replaces the messages; a feed without any leaves none.
      for (final MapEntry(:key, :value) in current.entries)
        if (key != 'notices' && key != 'reserve') key: value,
      if (notices.isNotEmpty) 'notices': notices,
      // The provider's reserve policy, by server; each refresh replaces it.
      'reserve': ?merged.reserve,
      if (migratedURL != null) ...{
        'url': migratedURL,
        'shareLink': migratedURL,
      },
      if (targetFormat == 'source' && imported['fallbackURL'] is String)
        'fallbackURL': imported['fallbackURL'],
      'nodes': merged.nodes,
      'hiddenNodes': merged.hidden,
      'metadata': metadata,
      'links': newLinks,
      'providerName': providerName,
      'name': current['manualName'] ?? providerName,
      ..._scheduled(
        'success',
        {...current, 'metadata': metadata},
        {'jitter': _secureRandom.nextDouble()},
      ),
      'riskCodes': <Object?>[],
      'format': migratedURL == null ? targetFormat : 'source',
      'approvedChain': migratedURL == null ? feed['approvedChain'] : <String>[],
    });
    if (metadata['routingEnabled'] != false &&
        importProviderRouting([
          for (final link in provider['routing'] as List? ?? const [])
            if (link is String) link,
        ], id))
      putSource({
        ...source(id),
        'metadata': {...metadata, 'directiveNotice': _directiveNotice},
      });
    // As on every platform, the shared rule picks the server that follows a
    // removed selection (D-5) or the first one of an import (D-6).
    if (merged.selection['action'] != 'keep')
      data['selectedNodeId'] = merged.selection['id'];
    reconcileSelection();
    if (hasV2Features) {
      final mergeEvidenceByServer = <ServerRef, CatalogMap>{
        for (final MapEntry(:key, :value) in merged.mergeEvidence.entries)
          ServerRef(subscriptionId: id, nodeId: key): value,
      };
      final digestsByServer =
          <ServerRef, ({String identityDigest, String stableIdentityDigest})>{
            for (final MapEntry(:key, :value) in merged.digests.entries)
              ServerRef(subscriptionId: id, nodeId: key): value,
          };
      lastReconcileSummary = reconcilePolicies(
        mergeEvidenceByServer: mergeEvidenceByServer,
        digestsByServer: digestsByServer,
      );
      bumpRevision();
    } else {
      lastReconcileSummary = null;
    }
    return merged.selection['ended'] == true;
  }

  /// Most recent policy reconciliation summary produced by [applyFeed].
  CatalogMap? lastReconcileSummary;

  static const _directiveNotice = 'Unsupported provider directives';

  /// Fetches and applies [id]'s feed; returns the approval warning, if any.
  Future<CatalogMap?> refresh(
    String id, {
    List<String>? approval,
    String? format,
    bool explicitImport = false,
  }) async {
    final fetched = await fetchFeed(id, approval: approval, format: format);
    if (fetched['warning'] case final Map warning) return catalogMap(warning);
    applyFeed(id, fetched, explicitImport: explicitImport);
    return null;
  }

  /// Takes the servers of local group [id] that the compiler refuses out of a
  /// local import and counts them with those the import passed over. Only the
  /// servers the import [added] may go, and one of them must stay. False when
  /// none is refused or none would be left: the import then fails. A refresh
  /// leaves refused servers out before it pairs (applyFeed's `refused`).
  bool dropRefused(
    String id,
    Set<String> refused, {
    required Set<String> added,
  }) {
    final current = source(id);
    final nodes = catalogList(current['nodes']);
    bool dropped(CatalogMap node) =>
        added.contains(node['id']) && refused.contains(node['id']);
    final kept = [
      for (final node in nodes)
        if (!dropped(node)) node,
    ];
    if (!kept.any((node) => added.contains(node['id'])) ||
        kept.length == nodes.length)
      return false;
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
    reconcileSelection();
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

  CatalogMap _managedSchedule(CatalogMap payload) {
    final reply = domain('managedRefreshSchedule', payload);
    if (reply['schemaVersion'] != 1) throw desktopError('native_unavailable');
    return reply;
  }

  // Whether a scheduled refresh is due, delegated to Rust managedRefreshSchedule
  // (clockCheck, including the +3600 s clock-set-back correction grace).
  bool refreshDue(Object? at, num longest) =>
      _managedSchedule({
        'op': 'clockCheck',
        'at': at is num && at.isFinite ? at : null,
        'now': now,
        'longest': longest,
      })['due'] ==
      true;

  // The shared schedule (subscriptionSchedule) owns a subscription's refresh
  // times; this maps a stored source to its state and back.
  CatalogMap _scheduled(
    String op,
    CatalogMap source, [
    CatalogMap extra = const {},
  ]) => catalogMap(_schedule(op, source, extra)['state']);

  CatalogMap _schedule(
    String op,
    CatalogMap source, [
    CatalogMap extra = const {},
  ]) {
    final options = catalogMap(source['fetchOptions'] ?? const {});
    final metadata = catalogMap(source['metadata'] ?? const {});
    return domain('subscriptionSchedule', {
      'op': op,
      'state': {
        // A status an older version or a backup wrote that the schedule
        // does not know counts as none.
        if (const {
          'pending',
          'ready',
          'failed',
          'needsApproval',
        }.contains(source['status']))
          'status': source['status'],
        if (source['nextRefreshAt'] is num)
          'nextRefreshAt': source['nextRefreshAt'],
        if (source['failures'] case final int failures when failures >= 0)
          'failures': failures,
        if (source['refreshError'] is String)
          'refreshError': source['refreshError'],
        if (source['lastSuccessfulFetch'] is num)
          'lastSuccessfulFetch': source['lastSuccessfulFetch'],
        if (source['refreshInterval'] is num)
          'refreshInterval': source['refreshInterval'],
      },
      'hours': {
        if (options['refreshHours'] != null)
          'override': options['refreshHours'],
        if (metadata['updateIntervalHours'] is int)
          'provider': metadata['updateIntervalHours'],
        'setting': settings.subscriptionAutoUpdateHours,
      },
      'now': now,
      ...extra,
    });
  }

  bool subscriptionRefreshDue(CatalogMap source) =>
      source['url'] != null &&
      _schedule('due', source, {
            'at': _schedule('next', source)['at'],
          })['due'] ==
          true;

  num? nextSubscriptionRefresh(CatalogMap source) =>
      source['url'] == null ? null : _schedule('next', source)['at'] as num?;

  // Every failed managed-list or geofile refresh retries after this many seconds.
  int managedRetryDelay(int failures) =>
      (_managedSchedule({
            'op': 'retryDelay',
            'failures': failures < 0 ? 0 : failures,
            'mode': 'cap',
          })['delay']!
          as num)
          .round();

  /// Records a failed refresh of [id]: a short retry for a network error, the
  /// regular interval for an answer that needs the user or the provider. A
  /// [manual] attempt starts the short retries again.
  void refreshFailed(String id, String code, {bool manual = false}) {
    final current = source(id);
    putSource({
      ...current,
      ..._scheduled('failure', current, {'code': code, 'manual': manual}),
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
      'nextGeoRefreshAt': now + managedRetryDelay(failures),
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

  // Once the user assigns a subscription's routing, or attaches a local policy
  // to its assigned profile, the provider's directives no longer change it;
  // refreshes still update the provider's own profile.
  void assignRouting(String sourceID, String? routeID, {bool byUser = true}) {
    final current = source(sourceID);
    if (!byUser) {
      if (current['manualRouting'] == true) return;
      final existingRouteId = assignments[sourceID];
      if (existingRouteId is String && existingRouteId != routeID) {
        final existingRoute = routes
            .where((item) => item['id'] == existingRouteId)
            .firstOrNull;
        if (existingRoute != null && existingRoute['policy'] is Map) return;
      }
    }
    data['assignments'] = routeID == null
        ? (assignments..remove(sourceID))
        : (assignments..[sourceID] = routeID);
    if (byUser) putSource({...current, 'manualRouting': true});
  }

  /// [update] is the user's own save of that profile: its System DNS names
  /// stay. An import or a provider's profile cannot turn System DNS on.
  /// [asNew] is New profile's save: one more local profile, under a free name
  /// when another has its name, never replacing or assigning one; as the
  /// user's own, it keeps its System DNS names too.
  String? importRouting(
    String content, {
    String? provider,
    String? update,
    bool asNew = false,
    bool overwritePolicy = false,
    bool discardPolicy = false,
  }) {
    final parsed = catalogMap(
      domain('decodeRouting', {
        'content': content,
        if ((update != null || asNew) && provider == null)
          'keepSystemDns': true,
      })['import'],
    );
    if (asNew && (parsed['action'] == 'off' || parsed['activate'] == true))
      throw desktopError('invalid_profile');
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
    if (asNew) {
      final base = display(profile['Name']) ?? 'Routing profile';
      var name = base;
      for (var suffix = 2; routes.any((item) => item['name'] == name); suffix++)
        name = '$base $suffix';
      profile['Name'] = name;
    }
    final previous = asNew
        ? null
        : update != null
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

    if (provider != null &&
        (previous?['edited'] == true || previous?['policy'] is Map)) {
      activate();
      putRoute({...previous!, 'original': profile});
      return id;
    }
    if (provider == null &&
        update == null &&
        !asNew &&
        previous?['policy'] is Map &&
        !overwritePolicy) {
      throw desktopError(
        'policy_revision_conflict',
        details: {
          'profileId': previous!['id'],
          'reason': 'local_policy_exists',
        },
      );
    }
    CatalogMap? keptPolicy;
    if (previous?['policy'] is Map && !discardPolicy) {
      if (update != null && provider == null) {
        final existingPolicy = RoutingPolicy.fromMap(
          catalogMap(previous!['policy']),
        );
        final routingIds = <String>{}, dnsIds = <String>{};
        for (final src in catalogList(profile['ManagedSources'])) {
          if (src['id'] case final String sid) {
            if (src['destination'] == 'dns') {
              dnsIds.add(sid);
            } else {
              routingIds.add(sid);
            }
          }
        }
        existingPolicy.validate(
          PolicyValidationMode.trustedRepair,
          groupIds: {for (final g in policyGroups) g['id']! as String},
          routingManagedIds: routingIds,
          dnsManagedIds: dnsIds,
        );
        profile['RouteOrder'] = existingPolicy.routeOrder;
        syncManagedDestinations(profile, existingPolicy);
        keptPolicy = existingPolicy.toMap();
      } else if (overwritePolicy) {
        keptPolicy = null;
      }
    }
    final managed = catalogList(profile['ManagedSources']);
    final oldSources = catalogList(
      catalogMap(previous?['profile'] ?? {})['ManagedSources'],
    );
    final oldLists = catalogMap(previous?['lists'] ?? {});
    final oldRevs = catalogMap(previous?['managedRevisions'] ?? {});
    final retained = <String, Object?>{};
    final retainedRevs = <String, Object?>{};
    for (final item in managed) {
      if (oldSources.any(
            (old) => [
              'id',
              'url',
              'destination',
              'matchMode',
            ].every((key) => old[key] == item[key]),
          ) &&
          oldLists.containsKey(item['id'])) {
        final sid = item['id']! as String;
        retained[sid] = oldLists[sid];
        if (oldRevs[sid] is String) {
          retainedRevs[sid] = oldRevs[sid];
        } else if (oldLists[sid] is List) {
          retainedRevs[sid] = managedListRevision(oldLists[sid]! as List);
        }
      }
    }
    final retainedApproval = previous == null ? <String>[] : ((managedApprovalRequired(previous)..retainWhere(_managedUrls(managed).contains)).toList()..sort());
    final hasGeo = ['Geoipurl', 'Geositeurl'].any(
      (key) => profile[key] is String && (profile[key] as String).isNotEmpty,
    );
    final routeModel = domain('mergeManagedRouting', {
      'profile': profile,
      'lists': retained,
    })['routeModel'];
    activate();
    final managedChanged = jsonEncode(managed) != jsonEncode(oldSources);
    final nextRoute = <String, Object?>{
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
      'managedApprovalRequired': retainedApproval,
      'routeModel': routeModel,
      'geofileStatus':
          previous?['geofileStatus'] ?? (hasGeo ? 'pending' : 'ready'),
      'geofiles': previous?['geofiles'] ?? [],
      'reductionStatus':
          previous?['reductionStatus'] ??
          (profile['UseChunkFiles'] == 'true' ? 'pending' : 'disabled'),
      'nextManagedRefreshAt': managed.isEmpty
          ? null
          : !managedChanged || retainedApproval.isNotEmpty
          ? (previous?['nextManagedRefreshAt'] ?? now)
          : now,
      if (previous != null && (managed.isEmpty || managedChanged)) ...{
        'managedError': retainedApproval.isEmpty ? null : 'approval_required',
        if (retainedApproval.isEmpty) 'managedFailures': 0,
      },
    };
    if (retainedRevs.isNotEmpty) {
      nextRoute['managedRevisions'] = retainedRevs;
    } else {
      nextRoute.remove('managedRevisions');
    }
    if (keptPolicy != null) {
      nextRoute['policy'] = keptPolicy;
    } else {
      nextRoute.remove('policy');
      if (previous?['policy'] is Map) _pruneBindingsForProfile(id);
    }
    putRoute(nextRoute);
    return id;
  }

  static Set<String> _managedUrls(List<CatalogMap> sources) =>
      {for (final s in sources) if (s['url'] case final String u when u.isNotEmpty) u};
  static Set<String> managedApprovalRequired(CatalogMap route) =>
      {if (route['managedApprovalRequired'] case final List items) for (final item in items) if (item is String && item.isNotEmpty) item};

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
    final approvalRequired = managedApprovalRequired(item)..retainWhere(_managedUrls(sources).contains);
    String? error;
    for (final source in sources) {
      if (sourceId != null && source['id'] != sourceId) continue;
      final url = source['url'] as String?;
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
        approvalRequired.remove(url);
      } on PlatformException catch (failure) {
        if (failure.code == 'cancelled') rethrow;
        if (failure.code == 'approval_required' && url != null) approvalRequired.add(url);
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
    final previousFailures = item['managedFailures'] as int? ?? 0;
    final previousNext = item['nextManagedRefreshAt'];
    final CatalogMap? outcome = sourceId == null || error != null
        ? _managedSchedule({
            'op': 'managedOutcome',
            'now': now,
            'interval': 86400,
            'failed': error != null,
            'previousFailures': previousFailures < 0 ? 0 : previousFailures,
            'existingNextAt': previousNext is num && previousNext.isFinite
                ? previousNext
                : null,
            'hasApprovalRequired': approvalRequired.isNotEmpty,
            'preserveExistingApproval': sourceId != null,
          })
        : null;
    final sortedApproval = approvalRequired.toList()..sort();
    final managedRevisions = routeModel == null
        ? null
        : <String, Object?>{
            for (final MapEntry(:key, :value) in lists.entries)
              if (value is List) key: managedListRevision(value),
          };
    putRoute({
      ...item,
      'managedApprovalRequired': sortedApproval,
      if (routeModel != null) ...{
        'lists': lists,
        'managedRevisions': managedRevisions,
        'routeModel': routeModel,
      },
      if (outcome != null) ...{
        'nextManagedRefreshAt': outcome['nextRefreshAt'],
        'managedError': error,
        'managedFailures': (outcome['failures']! as num).toInt(),
      } else if (item['managedError'] == 'approval_required' &&
          sortedApproval.isEmpty) ...{
        'managedError': null,
      },
    });
    return error;
  }
}
