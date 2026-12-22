import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' show sha256;

import 'desktop_catalog.dart';
import 'platform_services.dart';

const int routingPolicyVersion = 1;
const int routeModelV2Version = 2;
const int catalogVersionV1 = 1;
const int catalogVersionV2 = 2;
const int catalogBackupVersionV2 = 2;

const int policyGroupImportDisabled = 0;
const int policyGroupImportV1 = 1;

/// Build-time release checkpoint for per-rule policy routing (Plan §5.1).
/// Configured strictly at compile time via `--dart-define=ELARNI_POLICY_RELEASE=legacy|fixed|groups`.
/// Never overridden by provider headers/bodies, user preferences, environment variables, IPC, or CLI args.
/// Any unknown build value fails closed to [PolicyReleaseCheckpoint.legacy].
enum PolicyReleaseCheckpoint {
  legacy('legacy'),
  fixed('fixed'),
  groups('groups');

  const PolicyReleaseCheckpoint(this.wire);
  final String wire;

  bool get fixedTargetsEnabled => this != PolicyReleaseCheckpoint.legacy;
  bool get policyGroupsEnabled => this == PolicyReleaseCheckpoint.groups;
  int get policyGroupImportReleaseCap => this == PolicyReleaseCheckpoint.groups
      ? policyGroupImportV1
      : policyGroupImportDisabled;

  static PolicyReleaseCheckpoint parseBuildFlag(String raw) => switch (raw) {
    'fixed' => PolicyReleaseCheckpoint.fixed,
    'groups' => PolicyReleaseCheckpoint.groups,
    _ => PolicyReleaseCheckpoint.legacy,
  };
}

const String _rawPolicyReleaseFlag = String.fromEnvironment(
  'ELARNI_POLICY_RELEASE',
  defaultValue: 'legacy',
);

/// Compile-time release checkpoint for this build (defaults to `legacy`; unknown fails closed to `legacy`).
const PolicyReleaseCheckpoint hostPolicyReleaseCheckpoint =
    _rawPolicyReleaseFlag == 'groups'
    ? PolicyReleaseCheckpoint.groups
    : _rawPolicyReleaseFlag == 'fixed'
    ? PolicyReleaseCheckpoint.fixed
    : PolicyReleaseCheckpoint.legacy;

/// Build-time release gate for local fixed rules and managed targets (Plan §5.1).
const bool hostFixedTargetsReleaseEnabled =
    hostPolicyReleaseCheckpoint != PolicyReleaseCheckpoint.legacy;

/// Build-time release gate for local policy server groups and live selection (Plan §5.1).
const bool hostPolicyGroupsReleaseEnabled =
    hostPolicyReleaseCheckpoint == PolicyReleaseCheckpoint.groups;

/// Build-time release gate for automatic Clash group admission (Plan §§3.7, 5.1).
const int hostPolicyGroupImportReleaseCap = hostPolicyGroupsReleaseEnabled
    ? policyGroupImportV1
    : policyGroupImportDisabled;

const int maxPolicyGroups = 128;
const int maxPolicyGroupMembers = 64;
const int maxPolicyGroupNameBytes = 128;
const int maxPolicyRules = 128;
const int maxPolicyIdBytes = 128;
const int maxPolicyMatcherBytes = 512;

/// Stable machine-readable policy error codes from Plan §3.8.
const Set<String> policyErrorCodes = {
  'policy_invalid',
  'policy_reference_missing',
  'policy_identity_changed',
  'policy_target_chained',
  'policy_target_ambiguous',
  'policy_group_cycle',
  'policy_group_empty',
  'policy_group_in_use',
  'policy_member_unavailable',
  'policy_strategy_unsupported',
  'policy_budget_exceeded',
  'policy_assets_missing',
  'policy_dns_conflict',
  'policy_runtime_unsupported',
  'connection_failed',
  'policy_revision_conflict',
  'policy_session_changed',
  'routing_export_not_representable',
};

const Set<String> policyGroupStrategies = {'select', 'fallback', 'url-test'};
const Set<String> unavailableReasons = {
  'missing',
  'identityChanged',
  'unsupportedChain',
  'excluded',
};
const Set<String> policyBuiltinActions = {'block', 'direct', 'proxy'};
const Set<String> validRouteOrders = {
  'block-proxy-direct',
  'block-direct-proxy',
  'proxy-block-direct',
  'proxy-direct-block',
  'direct-block-proxy',
  'direct-proxy-block',
};

final _controlChars = RegExp(r'[\x00-\x1f\x7f]');
final _whitespaceChars = RegExp(r'\s');

void _expectClosedKeys(CatalogMap map, Set<String> allowed) {
  final folded = <String>{};
  for (final key in map.keys) {
    if (!allowed.contains(key)) throw desktopError('policy_invalid');
    if (!folded.add(key.toLowerCase())) throw desktopError('policy_invalid');
  }
}

void _validateId(Object? value) {
  if (value is! String ||
      value.isEmpty ||
      utf8.encode(value).length > maxPolicyIdBytes ||
      _controlChars.hasMatch(value) ||
      _whitespaceChars.hasMatch(value)) {
    throw desktopError('policy_invalid');
  }
}

void _validateGroupName(Object? value) {
  if (value is! String) throw desktopError('policy_invalid');
  final trimmed = value.trim();
  if (trimmed.isEmpty ||
      utf8.encode(trimmed).length > maxPolicyGroupNameBytes ||
      _controlChars.hasMatch(value)) {
    throw desktopError('policy_invalid');
  }
}

String _sha256Hex(String input) => sha256.convert(utf8.encode(input)).toString();

Object? _canonicalJson(Object? item) {
  if (item is List) return item.map(_canonicalJson).toList();
  if (item is Map) {
    final keys = item.keys.map((k) => k.toString()).toList()..sort();
    return {for (final k in keys) k: _canonicalJson(item[k])};
  }
  return item;
}

/// Deterministic SHA-256 digest of a downloaded managed domain list's content.
String managedListRevision(Iterable<Object?> domains) =>
    _sha256Hex(jsonEncode([for (final d in domains) d.toString()]));

/// Asserts an explicit version marker on a Rust FFI policy response.
void assertPolicyVersion(
  CatalogMap reply, {
  int expected = routingPolicyVersion,
  String field = 'policyVersion',
}) {
  if (reply[field] != expected) {
    throw desktopError('policy_runtime_unsupported');
  }
}

/// Asserts an explicit version marker on a backup v2 FFI or libXray response.
void assertBackupVersion(
  CatalogMap reply, {
  int expected = catalogBackupVersionV2,
}) {
  if (reply['version'] != expected) {
    throw desktopError('policy_runtime_unsupported');
  }
}

/// Computes the trusted F7 Clash policy group import capability from the host
/// release gate, linked helper capability, and domain capability.
/// Never consults YAML, JSON, headers, remote directives, or CLI payloads.
int intersectPolicyGroupImportVersion({
  int releaseGate = hostPolicyGroupImportReleaseCap,
  int helperCap = policyGroupImportDisabled,
  int domainCap = policyGroupImportV1,
}) {
  final effective = min(min(releaseGate, helperCap), domainCap);
  if (effective <= policyGroupImportDisabled) return policyGroupImportDisabled;
  return min(effective, policyGroupImportV1);
}

/// Intersects a helper/library capability vector with an immutable build-time
/// [PolicyReleaseCheckpoint]. Old helpers and unknown manifest contract versions
/// stay closed in every stage.
PolicyCapabilities intersectReleasePolicyCapabilities({
  required PolicyReleaseCheckpoint checkpoint,
  required PolicyCapabilities helper,
  int domainCap = policyGroupImportV1,
}) {
  if (checkpoint == PolicyReleaseCheckpoint.legacy) {
    return PolicyCapabilities.unsupported;
  }
  // Never clamp an unknown future manifest contract version (e.g. 2 or 99)
  // down to routingPolicyVersion; unknown versions fail closed.
  if (helper.manifest != routingPolicyVersion) {
    return PolicyCapabilities.unsupported;
  }
  return switch (checkpoint) {
    PolicyReleaseCheckpoint.legacy => PolicyCapabilities.unsupported,
    PolicyReleaseCheckpoint.fixed => PolicyCapabilities(
      manifest: routingPolicyVersion,
      selection: 0,
      reload: min(1, max(0, helper.reload)),
      dns: min(1, max(0, helper.dns)),
      clashGroupImport: policyGroupImportDisabled,
    ),
    PolicyReleaseCheckpoint.groups => PolicyCapabilities(
      manifest: routingPolicyVersion,
      selection: min(1, max(0, helper.selection)),
      reload: min(1, max(0, helper.reload)),
      dns: min(1, max(0, helper.dns)),
      clashGroupImport: intersectPolicyGroupImportVersion(
        releaseGate: checkpoint.policyGroupImportReleaseCap,
        helperCap: helper.clashGroupImport,
        domainCap: domainCap,
      ),
    ),
  };
}

/// Whether a raw or normalized profile policy document references any server group.
bool policyDocumentUsesGroups(CatalogMap policy) {
  final rules = policy['rules'];
  if (rules is! List) return false;
  for (final raw in rules) {
    if (raw is! Map) continue;
    final target = raw['target'];
    if (target is Map && target['kind'] == 'group') return true;
  }
  return false;
}

/// Whether a backup catalog v2 DTO carries local policy groups, group-targeting rules,
/// or imported automatic provider groups (`fallback` / `url-test`).
bool backupCatalogContainsPolicyGroups(CatalogMap catalog) {
  final groups = catalog['policyGroups'];
  if (groups is List && groups.isNotEmpty) return true;
  final routes = catalog['routes'];
  if (routes is List) {
    for (final raw in routes) {
      if (raw is Map && raw['policy'] is Map) {
        if (policyDocumentUsesGroups(catalogMap(raw['policy']))) return true;
      }
    }
  }
  final subs = catalog['subscriptions'];
  if (subs is List) {
    for (final sub in subs) {
      if (sub is! Map) continue;
      for (final key in const ['nodes', 'hiddenNodes']) {
        final nodes = sub[key];
        if (nodes is! List) continue;
        for (final node in nodes) {
          if (node is! Map) continue;
          final cfg = node['config'];
          if (cfg is! Map) continue;
          final rawGroups = cfg['elarniGroups'];
          if (rawGroups is! List) continue;
          for (final g in rawGroups) {
            if (g is Map && g['type'] != 'select') return true;
          }
        }
      }
    }
  }
  return false;
}

/// Whether a backup catalog v2 DTO carries any local routing policy (fixed or group).
bool backupCatalogContainsFixedPolicy(CatalogMap catalog) {
  final routes = catalog['routes'];
  if (routes is! List) return false;
  return routes.any((raw) => raw is Map && raw['policy'] is Map);
}

/// Enforces build-time [checkpoint] before writing fixed-target or group mutations.
void enforcePolicyCheckpointForMutation({
  required PolicyReleaseCheckpoint checkpoint,
  bool requiresFixedTargets = false,
  bool requiresPolicyGroups = false,
}) {
  if (requiresPolicyGroups && !checkpoint.policyGroupsEnabled) {
    throw desktopError('policy_runtime_unsupported');
  }
  if (requiresFixedTargets && !checkpoint.fixedTargetsEnabled) {
    throw desktopError('policy_runtime_unsupported');
  }
}

/// Enforces build-time [checkpoint] before activating a v2 backup catalog so unsupported
/// features are rejected prior to any catalog write, leaving prior state intact.
void enforcePolicyCheckpointForBackupActivation({
  required PolicyReleaseCheckpoint checkpoint,
  required CatalogMap backupCatalog,
}) {
  if (backupCatalogContainsPolicyGroups(backupCatalog) &&
      !checkpoint.policyGroupsEnabled) {
    throw desktopError('policy_runtime_unsupported');
  }
  if (backupCatalogContainsFixedPolicy(backupCatalog) &&
      !checkpoint.fixedTargetsEnabled) {
    throw desktopError('policy_runtime_unsupported');
  }
}

/// Whether [error] is the core's refusal of an import over automatic server groups, or an internal field that would admit
/// them, while the release leaves them out (F7). It must leave the stored catalog untouched.
bool isPolicyGroupImportRefusal(PlatformException error) =>
    error.code == 'policy_group_import_disabled';

/// Strips null optional fields from a decoded Happ routing profile so it
/// matches Rust `ExportProfileInput` and Backup v2 closed profile schemas.
CatalogMap sanitizeHappProfileMap(CatalogMap raw) {
  final out = <String, Object?>{};
  for (final MapEntry(:key, :value) in raw.entries) {
    if (value == null) continue;
    if (key == 'ManagedSources' && value is List) {
      out[key] = [
        for (final item in value)
          if (item is Map)
            <String, Object?>{
              for (final MapEntry(key: mk, value: mv) in item.entries)
                if (mk is String && mv != null) mk: mv,
            }
          else
            item,
      ];
    } else if (key == 'DnsLookups' && value is Map) {
      final lookups = <String, Object?>{};
      for (final MapEntry(key: lk, value: lv) in value.entries) {
        if (lk is! String || lv == null) continue;
        if (lk == 'Resolvers' && lv is List) {
          lookups[lk] = [
            for (final row in lv)
              if (row is Map)
                <String, Object?>{
                  for (final MapEntry(key: rk, value: rv) in row.entries)
                    if (rk is String && rv != null) rk: rv,
                }
              else
                row,
          ];
        } else {
          lookups[lk] = lv;
        }
      }
      out[key] = lookups;
    } else if (key == 'DnsHosts' && value is Map) {
      out[key] = <String, Object?>{
        for (final MapEntry(key: hk, value: hv) in value.entries)
          if (hk is String && hv != null) hk: hv,
      };
    } else {
      out[key] = value;
    }
  }
  return out;
}

/// Closed runtime capability vector returned by `libXray` `policyCapabilities`.
final class PolicyCapabilities {
  const PolicyCapabilities({
    this.manifest = 0,
    this.selection = 0,
    this.reload = 0,
    this.dns = 0,
    this.clashGroupImport = 0,
  });

  static const unsupported = PolicyCapabilities();

  final int manifest;
  final int selection;
  final int reload;
  final int dns;
  final int clashGroupImport;

  bool get supportsManifest => manifest == routingPolicyVersion;
  bool get supportsSelection => selection >= 1;
  bool get supportsReload => reload >= 1;
  bool get supportsDns => dns >= 1;

  int effectivePolicyGroupImportVersion({
    int releaseGate = hostPolicyGroupImportReleaseCap,
    int domainCap = policyGroupImportV1,
  }) => intersectPolicyGroupImportVersion(
    releaseGate: releaseGate,
    helperCap: clashGroupImport,
    domainCap: domainCap,
  );

  PolicyCapabilities intersect(PolicyCapabilities other) => PolicyCapabilities(
    manifest:
        manifest == routingPolicyVersion && other.manifest == routingPolicyVersion
            ? routingPolicyVersion
            : 0,
    selection: min(selection, other.selection),
    reload: min(reload, other.reload),
    dns: min(dns, other.dns),
    clashGroupImport: min(clashGroupImport, other.clashGroupImport),
  );

  factory PolicyCapabilities.fromMap(CatalogMap map) {
    const allowed = {
      'manifest',
      'selection',
      'reload',
      'dns',
      'clashGroupImport',
    };
    if (map.length != allowed.length || !allowed.every(map.containsKey)) {
      throw desktopError('policy_runtime_unsupported');
    }
    int readCap(String key) {
      final value = map[key];
      if (value is! int || value < 0) {
        throw desktopError('policy_runtime_unsupported');
      }
      return value;
    }

    return PolicyCapabilities(
      manifest: readCap('manifest'),
      selection: readCap('selection'),
      reload: readCap('reload'),
      dns: readCap('dns'),
      clashGroupImport: readCap('clashGroupImport'),
    );
  }

  CatalogMap toMap({int releaseGate = hostPolicyGroupImportReleaseCap}) => {
    'manifest': manifest,
    'selection': selection,
    'reload': reload,
    'dns': dns,
    'clashGroupImport': clashGroupImport,
    'effectivePolicyGroupImportVersion': effectivePolicyGroupImportVersion(
      releaseGate: releaseGate,
    ),
  };
}

/// Closed reference to a server node in a subscription or local source.
final class ServerRef {
  const ServerRef({required this.subscriptionId, required this.nodeId});

  final String subscriptionId;
  final String nodeId;

  factory ServerRef.fromMap(CatalogMap map) {
    _expectClosedKeys(map, const {'subscriptionId', 'nodeId'});
    _validateId(map['subscriptionId']);
    _validateId(map['nodeId']);
    return ServerRef(
      subscriptionId: map['subscriptionId']! as String,
      nodeId: map['nodeId']! as String,
    );
  }

  CatalogMap toMap() => {'subscriptionId': subscriptionId, 'nodeId': nodeId};

  @override
  bool operator ==(Object other) =>
      other is ServerRef &&
      other.subscriptionId == subscriptionId &&
      other.nodeId == nodeId;

  @override
  int get hashCode => Object.hash(subscriptionId, nodeId);

  @override
  String toString() => 'ServerRef([REDACTED])';
}

/// One ordered server-only member inside a shared [PolicyGroup].
final class PolicyGroupMember {
  const PolicyGroupMember({required this.id, required this.server});

  final String id;
  final ServerRef server;

  factory PolicyGroupMember.fromMap(CatalogMap map) {
    _expectClosedKeys(map, const {'id', 'server'});
    _validateId(map['id']);
    if (map['server'] is! Map) throw desktopError('policy_invalid');
    return PolicyGroupMember(
      id: map['id']! as String,
      server: ServerRef.fromMap(catalogMap(map['server'])),
    );
  }

  CatalogMap toMap() => {'id': id, 'server': server.toMap()};

  @override
  bool operator ==(Object other) =>
      other is PolicyGroupMember && other.id == id && other.server == server;

  @override
  int get hashCode => Object.hash(id, server);

  @override
  String toString() => 'PolicyGroupMember([REDACTED])';
}

/// Shared catalog-level server group referenced by routing policies (Plan §3.1).
final class PolicyGroup {
  const PolicyGroup({
    required this.id,
    required this.name,
    required this.strategy,
    required this.members,
    this.selectedMemberId,
    this.blockedReason,
  });

  final String id;
  final String name;
  final String strategy;
  final List<PolicyGroupMember> members;
  final String? selectedMemberId;
  final String? blockedReason;

  bool get isRepairBlocked => blockedReason != null || members.isEmpty;

  factory PolicyGroup.fromMap(CatalogMap map) {
    _expectClosedKeys(map, const {
      'id',
      'name',
      'strategy',
      'members',
      'selectedMemberId',
      'blockedReason',
    });
    _validateId(map['id']);
    _validateGroupName(map['name']);
    final strategy = map['strategy'];
    if (strategy is! String || !policyGroupStrategies.contains(strategy)) {
      throw desktopError('policy_strategy_unsupported');
    }
    final rawMembers = map['members'];
    if (rawMembers is! List) throw desktopError('policy_invalid');
    final members = <PolicyGroupMember>[];
    for (final item in rawMembers) {
      if (item is! Map) throw desktopError('policy_invalid');
      members.add(PolicyGroupMember.fromMap(catalogMap(item)));
    }
    String? selectedMemberId;
    if (map.containsKey('selectedMemberId')) {
      if (map['selectedMemberId'] == null) throw desktopError('policy_invalid');
      _validateId(map['selectedMemberId']);
      selectedMemberId = map['selectedMemberId']! as String;
    }
    String? blockedReason;
    if (map.containsKey('blockedReason')) {
      final rawReason = map['blockedReason'];
      if (rawReason is! String || !unavailableReasons.contains(rawReason)) {
        throw desktopError('policy_invalid');
      }
      blockedReason = rawReason;
    }
    return PolicyGroup(
      id: map['id']! as String,
      name: (map['name']! as String).trim(),
      strategy: strategy,
      members: members,
      selectedMemberId: selectedMemberId,
      blockedReason: blockedReason,
    );
  }

  CatalogMap toMap() => {
    'id': id,
    'name': name.trim(),
    'strategy': strategy,
    'members': [for (final m in members) m.toMap()],
    if (selectedMemberId != null) 'selectedMemberId': selectedMemberId,
    if (blockedReason != null) 'blockedReason': blockedReason,
  };

  @override
  String toString() =>
      'PolicyGroup([REDACTED], strategy=$strategy, members=${members.length}, blocked=$blockedReason)';
}

/// Destination of a custom or managed rule in [RoutingPolicy] (Plan §3.1).
final class PolicyTarget {
  const PolicyTarget({required this.kind, this.server, this.groupId, this.reason});

  final String kind;
  final ServerRef? server;
  final String? groupId;
  final String? reason;

  static const block = PolicyTarget(kind: 'block');
  static const direct = PolicyTarget(kind: 'direct');
  static const proxy = PolicyTarget(kind: 'proxy');

  factory PolicyTarget.fromMap(CatalogMap map) {
    _expectClosedKeys(map, const {'kind', 'server', 'groupId', 'reason'});
    final kind = map['kind'];
    if (kind is! String) throw desktopError('policy_invalid');
    final hasServer = map.containsKey('server');
    final hasGroup = map.containsKey('groupId');
    final hasReason = map.containsKey('reason');
    switch (kind) {
      case 'block' || 'direct' || 'proxy':
        if (hasServer || hasGroup || hasReason) {
          throw desktopError('policy_invalid');
        }
        return PolicyTarget(kind: kind);
      case 'server':
        if (!hasServer || hasGroup || hasReason || map['server'] is! Map) {
          throw desktopError('policy_invalid');
        }
        return PolicyTarget(
          kind: 'server',
          server: ServerRef.fromMap(catalogMap(map['server'])),
        );
      case 'group':
        if (hasServer || !hasGroup || hasReason) {
          throw desktopError('policy_invalid');
        }
        _validateId(map['groupId']);
        return PolicyTarget(kind: 'group', groupId: map['groupId']! as String);
      case 'unavailable':
        if (hasServer || hasGroup || !hasReason) {
          throw desktopError('policy_invalid');
        }
        final rawReason = map['reason'];
        if (rawReason is! String || !unavailableReasons.contains(rawReason)) {
          throw desktopError('policy_invalid');
        }
        return PolicyTarget(kind: 'unavailable', reason: rawReason);
      default:
        throw desktopError('policy_invalid');
    }
  }

  CatalogMap toMap() => {
    'kind': kind,
    if (server != null) 'server': server!.toMap(),
    if (groupId != null) 'groupId': groupId,
    if (reason != null) 'reason': reason,
  };

  @override
  bool operator ==(Object other) =>
      other is PolicyTarget &&
      other.kind == kind &&
      other.server == server &&
      other.groupId == groupId &&
      other.reason == reason;

  @override
  int get hashCode => Object.hash(kind, server, groupId, reason);
}

/// One ordered rule entry inside a profile-local [RoutingPolicy].
final class PolicyRule {
  const PolicyRule({
    required this.kind,
    this.action,
    this.id,
    this.domains = const [],
    this.ips = const [],
    this.sourceId,
    this.target,
  });

  final String kind;
  final String? action;
  final String? id;
  final List<String> domains;
  final List<String> ips;
  final String? sourceId;
  final PolicyTarget? target;

  factory PolicyRule.fromMap(CatalogMap map) {
    _expectClosedKeys(map, const {
      'kind',
      'action',
      'id',
      'domains',
      'ips',
      'sourceId',
      'target',
    });
    final kind = map['kind'];
    if (kind is! String) throw desktopError('policy_invalid');
    switch (kind) {
      case 'builtin':
        if (map.containsKey('id') ||
            map.containsKey('domains') ||
            map.containsKey('ips') ||
            map.containsKey('sourceId') ||
            map.containsKey('target')) {
          throw desktopError('policy_invalid');
        }
        final action = map['action'];
        if (action is! String || !policyBuiltinActions.contains(action)) {
          throw desktopError('policy_invalid');
        }
        return PolicyRule(kind: 'builtin', action: action);
      case 'custom':
        if (map.containsKey('action') ||
            map.containsKey('sourceId') ||
            !map.containsKey('target') ||
            map['target'] is! Map) {
          throw desktopError('policy_invalid');
        }
        _validateId(map['id']);
        List<String> readMatchers(String key) {
          if (!map.containsKey(key)) return const [];
          final raw = map[key];
          if (raw is! List) throw desktopError('policy_invalid');
          final out = <String>[];
          for (final item in raw) {
            if (item is! String ||
                item.trim().isEmpty ||
                utf8.encode(item).length > maxPolicyMatcherBytes ||
                _controlChars.hasMatch(item)) {
              throw desktopError('policy_invalid');
            }
            out.add(item);
          }
          return out;
        }

        final domains = readMatchers('domains');
        final ips = readMatchers('ips');
        if (domains.isEmpty && ips.isEmpty) {
          throw desktopError('policy_invalid');
        }
        return PolicyRule(
          kind: 'custom',
          id: map['id']! as String,
          domains: domains,
          ips: ips,
          target: PolicyTarget.fromMap(catalogMap(map['target'])),
        );
      case 'managed':
        if (map.containsKey('action') ||
            map.containsKey('id') ||
            map.containsKey('domains') ||
            map.containsKey('ips') ||
            !map.containsKey('target') ||
            map['target'] is! Map) {
          throw desktopError('policy_invalid');
        }
        _validateId(map['sourceId']);
        return PolicyRule(
          kind: 'managed',
          sourceId: map['sourceId']! as String,
          target: PolicyTarget.fromMap(catalogMap(map['target'])),
        );
      default:
        throw desktopError('policy_invalid');
    }
  }

  CatalogMap toMap() => switch (kind) {
    'builtin' => {'kind': 'builtin', 'action': action},
    'custom' => {
      'kind': 'custom',
      'id': id,
      'domains': domains,
      'ips': ips,
      'target': target!.toMap(),
    },
    'managed' => {
      'kind': 'managed',
      'sourceId': sourceId,
      'target': target!.toMap(),
    },
    _ => throw desktopError('policy_invalid'),
  };
}

/// Profile-local versioned routing policy stored beside the portable Happ profile.
final class RoutingPolicy {
  const RoutingPolicy({required this.version, required this.rules});

  final int version;
  final List<PolicyRule> rules;

  factory RoutingPolicy.fromMap(CatalogMap map) {
    _expectClosedKeys(map, const {'version', 'rules'});
    final version = map['version'];
    if (version is! int) throw desktopError('policy_invalid');
    if (version != routingPolicyVersion) {
      throw desktopError('policy_runtime_unsupported');
    }
    final rawRules = map['rules'];
    if (rawRules is! List) throw desktopError('policy_invalid');
    final rules = <PolicyRule>[];
    for (final item in rawRules) {
      if (item is! Map) throw desktopError('policy_invalid');
      rules.add(PolicyRule.fromMap(catalogMap(item)));
    }
    return RoutingPolicy(version: version, rules: rules);
  }

  /// Derives the portable `RouteOrder` from the three built-in rules.
  String get routeOrder {
    final actions = [
      for (final rule in rules)
        if (rule.kind == 'builtin') rule.action!,
    ];
    final joined = actions.join('-');
    if (actions.length != 3 || !validRouteOrders.contains(joined)) {
      throw desktopError('policy_invalid');
    }
    return joined;
  }

  Set<String> get referencedGroups => {
    for (final rule in rules)
      if (rule.target?.kind == 'group') rule.target!.groupId!,
  };

  Set<ServerRef> get referencedServers => {
    for (final rule in rules)
      if (rule.target?.kind == 'server') rule.target!.server!,
  };

  /// Materializes an initial local policy from a legacy portable Happ profile.
  static RoutingPolicy materializeFromProfile(CatalogMap profile) {
    final order =
        profile['RouteOrder'] is String &&
            validRouteOrders.contains(profile['RouteOrder'])
        ? profile['RouteOrder']! as String
        : 'block-proxy-direct';
    final rules = <PolicyRule>[
      for (final action in order.split('-'))
        PolicyRule(kind: 'builtin', action: action),
    ];
    for (final item in catalogList(profile['ManagedSources'])) {
      final dest = item['destination'] as String?;
      if (dest == 'dns') continue;
      final id = item['id'];
      if (id is! String || id.isEmpty) continue;
      final target = switch (dest) {
        'direct' => PolicyTarget.direct,
        'proxy' => PolicyTarget.proxy,
        _ => PolicyTarget.block,
      };
      rules.add(PolicyRule(kind: 'managed', sourceId: id, target: target));
    }
    return RoutingPolicy(version: routingPolicyVersion, rules: rules);
  }

  /// Duplicates this policy with fresh IDs for every custom rule while sharing groups.
  ({RoutingPolicy policy, Map<String, String> ruleIdMap}) duplicateWithFreshIds(
    String Function() nextId,
  ) {
    final idMap = <String, String>{};
    final copied = <PolicyRule>[];
    for (final rule in rules) {
      if (rule.kind == 'custom') {
        final fresh = nextId();
        idMap[rule.id!] = fresh;
        copied.add(
          PolicyRule(
            kind: 'custom',
            id: fresh,
            domains: List<String>.from(rule.domains),
            ips: List<String>.from(rule.ips),
            target: rule.target,
          ),
        );
      } else {
        copied.add(rule);
      }
    }
    return (
      policy: RoutingPolicy(version: version, rules: copied),
      ruleIdMap: idMap,
    );
  }

  CatalogMap toMap() => {
    'version': version,
    'rules': [for (final r in rules) r.toMap()],
  };
}

/// Computes a deterministic compiled dependency key covering a route's local
/// policy, managed list revisions, referenced policy groups, and every
/// transitively referenced server across all subscriptions.
String computeCompiledDependencyKey({
  required CatalogMap? route,
  required List<CatalogMap> policyGroups,
  required List<CatalogMap> sources,
}) {
  if (route == null || route['enabled'] != true || route['policy'] is! Map) {
    return '';
  }
  final policy = RoutingPolicy.fromMap(catalogMap(route['policy']));
  final groupById = {for (final g in policyGroups) g['id'] as String: g};
  final refGroupIds = policy.referencedGroups.toList()..sort();
  final refServers = <ServerRef>{...policy.referencedServers};
  final usedGroups = <CatalogMap>[];
  for (final gid in refGroupIds) {
    final g = groupById[gid];
    if (g != null) {
      usedGroups.add(g);
      for (final m in catalogList(g['members'])) {
        if (m['server'] is Map) {
          refServers.add(ServerRef.fromMap(catalogMap(m['server'])));
        }
      }
    }
  }
  final nodeIndex = <ServerRef, CatalogMap>{};
  for (final source in sources) {
    final subId = source['id'] as String?;
    if (subId == null) continue;
    for (final node in catalogList(source['nodes'])) {
      if (node['id'] case final String nid) {
        nodeIndex[ServerRef(subscriptionId: subId, nodeId: nid)] = {
          'present': true,
          'hidden': false,
          'format': node['format'],
          'configurationRevision': node['configurationRevision'] ?? node['id'],
          'ipPreference': node['ipPreference'],
          'groupOverrides': node['groupOverrides'],
          'config': _canonicalJson(node['config']),
        };
      }
    }
    for (final node in catalogList(source['hiddenNodes'] ?? const [])) {
      if (node['id'] case final String nid) {
        nodeIndex[ServerRef(subscriptionId: subId, nodeId: nid)] = {
          'present': true,
          'hidden': true,
          'format': node['format'],
          'configurationRevision': node['configurationRevision'] ?? node['id'],
        };
      }
    }
  }
  final sortedServers = refServers.toList()
    ..sort((a, b) {
      final bySub = a.subscriptionId.compareTo(b.subscriptionId);
      return bySub != 0 ? bySub : a.nodeId.compareTo(b.nodeId);
    });
  final managedRevs = <String, String>{};
  final storedRevs = catalogMap(route['managedRevisions'] ?? const {});
  final lists = catalogMap(route['lists'] ?? const {});
  final managedIds = {...storedRevs.keys, ...lists.keys}.toList()..sort();
  for (final sid in managedIds) {
    if (storedRevs[sid] case final String rev when rev.isNotEmpty) {
      managedRevs[sid] = rev;
    } else if (lists[sid] case final List items) {
      managedRevs[sid] = managedListRevision(items);
    }
  }
  return _sha256Hex(
    jsonEncode(
      _canonicalJson({
        'routeId': route['id'],
        'assetRevision': route['assetRevision'],
        'policy': policy.toMap(),
        'managedRevisions': managedRevs,
        'groups': usedGroups,
        'servers': [
          for (final srv in sortedServers)
            {
              'server': srv.toMap(),
              'state': nodeIndex[srv] ?? const {'present': false},
            },
        ],
      }),
    ),
  );
}

/// Typed Dart bridge to Rust `elarni-domain` policy FFI operations and Go
/// `libXray` policy capabilities & encrypted backup v2 calls.
abstract final class RoutingPolicyBridge {
  /// The rules of [routes], routing profiles of a catalog (null for none), as
  /// one tunnel compiles them, and the servers and groups they name, by slot.
  static CatalogMap policyPlan(
    DomainRequest domain,
    List<CatalogMap?> routes,
    List<CatalogMap> groups,
  ) {
    final plan = domain('policyPlan', _planRequest(routes, groups));
    assertPolicyVersion(plan);
    return plan;
  }

  static CatalogMap _planRequest(
    List<CatalogMap?> routes,
    List<CatalogMap> groups,
  ) => {
    'policyVersion': routingPolicyVersion,
    'routes': [
      for (final route in routes)
        {
          'profile': route?['profile'],
          'policy': route?['policy'],
          'lists': route?['lists'] ?? const <String, Object?>{},
        },
    ],
    'groups': groups,
  };

  /// Evaluates cross-source dependency impact via Rust `routingPolicyImpact`.
  static CatalogMap routingPolicyImpact(
    DomainRequest domain, {
    required int revision,
    required List<CatalogMap> policyGroups,
    required List<CatalogMap> profiles,
    List<CatalogMap> perAppTargets = const [],
    List<CatalogMap> sourceAssignments = const [],
    List<CatalogMap> policyBindings = const [],
    List<CatalogMap> mutations = const [],
  }) {
    final reply = domain('routingPolicyImpact', {
      'policyVersion': routingPolicyVersion,
      'catalog': {
        'revision': revision,
        'policyGroups': policyGroups,
        'profiles': profiles,
        'perAppTargets': perAppTargets,
        'sourceAssignments': sourceAssignments,
        'policyBindings': policyBindings,
      },
      'mutations': mutations,
    });
    assertPolicyVersion(reply);
    if (reply['revision'] != revision) {
      throw desktopError('policy_revision_conflict');
    }
    return reply;
  }

  /// Reconciles local policy fixed/managed rules and shared group members via
  /// Rust `reconcileRoutingPolicy`, after [edit], one change of them.
  static CatalogMap reconcileRoutingPolicy(
    DomainRequest domain, {
    required int revision,
    required List<CatalogMap> catalogNodes,
    required List<CatalogMap> profiles,
    required List<CatalogMap> policyGroups,
    required List<CatalogMap> bindings,
    CatalogMap? edit,
    List<CatalogMap> confirmations = const [],
  }) {
    final reply = domain('reconcileRoutingPolicy', {
      'policyVersion': routingPolicyVersion,
      'revision': revision,
      'catalogNodes': catalogNodes,
      'profiles': profiles,
      'policyGroups': policyGroups,
      'bindings': bindings,
      if (edit != null) 'edit': edit,
      if (confirmations.isNotEmpty) 'confirmations': confirmations,
    });
    assertPolicyVersion(reply);
    if (reply['revision'] != revision) {
      throw desktopError('policy_revision_conflict');
    }
    return reply;
  }

  /// The [routes] whose policies a desktop cannot run: the index of each, and
  /// the limit (`dimension`, `allowed`) that its `actual` size exceeds.
  static List<CatalogMap> routingPolicyBudget(
    DomainRequest domain,
    List<CatalogMap> routes,
    List<CatalogMap> groups,
  ) {
    final reply = domain('routingPolicyBudget', {
      ..._planRequest(routes, groups),
      'deviceClass': 'desktop',
    });
    assertPolicyVersion(reply);
    if (reply['exceeded'] is! List) {
      throw desktopError('policy_runtime_unsupported');
    }
    return catalogList(reply['exceeded']);
  }

  /// Projects a local routing profile to a safe portable Happ profile via Rust
  /// `exportRoutingProfile`. Never modifies catalog state.
  static CatalogMap exportRoutingProfile(
    DomainRequest domain, {
    required CatalogMap profile,
    CatalogMap? policy,
    Map<String, CatalogMap> managedLists = const {},
    String mode = 'preview',
    String format = 'json',
    bool acceptLoss = false,
    bool allowManagedSnapshot = false,
    bool hideUrl = false,
    List<String> restrictedUrls = const [],
  }) {
    final sanitizedManaged = <String, CatalogMap>{
      for (final MapEntry(:key, :value) in managedLists.entries)
        key: value['state'] == 'ready' && value['domains'] is List
            ? {'state': 'ready', 'domains': value['domains']}
            : const {'state': 'missing'},
    };
    final reply = domain('exportRoutingProfile', {
      'policyVersion': routingPolicyVersion,
      'profile': sanitizeHappProfileMap(profile),
      if (policy != null) 'policy': policy,
      if (sanitizedManaged.isNotEmpty) 'managedLists': sanitizedManaged,
      'mode': mode,
      'format': format,
      'acceptLoss': acceptLoss,
      'allowManagedSnapshot': allowManagedSnapshot,
      'hideUrl': hideUrl,
      if (restrictedUrls.isNotEmpty) 'restrictedUrls': restrictedUrls,
    });
    assertPolicyVersion(reply);
    if (reply['status'] is! String || reply['representable'] is! bool) {
      throw desktopError('policy_runtime_unsupported');
    }
    return reply;
  }

  /// Sanitizes a pre-export backup v2 catalog graph via Rust `sanitizeCatalogBackupV2`.
  static CatalogMap sanitizeCatalogBackupV2(
    DomainRequest domain, {
    required CatalogMap catalog,
    int policyGroupImportVersion = policyGroupImportDisabled,
  }) {
    final reply = domain('sanitizeCatalogBackupV2', {
      'catalog': catalog,
      'policyGroupImportVersion': policyGroupImportVersion,
    });
    assertBackupVersion(reply);
    if (reply['catalog'] is! Map || reply['excluded'] is! Map) {
      throw desktopError('policy_runtime_unsupported');
    }
    return reply;
  }

  /// Validates (and optionally fresh-ID remaps) a backup v2 catalog via Rust
  /// `validateCatalogBackupV2`.
  static CatalogMap validateCatalogBackupV2(
    DomainRequest domain, {
    required CatalogMap catalog,
    int policyGroupImportVersion = policyGroupImportDisabled,
    bool remapIds = false,
  }) {
    final reply = domain('validateCatalogBackupV2', {
      'catalog': catalog,
      'policyGroupImportVersion': policyGroupImportVersion,
      'remapIds': remapIds,
    });
    assertBackupVersion(reply);
    if (reply['catalog'] is! Map) {
      throw desktopError('policy_runtime_unsupported');
    }
    if (remapIds && (reply['remap'] is! Map || reply['repair'] is! Map)) {
      throw desktopError('policy_runtime_unsupported');
    }
    return reply;
  }

  /// Queries `libXray` `policyCapabilities`. Fails closed to
  /// [PolicyCapabilities.unsupported] when talking to an older helper binary.
  static Future<PolicyCapabilities> queryPolicyCapabilities(
    DesktopRequest native,
  ) async {
    try {
      final reply = await native('policyCapabilities', const {});
      return PolicyCapabilities.fromMap(reply);
    } on PlatformException catch (error) {
      if (const {
        'invalid_request',
        'unsupported_operation',
        'operation_failed',
      }.contains(error.code)) {
        return PolicyCapabilities.unsupported;
      }
      rethrow;
    }
  }
}

/// UI descriptor of a server node offered in policy server pickers across all
/// desktop OSes, carrying subscription disambiguation and target eligibility.
final class PolicyServerOption {
  const PolicyServerOption({
    required this.ref,
    required this.name,
    required this.subscriptionName,
    required this.protocol,
    this.hidden = false,
    this.eligibility = 'eligible',
  });

  final ServerRef ref;
  final String name;
  final String subscriptionName;
  final String protocol;
  final bool hidden;
  final String eligibility;

  bool get isEligible => !hidden && eligibility == 'eligible';
}

/// UTF-8 byte length of a trimmed shared server group name.
int policyGroupNameUtf8Bytes(String value) => utf8.encode(value.trim()).length;

/// Whether [value] satisfies the Plan §3.1 group name constraint (non-empty
/// trimmed, at most 128 UTF-8 bytes, no control characters).
bool isValidPolicyGroupName(String value) {
  final trimmed = value.trim();
  return trimmed.isNotEmpty &&
      utf8.encode(trimmed).length <= maxPolicyGroupNameBytes &&
      !_controlChars.hasMatch(value);
}

/// Deep JSON equality for optional [RoutingPolicy] values.
bool routingPolicyEquals(RoutingPolicy? a, RoutingPolicy? b) {
  if (identical(a, b)) return true;
  if (a == null || b == null) return false;
  return jsonEncode(a.toMap()) == jsonEncode(b.toMap());
}

/// Synchronizes non-DNS `ManagedSources[].destination` on [profile] with
/// [policy]'s managed rule targets (`direct` -> `direct`, `proxy` -> `proxy`,
/// locally bound server/group/unavailable/block -> fail-closed `block`),
/// preserving source `id`, `url`, and `matchMode`.
void syncManagedDestinationsOnProfile(
  Map<String, dynamic> profile,
  RoutingPolicy policy,
) {
  final rawSources = profile['ManagedSources'];
  if (rawSources is! List) return;
  final targets = <String, PolicyTarget>{
    for (final rule in policy.rules)
      if (rule.kind == 'managed' && rule.sourceId != null && rule.target != null)
        rule.sourceId!: rule.target!,
  };
  profile['ManagedSources'] = [
    for (final item in rawSources)
      if (item is Map)
        () {
          final copy = Map<String, dynamic>.from(item);
          final sid = copy['id'] as String?;
          if (copy['destination'] != 'dns' && sid != null) {
            if (targets[sid] case final target?) {
              copy['destination'] = switch (target.kind) {
                'direct' => 'direct',
                'proxy' => 'proxy',
                _ => 'block',
              };
            }
          }
          return copy;
        }()
      else
        item,
  ];
}
