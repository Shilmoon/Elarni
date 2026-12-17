import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' show sha256;

import 'desktop_catalog.dart';
import 'domain_ffi.dart';
import 'platform_services.dart';
import 'src/generated/elarni_ffi.g.dart';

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
const int maxPolicyTotalMemberships = 1024;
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

enum PolicyValidationMode {
  userEdit('userEdit'),
  trustedRepair('trustedRepair');

  const PolicyValidationMode(this.wire);
  final String wire;
}

final _controlChars = RegExp(r'[\x00-\x1f\x7f]');
final _whitespaceChars = RegExp(r'\s');
final _hexDigest64 = RegExp(r'^[0-9a-f]{64}$');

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

bool isValidIdentityDigest(Object? value) =>
    value is String && _hexDigest64.hasMatch(value);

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
  int? policyGroupImportVersion,
}) {
  if (backupCatalogContainsPolicyGroups(backupCatalog) &&
      !checkpoint.policyGroupsEnabled) {
    throw desktopError('policy_runtime_unsupported');
  }
  if (backupCatalogContainsFixedPolicy(backupCatalog) &&
      !checkpoint.fixedTargetsEnabled) {
    throw desktopError('policy_runtime_unsupported');
  }
  final effectiveImportCap =
      policyGroupImportVersion ?? checkpoint.policyGroupImportReleaseCap;
  final subs = backupCatalog['subscriptions'];
  if (subs is List) {
    for (final sub in subs) {
      if (sub is! Map) continue;
      for (final key in const ['nodes', 'hiddenNodes']) {
        final nodes = sub[key];
        if (nodes is! List) continue;
        for (final node in nodes) {
          if (node is Map && node['config'] != null) {
            validateImportedPolicyGroups(
              node['config'],
              policyGroupImportVersion: effectiveImportCap,
            );
          }
        }
      }
    }
  }
}

const String policyGroupImportRefusalMarker = 'policy_group_import_disabled';

/// Whether [error] represents a capability-disabled F7 Clash policy group
/// refusal that must leave persisted catalog state completely untouched.
bool isPolicyGroupImportRefusal(PlatformException error) =>
    error.code == 'unsupported_profile' &&
    error.details == policyGroupImportRefusalMarker;

PlatformException _policyGroupImportRefused() => PlatformException(
  code: 'unsupported_profile',
  message: desktopError('unsupported_profile').message,
  details: policyGroupImportRefusalMarker,
);

/// Whether [message] matches a real Go `libXray` F7 capability/group refusal.
bool isDisabledClashPolicyGroupErrorMessage(String? message) {
  if (message == null || message.isEmpty) return false;
  final lower = message.toLowerCase();
  if (lower.contains('unsupported clash group') ||
      lower.contains('clash automatic group') ||
      lower.contains('clash group') ||
      lower.contains('invalid or unsupported elarnigroups') ||
      lower.contains('unsupported policygroupimportversion') ||
      lower.contains('clash_probe_url_consent_required') ||
      lower.contains('automatic group')) {
    return true;
  }
  const topPrefix = 'unsupported clash top-level field ';
  final idx = lower.indexOf(topPrefix);
  if (idx >= 0) {
    final field = lower
        .substring(idx + topPrefix.length)
        .trim()
        .split(RegExp(r'[\s:]'))
        .first;
    if (const {
      'policygroupimportversion',
      'allowbuiltinprobesubstitution',
      'elarnipolicy',
      'policymanifest',
      'proxy-providers',
      'rule-providers',
    }.contains(field)) {
      return true;
    }
  }
  return false;
}

String _foldPolicyText(String input) {
  final sb = StringBuffer();
  for (final unit in input.codeUnits) {
    switch (unit) {
      case 0x017F: // Latin small letter long s
        sb.writeCharCode(0x73);
      case 0x212A: // Kelvin sign
        sb.writeCharCode(0x6B);
      case 0x0130:
      case 0x0131:
        sb.writeCharCode(0x69);
      default:
        sb.write(String.fromCharCode(unit).toLowerCase());
    }
  }
  return sb.toString();
}

String _decodeJsonUnicodeEscapes(String raw) {
  if (!raw.contains(r'\u') && !raw.contains(r'\U')) return raw;
  return raw.replaceAllMapped(RegExp(r'\\u([0-9a-fA-F]{4})'), (m) {
    final code = int.tryParse(m.group(1)!, radix: 16);
    return code == null ? m.group(0)! : String.fromCharCode(code);
  });
}

bool _jsonHasDisabledGroupOrForgedCap(Object? node) {
  if (node is List) {
    return node.any(_jsonHasDisabledGroupOrForgedCap);
  }
  if (node is! Map) return false;
  for (final MapEntry(:key, :value) in node.entries) {
    if (key is String) {
      final folded = _foldPolicyText(key);
      if (const {
        'policygroupimportversion',
        'allowbuiltinprobesubstitution',
        'clashgroupimport',
        'elarnipolicy',
        'policymanifest',
        'proxy-providers',
        'rule-providers',
      }.contains(folded)) {
        return true;
      }
      if (folded == 'elarnigroups') {
        if (value is! List) return true;
        for (final entry in value) {
          if (entry is! Map) return true;
          String? groupType;
          for (final MapEntry(key: ek, value: ev) in entry.entries) {
            if (ek is String && _foldPolicyText(ek) == 'type') {
              groupType = ev is String ? _foldPolicyText(ev) : null;
              break;
            }
          }
          if (groupType != 'select') return true;
        }
      }
    }
    if (_jsonHasDisabledGroupOrForgedCap(value)) return true;
  }
  return false;
}

/// Escape-aware detection of disabled F7 automatic Clash policy-group or forged
/// capability payloads in raw, JSON (`\uXXXX`-escaped), YAML, or Base64-encoded
/// feed text and headers when `importClientProfiles` refuses it.
bool looksLikeDisabledClashPolicyGroupInput(
  String text, {
  CatalogMap? headers,
}) {
  bool matchesText(String raw) {
    final trimmed = raw.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        if (_jsonHasDisabledGroupOrForgedCap(jsonDecode(trimmed))) return true;
      } on Object {
        // Fall through to escape-decoded text inspection for malformed JSON.
      }
    }
    final normalized = _foldPolicyText(_decodeJsonUnicodeEscapes(raw));
    if (normalized.contains('policygroupimportversion') ||
        normalized.contains('allowbuiltinprobesubstitution') ||
        normalized.contains('clashgroupimport') ||
        normalized.contains('elarnipolicy') ||
        normalized.contains('policymanifest') ||
        RegExp(r'(^|\n|\{|,)\s*"?(proxy-providers|rule-providers)"?\s*:')
            .hasMatch(normalized)) {
      return true;
    }
    final hasAutoType = RegExp(
      r'\b(url-test|fallback|load-balance|relay)\b',
    ).hasMatch(normalized);
    if (!hasAutoType) return false;
    return normalized.contains('proxy-groups') ||
        normalized.contains('elarnigroups');
  }

  if (headers != null) {
    for (final MapEntry(:key, :value) in headers.entries) {
      final lk = _foldPolicyText(key);
      if (lk.contains('policygroupimportversion') ||
          lk.contains('allowbuiltinprobesubstitution') ||
          lk.contains('clashgroupimport')) {
        return true;
      }
      if (value is String && matchesText(value)) return true;
    }
  }
  if (matchesText(text)) return true;
  final trimmed = text.trim();
  if (trimmed.length >= 16 &&
      RegExp(r'^[A-Za-z0-9+/_-]+=*$').hasMatch(trimmed)) {
    try {
      final padded = trimmed.replaceAll('-', '+').replaceAll('_', '/');
      final rem = padded.length % 4;
      final normalized = rem == 0 ? padded : '$padded${'=' * (4 - rem)}';
      final decoded = utf8.decode(base64.decode(normalized), allowMalformed: true);
      if (matchesText(decoded)) return true;
    } on Object {
      // Not valid base64 text.
    }
  }
  return false;
}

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

/// Validates provider-local `elarniGroups` against the host-computed trusted F7
/// capability (`policyGroupImportVersion`). Rejects automatic Clash group types
/// (`fallback`/`url-test`) while disabled (`0`) and any unknown group type.
void validateImportedPolicyGroups(
  Object? config, {
  required int policyGroupImportVersion,
}) {
  if (policyGroupImportVersion != policyGroupImportDisabled &&
      policyGroupImportVersion != policyGroupImportV1) {
    throw desktopError('policy_runtime_unsupported');
  }
  if (config is! Map) return;
  bool hasForgedKey(Object? node, {String field = '', bool nested = false}) {
    if (node is Map) {
      if (field == 'headers') return false;
      for (final MapEntry(:key, :value) in node.entries) {
        final rawKey = key.toString();
        if (!nested && (rawKey == 'remarks' || rawKey == 'name')) continue;
        final folded = rawKey.toLowerCase();
        if (!nested && folded == 'inbounds') continue;
        if (folded == 'policygroupimportversion' ||
            folded == 'allowbuiltinprobesubstitution' ||
            folded == 'clashgroupimport') {
          return true;
        }
        if (hasForgedKey(
          value,
          field: folded == 'headers' ? 'headers' : '',
          nested: true,
        )) {
          return true;
        }
      }
      return false;
    }
    if (node is List) {
      return node.any((e) => hasForgedKey(e, field: field, nested: true));
    }
    return false;
  }

  if (hasForgedKey(config)) throw _policyGroupImportRefused();
  if (!config.containsKey('elarniGroups')) return;
  final rawGroups = config['elarniGroups'];
  if (rawGroups == null) return;
  if (rawGroups is! List) throw desktopError('unsupported_profile');
  for (final item in rawGroups) {
    if (item is! Map) throw desktopError('unsupported_profile');
    final type = item['type'];
    if (type is! String) throw desktopError('unsupported_profile');
    if (type == 'select') continue;
    if (type == 'fallback' || type == 'url-test') {
      if (policyGroupImportVersion < policyGroupImportV1) {
        throw _policyGroupImportRefused();
      }
      continue;
    }
    throw desktopError('unsupported_profile');
  }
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

  void validate(
    PolicyValidationMode mode, {
    Map<ServerRef, ({bool hidden, String eligibility})>? nodes,
  }) {
    _validateId(id);
    _validateGroupName(name);
    if (members.length > maxPolicyGroupMembers) {
      throw desktopError('policy_budget_exceeded');
    }
    if (members.isEmpty && mode == PolicyValidationMode.userEdit) {
      throw desktopError('policy_group_empty');
    }
    if (blockedReason != null && mode == PolicyValidationMode.userEdit) {
      throw desktopError('policy_invalid');
    }
    final memberIds = <String>{};
    final servers = <ServerRef>{};
    for (final member in members) {
      if (!memberIds.add(member.id) || !servers.add(member.server)) {
        throw desktopError('policy_invalid');
      }
      if (nodes != null) {
        _validateServerEligibility(member.server, nodes);
      }
    }
    if (strategy == 'select') {
      if (selectedMemberId != null && blockedReason != null) {
        throw desktopError('policy_invalid');
      }
      if (selectedMemberId != null) {
        if (!memberIds.contains(selectedMemberId)) {
          throw desktopError('policy_member_unavailable');
        }
      } else if (blockedReason == null) {
        throw desktopError('policy_invalid');
      }
    } else {
      if (selectedMemberId != null) throw desktopError('policy_invalid');
      if (blockedReason != null && members.isNotEmpty) {
        throw desktopError('policy_invalid');
      }
    }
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

void _validateServerEligibility(
  ServerRef server,
  Map<ServerRef, ({bool hidden, String eligibility})> nodes,
) {
  final info = nodes[server];
  if (info == null || info.hidden) {
    throw desktopError('policy_reference_missing');
  }
  switch (info.eligibility) {
    case 'eligible':
      return;
    case 'chained':
      throw desktopError('policy_target_chained');
    case 'ambiguous':
      throw desktopError('policy_target_ambiguous');
    case 'groupCycle':
      throw desktopError('policy_group_cycle');
    case 'identityChanged':
      throw desktopError('policy_identity_changed');
    default:
      throw desktopError('policy_invalid');
  }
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

  void validate(
    PolicyValidationMode mode, {
    Set<String>? groupIds,
    Map<ServerRef, ({bool hidden, String eligibility})>? nodes,
  }) {
    if (kind == 'unavailable' && mode == PolicyValidationMode.userEdit) {
      throw desktopError('policy_invalid');
    }
    if (kind == 'group' && groupIds != null && !groupIds.contains(groupId)) {
      throw desktopError('policy_reference_missing');
    }
    if (kind == 'server' && nodes != null) {
      _validateServerEligibility(server!, nodes);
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

  static bool _isUnchangedSiblingRule(
    PolicyRule rule,
    RoutingPolicy? previousPolicy,
  ) {
    if (previousPolicy == null) return false;
    return switch (rule.kind) {
      'custom' => previousPolicy.rules.any(
        (prev) =>
            prev.kind == 'custom' &&
            prev.id == rule.id &&
            prev.target == rule.target &&
            jsonEncode(prev.domains) == jsonEncode(rule.domains) &&
            jsonEncode(prev.ips) == jsonEncode(rule.ips),
      ),
      'managed' => previousPolicy.rules.any(
        (prev) =>
            prev.kind == 'managed' &&
            prev.sourceId == rule.sourceId &&
            prev.target == rule.target,
      ),
      _ => false,
    };
  }

  void validate(
    PolicyValidationMode mode, {
    Set<String>? groupIds,
    Set<String> blockedGroupIds = const {},
    Map<ServerRef, ({bool hidden, String eligibility})>? nodes,
    Set<String>? routingManagedIds,
    Set<String>? dnsManagedIds,
    RoutingPolicy? previousPolicy,
  }) {
    if (version != routingPolicyVersion) {
      throw desktopError('policy_runtime_unsupported');
    }
    if (rules.length > maxPolicyRules) {
      throw desktopError('policy_budget_exceeded');
    }
    final builtins = <String>{};
    final customIds = <String>{};
    final managedIds = <String>{};
    for (final rule in rules) {
      final unchangedSibling =
          mode == PolicyValidationMode.userEdit &&
          _isUnchangedSiblingRule(rule, previousPolicy);
      void validateRuleTarget(PolicyTarget target) {
        if (unchangedSibling && target.kind == 'unavailable') {
          target.validate(
            PolicyValidationMode.trustedRepair,
            groupIds: groupIds,
            nodes: nodes,
          );
          return;
        }
        if (mode == PolicyValidationMode.userEdit &&
            target.kind == 'group' &&
            blockedGroupIds.contains(target.groupId) &&
            !unchangedSibling) {
          throw desktopError('policy_group_empty');
        }
        target.validate(mode, groupIds: groupIds, nodes: nodes);
      }

      switch (rule.kind) {
        case 'builtin':
          if (!builtins.add(rule.action!)) throw desktopError('policy_invalid');
        case 'custom':
          if (!customIds.add(rule.id!)) throw desktopError('policy_invalid');
          validateRuleTarget(rule.target!);
        case 'managed':
          final sid = rule.sourceId!;
          if (!managedIds.add(sid)) throw desktopError('policy_invalid');
          if (dnsManagedIds != null && dnsManagedIds.contains(sid)) {
            throw desktopError('policy_invalid');
          }
          if (routingManagedIds != null && !routingManagedIds.contains(sid)) {
            throw desktopError('policy_reference_missing');
          }
          validateRuleTarget(rule.target!);
      }
    }
    if (builtins.length != 3) throw desktopError('policy_invalid');
    if (routingManagedIds != null &&
        routingManagedIds.any((id) => !managedIds.contains(id))) {
      throw desktopError('policy_invalid');
    }
  }

  CatalogMap toMap() => {
    'version': version,
    'rules': [for (final r in rules) r.toMap()],
  };
}

/// Validates a full catalog list of shared [PolicyGroup]s against Plan §3.1 caps.
/// Groups whose IDs appear in [trustedRepairGroupIds] are validated as unchanged
/// previously trusted sibling repair groups so repairing one group does not fail
/// on an untouched sibling repair group.
List<PolicyGroup> validatePolicyGroups(
  List<CatalogMap> rawGroups,
  PolicyValidationMode mode, {
  Map<ServerRef, ({bool hidden, String eligibility})>? nodes,
  Set<String> trustedRepairGroupIds = const {},
}) {
  if (rawGroups.length > maxPolicyGroups) {
    throw desktopError('policy_budget_exceeded');
  }
  final groups = <PolicyGroup>[];
  final ids = <String>{};
  var totalMemberships = 0;
  for (final raw in rawGroups) {
    final group = PolicyGroup.fromMap(raw);
    if (!ids.add(group.id)) throw desktopError('policy_invalid');
    totalMemberships += group.members.length;
    if (totalMemberships > maxPolicyTotalMemberships) {
      throw desktopError('policy_budget_exceeded');
    }
    final isTrustedSibling = trustedRepairGroupIds.contains(group.id);
    final groupMode = isTrustedSibling
        ? PolicyValidationMode.trustedRepair
        : mode;
    group.validate(
      groupMode,
      nodes: isTrustedSibling ? null : nodes,
    );
    groups.add(group);
  }
  return groups;
}

/// Validates a closed [TrackedBinding] list stored privately on catalog v2.
void validateTrackedBindings(List<CatalogMap> rawBindings) {
  final seen = <String>{};
  for (final binding in rawBindings) {
    _expectClosedKeys(binding, const {
      'locator',
      'evidence',
      'pending',
      'wasSelected',
      'memberIndex',
    });
    if (binding['locator'] is! Map || binding['evidence'] is! Map) {
      throw desktopError('policy_invalid');
    }
    final loc = catalogMap(binding['locator']);
    final kind = loc['kind'];
    if (kind == 'customRule') {
      _expectClosedKeys(loc, const {'kind', 'profileId', 'ruleId'});
      _validateId(loc['profileId']);
      _validateId(loc['ruleId']);
    } else if (kind == 'managedRule') {
      _expectClosedKeys(loc, const {'kind', 'profileId', 'sourceId'});
      _validateId(loc['profileId']);
      _validateId(loc['sourceId']);
    } else if (kind == 'groupMember') {
      _expectClosedKeys(loc, const {'kind', 'groupId', 'memberId'});
      _validateId(loc['groupId']);
      _validateId(loc['memberId']);
    } else {
      throw desktopError('policy_invalid');
    }
    if (!seen.add(jsonEncode(_canonicalJson(loc)))) {
      throw desktopError('policy_invalid');
    }
    final ev = catalogMap(binding['evidence']);
    _expectClosedKeys(ev, const {
      'server',
      'identityDigest',
      'stableIdentityDigest',
      'label',
    });
    if (ev['server'] is! Map ||
        !isValidIdentityDigest(ev['identityDigest']) ||
        !isValidIdentityDigest(ev['stableIdentityDigest'])) {
      throw desktopError('policy_invalid');
    }
    ServerRef.fromMap(catalogMap(ev['server']));
    if (binding.containsKey('pending') && binding['pending'] != null) {
      if (binding['pending'] is! Map) throw desktopError('policy_invalid');
      final pending = catalogMap(binding['pending']);
      _expectClosedKeys(pending, const {
        'candidateServer',
        'candidateIdentityDigest',
        'candidateStableIdentityDigest',
        'reason',
        'detectedRevision',
        'candidateLabel',
      });
      if (pending['candidateServer'] is! Map ||
          !isValidIdentityDigest(pending['candidateIdentityDigest']) ||
          !isValidIdentityDigest(pending['candidateStableIdentityDigest']) ||
          pending['detectedRevision'] is! int ||
          (pending['detectedRevision']! as int) < 0) {
        throw desktopError('policy_invalid');
      }
      ServerRef.fromMap(catalogMap(pending['candidateServer']));
    }
  }
}

/// Computes Rust-compatible secret-free SHA-256 exact and stable identity digests
/// for a server node config. Uses Rust `catalogIdentity`/`catalogStableIdentity`
/// while preserving `elarniGroups[].selected` to match `effective_node_identity`.
({String identityDigest, String stableIdentityDigest})
computeNodeIdentityDigests(DomainRequest domain, CatalogMap config) {
  Object? restoreSelected(String canonicalJsonText) {
    final decoded = jsonDecode(canonicalJsonText);
    if (decoded is Map && config['elarniGroups'] is List) {
      final rawGroups = config['elarniGroups']! as List;
      final outGroups = decoded['elarniGroups'];
      if (outGroups is List && outGroups.length == rawGroups.length) {
        for (var i = 0; i < rawGroups.length; i++) {
          final src = rawGroups[i], dst = outGroups[i];
          if (src is Map && dst is Map && src['selected'] is String) {
            dst['selected'] = src['selected'];
          }
        }
      }
    }
    return _canonicalJson(decoded);
  }

  String identityText;
  String stableText;
  try {
    identityText = domain('catalogIdentity', config)['identity']! as String;
  } on Object {
    identityText = DesktopCatalog.identity(config);
  }
  try {
    stableText = domain('catalogStableIdentity', config)['identity']! as String;
  } on Object {
    stableText = identityText;
  }
  return (
    identityDigest: _sha256Hex(jsonEncode(restoreSelected(identityText))),
    stableIdentityDigest: _sha256Hex(jsonEncode(restoreSelected(stableText))),
  );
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
  /// Validates a portable profile and local routing policy draft against catalog
  /// metadata and managed lists via Rust `routingOverview` (`policyVersion: 1`)
  /// plus strict closed DTO checks. Always asserts `policyVersion == 1`.
  static CatalogMap validateRoutingPolicy(
    DomainRequest domain, {
    required CatalogMap profile,
    required RoutingPolicy policy,
    required List<CatalogMap> servers,
    required List<PolicyGroup> groups,
    Map<String, CatalogMap> managedLists = const {},
    PolicyValidationMode mode = PolicyValidationMode.userEdit,
    RoutingPolicy? previousPolicy,
    String? draftRevision,
    String? assetRevision,
  }) {
    final routingManagedIds = <String>{};
    final dnsManagedIds = <String>{};
    for (final src in catalogList(profile['ManagedSources'])) {
      final sid = src['id'] as String?;
      if (sid == null) continue;
      if (src['destination'] == 'dns') {
        dnsManagedIds.add(sid);
      } else {
        routingManagedIds.add(sid);
      }
    }
    final nodeMap = <ServerRef, ({bool hidden, String eligibility})>{};
    for (final srv in servers) {
      if (srv['server'] is Map) {
        nodeMap[ServerRef.fromMap(catalogMap(srv['server']))] = (
          hidden: srv['hidden'] == true,
          eligibility: srv['eligibility'] as String? ?? 'eligible',
        );
      }
    }
    final groupIds = {for (final g in groups) g.id};
    final blockedGroupIds = {
      for (final g in groups)
        if (g.isRepairBlocked) g.id,
    };
    policy.validate(
      mode,
      groupIds: groupIds,
      blockedGroupIds: blockedGroupIds,
      nodes: nodeMap,
      routingManagedIds: routingManagedIds,
      dnsManagedIds: dnsManagedIds,
      previousPolicy: previousPolicy,
    );
    // Dart's `policy.validate` already enforced strict `userEdit` rules for all
    // new/modified rules while permitting unchanged previously trusted sibling
    // repair states. When the validated catalog carries over such sibling
    // repair states (unchanged unavailable rules or untouched repair-blocked
    // groups), ask Rust `routingOverview` to analyze the graph in
    // `trustedRepair` mode so it does not reject those untouched siblings.
    final hasCarriedRepairState =
        mode == PolicyValidationMode.userEdit &&
        (blockedGroupIds.isNotEmpty ||
            (previousPolicy != null &&
                policy.rules.any(
                  (r) =>
                      r.target?.kind == 'unavailable' ||
                      (r.target?.kind == 'group' &&
                          blockedGroupIds.contains(r.target?.groupId)),
                )));
    final wireMode = hasCarriedRepairState
        ? PolicyValidationMode.trustedRepair
        : mode;
    final reply = domain('routingOverview', {
      'policyVersion': routingPolicyVersion,
      'profile': jsonEncode(profile),
      'policy': policy.toMap(),
      'catalog': {
        'servers': servers,
        'groups': [for (final g in groups) g.toMap()],
      },
      if (managedLists.isNotEmpty) 'managedLists': managedLists,
      'validationMode': wireMode.wire,
      if (draftRevision != null) 'draftRevision': draftRevision,
      if (assetRevision != null) 'assetRevision': assetRevision,
    });
    assertPolicyVersion(reply);
    if (reply['schemaVersion'] != 1) {
      throw desktopError('policy_runtime_unsupported');
    }
    return {
      'policyVersion': routingPolicyVersion,
      'policy': policy.toMap(),
      'routeOrder': policy.routeOrder,
      'warnings': reply['warnings'] ?? const <Object?>[],
      'overlaps': reply['overlaps'] ?? const <Object?>[],
      'assets': reply['assets'] ?? const <String, Object?>{},
      'cacheKey': reply['cacheKey'],
    };
  }

  /// Resolves a profile + local policy + shared groups into a deterministic
  /// `RouteModelV2`, reachable slot maps, `PolicyRoutingRuntime`, and dependency sets.
  static CatalogMap resolveRoutingPolicy(
    DomainRequest domain, {
    required CatalogMap profile,
    required CatalogMap baseRouteModel,
    required RoutingPolicy policy,
    required int revision,
    required List<PolicyGroup> groups,
    required List<CatalogMap> servers,
    required Map<ServerRef, CatalogMap> serverConfigs,
    required Map<ServerRef, String?> serverIpPreferences,
    Map<String, List<Object?>> managedLists = const {},
    PolicyValidationMode mode = PolicyValidationMode.trustedRepair,
    String budgetClass = 'desktop',
  }) {
    final managedInput = <String, CatalogMap>{
      for (final src in catalogList(profile['ManagedSources']))
        if (src['id'] case final String sid)
          sid: managedLists.containsKey(sid)
              ? {'state': 'ready', 'domains': managedLists[sid]}
              : const {'state': 'missing'},
    };
    validateRoutingPolicy(
      domain,
      profile: profile,
      policy: policy,
      servers: servers,
      groups: groups,
      managedLists: managedInput,
      mode: mode,
    );
    // Fail closed when any declared managed source lacks validated list data
    // (distinct from a validated empty list, which is present in managedLists).
    for (final src in catalogList(profile['ManagedSources'])) {
      if (src['id'] case final String sid when !managedLists.containsKey(sid)) {
        throw desktopError('policy_assets_missing');
      }
    }
    final groupById = {for (final g in groups) g.id: g};
    final serverSlots = <ServerRef>[];
    final serverSlotByRef = <ServerRef, int>{};
    int internServer(ServerRef ref) =>
        serverSlotByRef.putIfAbsent(ref, () {
          final slot = serverSlots.length;
          serverSlots.add(ref);
          return slot;
        });

    final groupSlots = <String>[];
    final groupSlotById = <String, int>{};
    final runtimeGroups = <CatalogMap>[];
    int internGroup(String gid) =>
        groupSlotById.putIfAbsent(gid, () {
          final group = groupById[gid];
          if (group == null) throw desktopError('policy_reference_missing');
          final slot = groupSlots.length;
          groupSlots.add(gid);
          final memberSlots = <int>[];
          int? selectedSlot;
          for (var i = 0; i < group.members.length; i++) {
            final member = group.members[i];
            memberSlots.add(internServer(member.server));
            if (group.selectedMemberId == member.id) selectedSlot = i;
          }
          runtimeGroups.add({
            'slot': slot,
            'strategy': group.strategy,
            'members': memberSlots,
            if (selectedSlot != null) 'selected': selectedSlot,
          });
          return slot;
        });

    CatalogMap resolveTarget(PolicyTarget target) => switch (target.kind) {
      'block' || 'direct' || 'proxy' => {'kind': target.kind},
      'server' => {'kind': 'server', 'slot': internServer(target.server!)},
      'group' => {'kind': 'group', 'slot': internGroup(target.groupId!)},
      'unavailable' => {'kind': 'unavailable', 'reason': target.reason},
      _ => throw desktopError('policy_invalid'),
    };

    final v2Rules = <CatalogMap>[];
    for (var i = 0; i < policy.rules.length; i++) {
      final rule = policy.rules[i];
      switch (rule.kind) {
        case 'builtin':
          final action = rule.action!;
          final sitesKey = switch (action) {
            'block' => 'BlockSites',
            'direct' => 'DirectSites',
            _ => 'ProxySites',
          };
          final ipKey = switch (action) {
            'block' => 'BlockIp',
            'direct' => 'DirectIp',
            _ => 'ProxyIp',
          };
          final domains = List<String>.from(
            profile[sitesKey] as List? ?? const [],
          );
          final ips = List<String>.from(profile[ipKey] as List? ?? const []);
          if (domains.isEmpty && ips.isEmpty) continue;
          v2Rules.add({
            'id': 'builtin:$action',
            'target': {'kind': action},
            'domains': domains,
            'ips': ips,
            'origin': {'kind': 'builtin', 'action': action, 'index': i},
          });
        case 'custom':
          v2Rules.add({
            'id': rule.id,
            'target': resolveTarget(rule.target!),
            'domains': rule.domains,
            'ips': rule.ips,
            'origin': {'kind': 'custom', 'index': i},
          });
        case 'managed':
          final sid = rule.sourceId!;
          if (!managedLists.containsKey(sid)) {
            throw desktopError('policy_assets_missing');
          }
          final domains = List<String>.from(managedLists[sid]!);
          if (domains.isEmpty) continue;
          v2Rules.add({
            'id': 'managed:$sid',
            'target': resolveTarget(rule.target!),
            'domains': domains,
            'ips': const <String>[],
            'origin': {'kind': 'managed', 'sourceId': sid, 'index': i},
          });
      }
    }
    final runtimeServers = <CatalogMap>[];
    for (var slot = 0; slot < serverSlots.length; slot++) {
      final ref = serverSlots[slot];
      final cfg = serverConfigs[ref];
      if (cfg == null) throw desktopError('policy_reference_missing');
      final pref = serverIpPreferences[ref];
      runtimeServers.add({
        'slot': slot,
        'server': cfg,
        if (pref != null && pref != 'inherit') 'preferredIp': pref,
      });
    }
    final routesV2 = <String, Object?>{
      'version': routeModelV2Version,
      'rules': v2Rules,
      if (baseRouteModel['dnsServers'] != null)
        'dnsServers': baseRouteModel['dnsServers'],
      if (baseRouteModel['staticHosts'] != null)
        'staticHosts': baseRouteModel['staticHosts'],
      'fallbackAction': baseRouteModel['fallbackAction'] ?? 'proxy',
      if (baseRouteModel['domainStrategy'] != null)
        'domainStrategy': baseRouteModel['domainStrategy'],
      if (baseRouteModel['fakeDns'] != null)
        'fakeDns': baseRouteModel['fakeDns'],
      if (baseRouteModel['dnsPolicy'] != null)
        'dnsPolicy': baseRouteModel['dnsPolicy'],
    };
    final policyRouting = <String, Object?>{
      'version': routingPolicyVersion,
      'revision': revision,
      'budgetClass': budgetClass,
      if (runtimeServers.isNotEmpty) 'servers': runtimeServers,
      if (runtimeGroups.isNotEmpty) 'groups': runtimeGroups,
    };
    return {
      'policyVersion': routingPolicyVersion,
      'routesV2': routesV2,
      'policyRouting': policyRouting,
      'serverSlots': [for (final s in serverSlots) s.toMap()],
      'groupSlots': groupSlots,
    };
  }

  /// Evaluates cross-source dependency impact via Rust `routingPolicyImpact`.
  static CatalogMap routingPolicyImpact(
    DomainRequest domain, {
    required int revision,
    required List<CatalogMap> policyGroups,
    required List<CatalogMap> profiles,
    required List<CatalogMap> perAppTargets,
    required List<CatalogMap> sourceAssignments,
    required CatalogMap mutation,
  }) {
    final reply = domain('routingPolicyImpact', {
      'policyVersion': routingPolicyVersion,
      'catalog': {
        'revision': revision,
        'policyGroups': policyGroups,
        'profiles': profiles,
        'perAppTargets': perAppTargets,
        'sourceAssignments': sourceAssignments,
      },
      'mutation': mutation,
    });
    assertPolicyVersion(reply);
    if (reply['revision'] != revision) {
      throw desktopError('policy_revision_conflict');
    }
    return reply;
  }

  /// Reconciles local policy fixed/managed rules and shared group members via
  /// Rust `reconcileRoutingPolicy`.
  static CatalogMap reconcileRoutingPolicy(
    DomainRequest domain, {
    required int revision,
    required List<CatalogMap> catalogNodes,
    required List<CatalogMap> profiles,
    required List<CatalogMap> policyGroups,
    required List<CatalogMap> bindings,
    List<CatalogMap> restoreRemaps = const [],
    List<CatalogMap> confirmations = const [],
  }) {
    final reply = domain('reconcileRoutingPolicy', {
      'policyVersion': routingPolicyVersion,
      'revision': revision,
      'catalogNodes': catalogNodes,
      'profiles': profiles,
      'policyGroups': policyGroups,
      'bindings': bindings,
      if (restoreRemaps.isNotEmpty) 'restoreRemaps': restoreRemaps,
      if (confirmations.isNotEmpty) 'confirmations': confirmations,
    });
    assertPolicyVersion(reply);
    if (reply['revision'] != revision) {
      throw desktopError('policy_revision_conflict');
    }
    return reply;
  }

  /// Evaluates device-class policy admission budget via Rust `routingPolicyBudget`.
  static CatalogMap routingPolicyBudget(
    DomainRequest domain, {
    String deviceClass = 'desktop',
    bool policyActive = true,
    CatalogMap? primaryConfig,
    CatalogMap? effectiveRouteModel,
    List<CatalogMap> directPolicyServers = const [],
    List<CatalogMap> reachableGroups = const [],
    List<CatalogMap> policyServers = const [],
    List<CatalogMap> helpers = const [],
    CatalogMap? baseConfig,
    int? baseOutbounds,
    int requiredAdditionalPhysicalEndpoints = 0,
  }) {
    final reply = domain('routingPolicyBudget', {
      'policyVersion': routingPolicyVersion,
      'deviceClass': deviceClass,
      'policyActive': policyActive,
      if (primaryConfig != null) 'primaryConfig': primaryConfig,
      if (effectiveRouteModel != null)
        'effectiveRouteModel': effectiveRouteModel,
      if (directPolicyServers.isNotEmpty)
        'directPolicyServers': directPolicyServers,
      if (reachableGroups.isNotEmpty) 'reachableGroups': reachableGroups,
      if (policyServers.isNotEmpty) 'policyServers': policyServers,
      if (helpers.isNotEmpty) 'helpers': helpers,
      if (baseConfig != null) 'baseConfig': baseConfig,
      if (baseOutbounds != null) 'baseOutbounds': baseOutbounds,
      if (requiredAdditionalPhysicalEndpoints > 0)
        'requiredAdditionalPhysicalEndpoints':
            requiredAdditionalPhysicalEndpoints,
    });
    assertPolicyVersion(reply);
    if (reply['admitted'] is! bool) {
      throw desktopError('policy_runtime_unsupported');
    }
    return reply;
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

  /// Seals a normalized, validated backup v2 DTO via `libXray` `sealCatalogBackupV2`.
  static Future<CatalogMap> sealCatalogBackupV2(
    DesktopRequest native, {
    required CatalogMap catalog,
    required String password,
    int policyGroupImportVersion = policyGroupImportDisabled,
  }) async {
    final CatalogMap reply;
    try {
      reply = await native('sealCatalogBackupV2', {
        'catalog': catalog,
        'password': password,
        'policyGroupImportVersion': policyGroupImportVersion,
      });
    } on PlatformException catch (error) {
      if (const {
        'invalid_request',
        'unsupported_operation',
      }.contains(error.code)) {
        throw desktopError('policy_runtime_unsupported');
      }
      rethrow;
    }
    assertBackupVersion(reply);
    if (reply['text'] is! String || (reply['text']! as String).isEmpty) {
      throw desktopError('policy_runtime_unsupported');
    }
    return reply;
  }

  /// Opens an authenticated v1 or v2 encrypted backup envelope via `libXray`
  /// `openCatalogBackupV2`.
  static Future<CatalogMap> openCatalogBackupV2(
    DesktopRequest native, {
    required String text,
    required String password,
    int policyGroupImportVersion = policyGroupImportDisabled,
    bool remapIds = false,
  }) async {
    final CatalogMap reply;
    try {
      reply = await native('openCatalogBackupV2', {
        'text': text,
        'password': password,
        'policyGroupImportVersion': policyGroupImportVersion,
        'remapIds': remapIds,
      });
    } on PlatformException catch (error) {
      if (const {
        'invalid_request',
        'unsupported_operation',
      }.contains(error.code)) {
        throw desktopError('policy_runtime_unsupported');
      }
      rethrow;
    }
    final version = reply['version'];
    if ((version != 1 && version != catalogBackupVersionV2) ||
        reply['catalog'] is! Map) {
      throw desktopError('policy_runtime_unsupported');
    }
    return reply;
  }
}

/// Maps Rust FFI policy & backup v2 errors to stable Plan §3.8 error codes.
/// Returns `null` for non-policy operations so legacy mappings remain intact.
String? mapPolicyDomainError(String operation, Object error) {
  const policyOps = {
    'routingPolicyImpact',
    'reconcileRoutingPolicy',
    'routingPolicyBudget',
    'exportRoutingProfile',
    'sanitizeCatalogBackupV2',
    'validateCatalogBackupV2',
  };
  if (error is! ElarniDomainFailure) {
    return policyOps.contains(operation) ? 'policy_invalid' : null;
  }
  final msg = error.message;
  const policyVersionedOps = {
    ...policyOps,
    'compileProfile',
    'prepareConfig',
    'subscriptionMerge',
    'routingOverview',
    'routingCheck',
  };
  if (error.status == ELARNI_STATUS_UNSUPPORTED_VERSION &&
      policyVersionedOps.contains(operation)) {
    return 'policy_runtime_unsupported';
  }
  if (policyErrorCodes.contains(msg)) return msg;
  if (msg.startsWith('routing profile is not representable')) {
    return 'routing_export_not_representable';
  }
  if (msg.contains('limit exceeded:') || msg.contains('policy budget')) {
    return 'policy_budget_exceeded';
  }
  if (msg.startsWith('missing policy reference:')) {
    return 'policy_reference_missing';
  }
  if (msg.startsWith('policy member is unavailable:')) {
    return 'policy_member_unavailable';
  }
  if (operation == 'sanitizeCatalogBackupV2' ||
      operation == 'validateCatalogBackupV2') {
    return 'invalid_backup';
  }
  if (policyOps.contains(operation)) return 'policy_invalid';
  if (msg.startsWith('invalid policy field:')) return 'policy_invalid';
  return null;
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

/// Detects standalone target eligibility from a raw Xray node config map,
/// matching `DesktopCatalog.nodeEligibility` (rejects `dialerProxy`, ECH
/// sockopt, split-HTTP/xhttp download `dialerProxy`, `proxySettings.tag`,
/// multi-outbound ambiguity, balancers, and non-`select` groups).
String detectPolicyNodeEligibility(
  Map<String, Object?> config, {
  String format = 'xrayProfile',
}) => DesktopCatalog.nodeEligibility({'format': format, 'config': config});
