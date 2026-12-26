// Support evidence for diagnostics bundles; pure Dart, so the headless CLI uses it too.

import 'diagnostics_allowlists.g.dart';

const supportStates = DiagnosticsAllowlists.states;

const supportIssueCodes = DiagnosticsAllowlists.desktopIssueCodes;

const _policySnapshotStates = {'active', 'inactive', 'stale', 'unknown'};
const _policyStrategies = {'select', 'fallback', 'url-test'};
const _policyGroupStates = {'inactive', 'checking', 'ready', 'degraded', 'blocked'};

/// Allowlists a policy runtime/diagnostics summary so zero credentials, raw
/// server URLs, labels, domains, IPs, IDs, session tokens, or internal tags
/// can ever enter diagnostics exports or support recordings.
Map<String, Object?> redactedPolicyDiagnostics(Map<String, Object?> raw) {
  int? count(Object? v) => v is int && v >= 0 ? v : null;
  final state = raw['snapshotState'];
  final rawGroups = raw['groups'];
  final groups = <Map<String, Object?>>[];
  var blockedCount = 0;
  if (rawGroups is List) {
    for (final item in rawGroups.take(128)) {
      if (item is! Map) continue;
      final strategy = item['strategy'];
      final groupState = item['state'];
      if (!_policyStrategies.contains(strategy) ||
          !_policyGroupStates.contains(groupState)) {
        continue;
      }
      if (groupState == 'blocked') blockedCount++;
      final members = item['members'];
      final memberCount = item['memberCount'] is int
          ? count(item['memberCount']) ?? 0
          : (members is List ? members.length : 0);
      final availableCount = item['availableCount'] is int
          ? count(item['availableCount']) ?? 0
          : (members is List
                ? members
                      .whereType<Map>()
                      .where((m) => m['state'] == 'available' || m['state'] == 'active')
                      .length
                : 0);
      final reason = item['reasonCode'] ?? item['reason'];
      groups.add({
        'strategy': strategy,
        'state': groupState,
        'memberCount': memberCount,
        'availableCount': availableCount,
        if (reason is String && DiagnosticsAllowlists.policyReasonCodes.contains(reason))
          'reasonCode': reason,
      });
    }
  }
  return {
    'snapshotState': _policySnapshotStates.contains(state) ? state : 'unknown',
    'diverged': raw['diverged'] == true,
    'groupCount': count(raw['groupCount']) ?? groups.length,
    'blockedGroupCount': count(raw['blockedGroupCount']) ?? blockedCount,
    'pendingRepairCount': count(raw['pendingRepairCount']) ?? 0,
    'groups': groups,
  };
}

final _wintunFailure = RegExp(r'^vpn_wintun_failed(_\d{1,10})?$');

/// Whether [code] is the Windows helper's: Wintun, the network driver, could not
/// be loaded or its adapter created. The helper appends the Windows error number
/// (vpn_wintun_failed_126); the code stays whole, so the evidence export names it.
bool wintunFailure(String code) => _wintunFailure.hasMatch(code);

/// Allowlist support fields; do not recursively copy arbitrary runtime maps.
Map<String, Object?> connectionDiagnostics({
  required String platform,
  required String state,
  required Map<String, Object?> provider,
  required Map<String, Object?> automation,
  Iterable<String> issueCodes = const [],
  Map<String, Object?>? policy,
}) => {
  'schemaVersion': DiagnosticsAllowlists.schemaVersion,
  'platform': {'windows', 'linux'}.contains(platform) ? platform : 'macos',
  'state': supportStates.contains(state) ? state : 'unavailable',
  'endpoint': '[REDACTED]',
  'recentIssues': issueCodes
      .take(DiagnosticsAllowlists.maxRecentIssues)
      .map(
        (code) => supportIssueCodes.contains(code) || wintunFailure(code)
            ? code
            : 'operation_failed',
      )
      .toList(),
  'recovery': {
    'enabled': automation['enabled'] == true,
    'policy':
        DiagnosticsAllowlists.recoveryPolicies.contains(automation['policy'])
        ? automation['policy']
        : 'unknown',
    'pendingRetry': automation['pendingRetry'] == true,
    'exhausted': automation['exhausted'] == true,
    'pathAvailable': automation['pathAvailable'] == true,
    if (automation['attempts'] case final num value when value.isFinite)
      'attempts': value,
    'lastResult':
        DiagnosticsAllowlists.commonRecoveryStatuses.contains(
          automation['status'],
        )
        ? automation['status']
        : supportIssueCode(automation['status'] as String? ?? ''),
  },
  'provider': {
    for (final key in DiagnosticsAllowlists.providerNumericFields)
      if (provider[key] case final num value when value.isFinite) key: value,
    for (final key in DiagnosticsAllowlists.providerBoolFields)
      if (provider[key] case final bool value) key: value,
    if (provider['counters'] case final Map counters)
      'counters': {
        for (final key in DiagnosticsAllowlists.commonProviderCounterFields)
          if (counters[key] case final num value when value.isFinite)
            key: value,
      },
  },
  if (policy != null) 'policy': redactedPolicyDiagnostics(policy),
};

/// The public issue code for a native or automation error code.
String supportIssueCode(String code) => switch (code.replaceFirst(
  RegExp(r'^automation_'),
  '',
)) {
  'elevation_denied' || 'permission_denied' => 'permission_denied',
  'elevation_failed' ||
  'vpn_configuration_failed' => 'vpn_configuration_failed',
  'invalidTarget' ||
  'target_dns_failed' ||
  'resolution_failed' => 'check_target_failed',
  'endpointFailure' || 'connection_failed' => 'connection_failed',
  'unsupportedPolicy' => 'unsupported_policy',
  'exhausted' ||
  'exhaustedCandidates' ||
  'unavailableProbePath' => 'recovery_exhausted',
  'missingCredentials' || 'missing_credentials' => 'missing_credentials',
  'invalid_automation' || 'invalidConfiguration' => 'invalid_recovery',
  'unsupported_profile' ||
  'policy_group_import_disabled' ||
  'unsupported_protection' ||
  'unencrypted_server' ||
  'invalid_profile' ||
  'invalid_configuration' ||
  'invalid_settings' => 'invalid_configuration',
  'quarantine' ||
  'restorationFailed' ||
  'rollback_failed' ||
  'node_switch_restore_failed' => 'recovery_required',
  'replacementRestored' || 'node_switch_failed_restored' => 'previous_restored',
  'indeterminate' || 'healthFailure' => 'check_failed',
  'providerFailure' || 'native_unavailable' => 'provider_unavailable',
  'disconnect_timed_out' => 'disconnect_unconfirmed',
  'storage_busy' ||
  'storage_corrupt' ||
  'storage_conflict' ||
  'storage_unavailable' => 'storage_unavailable',
  'cancelled' || 'operation_cancelled' => 'cancelled',
  final known when supportIssueCodes.contains(known) => known,
  final wintun when wintunFailure(wintun) => wintun,
  _ => 'operation_failed',
};
