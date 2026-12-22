// Support evidence for diagnostics bundles; pure Dart, so the headless CLI uses it too.

import 'diagnostics_allowlists.g.dart';

const supportStates = DiagnosticsAllowlists.states;

const supportIssueCodes = DiagnosticsAllowlists.desktopIssueCodes;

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
};

/// The public issue code for a native or automation error code.
String supportIssueCode(String code) => switch (code.replaceFirst(
  RegExp(r'^automation_'),
  '',
)) {
  'elevation_denied' || 'permission_denied' => 'permission_denied',
  'elevation_failed' ||
  'vpn_configuration_failed' => 'vpn_configuration_failed',
  'listener_unavailable' => 'listener_unavailable',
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
  'status_unavailable' => 'status_unavailable',
  'indeterminate' || 'healthFailure' => 'check_failed',
  'providerFailure' || 'native_unavailable' => 'provider_unavailable',
  'disconnect_timed_out' => 'disconnect_unconfirmed',
  'vpn_firewall_unavailable' => 'vpn_firewall_unavailable',
  'vpn_guard_busy' => 'vpn_guard_busy',
  'vpn_guard_stale' => 'vpn_guard_stale',
  'busy' => 'busy',
  'settings_busy_connecting' => 'settings_busy_connecting',
  'storage_busy' ||
  'storage_corrupt' ||
  'storage_conflict' ||
  'storage_unavailable' => 'storage_unavailable',
  'per_app_target_missing' => 'per_app_target_missing',
  'per_app_target_chained' => 'per_app_target_chained',
  'per_app_proxy_own_port' => 'per_app_proxy_own_port',
  'assets_missing' => 'assets_missing',
  'missing_geodata' => 'missing_geodata',
  'invalid_route_enforcement' => 'invalid_route_enforcement',
  'route_model_too_large' => 'route_model_too_large',
  'cancelled' || 'operation_cancelled' => 'cancelled',
  final wintun when wintunFailure(wintun) => wintun,
  _ => 'operation_failed',
};
