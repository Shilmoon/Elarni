// Support evidence for diagnostics bundles; pure Dart, so the headless CLI uses it too.

const supportStates = {
  'disconnected',
  'prepared',
  'preparing',
  'connecting',
  'connected',
  'disconnecting',
  'reasserting',
  'reconnecting',
  'invalid',
  'failed',
  'unavailable',
};

const supportIssueCodes = {
  'permission_denied',
  'vpn_configuration_failed',
  'listener_unavailable',
  'check_target_failed',
  'connection_failed',
  'unsupported_policy',
  'recovery_exhausted',
  'missing_credentials',
  'invalid_recovery',
  'invalid_configuration',
  'recovery_required',
  'previous_restored',
  'status_unavailable',
  'check_failed',
  'provider_unavailable',
  'disconnect_unconfirmed',
  'cancelled',
  'operation_failed',
  'export_failed',
  'busy',
  'settings_busy_connecting',
  'storage_unavailable',
  'vpn_firewall_unavailable',
  'vpn_guard_busy',
  'vpn_guard_stale',
  'per_app_target_missing',
  'assets_missing',
  'missing_geodata',
  'per_app_target_chained',
  'per_app_proxy_own_port',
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
  'policy_revision_conflict',
  'policy_session_changed',
  'routing_export_not_representable',
};

const _policySnapshotStates = {'active', 'inactive', 'stale', 'unknown'};
const _policyStrategies = {'select', 'fallback', 'url-test'};
const _policyGroupStates = {'inactive', 'checking', 'ready', 'degraded', 'blocked'};
const _policyReasonCodes = {
  'missing',
  'identity_changed',
  'identityChanged',
  'unsupported_chain',
  'unsupportedChain',
  'excluded',
  'unprepared',
  'probe_failed',
  'no_available_member',
  'blocked',
  'offline',
  'unknown',
};

/// Allowlists a policy runtime/diagnostics summary so zero credentials, raw
/// server URLs, labels, domains, IPs, IDs, session tokens, or internal tags
/// can ever enter diagnostics exports or support recordings.
Map<String, Object?> redactedPolicyDiagnostics(Map<String, Object?> raw) {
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
      int nonNeg(Object? v) => v is int && v >= 0 ? v : 0;
      final members = item['members'];
      final memberCount = item['memberCount'] is int
          ? nonNeg(item['memberCount'])
          : (members is List ? members.length : 0);
      final availableCount = item['availableCount'] is int
          ? nonNeg(item['availableCount'])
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
        if (reason is String && _policyReasonCodes.contains(reason))
          'reasonCode': reason,
      });
    }
  }
  final groupCount = raw['groupCount'] is int && (raw['groupCount']! as int) >= 0
      ? raw['groupCount']! as int
      : groups.length;
  final blockedGroupCount =
      raw['blockedGroupCount'] is int && (raw['blockedGroupCount']! as int) >= 0
      ? raw['blockedGroupCount']! as int
      : blockedCount;
  final pendingRepairCount =
      raw['pendingRepairCount'] is int && (raw['pendingRepairCount']! as int) >= 0
      ? raw['pendingRepairCount']! as int
      : 0;
  return {
    'snapshotState': _policySnapshotStates.contains(state) ? state : 'unknown',
    'diverged': raw['diverged'] == true,
    'groupCount': groupCount,
    'blockedGroupCount': blockedGroupCount,
    'pendingRepairCount': pendingRepairCount,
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
  'schemaVersion': 2,
  'platform': {'windows', 'linux'}.contains(platform) ? platform : 'macos',
  'state': supportStates.contains(state) ? state : 'unavailable',
  'endpoint': '[REDACTED]',
  'recentIssues': issueCodes
      .take(8)
      .map(
        (code) => supportIssueCodes.contains(code) || wintunFailure(code)
            ? code
            : 'operation_failed',
      )
      .toList(),
  'recovery': {
    'enabled': automation['enabled'] == true,
    'policy':
        {
          'fixed',
          'orderedFallback',
          'lowestLatency',
        }.contains(automation['policy'])
        ? automation['policy']
        : 'unknown',
    'pendingRetry': automation['pendingRetry'] == true,
    'exhausted': automation['exhausted'] == true,
    'pathAvailable': automation['pathAvailable'] == true,
    if (automation['attempts'] case final num value when value.isFinite)
      'attempts': value,
    'lastResult':
        const {
          'healthy',
          'recovered',
          'selected',
          'disabled',
          'stopped',
          'waitingForPath',
          'offline',
          'sleeping',
          'replacing',
          'intentRequired',
          'connectedUnchecked',
        }.contains(automation['status'])
        ? automation['status']
        : supportIssueCode(automation['status'] as String? ?? ''),
  },
  'provider': {
    for (final key in const [
      'generation',
      'uptimeSeconds',
      'uplinkBytes',
      'downlinkBytes',
      'txBytes',
      'rxBytes',
      'tcpConnections',
      'udpConnections',
      'memoryBytes',
    ])
      if (provider[key] case final num value when value.isFinite) key: value,
    for (final key in const ['metricsAvailable', 'resourceRecoveryRequired'])
      if (provider[key] case final bool value) key: value,
    if (provider['counters'] case final Map counters)
      'counters': {
        for (final key in const [
          'uplinkBytes',
          'downlinkBytes',
          'packetsIn',
          'packetsOut',
          'activeTcpSessions',
          'activeUdpSessions',
          'heapAllocBytes',
          'memoryLimitBytes',
        ])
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
  'policy_invalid' => 'policy_invalid',
  'policy_reference_missing' => 'policy_reference_missing',
  'policy_identity_changed' => 'policy_identity_changed',
  'policy_target_chained' => 'policy_target_chained',
  'policy_target_ambiguous' => 'policy_target_ambiguous',
  'policy_group_cycle' => 'policy_group_cycle',
  'policy_group_empty' => 'policy_group_empty',
  'policy_group_in_use' => 'policy_group_in_use',
  'policy_member_unavailable' => 'policy_member_unavailable',
  'policy_strategy_unsupported' => 'policy_strategy_unsupported',
  'policy_budget_exceeded' => 'policy_budget_exceeded',
  'policy_assets_missing' => 'policy_assets_missing',
  'policy_dns_conflict' => 'policy_dns_conflict',
  'policy_runtime_unsupported' => 'policy_runtime_unsupported',
  'policy_revision_conflict' => 'policy_revision_conflict',
  'policy_session_changed' => 'policy_session_changed',
  'routing_export_not_representable' => 'routing_export_not_representable',
  'cancelled' || 'operation_cancelled' => 'cancelled',
  final wintun when wintunFailure(wintun) => wintun,
  _ => 'operation_failed',
};
