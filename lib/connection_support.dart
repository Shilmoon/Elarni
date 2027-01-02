import 'dart:convert';

import 'connection_diagnostics.dart';
import 'per_app_routing.dart' show perAppRuleName;
import 'platform_services.dart';
import 'strings.dart';

export 'connection_diagnostics.dart';

/// Whether storage failures are worded for Linux, whose catalog key lives in
/// the keyring, rather than Windows. The window sets it for its platform.
bool linuxStorageText = false;

/// Public support copy is selected by code, never by a native error's text.
final class ConnectionIssue {
  const ConnectionIssue(this.code, this.message, this.remedy);
  final String code, message, remedy;

  static ConnectionIssue from(Object error) {
    if (error is! PlatformException) return forCode('operation_failed');
    if (error.code == 'listener_unavailable')
      return listenerPort(error.details, error.message);
    if (error.details case final Map details) {
      final diagnostic = details['diagnostics'] is Map
          ? details['diagnostics'] as Map
          : details;
      if (diagnostic['code'] == 'target_dns_failed')
        return forCode('target_dns_failed');
      if (diagnostic['code'] == 'timeout') return forCode('healthFailure');
      if (diagnostic['httpStatus'] case final num status when status != 0)
        return forCode('invalidTarget');
    }
    // The rules whose per-app server is gone, or connects through another
    // server, when the backend names them.
    if (error.details case final List rules
        when rules.isNotEmpty && rules.every((rule) => rule is String)) {
      final apps = rules.cast<String>().map(perAppRuleName).toSet().join(', ');
      switch (error.code) {
        case 'per_app_target_missing':
          return ConnectionIssue(
            error.code,
            l10n.issuePerAppTargetMissingNamed(apps),
            l10n.issuePerAppTargetMissingRemedy,
          );
        case 'per_app_target_chained':
          return ConnectionIssue(
            error.code,
            l10n.issuePerAppTargetChainedNamed(apps),
            l10n.issuePerAppTargetChainedRemedy,
          );
        case 'per_app_proxy_own_port':
          return ConnectionIssue(
            error.code,
            l10n.perAppTargetOwnPort(apps),
            '',
          );
      }
    }
    return forCode(error.code);
  }

  static ConnectionIssue forCode(String code) {
    final issue = supportIssueCode(code);
    final (message, remedy) = switch (issue) {
      'permission_denied' => (
        l10n.issuePermissionDenied,
        l10n.issuePermissionDeniedRemedy,
      ),
      'vpn_configuration_failed' => (
        l10n.issueVpnConfigurationFailed,
        l10n.issueVpnConfigurationFailedRemedy,
      ),
      'listener_unavailable' => (
        l10n.issueListenerUnavailable,
        l10n.issueListenerUnavailableRemedy,
      ),
      'check_target_failed' => (
        l10n.issueCheckTargetFailed,
        l10n.issueCheckTargetFailedRemedy,
      ),
      'connection_failed' => (
        l10n.issueConnectionFailed,
        l10n.issueConnectionFailedRemedy,
      ),
      'unsupported_policy' => (
        l10n.issueUnsupportedPolicy,
        l10n.issueUnsupportedPolicyRemedy,
      ),
      'recovery_exhausted' => (
        l10n.issueRecoveryExhausted,
        l10n.issueRecoveryExhaustedRemedy,
      ),
      'missing_credentials' => (
        l10n.issueMissingCredentials,
        l10n.issueMissingCredentialsRemedy,
      ),
      'invalid_recovery' => (
        l10n.issueInvalidRecovery,
        l10n.issueInvalidRecoveryRemedy,
      ),
      // macOS refuses a server the Strict kill switch cannot carry (a DNS
      // tunnel) before anything starts, as the iPhone does.
      'invalid_configuration' when code == 'unsupported_protection' => (
        l10n.issueUnsupportedProtection,
        l10n.issueUnsupportedProtectionRemedy,
      ),
      'invalid_configuration' => (
        l10n.issueInvalidConfiguration,
        l10n.issueInvalidConfigurationRemedy,
      ),
      'recovery_required' => (
        l10n.issueRecoveryRequired,
        l10n.issueRecoveryRequiredRemedy,
      ),
      'previous_restored' => (
        l10n.issuePreviousRestored,
        l10n.issuePreviousRestoredRemedy,
      ),
      'status_unavailable' => (
        l10n.issueStatusUnavailable,
        l10n.issueStatusUnavailableRemedy,
      ),
      'check_failed' => (l10n.issueCheckFailed, l10n.issueCheckFailedRemedy),
      'provider_unavailable' => (
        l10n.issueProviderUnavailable,
        l10n.issueProviderUnavailableRemedy,
      ),
      'disconnect_unconfirmed' => (
        l10n.issueDisconnectUnconfirmed,
        l10n.issueDisconnectUnconfirmedRemedy,
      ),
      'vpn_firewall_unavailable' => (
        l10n.issueVpnFirewallUnavailable,
        l10n.issueVpnFirewallUnavailableRemedy,
      ),
      'vpn_guard_busy' => (
        l10n.issueVpnGuardBusy,
        l10n.issueVpnGuardBusyRemedy,
      ),
      'vpn_guard_stale' => (
        l10n.issueVpnGuardStale,
        l10n.issueVpnGuardStaleRemedy,
      ),
      'internet_blocked' => (
        l10n.issueInternetBlocked,
        l10n.issueInternetBlockedRemedy,
      ),
      'busy' => (l10n.issueBusy, l10n.issueBusyRemedy),
      // A start can go on failing, so waiting may not be enough (macOS).
      'settings_busy_connecting' => (
        l10n.issueSettingsBusyConnecting,
        l10n.issueSettingsBusyConnectingRemedy,
      ),
      // One support code for diagnostics, but each failure needs its own
      // step: another copy holds the data, it cannot be read again (Reset),
      // or the disk or keyring failed.
      'storage_unavailable' => switch (code) {
        'storage_busy' => (l10n.issueStorageBusy, l10n.issueStorageBusyRemedy),
        'storage_corrupt' => (
          l10n.issueStorageCorrupt,
          l10n.issueStorageCorruptRemedy,
        ),
        _ => (
          l10n.issueStorageUnavailable,
          linuxStorageText
              ? l10n.issueStorageUnavailableLinuxRemedy
              : l10n.issueStorageUnavailableRemedy,
        ),
      },
      'per_app_target_missing' => (
        l10n.issuePerAppTargetMissing,
        l10n.issuePerAppTargetMissingRemedy,
      ),
      'per_app_target_chained' => (
        l10n.issuePerAppTargetChained,
        l10n.issuePerAppTargetChainedRemedy,
      ),
      'per_app_proxy_own_port' => (l10n.proxyIsOwnPort, ''),
      'assets_missing' => (
        l10n.issueAssetsMissing,
        l10n.issueAssetsMissingRemedy,
      ),
      'missing_geodata' => (
        l10n.issueMissingGeodata,
        l10n.issueMissingGeodataRemedy,
      ),
      'invalid_route_enforcement' => (
        l10n.issueInvalidRouteEnforcement,
        l10n.issueInvalidRouteEnforcementRemedy,
      ),
      'route_model_too_large' => (
        l10n.issueRouteModelTooLarge,
        l10n.issueRouteModelTooLargeRemedy,
      ),
      'policy_invalid' => (l10n.policyErrorInvalid, ''),
      'policy_reference_missing' => (l10n.policyErrorReferenceMissing, ''),
      'policy_identity_changed' => (l10n.policyErrorIdentityChanged, ''),
      'policy_target_chained' => (l10n.policyErrorTargetChained, ''),
      'policy_target_ambiguous' => (l10n.policyErrorTargetAmbiguous, ''),
      'policy_group_cycle' => (l10n.policyErrorGroupCycle, ''),
      'policy_group_empty' => (l10n.policyGroupEmptyError, ''),
      'policy_group_in_use' => (l10n.policyErrorGroupInUse, ''),
      'policy_member_unavailable' => (l10n.policyErrorMemberUnavailable, ''),
      'policy_strategy_unsupported' => (l10n.policyErrorStrategyUnsupported, ''),
      'policy_budget_exceeded' => (l10n.policyErrorBudgetExceeded, ''),
      'policy_assets_missing' => (l10n.policyErrorAssetsMissing, ''),
      'policy_dns_conflict' => (l10n.policyErrorDnsConflict, ''),
      'policy_runtime_unsupported' => (l10n.policyErrorRuntimeUnsupported, ''),
      'policy_revision_conflict' => (l10n.policyErrorRevisionConflict, ''),
      'policy_session_changed' => (l10n.policyErrorSessionChanged, ''),
      'routing_export_not_representable' => (
        l10n.policyErrorExportNotRepresentable,
        '',
      ),
      'cancelled' => (l10n.issueCancelled, l10n.issueCancelledRemedy),
      _ when wintunFailure(issue) => (
        l10n.issueWintunFailed,
        l10n.issueWintunFailedRemedy,
      ),
      _ => (l10n.issueOperationFailed, l10n.issueOperationFailedRemedy),
    };
    return ConnectionIssue(issue, message, remedy);
  }

  /// A local proxy port that could not be used: [port] when the platform
  /// names it, and [reason] 'reserved' when Windows refused it as reserved or
  /// held by another program for itself. Without a port (an older backend)
  /// the text is the generic one.
  static ConnectionIssue listenerPort(Object? port, Object? reason) =>
      switch (port) {
        final int port => ConnectionIssue(
          'listener_unavailable',
          reason == 'reserved'
              ? l10n.issueListenerPortReserved(port)
              : l10n.issueListenerPortUnavailable(port),
          // Each text says what to do.
          '',
        ),
        _ => forCode('listener_unavailable'),
      };

  String get description => remedy.isEmpty ? message : '$message $remedy';
}

/// The text for a failure [code], or null for a code without one of its own:
/// the generic connection text would misname a settings or download failure.
String? failureText(String code) => switch (code) {
  // Download failures that name no provider; the others need its name.
  'fetch_failed' => l10n.failureFetchText,
  'dns_failed' => l10n.failureDnsText,
  _ when supportIssueCode(code) != 'operation_failed' =>
    ConnectionIssue.forCode(code).description,
  _ => null,
};

/// What the desktop backend's notice code says. macOS sends text it worded
/// itself through the same listener, which is shown as it is.
String listenerNotice(String value) {
  if (value.contains('\n')) {
    final parts = value.split('\n'), out = [for (final p in parts) _listenerNoticeLine(p)];
    return out.indexed.any((e) => e.$2 != parts[e.$1]) ? out.join(' ') : value;
  }
  return _listenerNoticeLine(value);
}

String _listenerNoticeLine(String value) {
  const unsetProxy = 'system_proxy_not_set:';
  if (value.startsWith(unsetProxy)) {
    final port = int.tryParse(value.substring(unsetProxy.length));
    return port == null ? value : l10n.systemProxyNotSet(port);
  }
  // Another VPN on this machine, by the name the core read from the system.
  for (final (prefix, text) in [
    ('other_vpn_blocked:', l10n.otherVpnBlocked),
    ('other_vpn_full_tunnel:', l10n.otherVpnFullTunnel),
  ]) {
    if (value.startsWith(prefix) && value.length > prefix.length)
      return text(value.substring(prefix.length));
  }
  for (final (prefix, text) in [
    ('per_app_target_chained_kept:', l10n.perAppTargetChainedKeptNamed),
    ('per_app_target_chained:', l10n.perAppTargetChainedNamed),
  ]) {
    if (value.startsWith(prefix)) {
      final raw = value.substring(prefix.length);
      try {
        final decoded = raw.isEmpty ? null : jsonDecode(raw);
        if (decoded is List && decoded.isNotEmpty && decoded.every((r) => r is String && r.isNotEmpty))
          return text(decoded.cast<String>().map(perAppRuleName).toSet().join(', '));
      } on Object {}
      return value;
    }
  }
  return switch (value) {
    'other_vpn_strict' => l10n.otherVpnStrict,
    'links_failed' => l10n.clientLinksNotHandled,
    'link_failed' => l10n.clientLinkNotImported,
    'no_selected_subscription' => l10n.selectServerFirstRoutingLink,
    'scheduled_refresh_failed' => l10n.scheduledRefreshFailed,
    'scheduled_refresh_needs_review' => l10n.scheduledRefreshNeedsReview,
    'per_app_target_missing' => l10n.perAppTargetGoneKept,
    'per_app_target_gone' => l10n.perAppTargetGone,
    'per_app_target_chained_kept' => l10n.perAppTargetChainedKept,
    'per_app_target_chained' => l10n.perAppTargetChained,
    'per_app_target_unresolved' => l10n.perAppTargetUnresolved,
    'selected_server_replaced' => l10n.selectedServerReplaced,
    'managed_list_missing' => l10n.managedListMissing,
    'connection_stopped' => l10n.connectionStoppedUnexpectedly,
    'connection_stopped_blocked' => l10n.connectionStoppedBlocked,
    'connection_stopped_proxy_blocked' => l10n.connectionStoppedProxyBlocked,
    'connection_stopped_repair' => l10n.connectionStoppedRepair,
    'vpn_dns_release_failed' => l10n.windowsDnsNotRestored,
    'system_proxy_restore_failed' => l10n.systemProxyNotRestored,
    'system_proxy_changed' => l10n.systemProxyChanged,
    'system_proxy_taken' => l10n.systemProxyTaken,
    _ => failureText(value) ?? value,
  };
}
