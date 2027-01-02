// The rows of each Settings category. They are lists rather than widgets:
// [ElarniSettings] lays the rows out and [settingSearchResults] filters them.
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'desktop_integration.dart';
import 'elarni_widgets.dart';
import 'routing_overview.dart' show customDnsSummary;
import 'server_locations.dart';
import 'strings.dart';
import 'tunnel_channel.dart';

/// Waits for a [DesktopIntegration.update], which publishes its own error.
typedef SaveDesktop = Future<void> Function(Future<void> update);

/// A setting's title and where it is: a Settings category, or a view of the
/// Routing page.
typedef SettingPlace = ({
  String title,
  SettingsCategory? category,
  int? routingTab,
});

/// Where a setting of [TunnelSettings.resetSettings] is; null for one that this
/// version does not show.
SettingPlace? settingPlace(String name) {
  SettingPlace row(SettingsCategory category, String title) =>
      (title: title, category: category, routingTab: null);
  SettingPlace route(int tab, String title) =>
      (title: title, category: null, routingTab: tab);
  return switch (name) {
    'onDemandEnabled' => row(.general, l10n.onDemand),
    'connectOnUntrustedWiFi' => row(.general, l10n.connectOnUntrustedWifi),
    'trustedWiFiNetworks' => row(.general, l10n.trustedWifiNetworks),
    'disconnectOnSleep' => row(.general, l10n.disconnectOnSleep),
    'subscriptionAutoUpdateHours' => row(
      .general,
      l10n.subscriptionAutoUpdateHours,
    ),
    'xrayTunEnabled' => row(.connection, 'Xray TUN'),
    'includeAllNetworks' => row(.connection, l10n.killSwitch),
    'profilePreferredIP' => row(.connection, l10n.defaultIpType),
    'preferredIP' => row(.connection, l10n.shareLinkServers),
    'httpInboundEnabled' => row(.connection, l10n.httpInbound),
    'socksPort' || 'httpPort' => row(.connection, l10n.socksAndHttpPorts),
    'inboundCredentialRef' => row(.connection, l10n.proxyLogin),
    'inboundAuthEnabled' => row(.connection, l10n.requireProxyAuth),
    'allowLAN' => row(.connection, l10n.allowLan),
    'customDNS' => row(.dns, l10n.customDns),
    'resolveServer' => row(.dns, l10n.resolveServerBeforeConnecting),
    'fragmentationEnabled' => row(.advanced, l10n.fragmentationOptions),
    'muxEnabled' => row(.advanced, l10n.enableDefaultVlessMux),
    'tlsFingerprint' => row(.advanced, l10n.tlsFingerprint),
    'memoryLimitMB' => row(.advanced, l10n.xrayMemoryLimit),
    'idleTimeoutSeconds' => row(.advanced, l10n.connectionIdleTimeout),
    'tcpMaxConnections' => row(.advanced, l10n.tcpMaxConnections),
    'udpMaxConnections' => row(.advanced, l10n.udpMaxConnections),
    'sniffingEnabled' => row(.advanced, l10n.enableSniffing),
    'monitoringEnabled' => row(.advanced, l10n.showMonitoringOnMain),
    'recordDiagnostics' => row(.advanced, l10n.recordConnectionDiagnostics),
    'logLevel' => row(.system, l10n.logLevelSetting),
    'perAppMode' => route(1, l10n.perAppRouting),
    'includedRoutes' => route(2, l10n.includedRoutes),
    'excludedRoutes' => route(2, l10n.excludedRoutes),
    'enforceRoutes' => route(2, l10n.enforceTunnelRoutes),
    'hideVPNIcon' => route(2, l10n.compatibilityRouteExclusions),
    _ => null,
  };
}

/// The rows several categories are made of: [save] stores a changed setting,
/// and nothing can change while [busy].
final class SettingsRows {
  const SettingsRows({required this.busy, required this.save});

  final bool busy;
  final Future<void> Function(TunnelSettings) save;

  Widget toggle(
    String title,
    bool value,
    TunnelSettings Function(bool) update, {
    String? help,
    Future<void> Function(TunnelSettings)? save,
  }) => ElarniSwitchTile(
    title: help == null ? Text(title) : ElarniHelpLabel(title, help: help),
    value: value,
    onChanged: busy ? null : (enabled) => (save ?? this.save)(update(enabled)),
  );

  Widget numberSetting(
    String title,
    int value,
    List<int> choices,
    TunnelSettings Function(int) update, {
    String? help,
  }) => ElarniSelectTile(
    title: help == null ? Text(title) : ElarniHelpLabel(title, help: help),
    trailing: ElarniSelect<int>(
      key: ValueKey('setting:$title'),
      value: value,
      items: [
        for (final choice in (<int>{...choices, value}.toList()..sort()))
          DropdownMenuItem(
            value: choice,
            child: Text(choice == 0 ? l10n.automatic : '$choice'),
          ),
      ],
      onChanged: busy
          ? null
          : (choice) {
              if (choice != null) save(update(choice));
            },
    ),
  );

  Widget section(String title) => ElarniSettingsSection(title);

  Widget action({
    required Widget title,
    Widget? subtitle,
    required String label,
    required VoidCallback? onPressed,
  }) => ElarniSelectTile(
    title: title,
    subtitle: subtitle,
    onTap: onPressed,
    trailing: OutlinedButton(onPressed: onPressed, child: Text(label)),
  );

  Widget errorNotice(String text) => Padding(
    padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
    child: DetailNotice(
      icon: CupertinoIcons.exclamationmark_triangle,
      title: text,
      warning: true,
    ),
  );
}

/// Settings > General.
final class GeneralSettings {
  const GeneralSettings({
    required this.tiles,
    required this.desktopCore,
    required this.platformName,
    required this.current,
    required this.desktop,
    required this.systemInfo,
    required this.systemBusy,
    required this.systemError,
    required this.automation,
    required this.selectedNode,
    required this.updateTile,
    required this.saveDesktop,
    required this.onRecovery,
    required this.onTrustedWiFi,
    required this.onLaunchAtLogin,
    required this.onUpdateFeed,
  });

  final SettingsRows tiles;
  final bool desktopCore;
  final String platformName;

  /// Read again by every tap: the settings may have changed since the last frame.
  final TunnelSettings Function() current;
  final DesktopIntegration desktop;
  final Map<String, Object?> systemInfo;
  final bool systemBusy;
  final String? systemError;
  final Map<String, Object?> automation;
  final SubscriptionNode? selectedNode;

  /// The available, staged or installed update; null without one.
  final Widget? updateTile;
  final SaveDesktop saveDesktop;
  final VoidCallback onRecovery;
  final VoidCallback onTrustedWiFi;
  final Future<void> Function({bool? launchAtLogin, bool launchHidden})
  onLaunchAtLogin;
  final VoidCallback onUpdateFeed;

  TunnelSettings get settings => current();

  List<Widget> rows(BuildContext context) {
    // "Launch app at login" shows it on, and "Start hidden in the tray" (the menu
    // bar on macOS) can change, alike.
    final loginOn = const [
      'enabled',
      'requiresApproval',
    ].contains(systemInfo['launchAtLoginStatus']);
    return [
      ElarniSelectTile(
        title: Text(l10n.language),
        trailing: ElarniSelect<String>(
          key: const Key('language'),
          value: desktop.language,
          items: [
            for (final language in DesktopIntegration.languages)
              DropdownMenuItem(
                value: language,
                // Each language in its own words, so a reader of either finds it.
                child: Text(
                  language == 'system'
                      ? l10n.followSystem
                      : lookupAppLocalizations(Locale(language)).languageName,
                ),
              ),
          ],
          onChanged: !desktop.available || desktop.saving
              ? null
              : (value) {
                  if (value != null) saveDesktop(desktop.update(language: value));
                },
        ),
      ),
      tiles.section(l10n.settingsConnection),
      tiles.action(
        label: l10n.edit,
        title: Text(l10n.connectionRecovery),
        subtitle: Text(
          selectedNode == null
              ? l10n.recoverySelectServerFirst
              : automation['enabled'] != true
              ? l10n.recoveryOffSummary
              : automation['policy'] == 'fixed'
              ? l10n.recoveryFixedSummary
              : l10n.recoveryBackupsSummary,
        ),
        onPressed: tiles.busy || selectedNode == null ? null : onRecovery,
      ),
      // Windows and Linux always reconnect until Stop, as On Demand did.
      if (!desktopCore)
        tiles.toggle(
          l10n.onDemand,
          settings.onDemandEnabled,
          (value) => settings.copyWith(onDemandEnabled: value),
          help: l10n.onDemandMacHelp,
        ),
      tiles.toggle(
        l10n.connectOnUntrustedWifi,
        settings.connectOnUntrustedWiFi,
        (value) => settings.copyWith(connectOnUntrustedWiFi: value),
        help: desktopCore
            ? l10n.untrustedWifiDesktopHelp
            : l10n.untrustedWifiMacHelp,
      ),
      tiles.action(
        label: l10n.edit,
        title: Text(l10n.trustedWifiNetworks),
        subtitle: Text(
          settings.trustedWiFiNetworks.isEmpty
              ? l10n.noTrustedWifi
              : settings.trustedWiFiNetworks.join(', '),
        ),
        onPressed: tiles.busy ? null : onTrustedWiFi,
      ),
      if (settings.connectOnUntrustedWiFi) ...[
        if (automation['wifi'] == 'locationDenied')
          ListTile(subtitle: Text(l10n.windowsWifiLocationHelp)),
        if (automation['wifi'] == 'nameUnreadable')
          ListTile(subtitle: Text(l10n.linuxWifiNameHelp)),
      ],
      ElarniSwitchTile(
        title: Text(l10n.launchAtLogin),
        subtitle: Text(switch (systemInfo['launchAtLoginStatus']) {
          'enabled' => l10n.loginRegistered,
          'requiresApproval' => l10n.loginApprovalRequired,
          'notRegistered' => l10n.loginNotRegistered,
          'notFound' => l10n.loginServiceNotFound,
          _ => l10n.loginStateUnavailable,
        }),
        value: loginOn,
        onChanged: systemBusy
            ? null
            : (value) => onLaunchAtLogin(launchAtLogin: value),
      ),
      // The login entry carries the choice on Windows and Linux; macOS keeps it
      // beside its login item, which tells the app it started it.
      ElarniSwitchTile(
        title: Text(
          desktopCore ? l10n.startHiddenInTray : l10n.startHiddenInMenuBar,
        ),
        value: systemInfo['launchHidden'] == true,
        onChanged: systemBusy || !loginOn
            ? null
            : (value) =>
                  onLaunchAtLogin(launchAtLogin: true, launchHidden: value),
      ),
      if (systemError != null) tiles.errorNotice(systemError!),
      // macOS: the host keeps both, as a Cmd-drag out of the menu bar
      // removes the icon.
      if (desktop.appPresence case final presence?) ...[
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.showMenuBarIcon,
            help: l10n.showMenuBarIconHelp,
          ),
          value: presence.menuBarIcon,
          onChanged: (value) => desktop.setAppPresence(menuBarIcon: value),
        ),
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.hideDockWhenClosed,
            help: l10n.hideDockWhenClosedHelp,
          ),
          value: presence.hideDockWhenClosed,
          onChanged: (value) =>
              desktop.setAppPresence(hideDockWhenClosed: value),
        ),
      ],
      tiles.toggle(
        l10n.disconnectOnSleep,
        settings.disconnectOnSleep,
        (value) => settings.copyWith(disconnectOnSleep: value),
        help: desktopCore
            ? l10n.disconnectsWhenSleeps(platformName)
            : l10n.macDisconnectsWhenSleeping,
      ),
      tiles.section(l10n.subscriptions),
      tiles.numberSetting(
        l10n.subscriptionAutoUpdateHours,
        settings.subscriptionAutoUpdateHours,
        const [1, 2, 4, 6, 12, 24, 48, 168],
        (value) => settings.copyWith(subscriptionAutoUpdateHours: value),
        help: l10n.subscriptionAutoUpdateHelp,
      ),
      ElarniSwitchTile(
        title: ElarniHelpLabel(
          l10n.subscriptionExpiryReminders,
          help: l10n.subscriptionExpiryRemindersHelp,
        ),
        value: desktop.expiryReminders,
        onChanged: !desktop.available || desktop.saving
            ? null
            : (value) => saveDesktop(desktop.update(expiryReminders: value)),
      ),
      if (desktop.available)
        ElarniSelectTile(
          title: Text(l10n.serverOrder),
          trailing: ElarniSelect<String>(
            value: desktop.sort,
            items: [
              DropdownMenuItem(
                value: 'provider',
                child: Text(l10n.providerOrder),
              ),
              DropdownMenuItem(
                value: 'alphabet',
                child: Text(l10n.alphabetical),
              ),
              DropdownMenuItem(
                value: 'latency',
                child: Text(l10n.lowestLatency),
              ),
            ],
            onChanged: desktop.saving
                ? null
                : (value) {
                    if (value != null) saveDesktop(desktop.update(sort: value));
                  },
          ),
        ),
      if (desktop.available)
        ElarniSwitchTile(
          title: Text(l10n.favoritesFirst),
          value: desktop.favoritesFirst,
          onChanged: desktop.saving
              ? null
              : (value) => saveDesktop(desktop.update(favoritesFirst: value)),
        ),
      if (desktop.available) ...[
        tiles.section(l10n.updates),
        tiles.action(
          title: ElarniHelpLabel(l10n.updateFeed, help: l10n.updateFeedHelp),
          subtitle: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                desktop.updateFeedURL.isEmpty
                    ? l10n.off
                    : desktop.updateFeedURL,
              ),
              if (desktop.updateFeedURL.isNotEmpty &&
                  desktop.updateChecked != null &&
                  desktop.availableUpdate == null)
                Text(
                  desktop.updateChecked!.read
                      ? l10n.upToDate
                      : l10n.feedUnreadable,
                ),
            ],
          ),
          label: l10n.edit,
          onPressed: desktop.saving ? null : onUpdateFeed,
        ),
        ?updateTile,
        // Only where the core can replace this install.
        if (desktop.updateSupport != null)
          ElarniSwitchTile(
            title: ElarniHelpLabel(l10n.autoUpdate, help: l10n.autoUpdateHelp),
            subtitle: desktop.updateFeedURL.isEmpty
                ? Text(l10n.autoUpdateNeedsFeed)
                : null,
            value: desktop.updateFeedURL.isNotEmpty && desktop.autoUpdate,
            onChanged: desktop.saving || desktop.updateFeedURL.isEmpty
                ? null
                : (value) => saveDesktop(desktop.update(autoUpdate: value)),
          ),
      ],
      if (desktop.error != null) tiles.errorNotice(desktop.error!),
    ];
  }
}

/// Settings > Appearance.
final class AppearanceSettings {
  const AppearanceSettings({
    required this.tiles,
    required this.desktop,
    required this.saveDesktop,
  });

  final SettingsRows tiles;
  final DesktopIntegration desktop;
  final SaveDesktop saveDesktop;

  List<Widget> rows(BuildContext context) => [
    ElarniSelectTile(
      title: Text(l10n.theme),
      trailing: ElarniSelect<ThemeMode>(
        value: desktop.theme,
        items: [
          DropdownMenuItem(
            value: ThemeMode.system,
            child: Text(l10n.followSystem),
          ),
          DropdownMenuItem(value: ThemeMode.light, child: Text(l10n.light)),
          DropdownMenuItem(value: ThemeMode.dark, child: Text(l10n.dark)),
        ],
        onChanged: !desktop.available || desktop.saving
            ? null
            : (value) {
                if (value != null) saveDesktop(desktop.update(theme: value));
              },
      ),
    ),
    ElarniSelectTile(
      title: Text(l10n.accentColor),
      trailing: ElarniSelect<String>(
        value: desktop.accent,
        items: [
          for (final color in DesktopIntegration.accents.keys)
            DropdownMenuItem(
              value: color,
              child: Text(switch (color) {
                'evergreen' => l10n.accentEvergreen,
                'blue' => l10n.accentBlue,
                'teal' => l10n.accentTeal,
                'purple' => l10n.accentPurple,
                'orange' => l10n.accentOrange,
                _ => '${color[0].toUpperCase()}${color.substring(1)}',
              }),
            ),
        ],
        onChanged: !desktop.available || desktop.saving
            ? null
            : (value) {
                if (value != null) saveDesktop(desktop.update(accent: value));
              },
      ),
    ),
    if (desktop.error != null) tiles.errorNotice(desktop.error!),
  ];
}

/// Settings > Connection.
final class ConnectionSettings {
  const ConnectionSettings({
    required this.tiles,
    required this.windows,
    required this.linux,
    required this.current,
    required this.systemInfo,
    required this.systemBusy,
    required this.systemError,
    required this.selectedNode,
    required this.inboundLogin,
    required this.showInboundPassword,
    required this.strictWarning,
    required this.onVpnMode,
    required this.onVpnService,
    required this.onKillSwitch,
    required this.onBootBlock,
    required this.onKillSwitchLevel,
    required this.onNodeIPPreference,
    required this.onListenerPorts,
    required this.onInboundCredentials,
    required this.onToggleInboundPassword,
    required this.onAllowAppsWithoutLogin,
    required this.onRequireLogin,
  });

  final SettingsRows tiles;
  final bool windows;
  final bool linux;
  final TunnelSettings Function() current;
  final Map<String, Object?> systemInfo;
  final bool systemBusy;
  final String? systemError;
  final SubscriptionNode? selectedNode;

  /// The saved local proxy login, empty without one.
  final Map<String, String> inboundLogin;
  final bool showInboundPassword;

  /// What Strict blocks (macOS); null while nothing is known to go Direct.
  final Widget? strictWarning;
  final Future<void> Function(TunnelSettings) onVpnMode;
  final ValueChanged<bool> onVpnService;
  final ValueChanged<bool> onKillSwitch;
  final ValueChanged<bool> onBootBlock;
  final ValueChanged<KillSwitchLevel> onKillSwitchLevel;
  final void Function(String nodeId, String? preference) onNodeIPPreference;
  final VoidCallback onListenerPorts;
  final VoidCallback onInboundCredentials;
  final VoidCallback onToggleInboundPassword;
  final VoidCallback onAllowAppsWithoutLogin;
  final VoidCallback onRequireLogin;

  TunnelSettings get settings => current();

  List<Widget> rows(BuildContext context) {
    final desktopCore = windows || linux;
    // Windows always has its VPN service; Linux only with systemd.
    final vpnServiceShown =
        windows || linux && systemInfo['vpnServiceSupported'] == true;
    final bootBlock = systemInfo['bootBlock'] == true;
    return [
      tiles.section('VPN'),
      if (desktopCore)
        ElarniSelectTile(
          title: ElarniHelpLabel(
            l10n.connectionMode,
            help: vpnServiceShown
                ? l10n.connectionModeServiceHelp
                : l10n.connectionModeHelp,
          ),
          trailing: ElarniSelect<String>(
            value: settings.xrayTunEnabled
                ? 'tun'
                : settings.systemProxyEnabled
                ? 'systemProxy'
                : 'localProxy',
            items: [
              DropdownMenuItem(value: 'tun', child: Text(l10n.systemWideVpn)),
              DropdownMenuItem(
                value: 'systemProxy',
                child: Text(l10n.systemProxy),
              ),
              DropdownMenuItem(
                value: 'localProxy',
                child: Text(l10n.localProxyOnly),
              ),
            ],
            onChanged: tiles.busy
                ? null
                : (value) {
                    if (value == null) return;
                    onVpnMode(
                      settings.copyWith(
                        xrayTunEnabled: value == 'tun',
                        systemProxyEnabled: value == 'systemProxy',
                      ),
                    );
                  },
          ),
        )
      else
        tiles.toggle(
          'Xray TUN',
          settings.xrayTunEnabled,
          (value) => settings.copyWith(xrayTunEnabled: value),
          save: onVpnMode,
        ),
      if (vpnServiceShown) ...[
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.connectWithoutAdminApproval,
            help: linux
                ? l10n.connectWithoutAdminApprovalLinuxHelp
                : l10n.connectWithoutAdminApprovalHelp,
          ),
          value: systemInfo['vpnService'] == true,
          onChanged: systemBusy ? null : onVpnService,
        ),
        if (systemError != null) tiles.errorNotice(systemError!),
      ],
      if (desktopCore) ...[
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.killSwitch,
            help: l10n.killSwitchDesktopHelp,
          ),
          value: settings.blockWithoutVPN,
          onChanged:
              tiles.busy ||
                  !settings.xrayTunEnabled &&
                      !settings.systemProxy &&
                      !settings.blockWithoutVPN
              ? null
              : onKillSwitch,
        ),
        if (systemInfo['bootBlockSupported'] == true)
          ElarniSwitchTile(
            title: ElarniHelpLabel(
              l10n.blockInternetUntilConnected,
              help: l10n.blockInternetUntilConnectedHelp,
            ),
            value: bootBlock,
            // Only System-wide VPN with the kill switch leaves nothing open
            // once the block is lifted.
            onChanged:
                tiles.busy ||
                    systemBusy ||
                    !bootBlock &&
                        !(settings.xrayTunEnabled && settings.blockWithoutVPN)
                ? null
                : onBootBlock,
          ),
      ] else ...[
        // macOS has no guard of its own: Strict is Include all networks.
        ElarniSelectTile(
          title: ElarniHelpLabel(
            l10n.killSwitch,
            help: switch (settings.killSwitchLevel) {
              KillSwitchLevel.off => l10n.killSwitchOffHelp,
              KillSwitchLevel.standard => l10n.killSwitchStandardHelp,
              KillSwitchLevel.strict => l10n.killSwitchMacHelp,
            },
          ),
          subtitle: Text(switch (settings.killSwitchLevel) {
            KillSwitchLevel.off => l10n.killSwitchOffLine,
            KillSwitchLevel.standard => l10n.killSwitchStandardLine,
            KillSwitchLevel.strict => l10n.killSwitchStrictLine,
          }),
          trailing: SegmentSwitch<KillSwitchLevel>(
            keyPrefix: 'kill-switch-level',
            segments: [
              (value: KillSwitchLevel.off, label: l10n.killSwitchOff),
              (value: KillSwitchLevel.standard, label: l10n.killSwitchStandard),
              (value: KillSwitchLevel.strict, label: l10n.killSwitchStrict),
            ],
            selected: settings.killSwitchLevel,
            disabled: tiles.busy ? KillSwitchLevel.values.toSet() : const {},
            onSelected: onKillSwitchLevel,
          ),
        ),
        // Lined up with the row's label and its control.
        if (strictWarning case final warning?)
          Padding(
            padding: const EdgeInsetsDirectional.fromSTEB(16, 6, 24, 6),
            child: warning,
          ),
      ],
      tiles.section(l10n.serverAddressing),
      ElarniSelectTile(
        title: ElarniHelpLabel(
          l10n.defaultIpType,
          help: l10n.defaultIpTypeHelp,
        ),
        trailing: ElarniSelect<String>(
          value: settings.profilePreferredIP,
          items: <DropdownMenuItem<String>>[
            DropdownMenuItem(value: 'inherit', child: Text(l10n.useProfile)),
            DropdownMenuItem(value: 'ipv4', child: Text('IPv4')),
            DropdownMenuItem(value: 'ipv6', child: Text('IPv6')),
            DropdownMenuItem(value: 'automatic', child: Text(l10n.automatic)),
          ],
          onChanged: tiles.busy
              ? null
              : (value) {
                  if (value != null) {
                    tiles.save(
                      settings.copyWith(
                        profilePreferredIP: value,
                        preferredIP: value == 'inherit'
                            ? settings.preferredIP
                            : value,
                      ),
                    );
                  }
                },
        ),
      ),
      // As on Android: servers from share links have no profile value to use.
      if (settings.profilePreferredIP == 'inherit')
        ElarniSelectTile(
          title: Text(l10n.shareLinkServers),
          trailing: ElarniSelect<String>(
            value: settings.preferredIP,
            items: <DropdownMenuItem<String>>[
              const DropdownMenuItem(value: 'ipv4', child: Text('IPv4')),
              const DropdownMenuItem(value: 'ipv6', child: Text('IPv6')),
              DropdownMenuItem(value: 'automatic', child: Text(l10n.automatic)),
            ],
            onChanged: tiles.busy
                ? null
                : (value) {
                    if (value != null)
                      tiles.save(settings.copyWith(preferredIP: value));
                  },
          ),
        ),
      if (selectedNode case final node?)
        ElarniSelectTile(
          title: Text(l10n.serverIpType),
          subtitle: Text(ServerLocation.displayNameOf(node)),
          trailing: ElarniSelect<String>(
            key: ValueKey('node-ip-${node.id}'),
            value: node.ipPreference ?? 'default',
            items: [
              DropdownMenuItem(
                value: 'default',
                child: Text(l10n.useAppDefault),
              ),
              DropdownMenuItem(value: 'automatic', child: Text(l10n.automatic)),
              DropdownMenuItem(value: 'ipv4', child: Text('IPv4')),
              DropdownMenuItem(value: 'ipv6', child: Text('IPv6')),
            ],
            onChanged: tiles.busy
                ? null
                : (value) {
                    if (value != null)
                      onNodeIPPreference(
                        node.id,
                        value == 'default' ? null : value,
                      );
                  },
          ),
        ),
      tiles.section(l10n.localProxy),
      if (settings.systemProxy)
        ListTile(subtitle: Text(l10n.systemProxyListeners)),
      ElarniSwitchTile(
        title: Text(l10n.httpInbound),
        value: settings.listeners.httpInboundEnabled,
        onChanged: tiles.busy || settings.systemProxy
            ? null
            : (value) =>
                  tiles.save(settings.copyWith(httpInboundEnabled: value)),
      ),
      tiles.action(
        label: l10n.edit,
        title: ElarniHelpLabel(
          l10n.socksAndHttpPorts,
          help: l10n.listenersHelp,
        ),
        subtitle: Text(
          l10n
              .listenersSummary(
                settings.listeners.allowLAN
                    ? l10n.listenLan
                    : l10n.listenLoopback,
                settings.socksPort,
                settings.listeners.httpInboundEnabled
                    ? '${settings.httpPort}'
                    : l10n.httpOff,
              )
              .replaceFirst(RegExp(r'\.\.$'), '.'),
        ),
        onPressed: tiles.busy ? null : onListenerPorts,
      ),
      ElarniSelectTile(
        title: ElarniHelpLabel(l10n.proxyLogin, help: l10n.proxyLoginHelp),
        subtitle: Text(switch (inboundLogin) {
          {'username': final username, 'password': final password} =>
            '$username · ${showInboundPassword ? password : '••••••••••••'}',
          _ => l10n.notConfigured,
        }),
        onTap: tiles.busy ? null : onInboundCredentials,
        trailing: Wrap(
          spacing: 4,
          children: [
            if (inboundLogin['username'] case final username?)
              TextButton(
                key: const Key('proxy-copy-username'),
                onPressed: () =>
                    Clipboard.setData(ClipboardData(text: username)),
                child: Text(l10n.copyUsername),
              ),
            if (inboundLogin['password'] case final password?) ...[
              TextButton(
                onPressed: onToggleInboundPassword,
                child: Text(showInboundPassword ? l10n.hide : l10n.show),
              ),
              Tooltip(
                message: l10n.copyPassword,
                child: TextButton(
                  key: const Key('proxy-copy-password'),
                  onPressed: () => DesktopIntegration.copySecret(password),
                  child: Text(l10n.copy),
                ),
              ),
            ],
            OutlinedButton(
              onPressed: tiles.busy ? null : onInboundCredentials,
              child: Text(inboundLogin.isEmpty ? l10n.set : l10n.edit),
            ),
          ],
        ),
      ),
      if (desktopCore)
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.allowAppsWithoutLoginToggle,
            help: l10n.allowAppsWithoutLoginHelp,
          ),
          value: !settings.listeners.inboundAuthEnabled,
          onChanged: tiles.busy || settings.systemProxy
              ? null
              : (allow) => allow ? onAllowAppsWithoutLogin() : onRequireLogin(),
        )
      else
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.requireProxyAuth,
            help: l10n.requireProxyAuthHelp,
          ),
          value: settings.inboundAuthEnabled,
          onChanged: tiles.busy || !settings.inboundCredentialsConfigured
              ? null
              : (value) => tiles.save(
                  settings.copyWith(
                    inboundAuthEnabled: value,
                    allowLAN: value && settings.allowLAN,
                  ),
                ),
        ),
      ElarniSwitchTile(
        title: ElarniHelpLabel(l10n.allowLan, help: l10n.allowLanHelp),
        value: settings.listeners.allowLAN,
        onChanged:
            tiles.busy || !settings.inboundAuthEnabled || settings.systemProxy
            ? null
            : (value) => tiles.save(settings.copyWith(allowLAN: value)),
      ),
    ];
  }
}

/// Settings > DNS.
final class DnsSettings {
  const DnsSettings({
    required this.tiles,
    required this.current,
    required this.routing,
    required this.onCustomDns,
    required this.onEditDns,
  });

  final SettingsRows tiles;
  final TunnelSettings Function() current;
  final RoutingSnapshot routing;
  final VoidCallback onCustomDns;

  /// Opens the profile on its DNS; null opens a new one.
  final ValueChanged<RoutingProfile?> onEditDns;

  TunnelSettings get settings => current();

  List<Widget> rows(BuildContext context) => [
    ElarniSelectTile(
      title: ElarniHelpLabel(l10n.dnsSettings, help: l10n.dnsSettingsHelp),
      trailing: ElarniSelect<String>(
        value: settings.profileDNSMode,
        items: [
          DropdownMenuItem(value: 'inherit', child: Text(l10n.providerProfile)),
          DropdownMenuItem(value: 'routing', child: Text(l10n.routingProfile)),
          DropdownMenuItem(value: 'default', child: Text('1.1.1.1')),
          DropdownMenuItem(value: 'custom', child: Text(l10n.customDns)),
        ],
        onChanged: tiles.busy
            ? null
            : (value) {
                // Custom DNS not set yet opens its editor, whose Save
                // chooses it; a saved one is chosen again as it was.
                if (value == 'custom' && settings.customDNS == null) {
                  onCustomDns();
                } else if (value != null) {
                  tiles.save(
                    settings.copyWith(
                      profileDNSMode: value,
                      useDNSFromJSON: value != 'default',
                    ),
                  );
                }
              },
      ),
    ),
    // Opens even with no server or profile, and keeps its resolvers while
    // another choice is in force.
    KeyedSubtree(
      key: const Key('settings-custom-dns'),
      child: tiles.action(
        title: ElarniHelpLabel(l10n.customDns, help: l10n.customDnsHelp),
        subtitle: Text(switch (settings.customDNS) {
          final fields? => customDnsSummary(fields),
          null => l10n.customDnsNotSet,
        }),
        label: settings.customDNS == null ? l10n.setUp : l10n.edit,
        onPressed: tiles.busy ? null : onCustomDns,
      ),
    ),
    if (settings.profileDNSMode == 'routing') ...[
      tiles.section(l10n.routingProfiles),
      for (final profile in routing.profiles.where(
        (profile) => profile.enabled,
      ))
        tiles.action(
          title: Text(profile.name),
          label: l10n.editDns,
          onPressed: tiles.busy ? null : () => onEditDns(profile),
        ),
      if (!routing.profiles.any((profile) => profile.enabled))
        tiles.action(
          title: Text(l10n.noEnabledRoutingProfiles),
          label: l10n.newRoutingProfile,
          // A new profile opens on its DNS, which it has before it is used.
          onPressed: tiles.busy ? null : () => onEditDns(null),
        ),
    ],
    ElarniSwitchTile(
      title: ElarniHelpLabel(
        l10n.resolveServerBeforeConnecting,
        help: l10n.resolveServerHelp,
      ),
      value: settings.resolveServer,
      onChanged: tiles.busy
          ? null
          : (value) => tiles.save(settings.copyWith(resolveServer: value)),
    ),
  ];
}

/// Settings > Advanced.
final class AdvancedSettings {
  const AdvancedSettings({
    required this.tiles,
    required this.desktopCore,
    required this.current,
    required this.onFragmentation,
    required this.onMarkRecording,
    required this.onExportRecording,
  });

  final SettingsRows tiles;
  final bool desktopCore;
  final TunnelSettings Function() current;
  final VoidCallback onFragmentation;
  final VoidCallback onMarkRecording;
  final VoidCallback onExportRecording;

  TunnelSettings get settings => current();

  List<Widget> rows(BuildContext context) => [
    tiles.section(l10n.transport),
    ElarniSwitchTile(
      title: ElarniHelpLabel(
        l10n.enableFragmentation,
        help: l10n.fragmentationHelp,
      ),
      value: settings.fragmentationEnabled,
      onChanged: tiles.busy
          ? null
          : (value) =>
                tiles.save(settings.copyWith(fragmentationEnabled: value)),
    ),
    Opacity(
      opacity: settings.fragmentationEnabled ? 1 : 0.45,
      child: tiles.action(
        label: l10n.edit,
        title: Text(l10n.fragmentationOptions),
        subtitle: Text(
          l10n.fragmentationSummary(
            settings.fragmentPackets,
            settings.fragmentLength,
            settings.fragmentInterval,
          ),
        ),
        onPressed: tiles.busy || !settings.fragmentationEnabled
            ? null
            : onFragmentation,
      ),
    ),
    tiles.toggle(
      l10n.enableDefaultVlessMux,
      settings.muxEnabled,
      (value) => settings.copyWith(muxEnabled: value),
      help: l10n.defaultMuxHelp,
    ),
    ElarniSelectTile(
      title: ElarniHelpLabel(
        l10n.tlsFingerprint,
        help: l10n.tlsFingerprintHelp,
      ),
      trailing: ElarniSelect<String>(
        key: ValueKey('setting:${l10n.tlsFingerprint}'),
        value: settings.tlsFingerprint,
        items: [
          for (final (value, label) in [
            ('server', l10n.tlsFingerprintServer),
            ('chrome', 'Chrome'),
            ('firefox', 'Firefox'),
            ('safari', 'Safari'),
            ('random', l10n.tlsFingerprintRandom),
            ('randomized', l10n.tlsFingerprintRandomized),
          ])
            DropdownMenuItem(value: value, child: Text(label)),
        ],
        onChanged: tiles.busy
            ? null
            : (value) {
                if (value != null)
                  tiles.save(settings.copyWith(tlsFingerprint: value));
              },
      ),
    ),
    tiles.section(l10n.resources),
    tiles.numberSetting(
      l10n.xrayMemoryLimit,
      settings.memoryLimitMB,
      <int>[
        0,
        if (desktopCore) ...[40, 45, 50],
        64,
        128,
        256,
        512,
        1024,
        4096,
      ],
      (value) => settings.copyWith(memoryLimitMB: value),
    ),
    tiles.numberSetting(
      l10n.connectionIdleTimeout,
      settings.idleTimeoutSeconds,
      const <int>[30, 60, 120, 300, 600, 1800, 3600],
      (value) => settings.copyWith(idleTimeoutSeconds: value),
    ),
    tiles.numberSetting(
      l10n.tcpMaxConnections,
      settings.tcpMaxConnections,
      const <int>[64, 128, 256, 512, 1024, 2048, 4096],
      (value) => settings.copyWith(tcpMaxConnections: value),
    ),
    tiles.numberSetting(
      l10n.udpMaxConnections,
      settings.udpMaxConnections,
      const <int>[32, 64, 128, 256, 512, 1024, 2048, 4096],
      (value) => settings.copyWith(udpMaxConnections: value),
    ),
    tiles.toggle(
      l10n.enableSniffing,
      settings.sniffingEnabled,
      (value) => settings.copyWith(sniffingEnabled: value),
    ),
    tiles.section(l10n.monitoring),
    tiles.toggle(
      l10n.showMonitoringOnMain,
      settings.monitoringEnabled,
      (value) => settings.copyWith(monitoringEnabled: value),
    ),
    if (recordingBuild) ...[
      tiles.section(l10n.diagnosticsSection),
      tiles.toggle(
        l10n.recordConnectionDiagnostics,
        settings.recordDiagnostics,
        (value) => settings.copyWith(recordDiagnostics: value),
        help: l10n.recordConnectionDiagnosticsHelp,
      ),
      tiles.action(
        label: l10n.markAction,
        title: ElarniHelpLabel(
          l10n.markProblemNow,
          help: l10n.markProblemNowHelp,
        ),
        onPressed: settings.recordDiagnostics ? onMarkRecording : null,
      ),
      tiles.action(
        label: l10n.export,
        title: Text(l10n.saveRecordingAsZip),
        onPressed: tiles.busy ? null : onExportRecording,
      ),
    ],
  ];
}

/// Settings > Backup and repair.
final class BackupSettings {
  const BackupSettings({
    required this.tiles,
    required this.state,
    required this.storageResettable,
    required this.onReset,
    required this.onBackup,
    required this.onRestore,
    required this.onRepair,
  });

  final SettingsRows tiles;
  final TunnelState state;
  final bool storageResettable;
  final VoidCallback onReset;
  final VoidCallback onBackup;
  final VoidCallback onRestore;
  final VoidCallback onRepair;

  List<Widget> rows(BuildContext context) => [
    tiles.section(l10n.backups),
    if (storageResettable)
      tiles.action(
        label: l10n.reset,
        title: Text(l10n.resetElarni),
        subtitle: Text(l10n.resetElarniHelp),
        onPressed: tiles.busy ? null : onReset,
      ),
    tiles.action(
      label: l10n.export,
      title: Text(l10n.createEncryptedBackup),
      onPressed: tiles.busy ? null : onBackup,
    ),
    tiles.action(
      label: l10n.restore,
      title: ElarniHelpLabel(l10n.restoreBackup, help: l10n.restoreBackupHelp),
      subtitle:
          !{
            TunnelState.disconnected,
            TunnelState.prepared,
            TunnelState.failed,
          }.contains(state)
          ? Text(l10n.restoreBackupHelp)
          : null,
      onPressed:
          tiles.busy ||
              !{
                TunnelState.disconnected,
                TunnelState.prepared,
                TunnelState.failed,
              }.contains(state)
          ? null
          : onRestore,
    ),
    tiles.section(l10n.connectionRepair),
    tiles.action(
      label: l10n.reviewRepair,
      title: Text(l10n.repairVpnSetup),
      onPressed: tiles.busy ? null : onRepair,
    ),
  ];
}

/// Settings > System info.
final class SystemSettings {
  const SystemSettings({
    required this.tiles,
    required this.systemInfo,
    required this.systemBusy,
    required this.systemError,
    required this.onLicenses,
    required this.onRefresh,
    required this.onTroubleshoot,
    required this.onExportDiagnostics,
    required this.onLogs,
  });

  final SettingsRows tiles;
  final Map<String, Object?> systemInfo;
  final bool systemBusy;
  final String? systemError;
  final VoidCallback onLicenses;
  final VoidCallback onRefresh;
  final VoidCallback onTroubleshoot;
  final VoidCallback onExportDiagnostics;
  final VoidCallback onLogs;

  List<Widget> rows(BuildContext context) => [
    for (final entry in {
      'os': l10n.operatingSystem,
      'architecture': l10n.appArchitecture,
      'processorCount': l10n.cpuCount,
      'activeProcessorCount': l10n.activeCpus,
    }.entries)
      ListTile(
        title: Text(entry.value),
        subtitle: Text('${systemInfo[entry.key] ?? l10n.unavailable}'),
      ),
    ListTile(
      title: Text(l10n.physicalMemory),
      subtitle: Text(switch (systemInfo['physicalMemoryBytes']) {
        final int bytes => l10n.gigabytesValue(
          (bytes / (1 << 30)).toStringAsFixed(1),
        ),
        _ => l10n.unavailable,
      }),
    ),
    // A platform that reports no version gets no placeholder.
    if ([
          if (systemInfo['appVersion'] case final String version)
            'Elarni $version',
          if (systemInfo['coreVersion'] case final String version)
            l10n
                .xrayCoreVersion(
                  version.trim().replaceFirst(
                    RegExp(r'^xray(?:\s+|$)', caseSensitive: false),
                    '',
                  ),
                )
                .trim(),
        ]
        case final versions when versions.isNotEmpty)
      ListTile(
        title: Text(l10n.versions),
        subtitle: Text(versions.join(' · ')),
      ),
    ListTile(
      key: const Key('licenses'),
      title: Text(l10n.licensesAndNotices),
      trailing: const Icon(CupertinoIcons.chevron_right),
      onTap: onLicenses,
    ),
    if (systemError != null) tiles.errorNotice(systemError!),
    Padding(
      padding: const EdgeInsets.all(16),
      child: Wrap(
        spacing: 10,
        runSpacing: 10,
        children: [
          OutlinedButton(
            onPressed: systemBusy ? null : onRefresh,
            child: Text(systemBusy ? l10n.refreshingEllipsis : l10n.refresh),
          ),
          OutlinedButton(
            onPressed: tiles.busy ? null : onTroubleshoot,
            child: Text(l10n.troubleshootConnection),
          ),
          OutlinedButton(
            onPressed: tiles.busy ? null : onExportDiagnostics,
            child: Text(l10n.exportDiagnostics),
          ),
          OutlinedButton(onPressed: onLogs, child: Text(l10n.logs)),
        ],
      ),
    ),
  ];
}

/// Settings > Route table.
final class RouteTableSettings {
  const RouteTableSettings({
    required this.tiles,
    required this.table,
    required this.error,
    required this.busy,
    required this.onRefresh,
  });

  final SettingsRows tiles;
  final String? table;
  final String? error;
  final bool busy;
  final VoidCallback onRefresh;

  List<Widget> rows(BuildContext context) => [
    if (error != null) tiles.errorNotice(error!),
    if (table == null && error == null)
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
        child: Text(
          busy ? l10n.refreshingEllipsis : l10n.routeTableHelp,
          style: TextStyle(
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          ),
        ),
      ),
    if (table != null)
      SizedBox(
        height: 320,
        child: SingleChildScrollView(
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Text(table!, style: elarniMonoStyle),
            ),
          ),
        ),
      ),
    Padding(
      padding: const EdgeInsets.all(16),
      child: Align(
        alignment: AlignmentDirectional.centerStart,
        child: OutlinedButton(
          onPressed: busy ? null : onRefresh,
          child: Text(busy ? l10n.refreshingEllipsis : l10n.refresh),
        ),
      ),
    ),
  ];
}

/// Settings > Server tests.
final class PingSettings {
  const PingSettings({
    required this.tiles,
    required this.desktop,
    required this.disabled,
    required this.protocol,
    required this.method,
    required this.mode,
    required this.timeout,
    required this.url,
    required this.expectedStatus,
    required this.expectedBody,
    required this.onProtocol,
    required this.onMethod,
    required this.onMode,
    required this.onTimeout,
    required this.onEdited,
    required this.onOpenServerList,
  });

  final SettingsRows tiles;
  final DesktopIntegration desktop;
  final bool disabled;
  final String protocol;
  final String method;
  final String mode;
  final int timeout;
  final TextEditingController url;
  final TextEditingController expectedStatus;
  final TextEditingController expectedBody;
  final ValueChanged<String> onProtocol;
  final ValueChanged<String> onMethod;
  final ValueChanged<String> onMode;
  final ValueChanged<int> onTimeout;

  /// A text field changed.
  final VoidCallback onEdited;
  final VoidCallback onOpenServerList;

  List<Widget> rows(BuildContext context) => [
    ElarniSelectTile(
      title: Text(l10n.testType),
      trailing: ElarniSelect<String>(
        value: protocol,
        items: <DropdownMenuItem<String>>[
          DropdownMenuItem(value: 'proxy', child: Text(l10n.testThroughProxy)),
          DropdownMenuItem(value: 'tcp', child: Text(l10n.directTcp)),
          DropdownMenuItem(value: 'icmp', child: Text(l10n.directIcmp)),
        ],
        onChanged: disabled ? null : (value) => onProtocol(value!),
      ),
    ),
    if (protocol == 'proxy') ...[
      ElarniSelectTile(
        title: Text(l10n.httpMethod),
        trailing: ElarniSelect<String>(
          value: method,
          items: <DropdownMenuItem<String>>[
            DropdownMenuItem(value: 'GET', child: Text(l10n.proxyGet)),
            DropdownMenuItem(value: 'HEAD', child: Text(l10n.proxyHead)),
          ],
          onChanged: disabled ? null : (value) => onMethod(value!),
        ),
      ),
      ElarniSelectTile(
        title: Text(l10n.testMode),
        trailing: ElarniSelect<String>(
          value: mode,
          items: <DropdownMenuItem<String>>[
            DropdownMenuItem(
              value: 'default',
              child: Text(l10n.testModeDefault),
            ),
            DropdownMenuItem(value: 'double', child: Text(l10n.testModeDouble)),
            DropdownMenuItem(value: 'keepalive', child: Text('Keep-alive')),
          ],
          onChanged: disabled ? null : (value) => onMode(value!),
        ),
      ),
    ],
    ElarniSelectTile(
      title: Text(l10n.timeout),
      trailing: ElarniSelect<int>(
        value: timeout,
        items: DesktopIntegration.pingTimeouts
            .map(
              (value) => DropdownMenuItem<int>(
                value: value,
                child: Text(l10n.secondsTimeout(value)),
              ),
            )
            .toList(growable: false),
        onChanged: disabled ? null : (value) => onTimeout(value!),
      ),
    ),
    if (protocol == 'proxy') ...[
      tiles.section(l10n.httpRequest),
      ElarniField(
        label: l10n.testUrl,
        child: TextField(
          key: const Key('ping-url'),
          controller: url,
          enabled: !disabled,
          onChanged: (_) => onEdited(),
          decoration: const InputDecoration(
            hintText: 'https://www.gstatic.com/generate_204',
          ),
        ),
      ),
      const SizedBox(height: 16),
      ElarniField(
        label: l10n.expectedHttpStatus,
        child: TextField(
          key: const Key('ping-expected-status'),
          controller: expectedStatus,
          enabled: !disabled,
          onChanged: (_) => onEdited(),
          keyboardType: TextInputType.number,
        ),
      ),
      const SizedBox(height: 16),
      ElarniField(
        label: l10n.expectedResponseBody,
        child: TextField(
          controller: expectedBody,
          enabled: !disabled,
          onChanged: (_) => onEdited(),
          decoration: InputDecoration(helperText: l10n.expectedBodyHelp),
        ),
      ),
      const SizedBox(height: 8),
    ],
    tiles.action(
      title: Text(l10n.serverList),
      subtitle: Text(l10n.runTestsThere),
      label: l10n.open,
      onPressed: onOpenServerList,
    ),
    if (desktop.error != null) tiles.errorNotice(desktop.error!),
  ];
}
