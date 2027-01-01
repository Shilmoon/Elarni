part of 'elarni_app.dart';

extension _HomeSettings on _ElarniHomeState {
  /// The rows of each Settings category, built for the open category or a
  /// search only: together they are most of this page. [update] is the state's
  /// own `setState`: `_set` also looks at the tray and at waiting notices.
  Map<SettingsCategory, List<Widget> Function()> _settingsSections(
    StateSetter update,
  ) {
    final tiles = SettingsRows(busy: _busy, save: _saveSettings);
    return {
      SettingsCategory.general: () => GeneralSettings(
        tiles: tiles,
        desktopCore: widget.desktopCore,
        platformName: widget.platformName,
        current: () => _settings,
        desktop: widget.desktop,
        systemInfo: _systemInfo,
        systemBusy: _systemBusy,
        systemError: _systemError,
        automation: _automation,
        selectedNode: _selectedNode,
        updateTile: _settingsUpdateTile(context),
        saveDesktop: _saveDesktop,
        onRecovery: _configureRecovery,
        onTrustedWiFi: _editTrustedWiFi,
        onLaunchAtLogin: _refreshSystemInfo,
        onUpdateFeed: _editUpdateFeed,
      ).rows(context),
      SettingsCategory.appearance: () => AppearanceSettings(
        tiles: tiles,
        desktop: widget.desktop,
        saveDesktop: _saveDesktop,
      ).rows(context),
      SettingsCategory.connection: () => ConnectionSettings(
        tiles: tiles,
        windows: widget.windows,
        linux: widget.linux,
        current: () => _settings,
        systemInfo: _systemInfo,
        systemBusy: _systemBusy,
        systemError: _systemError,
        selectedNode: _selectedNode,
        inboundLogin: _inboundLogin,
        showInboundPassword: _showInboundPassword,
        strictWarning: _strictDirectWarning(),
        onVpnMode: _saveVpnMode,
        onVpnService: (value) => _refreshSystemInfo(vpnService: value),
        onKillSwitch: _saveKillSwitch,
        onBootBlock: (value) => _refreshSystemInfo(bootBlock: value),
        onKillSwitchLevel: _saveKillSwitchLevel,
        onNodeIPPreference: _setNodeIPPreference,
        onListenerPorts: _editListenerPorts,
        onInboundCredentials: _editInboundCredentials,
        onToggleInboundPassword: () =>
            _set(() => _showInboundPassword = !_showInboundPassword),
        onAllowAppsWithoutLogin: _allowAppsWithoutLogin,
        onRequireLogin: _requireLogin,
      ).rows(context),
      SettingsCategory.dns: () => DnsSettings(
        tiles: tiles,
        current: () => _settings,
        routing: _routing,
        onCustomDns: _editCustomDns,
        onEditDns: (profile) =>
            _editStructuredRouting(profile, initialSection: 1),
      ).rows(context),
      SettingsCategory.advanced: () => AdvancedSettings(
        tiles: tiles,
        desktopCore: widget.desktopCore,
        current: () => _settings,
        onFragmentation: _editFragmentation,
        onMarkRecording: _markRecording,
        onExportRecording: _exportRecording,
      ).rows(context),
      SettingsCategory.backup: () => BackupSettings(
        tiles: tiles,
        state: _state,
        storageResettable: _storageResettable,
        onReset: _resetStorage,
        onBackup: () => _catalogBackup(restore: false),
        onRestore: () => _catalogBackup(restore: true),
        onRepair: _repairTunnel,
      ).rows(context),
      SettingsCategory.system: () => SystemSettings(
        tiles: tiles,
        systemInfo: _systemInfo,
        systemBusy: _systemBusy,
        systemError: _systemError,
        onLicenses: _openLicenses,
        onRefresh: _refreshSystemInfo,
        onTroubleshoot: _troubleshoot,
        onExportDiagnostics: _exportDiagnostics,
        onLogs: _openLogs,
      ).rows(context),
      SettingsCategory.routes: () => RouteTableSettings(
        tiles: tiles,
        table: _routeTable,
        error: _routesError,
        busy: _routesBusy,
        onRefresh: _refreshRouteTable,
      ).rows(context),
      SettingsCategory.ping: () => PingSettings(
        tiles: tiles,
        desktop: widget.desktop,
        disabled: _pingControlsDisabled,
        protocol: _pingProtocol,
        method: _pingMethod,
        mode: _pingMode,
        timeout: _pingTimeout,
        url: _pingURL,
        expectedStatus: _pingExpectedStatus,
        expectedBody: _pingExpectedBody,
        onProtocol: (value) => _changePing(update, () => _pingProtocol = value),
        onMethod: (value) => _changePing(update, () => _pingMethod = value),
        onMode: (value) => _changePing(update, () => _pingMode = value),
        onTimeout: (value) => _changePing(update, () => _pingTimeout = value),
        onEdited: _savePingSettings,
        onOpenServerList: () => update(() {
          _routingOpenEpoch++;
          _page = DesktopPage.home;
        }),
      ).rows(context),
    };
  }

  /// Saves the Windows and Linux kill switch.
  Future<void> _saveKillSwitch(bool value) async {
    if (!value && !await _endBootBlock()) return;
    final next = _settings.copyWith(blockWithoutVPN: value);
    if (next.routeEnforcementError case final error?) {
      _set(() => _message = routeEnforcementText(error));
    } else {
      await _saveSettings(next);
    }
  }

  void _changePing(StateSetter update, VoidCallback change) {
    update(change);
    _savePingSettings();
  }
}
