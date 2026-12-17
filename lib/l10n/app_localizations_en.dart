// ignore: unused_import
import 'package:intl/intl.dart' as intl;
import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get noLogLinesYet =>
      'No log lines yet. The core records them while it runs.';

  @override
  String get loggingOff =>
      'Logging is off. Choose a level to record the core log.';

  @override
  String get saveEllipsis => 'Save…';

  @override
  String get copy => 'Copy';

  @override
  String get logLevel => 'Level';

  @override
  String get logNotSaved => 'The log could not be saved.';

  @override
  String get saved => 'Saved';

  @override
  String get copied => 'Copied';

  @override
  String get logLevelNotSaved => 'The log level could not be saved.';

  @override
  String get logLevelAppliesNextConnection =>
      'The level applies from the next connection.';

  @override
  String get close => 'Close';

  @override
  String get logs => 'Logs';

  @override
  String get logLevelDebug => 'Debug';

  @override
  String get logLevelInfo => 'Info';

  @override
  String get logLevelWarning => 'Warning';

  @override
  String get logLevelError => 'Error';

  @override
  String get logLevelOff => 'Off';

  @override
  String get issueOperationFailedRemedy =>
      'Refresh status and retry the selected server. Export diagnostics if it keeps failing.';

  @override
  String get issueOperationFailed => 'The connection operation failed.';

  @override
  String get issueCancelledRemedy => 'Your manual action takes priority.';

  @override
  String get issueCancelled => 'The operation was cancelled.';

  @override
  String get issuePerAppTargetMissingRemedy =>
      'Choose another target for it in Per-app routing.';

  @override
  String get issuePerAppTargetMissing =>
      'An app in Per-app routing uses a server that no longer exists.';

  @override
  String issuePerAppTargetMissingNamed(String apps) {
    return '$apps in Per-app routing: the server no longer exists.';
  }

  @override
  String get issuePerAppTargetChainedRemedy =>
      'Choose another server for that app in Per-app routing.';

  @override
  String get issuePerAppTargetChained =>
      'An app in Per-app routing is routed through a server that connects through another server. Such a server cannot be an app\'s target.';

  @override
  String issuePerAppTargetChainedNamed(String apps) {
    return '$apps in Per-app routing: the server connects through another server, so it cannot be an app\'s target.';
  }

  @override
  String get issueAssetsMissingRemedy =>
      'Open Routing and use Refresh routing data, then connect again.';

  @override
  String get issueAssetsMissing =>
      'The routing profile’s geofiles are missing.';

  @override
  String get issueMissingGeodataRemedy =>
      'Open Routing and use Refresh routing data, then connect again. If that does not help, fix the profile or its geofile links.';

  @override
  String get issueMissingGeodata =>
      'The routing profile’s geofiles lack codes that its proxy rules or servers need.';

  @override
  String get issueInvalidRouteEnforcementRemedy =>
      'Replace 0.0.0.0/0 and ::/0 with specific routes, or turn enforcement off. For a full tunnel, turn enforcement off and use the kill switch.';

  @override
  String get issueInvalidRouteEnforcement =>
      'Enforce tunnel routes needs specific included routes and cannot be combined with the kill switch.';

  @override
  String get issueRouteModelTooLargeRemedy =>
      'Remove some rules or managed lists, then connect again.';

  @override
  String get issueRouteModelTooLarge =>
      'The routing profile is too large: its rules and lists exceed 8 MB.';

  @override
  String get issueStorageUnavailableRemedy =>
      'Restart Elarni and check the free disk space.';

  @override
  String get issueStorageUnavailableLinuxRemedy =>
      'Unlock your keyring and check that secret-tool is installed, then restart Elarni.';

  @override
  String get issueStorageUnavailable =>
      'Elarni could not read or save its data.';

  @override
  String get issueStorageBusyRemedy =>
      'Close the other copy or stop its background service. Elarni tries again by itself.';

  @override
  String get issueStorageBusy =>
      'Elarni’s data is in use by another copy of Elarni.';

  @override
  String get issueStorageCorruptRemedy =>
      'Reset Elarni in Settings › Backup and repair, then restore a backup or add your subscriptions again.';

  @override
  String get issueStorageCorrupt =>
      'Elarni cannot read its saved data on this computer.';

  @override
  String get issueBusyRemedy => 'Wait for it to finish, then retry.';

  @override
  String get issueBusy => 'Another operation is in progress.';

  @override
  String get issueSettingsBusyConnectingRemedy =>
      'Wait until it connects, or disconnect first, then change the setting.';

  @override
  String get issueSettingsBusyConnecting =>
      'The connection is still starting, so its settings cannot change now.';

  @override
  String get issueVpnGuardStaleRemedy =>
      'Use Repair VPN setup and allow the administrator permission request.';

  @override
  String get issueVpnGuardStale => 'DNS is blocked by a crashed tunnel.';

  @override
  String get issueVpnGuardBusyRemedy =>
      'Disconnect the other user or the system service, then retry.';

  @override
  String get issueVpnGuardBusy =>
      'Another Elarni VPN is connected on this computer.';

  @override
  String get issueVpnFirewallUnavailableRemedy =>
      'Install nftables (the nft command), then retry.';

  @override
  String get issueVpnFirewallUnavailable => 'The VPN firewall tool is missing.';

  @override
  String get issueWintunFailedRemedy =>
      'Antivirus software or a device installation policy can cause this. Reinstall Elarni, or use System proxy mode.';

  @override
  String get issueWintunFailed =>
      'The Windows network driver (Wintun) could not be loaded, or its network adapter could not be created.';

  @override
  String get issueDisconnectUnconfirmedRemedy =>
      'Refresh status before reconnecting, or use Repair VPN setup.';

  @override
  String get issueDisconnectUnconfirmed =>
      'Disconnection could not be confirmed.';

  @override
  String get issueProviderUnavailableRemedy =>
      'Retry the selected server. If the problem continues, use Repair VPN setup.';

  @override
  String get issueProviderUnavailable => 'The VPN runtime is unavailable.';

  @override
  String get issueCheckFailedRemedy =>
      'Retry the check. A timeout, target failure or authentication problem may need different action.';

  @override
  String get issueCheckFailed => 'The connection check failed.';

  @override
  String get issueStatusUnavailableRemedy =>
      'Refresh status. The last known state does not confirm the current connection.';

  @override
  String get issueStatusUnavailable => 'Connection status is unavailable.';

  @override
  String get issuePreviousRestoredRemedy =>
      'Check access before retrying another server.';

  @override
  String get issuePreviousRestored =>
      'The replacement failed; the previous configuration was restored.';

  @override
  String get issueRecoveryRequiredRemedy =>
      'Disconnect before retrying. If that fails, use Repair VPN setup.';

  @override
  String get issueRecoveryRequired =>
      'The connection could not be restored safely.';

  @override
  String get issueInvalidConfigurationRemedy =>
      'Review its settings or refresh the affected subscription.';

  @override
  String get issueInvalidConfiguration =>
      'The selected configuration cannot be used.';

  @override
  String get issueInvalidRecoveryRemedy =>
      'Choose the current server, allowed backups and connection-check targets again.';

  @override
  String get issueInvalidRecovery =>
      'The recovery settings are incomplete or no longer valid.';

  @override
  String get issueMissingCredentialsRemedy =>
      'Refresh or import the affected subscription again.';

  @override
  String get issueMissingCredentials =>
      'The server credentials are unavailable.';

  @override
  String get issueRecoveryExhaustedRemedy =>
      'Retry the selected server or review the backups you allowed.';

  @override
  String get issueRecoveryExhausted =>
      'Automatic recovery could not find working access.';

  @override
  String get issueUnsupportedPolicyRemedy =>
      'On macOS, checks require the kill switch set to Strict, a full tunnel without route exclusions or custom rules, and Xray TUN off. Your routing settings were preserved.';

  @override
  String get issueUnsupportedPolicy =>
      'Automatic traffic checks do not support this routing setup.';

  @override
  String get issueConnectionFailedRemedy =>
      'Retry this server and check its configuration or subscription.';

  @override
  String get issueConnectionFailed =>
      'The selected server could not establish working access.';

  @override
  String get issueCheckTargetFailedRemedy =>
      'Check the test URL and DNS settings. This does not prove the server is down.';

  @override
  String get issueCheckTargetFailed =>
      'The connection check could not verify its target.';

  @override
  String get issueListenerUnavailableRemedy =>
      'Close the conflicting app or change the listener port in Connection settings.';

  @override
  String issueListenerPortUnavailable(int port) {
    return 'Port $port is occupied or unavailable. Close the program that uses it, or choose another port in Settings › Connection, under Local proxy.';
  }

  @override
  String issueListenerPortReserved(int port) {
    return 'Windows refused local port $port: it is in a reserved port range (Hyper-V, WSL and Docker reserve them) or another program holds it for itself. Choose another port in Settings › Connection, under Local proxy.';
  }

  @override
  String get issueListenerUnavailable =>
      'A local proxy port is occupied or unavailable.';

  @override
  String get issueVpnConfigurationFailedRemedy =>
      'Review VPN permissions in system settings, then retry.';

  @override
  String get issueVpnConfigurationFailed =>
      'The system could not prepare the VPN.';

  @override
  String get issuePermissionDeniedRemedy =>
      'Retry and allow the system permission request.';

  @override
  String get issuePermissionDenied => 'VPN permission was denied.';

  @override
  String get savingEllipsis => 'Saving…';

  @override
  String get save => 'Save';

  @override
  String get cancel => 'Cancel';

  @override
  String get create => 'Create';

  @override
  String get expectedHttpStatus => 'Expected HTTP status';

  @override
  String get checkUrl => 'Check URL';

  @override
  String get recoveryTcpFirstHelp =>
      'When a server on UDP or a port other than 443 stops answering, TCP 443 backups go first. If only Russian-entry servers get through, they go first.';

  @override
  String get lowestLatency => 'Lowest latency';

  @override
  String get connectionRecovery => 'Connection recovery';

  @override
  String get recoveryRestoreAutomatically =>
      'Restore the connection automatically';

  @override
  String get recoveryStopCancels => 'Stop always cancels it.';

  @override
  String get recoveryIfDrops => 'If the connection drops';

  @override
  String recoveryReconnectTo(String server) {
    return 'Reconnect to $server';
  }

  @override
  String get recoverySelectedServer => 'Your selected server';

  @override
  String recoveryThenTry(String server) {
    return 'Then try $server';
  }

  @override
  String get recoveryAddBackup => 'Add a backup server';

  @override
  String get recoveryIfNoneWorks => 'If none works, Elarni stops and tells you';

  @override
  String get recoveryUseFastestBackup =>
      'Use the fastest backup instead of this order';

  @override
  String get recoveryHowChecked => 'How the connection is checked';

  @override
  String get recoveryCheckAutoSingle =>
      'A small request to Google through the connection.';

  @override
  String get recoveryCheckAutoPair =>
      'Small requests to Google and Cloudflare through the connection. A server is replaced only when both stop answering.';

  @override
  String get recoveryCheckOwnAddress => 'My own address';

  @override
  String recoverySecondCheckAuto(String host) {
    return 'Second check, added automatically: $host';
  }

  @override
  String recoverySecondCheckSaved(String host) {
    return 'Second check: $host';
  }

  @override
  String get recoveryRemoveBackup => 'Remove';

  @override
  String recoveryTargetInvalid(Object number) {
    return 'Enter a valid check URL and a successful HTTP status for target $number.';
  }

  @override
  String get off => 'Off';

  @override
  String get proxyNeedsScheme => 'Use a socks5:// or http:// address.';

  @override
  String get proxyNotLocal => 'Use a proxy on this device, such as 127.0.0.1.';

  @override
  String get proxyNeedsPort => 'Add the proxy port, such as 127.0.0.1:1080.';

  @override
  String get proxyAddressOnly =>
      'Use only the address and port, without a login or path.';

  @override
  String get proxyIsOwnPort =>
      'That is Elarni\'s own proxy port. Use the other app\'s port.';

  @override
  String get proxyHttpNoUdp =>
      'An HTTP proxy carries no UDP: this app\'s UDP traffic (calls, QUIC) is dropped.';

  @override
  String get routeEnforcementWithIncludeAll =>
      'Enforce tunnel routes cannot be combined with Include all networks. Turn one of them off.';

  @override
  String get routeEnforcementWithBlock =>
      'Enforce tunnel routes cannot be combined with the kill switch. Turn one of them off.';

  @override
  String get routeEnforcementDefaultRoutes =>
      'Enforce tunnel routes needs specific included routes. Replace 0.0.0.0/0 and ::/0 with specific routes, or turn enforcement off.';

  @override
  String get providerAttentionLastReported =>
      'Provider attention required · Last reported information';

  @override
  String get notDownloadedYet => 'Not downloaded yet';

  @override
  String get refreshingLastReported => 'Refreshing · Last reported information';

  @override
  String get refreshFailedLastReported =>
      'Refresh failed · Last reported information';

  @override
  String get accountDisabledByProvider => 'Account disabled by provider';

  @override
  String remainingSemantics(Object label, Object value) {
    return '$label remaining: $value';
  }

  @override
  String get openProviderPage => 'Open provider page';

  @override
  String messageFrom(Object name) {
    return 'Message from $name';
  }

  @override
  String latencyMs(Object ms) {
    return '$ms ms';
  }

  @override
  String protocolTooltip(Object protocol) {
    return 'Protocol: $protocol';
  }

  @override
  String get notProvided => 'Not provided';

  @override
  String get lessThanDayLeft => 'Less than a day left';

  @override
  String get expired => 'Expired';

  @override
  String get noExpiry => 'No expiry';

  @override
  String get dataExhausted => 'Data exhausted';

  @override
  String amountLeft(Object amount) {
    return '$amount left';
  }

  @override
  String get unlimited => 'Unlimited';

  @override
  String get settings => 'Settings';

  @override
  String get routing => 'Routing';

  @override
  String get subscriptions => 'Subscriptions';

  @override
  String get home => 'Home';

  @override
  String get settingsGroupSupport => 'Support';

  @override
  String get settingsGroupNetwork => 'Network';

  @override
  String get settingsGroupPreferences => 'Preferences';

  @override
  String get settingsCategory => 'Settings category';

  @override
  String helpFor(Object title) {
    return 'Help for $title';
  }

  @override
  String get importingEllipsis => 'Importing…';

  @override
  String get importAction => 'Import';

  @override
  String get importScanQr => 'Scan QR';

  @override
  String get importFromQrImage => 'From QR image';

  @override
  String get importFromClipboard => 'Paste from clipboard';

  @override
  String get importFromFile => 'From file';

  @override
  String get liveCameraPreview => 'Live camera preview';

  @override
  String get scanQrCode => 'Scan QR code';

  @override
  String get cameraUnavailable =>
      'Camera unavailable. Check camera permissions and close other camera apps.';

  @override
  String get remindersUnavailable =>
      'Subscription reminders are unavailable. Check notification permissions.';

  @override
  String get appPreferencesNotSaved =>
      'Desktop preferences could not be saved.';

  @override
  String get appPreferencesNotLoaded =>
      'Desktop preferences could not be loaded.';

  @override
  String get openElarniLink => 'Open Elarni link?';

  @override
  String get select => 'Select';

  @override
  String daysLeft(int days) {
    String _temp0 = intl.Intl.pluralLogic(
      days,
      locale: localeName,
      other: '$days days left',
      one: '1 day left',
    );
    return '$_temp0';
  }

  @override
  String get gibibytes => 'GiB';

  @override
  String get mebibytes => 'MiB';

  @override
  String get kibibytes => 'KiB';

  @override
  String bytesCount(String count) {
    return '$count bytes';
  }

  @override
  String get settingsGeneral => 'General';

  @override
  String get settingsAppearance => 'Appearance';

  @override
  String get settingsConnection => 'Connection';

  @override
  String get settingsAdvanced => 'Advanced';

  @override
  String get settingsServerTests => 'Server tests';

  @override
  String get settingsBackupAndRepair => 'Backup and repair';

  @override
  String get settingsSystemInfo => 'System info';

  @override
  String get settingsRouteTable => 'Route table';

  @override
  String get usageTime => 'Time';

  @override
  String get usageData => 'Data';

  @override
  String get desktopStatusNotUpdated => 'Desktop status could not be updated.';

  @override
  String get linkAsksConnect => 'A link asks Elarni to connect.';

  @override
  String get linkAsksDisconnect => 'A link asks Elarni to disconnect.';

  @override
  String get linkImportsRoutingProfile =>
      'A link wants to import a routing profile.';

  @override
  String get linkImportsClientProfile =>
      'A link wants to import a client profile.';

  @override
  String get disconnect => 'Disconnect';

  @override
  String appRoutingUses(String engine) {
    return 'App routing uses $engine. Unlisted apps connect directly in only-selected mode and follow normal routing in bypass mode. Traffic Elarni cannot link to an app (WSL, virtual machines, containers, connections that closed early) may come from a listed app: in only-selected mode it follows normal routing. Add Unidentified traffic to the list to choose where it goes.';
  }

  @override
  String get systemWideVpn => 'System-wide VPN';

  @override
  String get connectionMode => 'Connection mode';

  @override
  String get connectionModeHelp =>
      'System-wide VPN connects all apps; administrator approval is requested on the first VPN connection in this app session. System proxy points this computer\'s proxy setting at Elarni without administrator approval; only apps that follow it, such as browsers, go through Elarni; games, calls and other UDP traffic connect directly. Local proxy only opens the ports below for apps you set up yourself.';

  @override
  String get connectionModeServiceHelp =>
      'System-wide VPN connects all apps; administrator approval is requested on the first VPN connection in this app session, unless Connect without administrator approval is on. System proxy points this computer\'s proxy setting at Elarni without administrator approval; only apps that follow it, such as browsers, go through Elarni; games, calls and other UDP traffic connect directly. Local proxy only opens the ports below for apps you set up yourself.';

  @override
  String get systemProxy => 'System proxy';

  @override
  String get localProxyOnly => 'Local proxy only';

  @override
  String get systemProxyMode => 'System proxy mode';

  @override
  String get systemProxyListeners =>
      'In System proxy mode, apps on this computer use the HTTP port without a login.';

  @override
  String get updateDraft => 'Update draft';

  @override
  String get loadProfile => 'Load profile';

  @override
  String perAppProfileLoaded(Object platform) {
    return '$platform profile loaded. Review the apps and choose Save changes to apply.';
  }

  @override
  String get backToApps => 'Back to apps';

  @override
  String get backToAddApps => 'Back to Add apps';

  @override
  String get routingProfileJson => 'Routing profile JSON';

  @override
  String get executableNamesOrPaths => 'Executable names or full paths';

  @override
  String loadRoutingProfileHelp(Object platform) {
    return 'Load a $platform routing profile into this draft. Save changes applies it.';
  }

  @override
  String get executableRulesHelp =>
      'One executable name or path per line, up to 256. A folder ending in / includes executables inside it.';

  @override
  String routingProfileContents(Object platform) {
    return 'Routing profiles contain only the mode, executable rules and app targets other than servers. Share with another $platform device; paths may need updating.';
  }

  @override
  String get appRoutingNotFirewall =>
      'DNS and local SOCKS/HTTP listeners keep their existing rules. App routing is not a firewall or a kill switch.';

  @override
  String get macMatchingHelp =>
      'Selecting an .app includes every executable inside its bundle. Other names and paths are case-sensitive.';

  @override
  String get windowsMatchingHelp =>
      'Windows matches .exe names and full paths case-insensitively. Select helper executables separately.';

  @override
  String get linuxMatchingHelp =>
      'Linux matches executable names and paths case-sensitively. Select helper processes separately.';

  @override
  String get pasteRoutingProfile => 'Paste routing profile';

  @override
  String get editExecutableRules => 'Edit executable rules';

  @override
  String get howAppRoutingWorks => 'How app routing works';

  @override
  String get done => 'Done';

  @override
  String get chooseAppFile => 'Choose app file';

  @override
  String get copyRoutingProfile => 'Copy routing profile';

  @override
  String perAppProfileCopied(Object platform) {
    return '$platform profile copied, including application names and paths.';
  }

  @override
  String get profileAndExecutableTools => 'Profile & executable tools';

  @override
  String get noMatchingApps => 'No matching apps.';

  @override
  String get noAppsFound => 'No apps found. Choose an app file below.';

  @override
  String get loadingApps => 'Loading apps…';

  @override
  String get installedAndRunningApps => 'Installed and running apps';

  @override
  String get perAppGroupApps => 'Apps';

  @override
  String get perAppGroupRunning => 'Running';

  @override
  String get perAppGroupServices => 'Services';

  @override
  String get refreshAppList => 'Refresh app list';

  @override
  String get searchApps => 'Search apps';

  @override
  String get addApps => 'Add apps';

  @override
  String get saveChanges => 'Save changes';

  @override
  String get networkRoutes => 'Network routes';

  @override
  String get networkRoutesHelp =>
      'Which addresses go into the VPN, for every app. Routing profiles and per-app targets act only on traffic that goes into it.';

  @override
  String networkRoutesInMode(String mode) {
    return 'Used only in the $mode connection mode.';
  }

  @override
  String get routingStepApps => 'Apps';

  @override
  String get routingStepRules => 'Rules';

  @override
  String get routingStepOther => 'Everything else';

  @override
  String get routingServerRules => 'By the server configuration\'s rules';

  @override
  String get routingManagedSection =>
      'Downloaded lists — checked after the rules above, in this order';

  @override
  String get networkRoutesAll => 'All addresses go into the VPN.';

  @override
  String get networkRoutesAllAddresses => 'All addresses';

  @override
  String get perAppAllFollowRules => 'All apps follow the rules below.';

  @override
  String get routingByRules => 'By the rules';

  @override
  String get allOtherApps => 'All other apps';

  @override
  String routingForkOnly(int count, String apps) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Only $apps go on.',
      one: 'Only $apps goes on.',
    );
    return '$_temp0';
  }

  @override
  String routingForkOnlyCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Only $count apps from the list go on.',
      one: 'Only 1 app from the list goes on.',
    );
    return '$_temp0';
  }

  @override
  String get routingForkOthersStop => 'Other apps do not reach the rules.';

  @override
  String get routingForkNone =>
      'No app goes on: every selected app has its own target.';

  @override
  String routingForkExcept(String apps) {
    return 'All apps go on, except $apps.';
  }

  @override
  String routingForkExceptCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'All apps go on, except $count selected.',
      one: 'All apps go on, except 1 selected.',
    );
    return '$_temp0';
  }

  @override
  String get routingForkAll => 'All apps go on.';

  @override
  String get routingNoServer => 'Choose a server to see the rules it uses.';

  @override
  String get routingNoProfile =>
      'No routing profile: all traffic goes to the server, unless the server’s own configuration has rules.';

  @override
  String routingProfileOff(String name) {
    return '$name is turned off, so its rules don’t apply.';
  }

  @override
  String routingForSubscription(String subscription) {
    return 'For $subscription';
  }

  @override
  String get profileInUse => 'In use';

  @override
  String profileUsedFor(String names) {
    return 'for $names';
  }

  @override
  String get profileNotUsed => 'not used';

  @override
  String get profileTurnedOff => 'turned off';

  @override
  String get turnOffProfile => 'Turn off profile';

  @override
  String get turnOnProfile => 'Turn on profile';

  @override
  String get profileOff => 'Off';

  @override
  String profileRuleCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count rules',
      one: '1 rule',
      zero: 'no rules',
    );
    return '$_temp0';
  }

  @override
  String routingViewing(String viewed, String subscription, String active) {
    return 'You are looking at “$viewed”. $subscription runs “$active” now.';
  }

  @override
  String routingViewingNone(String viewed, String subscription) {
    return 'You are looking at “$viewed”. $subscription has no routing profile now.';
  }

  @override
  String routingUseFor(String subscription) {
    return 'Use for $subscription';
  }

  @override
  String routingStopUsingFor(String subscription) {
    return 'Stop using for $subscription';
  }

  @override
  String routingViewingOff(String viewed, String subscription, String active) {
    return 'You are looking at “$viewed”. $subscription has “$active”, which is turned off.';
  }

  @override
  String routingTurnOnAndUseFor(String subscription) {
    return 'Turn on and use for $subscription';
  }

  @override
  String get routingBackToCurrent => 'Back to current';

  @override
  String get routingViewProfileHint => 'Choose a profile to see its rules';

  @override
  String get routingProfileEmpty =>
      'No rules: every connection goes on to step 4.';

  @override
  String routingMore(String first, int count) {
    return '$first and $count more';
  }

  @override
  String routingMoreApps(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count more apps',
      one: '1 more app',
    );
    return '$_temp0';
  }

  @override
  String routingMoreHosts(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count more names',
      one: '1 more name',
    );
    return '$_temp0';
  }

  @override
  String routingManagedList(String host) {
    return 'List from $host';
  }

  @override
  String routingEntryCount(int count) {
    final intl.NumberFormat countNumberFormat =
        intl.NumberFormat.decimalPattern(localeName);
    final String countString = countNumberFormat.format(count);

    return '$countString';
  }

  @override
  String allTldSites(String tld) {
    return 'All .$tld sites';
  }

  @override
  String get routingDnsFromSettings => '1.1.1.1, chosen in Settings → DNS.';

  @override
  String get routingDnsNoProfile =>
      'From the server’s configuration, else 1.1.1.1.';

  @override
  String get customDns => 'Custom DNS';

  @override
  String get customDnsHelp =>
      'Your own DNS servers for every server and routing profile, used while Custom DNS is chosen above. It needs no routing profile.';

  @override
  String get customDnsScope =>
      'Used for every server and routing profile while Custom DNS is chosen in Settings → DNS. Saving chooses it; rules and profile assignments stay as they are.';

  @override
  String get customDnsNotSet => 'Not set up yet';

  @override
  String get setUp => 'Set up';

  @override
  String get routingDnsCustom => 'Custom DNS, chosen in Settings → DNS.';

  @override
  String get editProfileDns => 'Edit profile DNS';

  @override
  String routingProfilesCount(int count, int enabled) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count profiles',
      one: '1 profile',
    );
    return '$_temp0, $enabled enabled';
  }

  @override
  String get localNetwork => 'Local network';

  @override
  String routingListLabel(String name, String size) {
    return '$name · $size';
  }

  @override
  String get routingSitesKind => 'sites';

  @override
  String get routingNetworksKind => 'networks';

  @override
  String routingSitesCount(int count, String formatted) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$formatted sites',
      one: '$formatted site',
    );
    return '$_temp0';
  }

  @override
  String routingNetworksCount(int count, String formatted) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$formatted networks',
      one: '$formatted network',
    );
    return '$_temp0';
  }

  @override
  String get backToRouting => 'Back to Routing';

  @override
  String get backToSettings => 'Back to Settings';

  @override
  String get perAppTargetsHelp =>
      'Each app can connect directly, follow your routing rules, be blocked, use a server from any subscription, or use a local SOCKS5 or HTTP proxy such as ByeByeDPI. VPN traffic only; DNS and local proxy rules are unchanged.';

  @override
  String get perAppRoutesNarrowed =>
      'Your included or excluded routes keep some addresses outside the VPN. Block, server and local proxy targets act only on traffic that goes through the VPN. When the routing profile uses Fake DNS, connections by name go through it too.';

  @override
  String get targetDirect => 'Direct';

  @override
  String get targetFollowRouting => 'Follow routing rules';

  @override
  String get otherApps => 'Other apps';

  @override
  String removeApp(Object name) {
    return 'Remove $name';
  }

  @override
  String get details => 'Details';

  @override
  String get executableRule => 'Executable rule';

  @override
  String get appBundleIncludesHelpers => 'App bundle · includes helpers';

  @override
  String get noAppsSelected =>
      'No apps selected. Add apps to create a routing rule.';

  @override
  String selectedAppsCount(int count) {
    return 'Selected apps · $count';
  }

  @override
  String get perAppUnsaved => 'Not saved:';

  @override
  String get perAppNotSavedTag => 'Not saved';

  @override
  String get perAppInList => 'In list';

  @override
  String get perAppWillBeRemoved => 'Will be removed on save';

  @override
  String get perAppRestore => 'Restore';

  @override
  String get perAppDiscardAll => 'Discard all';

  @override
  String get perAppSavedMark => '✓ Saved';

  @override
  String perAppSummaryMode(String mode) {
    return 'mode: $mode';
  }

  @override
  String perAppSummaryTarget(String apps) {
    return 'target of $apps';
  }

  @override
  String perAppSummaryRule(String apps) {
    return 'rule of $apps';
  }

  @override
  String perAppSummaryMore(String names, int count) {
    return '$names and $count more';
  }

  @override
  String get perAppSummaryList => 'app list';

  @override
  String get perAppSaveReconnectsApps =>
      'Saving reconnects the apps whose route changes. Other apps keep their connections.';

  @override
  String get perAppSaveRestarts =>
      'Saving restarts the connection for a few seconds; open connections drop.';

  @override
  String get perAppLeaveTitle => 'Save changes?';

  @override
  String get perAppLeaveStay => 'Stay';

  @override
  String get perAppLeaveDiscard => 'Don\'t save';

  @override
  String networkRouteSummaryOn(String name) {
    return '$name → on';
  }

  @override
  String networkRouteSummaryOff(String name) {
    return '$name → off';
  }

  @override
  String get perAppOnlySelected => 'Only selected';

  @override
  String get perAppBypassSelected => 'Bypass selected';

  @override
  String get perAppRouting => 'Per-app routing';

  @override
  String get perAppOffHelp =>
      'All apps follow your routing rules. Your app selections are kept.';

  @override
  String perAppNeedsVpnMode(String mode) {
    return 'Per-app routing works only in the $mode connection mode. What you set here is saved and starts to apply when you switch to it.';
  }

  @override
  String get perAppNeedsXrayTun =>
      'Per-app routing works only with Xray TUN on. What you set here is saved and starts to apply when you turn it on.';

  @override
  String get perAppOnlyHelp =>
      'Selected apps follow your routing rules unless you choose another target for them. All other apps connect directly.';

  @override
  String get perAppBypassHelp =>
      'Selected apps connect directly unless you choose another target for them. Other apps follow your routing rules.';

  @override
  String get macRulesCaseSensitive =>
      'Names and paths are case-sensitive. A path ending in / includes executables inside that folder.';

  @override
  String get macBundleRuleHelp =>
      'This rule includes every executable inside the app bundle.';

  @override
  String get windowsRulesCaseInsensitive =>
      'Executable names and paths are case-insensitive. Select other helper executables separately.';

  @override
  String get linuxRulesCaseSensitive =>
      'Names and paths are case-sensitive. Select any helper executables separately.';

  @override
  String get appListUnavailable =>
      'The app list is unavailable. Choose an app file or edit executable rules.';

  @override
  String get localProxyEllipsis => 'Local proxy…';

  @override
  String get targetMissingServer => 'Missing server';

  @override
  String targetServer(Object name) {
    return 'Server · $name';
  }

  @override
  String serverInSubscription(String name, String subscription) {
    return '$name ($subscription)';
  }

  @override
  String serverPlace(int place) {
    return '#$place';
  }

  @override
  String targetLocalProxy(Object address) {
    return 'Local proxy · $address';
  }

  @override
  String get perAppOperationFailed =>
      'The operation failed. Try again; your draft is kept.';

  @override
  String get perAppLauncherRule =>
      'Snap, Flatpak and script launchers start another program, so their rules match nothing. Choose the app from the app list; start a Snap or script app first.';

  @override
  String get useProxy => 'Use proxy';

  @override
  String get proxyAddress => 'Proxy address';

  @override
  String get localProxyHelp =>
      'Another app\'s SOCKS5 or HTTP proxy, such as ByeByeDPI.';

  @override
  String get localProxy => 'Local proxy';

  @override
  String perAppOtherPlatformProfile(Object profilePlatform, Object platform) {
    return 'This is a $profilePlatform profile. Import a $platform profile or select the apps on this device.';
  }

  @override
  String get perAppUnsupportedProfile => 'Unsupported per-app routing profile.';

  @override
  String get perAppProfileTooLarge => 'The profile exceeds 2 MB.';

  @override
  String get perAppUnixPathsOnWindows =>
      'macOS or Unix executable paths cannot be used in a Windows profile. Select the apps on this PC.';

  @override
  String get perAppMacBundlesOnLinux =>
      'macOS app bundles cannot be used in a Linux profile. Select the Linux executables.';

  @override
  String perAppWindowsPathsElsewhere(Object platform) {
    return 'Windows executable paths cannot be used in a $platform profile. Select the apps on this device.';
  }

  @override
  String perAppLinuxRulesElsewhere(Object platform) {
    return 'Flatpak and AppImage rules name Linux apps and cannot be used in a $platform profile.';
  }

  @override
  String perAppServiceRulesElsewhere(Object platform) {
    return 'Service rules name Windows services and cannot be used in a $platform profile.';
  }

  @override
  String get perAppFlatpakRule =>
      'Flatpak app: also its other programs in the sandbox';

  @override
  String get perAppAppImageRule => 'AppImage: the programs in that image file';

  @override
  String get perAppServiceRule =>
      'Windows service: also the services that share its process';

  @override
  String get perAppKindService => 'Windows service';

  @override
  String get perAppIncludeChildren => 'Include programs it starts';

  @override
  String get perAppIncludeChildrenHelp =>
      'Also routes the programs this app starts, and theirs, such as helpers, updaters and command-line tools. A program listed on its own keeps its own target. A browser the app starts is included too, but not one that was already running.';

  @override
  String get perAppIncludeChildrenSubtitle =>
      'Helpers, updaters, command-line tools';

  @override
  String ruleOnPlatform(String platform) {
    return 'Rule on $platform';
  }

  @override
  String get perAppWithChildren => 'with the programs it starts';

  @override
  String get perAppPresets => 'Presets';

  @override
  String get perAppPresetSteam => 'Steam and games';

  @override
  String get perAppPresetBrowsers => 'Browsers';

  @override
  String get perAppPresetAdded => 'Added';

  @override
  String get perAppPresetNotFound => 'Not found';

  @override
  String get perAppPresetWithChildren => 'With the programs it starts';

  @override
  String get perAppPresetsHelp =>
      'A preset offers the apps the app list found, each with the rule this computer gives it. For an app it does not find, use Choose app file.';

  @override
  String perAppAddPresetApps(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Add $count apps',
      one: 'Add 1 app',
    );
    return '$_temp0';
  }

  @override
  String perAppConnectionStartedBy(String name) {
    return 'Started by $name';
  }

  @override
  String get perAppAndroidPackages =>
      'Use Android package names such as com.example.app. Select the apps on this device.';

  @override
  String get perAppInvalidProfile =>
      'Use a supported mode and up to 256 names or paths, each at most 1024 bytes without control characters, with targets only for listed apps. An active mode needs at least one app.';

  @override
  String get perAppNeedsOneApp =>
      'Add at least one app, or set the mode to Off.';

  @override
  String perAppTooManyRules(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'This list has $count names or paths; the limit is 256. Remove some to save.',
      one:
          'This list has $count name or path; the limit is 256. Remove some to save.',
    );
    return '$_temp0';
  }

  @override
  String perAppTargetOwnPort(String app) {
    return '$app: the proxy address is Elarni\'s own proxy port. Use the other app\'s port.';
  }

  @override
  String get perAppPickerRefused =>
      'Those files could not be added. Choose up to 256 program files at a time, each with a path of at most 1024 bytes.';

  @override
  String perAppNotSaved(String reason) {
    return 'Not saved. $reason Your draft is kept.';
  }

  @override
  String get perAppUnsupportedPlatform => 'Unsupported profile platform.';

  @override
  String get targetBlock => 'Block';

  @override
  String get validateAndSave => 'Validate and save';

  @override
  String get rulesTab => 'Rules';

  @override
  String get routingAndDns => 'Routing and DNS';

  @override
  String get reduceRoutingDataHelp =>
      'Applied when routing data refreshes. Keeps complete matching records and preserves originals; falls back to full files on failure.';

  @override
  String get reduceRoutingDataSize => 'Reduce routing-data size';

  @override
  String get resolveWhenNeeded => 'Resolve when needed';

  @override
  String get resolveIfNoRuleMatches => 'Resolve if no rule matches';

  @override
  String get keepDomainNames => 'Keep domain names';

  @override
  String get resolveDomainsForRouting => 'Resolve domains for routing';

  @override
  String get ruleGroupOrder => 'Rule group order';

  @override
  String get profileName => 'Profile name';

  @override
  String get directDnsDomainsHint =>
      'One domain, domain: suffix, full: name, or geosite: tag per line.';

  @override
  String get domainsUsingDirectDns => 'Domains using direct DNS';

  @override
  String get explicitDomainRulesHelp =>
      'Matching domains use direct DNS; all others use remote DNS. Off preserves legacy ordered fallback. DoH bootstrap connects through the selected proxy.';

  @override
  String get useExplicitDomainRules => 'Use explicit domain rules';

  @override
  String get chooseDnsByDomain => 'Choose DNS by domain';

  @override
  String get resolverIp => 'Resolver IP';

  @override
  String get bootstrapIp => 'Bootstrap IP';

  @override
  String get resolverType => 'Resolver type';

  @override
  String get remoteDns => 'Remote DNS';

  @override
  String get directDns => 'Direct DNS';

  @override
  String get keepDomainIdentityHelp =>
      'Uses Fake DNS. With real DNS, domain rules depend on supported HTTP/TLS/QUIC sniffing; encrypted hostnames and other protocols may require IP rules.';

  @override
  String get keepDomainIdentity => 'Keep domain identity for routing';

  @override
  String get ipRulesHint =>
      'One IPv4/IPv6 address, CIDR, or geoip: target per line.';

  @override
  String get ipAddressesAndNetworks => 'IP addresses and networks';

  @override
  String get domainRulesHint =>
      'One domain, full:, domain:, regexp:, or geosite: target per line.';

  @override
  String get domains => 'Domains';

  @override
  String get addPreset => 'Add preset';

  @override
  String get russianSitesPresetHelp =>
      '.ru, .рф, .su and these services\' other domains';

  @override
  String get russianSitesDirect => 'Russian sites direct';

  @override
  String get connectDirectly => 'Connect directly';

  @override
  String get unmatchedTraffic => 'Unmatched traffic';

  @override
  String get routingChangeFailed =>
      'Routing change failed. The last working profile was kept.';

  @override
  String routingIpTargetsInvalid(String field) {
    return '$field needs IP addresses, valid CIDRs, or geoip: references.';
  }

  @override
  String routingDnsNeedsResolver(String dns) {
    return '$dns needs a resolver type and IP address.';
  }

  @override
  String routingDnsNeedsHttpsUrl(String dns) {
    return '$dns needs an HTTPS URL without credentials or a fragment.';
  }

  @override
  String get domesticDns => 'Domestic DNS';

  @override
  String get directRules => 'Direct rules';

  @override
  String get proxyRules => 'Proxy rules';

  @override
  String get blockRules => 'Block rules';

  @override
  String get ruleGroupBlock => 'Block';

  @override
  String get ruleGroupDirect => 'Direct';

  @override
  String get ruleGroupProxy => 'Proxy';

  @override
  String get httpsUrl => 'HTTPS URL';

  @override
  String get routingProfilesNotLoaded =>
      'Routing profiles could not be loaded.';

  @override
  String get connectionStoppedUnexpectedly =>
      'Connection stopped unexpectedly. Reconnect to retry.';

  @override
  String get connectionStoppedRepair =>
      'Connection stopped unexpectedly. Reconnect to retry; if sites stay unreachable, use Repair VPN setup.';

  @override
  String get connectionStoppedProxyBlocked =>
      'Connection stopped unexpectedly. The kill switch keeps the system proxy on Elarni, so apps that follow it have no connection until you reconnect. Disconnect to lift the block.';

  @override
  String get connectionStoppedBlocked =>
      'Connection stopped unexpectedly. The kill switch keeps traffic blocked until you reconnect. Disconnecting, quitting Elarni or Repair VPN setup lifts the block.';

  @override
  String get windowsDnsNotRestored =>
      'Disconnected, but Windows DNS could not be restored yet. If sites stay unreachable, use Repair VPN setup.';

  @override
  String get systemProxyNotRestored =>
      'The system proxy setting could not be restored. Check it in your system network settings.';

  @override
  String systemProxyNotSet(Object port) {
    return 'The system proxy could not be set. Apps can still use the HTTP proxy at 127.0.0.1:$port.';
  }

  @override
  String otherVpnBlocked(String name) {
    return 'The kill switch blocks $name: nothing gets through it while Elarni is connected. To use both, turn the kill switch off.';
  }

  @override
  String otherVpnFullTunnel(String name) {
    return '$name takes all traffic, and so does Elarni. Two VPNs cannot both do that: sites or the network of $name may stop opening. Set $name to carry only its own network, or disconnect one of the two.';
  }

  @override
  String get systemProxyChanged =>
      'Another program changed the system proxy. Elarni set it again.';

  @override
  String get systemProxyTaken =>
      'Another program keeps changing the system proxy, so Elarni left it. Apps that follow the system proxy may not use the VPN. Use VPN mode, or stop the other program.';

  @override
  String get scheduledRefreshFailed =>
      'A scheduled subscription or routing refresh failed.';

  @override
  String get scheduledRefreshNeedsReview =>
      'A subscription was not updated because the network answered unexpectedly. Elarni tries again in two hours; open Subscriptions to review it now.';

  @override
  String get perAppTargetGoneKept =>
      'A server that an app is routed through is gone from its subscription. The connection keeps the old settings; choose another server for that app in Per-app routing.';

  @override
  String get perAppTargetGone =>
      'A server that an app is routed through is gone from its subscription. Choose another server for that app in Per-app routing.';

  @override
  String get perAppTargetChainedKept =>
      'A server that an app is routed through now connects through another server, so it cannot be an app\'s target. The connection keeps the old settings; choose another server for that app in Per-app routing.';

  @override
  String perAppTargetChainedKeptNamed(String apps) {
    return '$apps in Per-app routing: the server now connects through another server, so it cannot be an app\'s target. The connection keeps the old settings; choose another server in Per-app routing.';
  }

  @override
  String get perAppTargetChained =>
      'A server that an app is routed through now connects through another server, so it cannot be an app\'s target. Choose another server for that app in Per-app routing.';

  @override
  String perAppTargetChainedNamed(String apps) {
    return '$apps in Per-app routing: the server now connects through another server, so it cannot be an app\'s target. Choose another server in Per-app routing.';
  }

  @override
  String get perAppTargetUnresolved =>
      'A server that an app is routed through could not be found by its address. That app has no network until you reconnect or choose another server for it in Per-app routing.';

  @override
  String get selectedServerReplaced =>
      'The server you had selected is gone from its subscription. Elarni selected another server.';

  @override
  String get managedListMissing =>
      'A domain list of the routing profile is not downloaded yet, so its rules do not apply. Elarni downloads it now that the connection is up.';

  @override
  String get groupSelectionFailed =>
      'Group selection failed. The saved selection was restored.';

  @override
  String get serverIpPreferenceNotApplied =>
      'Could not apply the server IP preference.';

  @override
  String get telegramNotOpened =>
      'Telegram could not be opened. Check that it is installed.';

  @override
  String get couldNotImport =>
      'Could not import. Use a subscription link, client configuration, or routing profile.';

  @override
  String get selectServerFirstRoutingLink =>
      'Select a server first. This routing link turns its profile on for the selected server’s subscription.';

  @override
  String get clientLinksNotHandled =>
      'One or more client links could not be handled.';

  @override
  String get clientLinkNotImported => 'The client link could not be imported.';

  @override
  String get unsupportedProfileTryJson =>
      'This profile uses unsupported settings. Try the provider’s Xray JSON format.';

  @override
  String get unencryptedServer =>
      'This server has no encryption: no TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network.';

  @override
  String get subscriptionAddedFirstDownloadFailed =>
      'Subscription added, but the first download failed. Refresh to retry.';

  @override
  String get subscriptionAddedUnencrypted =>
      'Subscription added, but its servers have no encryption: no TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network. Ask the provider for a server with encryption.';

  @override
  String get subscriptionAddedUnreadable =>
      'Subscription added, but Elarni cannot read what the provider sent: its format or one of its settings is not supported. Try the provider’s Xray JSON link, or ask the provider.';

  @override
  String get importFileTooLarge => 'The file is larger than Elarni can import.';

  @override
  String get noQrCodeInImage => 'No QR code was found in this image.';

  @override
  String get clipboardEmpty =>
      'The clipboard is empty. Copy a link or configuration first.';

  @override
  String get downloadPageNotOpened => 'The download page could not be opened.';

  @override
  String get providerLinkNotOpened => 'The provider link could not be opened.';

  @override
  String get continueAction => 'Continue';

  @override
  String get approveUnsafeSubscription => 'Approve unsafe subscription?';

  @override
  String get contactProvider => 'Contact provider';

  @override
  String get vpnSetupNotRepaired => 'VPN setup could not be repaired.';

  @override
  String get vpnSetupReset => 'VPN setup reset. Connect to try again.';

  @override
  String get repair => 'Repair';

  @override
  String get repairVpnMacBody =>
      'Stops the connection and removes the saved macOS VPN setup. Connect recreates it using your selected server and settings.';

  @override
  String get repairVpnDesktopBody =>
      'Stops the connection and closes the tunnel helper. On Windows it also removes a DNS block left by a helper that stopped unexpectedly, which asks for administrator permission. The next VPN connection starts a fresh helper and may ask for it too.';

  @override
  String get repairVpnSetupQuestion => 'Repair VPN setup?';

  @override
  String get favoriteNotSaved => 'The favorite could not be saved. Try again.';

  @override
  String get subscriptionsNotLoaded => 'Subscriptions could not be loaded.';

  @override
  String get hideVpnIconBody =>
      'This changes excluded network routes; it does not only hide interface chrome.';

  @override
  String get hideVpnIconQuestion => 'Hide VPN icon?';

  @override
  String settingNotApplied(Object details) {
    return 'Setting could not be applied. $details';
  }

  @override
  String get settingNotAppliedCheck =>
      'Setting could not be applied. Check the current settings and tunnel state before reconnecting.';

  @override
  String get settingsReloaded =>
      'Settings were reloaded. Make the change again.';

  @override
  String get settingsReloadedSaveAgain => 'Settings were reloaded. Save again.';

  @override
  String get pingFailedForNode => 'Ping failed for this node.';

  @override
  String get pingIcmpRestoreFailed =>
      'ICMP finished, but the previous tunnel connection could not be restored.';

  @override
  String get pingIcmpNoReplyRestored =>
      'No ICMP reply. The previous tunnel connection was restored.';

  @override
  String get pingIcmpUnavailable =>
      'ICMP is unavailable while system VPN is connected. Use TCP or HTTP testing.';

  @override
  String get pingDirectTcpUnsupported =>
      'Skipped: Direct TCP is not supported by this endpoint’s transport. Use Proxy testing.';

  @override
  String get pingNeedsDisconnect =>
      'Skipped: while connected, this test can’t reach the server. Disconnect to test it.';

  @override
  String get routeTableUnreadable =>
      'The current route table could not be read.';

  @override
  String get systemInfoUnavailable => 'System information is unavailable.';

  @override
  String get systemSettingsNotLoaded => 'System settings could not be loaded.';

  @override
  String get allowWithoutLogin => 'Allow without login';

  @override
  String allowWithoutLoginBody(Object ports) {
    return 'In local-proxy mode, any program on this device, including malware and other users\' programs, can then send traffic through your server on $ports. LAN access turns off.';
  }

  @override
  String get allowAppsWithoutLogin => 'Allow apps without a login?';

  @override
  String portSingle(Object port) {
    return 'port $port';
  }

  @override
  String portsPair(Object socks, Object http) {
    return 'ports $socks and $http';
  }

  @override
  String get tunnelSettingsNotLoaded => 'Tunnel settings could not be loaded.';

  @override
  String get chooseWritableLocation => 'Choose a writable location and retry.';

  @override
  String get diagnosticsNotSaved => 'Diagnostics could not be saved.';

  @override
  String pingTested(int tested, int total) {
    return 'Tested $tested of $total nodes.';
  }

  @override
  String pingSkippedIncompatible(int count) {
    return 'Skipped $count: incompatible with this test method.';
  }

  @override
  String pingSkippedWhileConnected(int count) {
    return 'Skipped $count: disconnect to test them.';
  }

  @override
  String get refreshFailedSentence => 'Refresh failed.';

  @override
  String get lastWorkingServersKept => 'The last working servers were kept.';

  @override
  String get catalogLimit =>
      'Elarni keeps up to 1,024 subscriptions and 256 routing profiles. Delete some, then retry.';

  @override
  String get dismissMessage => 'Dismiss message';

  @override
  String get addSubscriptionToStart =>
      'Add a subscription or import a profile to get started.';

  @override
  String get noSubscriptionsYet => 'No subscriptions yet';

  @override
  String get refreshProfiles => 'Refresh profiles';

  @override
  String get routeTableHelp => 'Current numeric IPv4 and IPv6 routes.';

  @override
  String get serverList => 'Server list';

  @override
  String get runTestsThere => 'Run the tests there';

  @override
  String get expectedBodyHelp =>
      'Exact text; leave empty for HTTP 204 or HEAD.';

  @override
  String get expectedResponseBody => 'Expected response body';

  @override
  String get testUrl => 'Test URL';

  @override
  String get httpRequest => 'HTTP request';

  @override
  String secondsTimeout(Object seconds) {
    return '$seconds s';
  }

  @override
  String get timeout => 'Timeout';

  @override
  String get testMode => 'Test mode';

  @override
  String get httpMethod => 'HTTP method';

  @override
  String get testType => 'Test type';

  @override
  String get refreshingEllipsis => 'Refreshing…';

  @override
  String get refresh => 'Refresh';

  @override
  String get exportDiagnostics => 'Export diagnostics';

  @override
  String get troubleshootConnection => 'Troubleshoot connection';

  @override
  String get versions => 'Versions';

  @override
  String xrayCoreVersion(Object version) {
    return 'Xray core $version';
  }

  @override
  String get unavailable => 'Unavailable';

  @override
  String get physicalMemory => 'Physical memory';

  @override
  String get activeCpus => 'Active CPUs';

  @override
  String get cpuCount => 'CPU count';

  @override
  String get appArchitecture => 'App architecture';

  @override
  String get operatingSystem => 'Operating system';

  @override
  String get repairVpnSetup => 'Repair VPN setup';

  @override
  String get reviewRepair => 'Review repair';

  @override
  String get connectionRepair => 'Connection repair';

  @override
  String get restoreBackupHelp =>
      'Disconnect before replacing saved profiles and routing.';

  @override
  String get restoreBackup => 'Restore backup';

  @override
  String get restore => 'Restore';

  @override
  String get createEncryptedBackup => 'Create encrypted backup';

  @override
  String get export => 'Export';

  @override
  String get backups => 'Backups';

  @override
  String get showMonitoringOnMain => 'Show monitoring on main screen';

  @override
  String get monitoring => 'Monitoring';

  @override
  String get enableSniffing => 'Enable sniffing';

  @override
  String get udpMaxConnections => 'UDP max connections';

  @override
  String get tcpMaxConnections => 'TCP max connections';

  @override
  String get connectionIdleTimeout => 'Connection idle timeout (seconds)';

  @override
  String get xrayMemoryLimit => 'Xray memory limit (MB)';

  @override
  String get resources => 'Resources';

  @override
  String get defaultMuxHelp =>
      'Imported mux settings take precedence. This preference applies only to VLESS; it does not enable mux for Hysteria.';

  @override
  String get enableDefaultVlessMux => 'Enable default VLESS mux';

  @override
  String get tlsFingerprint => 'TLS fingerprint';

  @override
  String get tlsFingerprintHelp =>
      'Which browser a connection to a server looks like. From the server uses what each server\'s link names, or Chrome when it names none. Choose another when a network blocks that one. This applies to TLS and Reality servers over TCP; Hysteria2, TUIC, ShadowQUIC and WireGuard have no such fingerprint.';

  @override
  String get tlsFingerprintServer => 'From the server';

  @override
  String get tlsFingerprintRandom => 'Random browser';

  @override
  String get tlsFingerprintRandomized => 'Randomized';

  @override
  String fragmentationSummary(Object packets, Object length, Object interval) {
    return '$packets · $length bytes · $interval ms';
  }

  @override
  String get fragmentationOptions => 'Fragmentation options';

  @override
  String get edit => 'Edit';

  @override
  String get fragmentationHelp =>
      'VLESS over TCP or XHTTP with TLS or Reality. XHTTP over HTTP/3 and existing dialer chains are unsupported. Servers that cannot use it connect without it.';

  @override
  String get enableFragmentation => 'Enable fragmentation';

  @override
  String get transport => 'Transport';

  @override
  String get resolveServerHelp =>
      'Keeps server IP addresses fixed until reconnect while preserving TLS names and transport headers.';

  @override
  String get resolveServerBeforeConnecting =>
      'Resolve server before connecting';

  @override
  String get noEnabledRoutingProfiles =>
      'No enabled routing profiles. Enable a profile in Routing.';

  @override
  String get editDns => 'Edit DNS';

  @override
  String get routingProfiles => 'Routing profiles';

  @override
  String get routingProfile => 'Routing profile';

  @override
  String get providerProfile => 'Provider profile';

  @override
  String get dnsSettingsHelp => 'Choose which profile supplies DNS settings.';

  @override
  String get dnsSettings => 'DNS settings';

  @override
  String get allowLanHelp =>
      'Requires authentication. Use a trusted LAN: SOCKS5 and HTTP authentication do not encrypt the client connection.';

  @override
  String get allowLan => 'Allow LAN connections (IPv4)';

  @override
  String get requireProxyAuthHelp =>
      'Both listeners use the saved credentials. Disabling authentication also disables LAN access.';

  @override
  String get requireProxyAuth => 'Require SOCKS5 and HTTP authentication';

  @override
  String get allowAppsWithoutLoginHelp =>
      'In local-proxy mode, any program on this device could then use your proxy and your server. With the VPN on, the listeners still need a login. Also disables LAN access.';

  @override
  String get allowAppsWithoutLoginToggle => 'Allow apps without a login';

  @override
  String get set => 'Set';

  @override
  String get hide => 'Hide';

  @override
  String get show => 'Show';

  @override
  String get notConfigured => 'Not configured';

  @override
  String get proxyLoginHelp =>
      'Apps that use the SOCKS5 or HTTP proxy sign in with this username and password.';

  @override
  String get proxyLogin => 'Proxy login';

  @override
  String get listenersHelp =>
      'Listeners run while the tunnel is active on either backend. With the VPN on they always require a login: your saved credentials when authentication is on, otherwise a random one per connection, so other apps cannot use them.';

  @override
  String get socksAndHttpPorts => 'SOCKS5 and HTTP ports';

  @override
  String get httpInbound => 'HTTP inbound';

  @override
  String get useAppDefault => 'Use app default';

  @override
  String get serverIpType => 'Server IP type';

  @override
  String get shareLinkServers => 'Share-link servers';

  @override
  String get defaultIpTypeHelp => 'Used by servers without an override.';

  @override
  String get defaultIpType => 'Default IP type';

  @override
  String get serverAddressing => 'Server addressing';

  @override
  String get killSwitchMacHelp =>
      'macOS keeps traffic inside the tunnel, including while it reconnects. Route exclusions do not apply, and devices on your local network (printers, AirPlay, file shares) may not be found or reached. From macOS 13.3, macOS itself leaves push notifications and iMessage outside the tunnel. Direct rules and directly dialled DNS do not work: macOS blocks them.';

  @override
  String get killSwitchDesktopHelp =>
      'If the VPN stops unexpectedly, nothing leaves this device outside it until you reconnect or use Repair VPN setup. Disconnecting lifts the block. In System proxy mode the system proxy stays on Elarni instead: apps that follow it get no connection until you reconnect or disconnect, and apps that ignore it are not covered. Not available with Local proxy only; cannot be combined with Enforce tunnel routes.';

  @override
  String get killSwitch => 'Kill switch';

  @override
  String get killSwitchOff => 'Off';

  @override
  String get killSwitchStandard => 'Standard';

  @override
  String get killSwitchStrict => 'Strict';

  @override
  String get killSwitchOffLine =>
      'If the VPN fails, traffic goes outside the tunnel.';

  @override
  String get killSwitchStandardLine =>
      'If the VPN fails, traffic the tunnel\'s routes cover is blocked. Direct rules work.';

  @override
  String get killSwitchStrictLine =>
      'The system sends every connection into the tunnel. Route exclusions do not apply.';

  @override
  String get killSwitchOffHelp =>
      'After a failure Elarni may stop and restart the tunnel; traffic can leave outside it meanwhile.';

  @override
  String get killSwitchStandardHelp =>
      'If the tunnel fails, its routes stay in place and Elarni does not stop it by itself, so traffic those routes cover is blocked instead of leaving outside the tunnel, and the system starts the tunnel again if it is gone. Direct rules keep working. Not covered: traffic outside the tunnel\'s routes (your route exclusions, the VPN server\'s own address, apps bound to a network interface); a reconnect you start yourself (switching servers, changing settings, Reconnect); the time before the tunnel first starts, after a failed start, or with Disconnect on sleep on.';

  @override
  String get strictDirectWarningTitle =>
      'In Strict mode macOS blocks Direct connections';

  @override
  String strictDirectWarningBody(String sources) {
    return 'Going Direct now: $sources. Standard removes the system-level block and keeps Direct working.';
  }

  @override
  String get directSourceRules => 'routing rules';

  @override
  String get directSourceDefaultRoute => 'the default route';

  @override
  String get directSourcePerApp => 'per-app rules';

  @override
  String get directSourceProfileOwn => 'the provider profile\'s own rules';

  @override
  String directSourcePossibly(String source) {
    return '$source (possibly)';
  }

  @override
  String get switchToStandard => 'Switch to Standard';

  @override
  String get trafficInRoutesBlockedUntilReconnect =>
      'Traffic the tunnel\'s routes cover is blocked until you reconnect';

  @override
  String get connectWithoutAdminApprovalHelp =>
      'The Elarni VPN service starts the VPN helper for this Windows account, so connecting asks for no approval. Turning this on or off asks for approval once.';

  @override
  String get connectWithoutAdminApproval =>
      'Connect without administrator approval';

  @override
  String get connectWithoutAdminApprovalLinuxHelp =>
      'A system service starts the VPN helper for this account, so connecting asks for no password. Turning this on or off asks for approval once.';

  @override
  String get accentColor => 'Accent color';

  @override
  String get accentEvergreen => 'Evergreen';

  @override
  String get accentBlue => 'Blue';

  @override
  String get accentTeal => 'Teal';

  @override
  String get accentPurple => 'Purple';

  @override
  String get accentOrange => 'Orange';

  @override
  String get name => 'Name';

  @override
  String get dark => 'Dark';

  @override
  String get light => 'Light';

  @override
  String get followSystem => 'Follow system';

  @override
  String get theme => 'Theme';

  @override
  String get language => 'Language';

  @override
  String get languageName => 'English';

  @override
  String get feedUnreadable => 'The feed could not be read.';

  @override
  String get upToDate => 'Up to date';

  @override
  String updateAvailable(Object version) {
    return 'Elarni $version is available';
  }

  @override
  String updateReady(String version) {
    return 'Elarni $version is ready to install';
  }

  @override
  String get updateInstall => 'Install';

  @override
  String get updateDownloading => 'Downloading the update…';

  @override
  String updateInstalling(String version) {
    return 'Installing Elarni $version…';
  }

  @override
  String updateInstalled(String version) {
    return 'Elarni $version is installed';
  }

  @override
  String get updateRestartToUse => 'Restart Elarni to use it.';

  @override
  String get updateRestart => 'Restart';

  @override
  String get updateReconnects => 'The VPN reconnects after the update.';

  @override
  String updateFailed(String version) {
    return 'Elarni $version could not be installed. Download it from the release page.';
  }

  @override
  String get autoUpdate => 'Install updates automatically';

  @override
  String get autoUpdateHelp =>
      'Elarni downloads a new release in the background and checks its signature. It installs by itself only when nothing has to be approved and the VPN is off; otherwise Home offers Install.';

  @override
  String get updateFeedHelp =>
      'Elarni reads this address once a day and shows a notice on Home when it names a newer release. Only a release signed with Elarni\'s release key installs itself. Use a JSON file with \"version\" and \"url\", or a GitHub releases/latest API address; https only.';

  @override
  String get updateFeed => 'Update feed';

  @override
  String get updates => 'Updates';

  @override
  String get favoritesFirst => 'Favorites first';

  @override
  String get alphabetical => 'Alphabetical';

  @override
  String get providerOrder => 'Provider order';

  @override
  String get serverOrder => 'Server order';

  @override
  String get subscriptionExpiryRemindersHelp =>
      'Once a day while Elarni is running, when a subscription expires within three days.';

  @override
  String get subscriptionExpiryReminders => 'Subscription expiry reminders';

  @override
  String get subscriptionAutoUpdateHelp =>
      'Updates all subscriptions while Elarni is running. Default: 4 hours.';

  @override
  String get subscriptionAutoUpdateHours => 'Subscription auto-update (hours)';

  @override
  String get macDisconnectsWhenSleeping => 'macOS disconnects when sleeping.';

  @override
  String disconnectsWhenSleeps(Object platform) {
    return 'Disconnects when $platform sleeps.';
  }

  @override
  String get disconnectOnSleep => 'Disconnect on sleep';

  @override
  String get loginStateUnavailable => 'Registration state is unavailable.';

  @override
  String get loginApprovalRequired =>
      'Approval is required in macOS Login Items settings.';

  @override
  String get launchAtLogin => 'Launch app at login';

  @override
  String get startHiddenInTray => 'Start hidden in the tray';

  @override
  String get showMenuBarIcon => 'Show icon in the menu bar';

  @override
  String get showMenuBarIconHelp =>
      'You can also remove the icon by dragging it out of the menu bar while holding Command (⌘). Turn this on to bring it back.';

  @override
  String get hideDockWhenClosed =>
      'Hide from the Dock when the window is closed';

  @override
  String get hideDockWhenClosedHelp =>
      'Elarni keeps running in the menu bar and returns to the Dock when its window opens. With the menu bar icon off too, open Elarni again from Applications or Spotlight.';

  @override
  String get startHiddenInMenuBar => 'Start hidden in the menu bar';

  @override
  String get windowsWifiLocationHelp =>
      'Windows keeps the Wi-Fi name from Elarni. Turn on Location services and Let desktop apps access your location in Settings › Privacy & security › Location. Until then every Wi-Fi network counts as untrusted.';

  @override
  String get linuxWifiNameHelp =>
      'Elarni cannot read the Wi-Fi name on this system: it needs NetworkManager\'s nmcli or iw. Until then every Wi-Fi network counts as untrusted.';

  @override
  String get noTrustedWifi => 'None. Every Wi-Fi network connects.';

  @override
  String get trustedWifiNetworks => 'Trusted Wi-Fi networks';

  @override
  String get untrustedWifiMacHelp =>
      'Joining a Wi-Fi network that is not on your trusted list connects, even before you press Connect. Trusted networks and wired connections leave the VPN as it is. Disconnect pauses this until your next Connect.';

  @override
  String get untrustedWifiDesktopHelp =>
      'Joining a Wi-Fi network that is not on your trusted list connects. Trusted networks, wired and mobile connections, and a connection you stopped stay as they are until the next network.';

  @override
  String get connectOnUntrustedWifi => 'Connect on untrusted Wi-Fi';

  @override
  String get onDemandMacHelp =>
      'On Demand controls automatic connection when network access resumes.';

  @override
  String get onDemand => 'On Demand';

  @override
  String get recoveryBackupsSummary => 'Use only your allowed backup servers.';

  @override
  String get recoveryFixedSummary => 'Reconnect to the selected server only.';

  @override
  String get recoveryOffSummary => 'Off. Your server choice is preserved.';

  @override
  String get none => 'None';

  @override
  String get excludedRoutes => 'Excluded routes';

  @override
  String get includedRoutes => 'Included routes';

  @override
  String get compatibilityRouteExclusionsHelp =>
      'Adds route exclusions used by the hide-icon workaround. Hiding the VPN icon is not verified.';

  @override
  String get compatibilityRouteExclusions => 'Compatibility route exclusions';

  @override
  String get includeAllNetworksHelp =>
      'VPN routes apply in System VPN mode. Include all networks captures both IP families and respects your exclusions.';

  @override
  String get includeAllNetworks => 'Include all networks';

  @override
  String get enforceRoutesMacHelp =>
      'Enforcement requires specific included routes; default routes such as 0.0.0.0/0 and ::/0 are unsupported. For a full tunnel, turn enforcement off and use the kill switch in Connection settings. An included route that contains your local network takes its devices into the tunnel too.';

  @override
  String get enforceRoutesDesktopHelp =>
      'VPN routes apply in System VPN mode. Enforcement blocks physical bypass of specific included routes while connected.';

  @override
  String get enforceTunnelRoutes => 'Enforce tunnel routes';

  @override
  String get memoryLimitAutomatic => 'automatic';

  @override
  String megabytesValue(String value) {
    return '$value MB';
  }

  @override
  String gigabytesValue(String value) {
    return '$value GB';
  }

  @override
  String extensionMemory(String value) {
    return 'Extension RSS: $value MB';
  }

  @override
  String xrayHeap(String heap, String limit) {
    return 'Xray heap: $heap MB / $limit';
  }

  @override
  String get softLimit => '(soft limit)';

  @override
  String sessionsSummary(Object tcp, Object udp) {
    return 'Sessions: $tcp TCP / $udp UDP';
  }

  @override
  String trafficSummary(Object up, Object down) {
    return 'Traffic: $up up / $down down bytes';
  }

  @override
  String packetsSummary(Object incoming, Object outgoing) {
    return 'Packets: $incoming in / $outgoing out';
  }

  @override
  String listenersSummary(String scope, Object socks, String http) {
    return 'Configured $scope: SOCKS5 $socks; HTTP $http.';
  }

  @override
  String get listenLan => 'LAN IPv4';

  @override
  String get listenLoopback => 'loopback';

  @override
  String get httpOff => 'off';

  @override
  String get testModeDouble => 'Double';

  @override
  String get testModeDefault => 'Default';

  @override
  String get proxyHead => 'Proxy HEAD';

  @override
  String get proxyGet => 'Proxy GET';

  @override
  String get directIcmp => 'Direct ICMP';

  @override
  String get directTcp => 'Direct TCP';

  @override
  String get testThroughProxy => 'Proxy';

  @override
  String get automatic => 'Automatic';

  @override
  String get useProfile => 'Use profile';

  @override
  String get loginServiceNotFound =>
      'macOS could not find this app as a login service.';

  @override
  String get loginNotRegistered => 'Not registered.';

  @override
  String get loginRegistered => 'Registered for your account.';

  @override
  String get searchServers => 'Search servers';

  @override
  String get filterByCountry => 'By country';

  @override
  String get filterFavorites => 'Favorites';

  @override
  String get filterAll => 'All';

  @override
  String get servers => 'Servers';

  @override
  String get showAgain => 'Show again';

  @override
  String hiddenServersCount(int count) {
    return 'Hidden servers · $count';
  }

  @override
  String get noMatchingServers => 'No matching servers';

  @override
  String get searchSettings => 'Search settings';

  @override
  String get noMatchingSettings => 'No settings match';

  @override
  String get selectServers => 'Select servers';

  @override
  String get testAll => 'Test all';

  @override
  String get serverColumn => 'Server';

  @override
  String get latencyColumn => 'Latency';

  @override
  String subscriptionCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count subscriptions',
      one: '1 subscription',
    );
    return '$_temp0';
  }

  @override
  String get noServersInSubscription => 'No servers in this subscription';

  @override
  String get delete => 'Delete';

  @override
  String get selectUnreachable => 'Select unreachable';

  @override
  String selectedCount(int count) {
    return '$count selected';
  }

  @override
  String get setByYourProvider => 'Set by your provider';

  @override
  String get noCustomRouting => 'No custom routing';

  @override
  String refreshNamed(Object name) {
    return 'Refresh $name';
  }

  @override
  String get rename => 'Rename';

  @override
  String get shareLinksFormat => 'Share links';

  @override
  String get originalSubscription => 'Original subscription';

  @override
  String get subscriptionFormat => 'Subscription format';

  @override
  String get downloadOptions => 'Download options';

  @override
  String get shareSubscription => 'Share subscription';

  @override
  String get accountDetails => 'Account details';

  @override
  String get pinSubscription => 'Pin subscription';

  @override
  String get unpinSubscription => 'Unpin subscription';

  @override
  String get subscriptionActions => 'Subscription actions';

  @override
  String get testSubscriptionNodes => 'Test this subscription’s nodes';

  @override
  String get testAllNodes => 'Test all nodes';

  @override
  String get useNodePingForIcmp => 'Use a node’s Ping button for ICMP';

  @override
  String get testing => 'Testing…';

  @override
  String get otherLocations => 'Other locations';

  @override
  String lowestLatencySemantics(int ms) {
    String _temp0 = intl.Intl.pluralLogic(
      ms,
      locale: localeName,
      other: 'Lowest latency: $ms milliseconds',
    );
    return '$_temp0';
  }

  @override
  String get clearSearch => 'Clear search';

  @override
  String get noServersYet => 'No servers yet';

  @override
  String get showAllServers => 'Show all servers';

  @override
  String get noFavoriteServers => 'No favorite servers';

  @override
  String get onboardingStep3Proxy =>
      'Press Connect. Only apps set to use the local proxy go through it; turn on System-wide VPN in Settings > Connection to connect all apps.';

  @override
  String get onboardingStep3Vpn =>
      'Press Connect. Administrator approval is requested on the first VPN connection in this app session.';

  @override
  String get onboardingStep3Mac =>
      'Press Connect. macOS asks once to allow the VPN configuration.';

  @override
  String get openFile => 'Open file';

  @override
  String get onboardingStep2 => 'Add it here.';

  @override
  String get onboardingStep1 =>
      'Get a subscription link or QR code from your provider. Elarni has no servers of its own.';

  @override
  String get onboardingTitle => 'Get connected in three steps';

  @override
  String get serverActions => 'Server actions';

  @override
  String get open => 'Open';

  @override
  String get openInTelegram => 'Open in Telegram';

  @override
  String get checkExit => 'Check exit';

  @override
  String get checking => 'Checking…';

  @override
  String get serverConfig => 'Server config';

  @override
  String exitMismatch(Object server, Object named, Object exit) {
    return '$server\'s name says $named, but its exit is in $exit.';
  }

  @override
  String get addFavorite => 'Add favorite';

  @override
  String get removeFavorite => 'Remove favorite';

  @override
  String get unknownLocation => 'Unknown location';

  @override
  String selectNamed(Object name) {
    return 'Select $name';
  }

  @override
  String get deleteServer => 'Delete server';

  @override
  String get hideServer => 'Hide server';

  @override
  String get renameServer => 'Rename server';

  @override
  String get ping => 'Ping';

  @override
  String get skipped => 'Skipped';

  @override
  String get localProxyMode => 'Local proxy mode';

  @override
  String get selectServerToConnect => 'Select a server to get connected.';

  @override
  String get chooseServer => 'Choose a server';

  @override
  String get stateConnectionFailed => 'Connection failed';

  @override
  String get stateReconnecting => 'Reconnecting…';

  @override
  String get stateDisconnecting => 'Disconnecting…';

  @override
  String get stateConnectedNoTraffic => 'Connected · no traffic';

  @override
  String get stateConnectedStalled => 'Connected · transfers cut off';

  @override
  String get stateConnected => 'Connected';

  @override
  String get stateConnecting => 'Connecting…';

  @override
  String get statePreparing => 'Preparing…';

  @override
  String get stateReadyToConnect => 'Ready to connect';

  @override
  String get stateDisconnected => 'Disconnected';

  @override
  String get connectionStatusUnavailable => 'Connection status unavailable';

  @override
  String get connect => 'Connect';

  @override
  String get notNow => 'Not now';

  @override
  String get download => 'Download';

  @override
  String get requireLogin => 'Require a login';

  @override
  String get anyProgramCanUseProxy => 'Any program on this device can use it.';

  @override
  String get localProxyWithoutLogin =>
      'Your local proxy accepts apps without a login';

  @override
  String get liftBlock => 'Lift block';

  @override
  String get reconnect => 'Reconnect';

  @override
  String get connectionStoppedUnexpectedlyShort =>
      'The connection stopped unexpectedly.';

  @override
  String get trafficBlockedUntilReconnect =>
      'Traffic blocked until you reconnect';

  @override
  String deleteProfileAndRulesQuestion(Object name) {
    return 'Delete $name and its rules?';
  }

  @override
  String get deleteRoutingProfileQuestion => 'Delete routing profile?';

  @override
  String get reset => 'Reset';

  @override
  String replaceEditsQuestion(Object name) {
    return 'Replace your edits to $name with the subscription version?';
  }

  @override
  String get resetRoutingProfileQuestion => 'Reset routing profile?';

  @override
  String get resetToSubscriptionVersion => 'Reset to subscription version';

  @override
  String get duplicate => 'Duplicate';

  @override
  String get editJson => 'Edit JSON';

  @override
  String get refreshRoutingData => 'Refresh routing data';

  @override
  String get profileDetails => 'Profile details';

  @override
  String get editRoutingAndDns => 'Edit routing and DNS';

  @override
  String actionsFor(Object name) {
    return 'Actions for $name';
  }

  @override
  String get managedListsNeedAttention => 'Managed lists need attention';

  @override
  String get downloadNeedsAttention => 'Download needs attention';

  @override
  String get otherProfiles => 'Other profiles';

  @override
  String get routingEmptyHelp =>
      'Create one with New profile, or use Import to add a routing file, link, or QR code.';

  @override
  String get noRoutingProfiles => 'No routing profiles';

  @override
  String get deviceIdHelp =>
      'Elarni sends each provider a different device ID, made from a random key on this device. Providers can\'t link your IDs to each other. A renamed subscription, a changed refresh interval and your routing choice stay after a refresh.';

  @override
  String get registeredByProvider => 'Registered · set by your provider';

  @override
  String get loading => 'Loading';

  @override
  String get deviceId => 'Device ID';

  @override
  String everyHours(int hours) {
    String _temp0 = intl.Intl.pluralLogic(
      hours,
      locale: localeName,
      other: 'Every $hours h',
    );
    return '$_temp0';
  }

  @override
  String get refreshes => 'Refreshes';

  @override
  String get appSetting => 'App setting';

  @override
  String get yourOverride => 'Your override';

  @override
  String get updated => 'Updated';

  @override
  String get providerNotice => 'Provider notice';

  @override
  String get unsupportedProviderDirectives => 'Unsupported provider directives';

  @override
  String get providerDnsNotice =>
      'The provider\'s DNS asks this device\'s resolver, outside the tunnel. Elarni uses its own DNS for these servers.';

  @override
  String get serversNotAdded => 'Servers not added';

  @override
  String serversNotAddedText(int count, String kinds) {
    return '$count ($kinds). Elarni does not support these servers; the rest were added.';
  }

  @override
  String get providerAsksKeepSettings =>
      'Your provider asks you to keep its settings. You can still change them.';

  @override
  String get providerRouting => 'Provider routing';

  @override
  String get providerRoutingDisabled => 'Disabled';

  @override
  String get expires => 'Expires';

  @override
  String get online => 'Online';

  @override
  String get offline => 'Offline';

  @override
  String get providerStatus => 'Provider status';

  @override
  String updatedAgo(String when) {
    return 'Updated $when';
  }

  @override
  String ofTotal(String total) {
    return 'of $total';
  }

  @override
  String amountUsed(String amount) {
    return '$amount used';
  }

  @override
  String expiredDate(String date) {
    return 'Expired $date';
  }

  @override
  String valuesFrom(String when) {
    return 'These values are from $when.';
  }

  @override
  String get detailsDns => 'DNS';

  @override
  String get detailsPlan => 'Plan';

  @override
  String get detailsNotices => 'Notices';

  @override
  String get detailsUpdatesDevice => 'Updates and this device';

  @override
  String get statusReady => 'Ready';

  @override
  String get statusDeviceLimit => 'Provider device limit reached';

  @override
  String get statusDeviceRequired => 'Provider requires device registration';

  @override
  String get statusRefreshing => 'Refreshing';

  @override
  String get refreshFailed => 'Refresh failed';

  @override
  String get statusApprovalRequired => 'Approval required';

  @override
  String get riskPrivateTarget =>
      'This subscription connects to a private or link-local network.';

  @override
  String get riskLoopbackTarget =>
      'This subscription connects to this computer.';

  @override
  String get riskCleartextHttp =>
      'This subscription uses an unencrypted HTTP connection.';

  @override
  String subscriptionDestinations(String destinations) {
    return 'Destinations: $destinations.';
  }

  @override
  String get connectionNotChecked => 'Connection has not been checked';

  @override
  String get trafficPassesThroughServer => 'Traffic passes through the server';

  @override
  String get recoveryInProgress => 'Recovery in progress…';

  @override
  String get automaticChecksUnavailable =>
      'Automatic checks unavailable for this routing setup';

  @override
  String get automaticCheckFailed => 'Automatic connection check failed';

  @override
  String get latestAutomaticCheckPassed => 'Latest automatic check passed';

  @override
  String get automaticTrafficChecksUnavailable =>
      'Automatic traffic checks unavailable for this routing setup';

  @override
  String get recoveryBackupsWithoutChecks =>
      'With routing rules the app does not check traffic itself. The tunnel still moves to a backup server that has the same rules.';

  @override
  String serverPassedNoTraffic(Object time) {
    return 'The server passed no traffic at $time. Checking again each minute.';
  }

  @override
  String get serverCutsTransfersOff =>
      'Connected, but this server’s network cuts transfers off. Pages will not load; choose another server.';

  @override
  String get connectionCheckUnavailable =>
      'Connection check unavailable for this routing setup';

  @override
  String get checkingConnection => 'Checking connection…';

  @override
  String lastKnownState(Object state) {
    return 'Last known state: $state';
  }

  @override
  String get refreshStatusToCheck => 'Refresh status to check the connection';

  @override
  String get whitelistModeRussianFirst =>
      'Whitelist mode: Russian-entry servers first';

  @override
  String staleHttpCheckAt(String time) {
    return 'Stale HTTP check at $time';
  }

  @override
  String connectionCheckPassedAt(String time) {
    return 'Connection check passed at $time';
  }

  @override
  String connectionCheckFailedAt(String time) {
    return 'Connection check failed at $time';
  }

  @override
  String get probeTcpEndpoint => 'TCP endpoint';

  @override
  String get probeIcmpEndpoint => 'ICMP endpoint';

  @override
  String get probeActiveConnectionHttp => 'Active connection HTTP';

  @override
  String get probeProxyHttp => 'Proxy HTTP';

  @override
  String get timeUnavailable => 'time unavailable';

  @override
  String secondsAgo(int seconds) {
    return '${seconds}s ago';
  }

  @override
  String minutesAgo(int minutes) {
    return '${minutes}m ago';
  }

  @override
  String hoursAgo(int hours) {
    return '${hours}h ago';
  }

  @override
  String daysAgo(int days) {
    return '${days}d ago';
  }

  @override
  String get stale => 'stale';

  @override
  String connectedAt(String when) {
    return 'Connected $when';
  }

  @override
  String get configurationChanged => 'configuration changed';

  @override
  String get shortMonths => 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec';

  @override
  String expiredOn(String date) {
    return 'expired $date';
  }

  @override
  String expiresOn(String date) {
    return 'expires $date';
  }

  @override
  String profileCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count profiles',
      one: '1 profile',
    );
    return '$_temp0';
  }

  @override
  String get exhausted => 'Exhausted';

  @override
  String get profileFromSubscription => 'Subscription';

  @override
  String get profileCustom => 'Custom';

  @override
  String get profileEdited => 'Edited';

  @override
  String youHaveVersion(String version) {
    return 'You have $version. It keeps working; update when it suits you.';
  }

  @override
  String connectionStateSemantics(String state) {
    return 'Connection state: $state';
  }

  @override
  String exitAt(String country, String ip) {
    return 'Exit: $country · $ip';
  }

  @override
  String get unknownCountry => 'unknown country';

  @override
  String get checkingExit => 'Checking exit…';

  @override
  String get exitCheckFailed => 'Exit check failed';

  @override
  String get unsupportedTest => 'Unsupported test';

  @override
  String get testServerLatency => 'Test server latency';

  @override
  String serverCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count servers',
      one: '1 server',
    );
    return '$_temp0';
  }

  @override
  String providerMessageLine(String message) {
    return 'Provider: $message';
  }

  @override
  String get runtime => 'Runtime';

  @override
  String get failureFetch => 'Download failed';

  @override
  String get failureFetchText =>
      'The download failed. Check this device’s network, then retry.';

  @override
  String get failureDns => 'Address lookup failed';

  @override
  String get failureDnsText =>
      'The address could not be looked up. Check this device’s network and DNS, then retry.';

  @override
  String get failureProviderUnreachable => 'Provider unreachable';

  @override
  String failureProviderUnreachableText(String provider) {
    return '$provider’s server did not answer. Your network may block it, or it is down. Retry later or ask the provider for a mirror.';
  }

  @override
  String get failureProviderError => 'Provider error';

  @override
  String failureProviderErrorText(String provider) {
    return '$provider’s server reported an error. Nothing is wrong with Elarni or this device; retry later.';
  }

  @override
  String get failureRateLimited => 'Rate limited';

  @override
  String failureRateLimitedText(String provider) {
    return '$provider is limiting requests. Elarni retries later; wait before refreshing again.';
  }

  @override
  String get failureDenied => 'Access refused';

  @override
  String failureDeniedText(String provider) {
    return '$provider refused the request. The subscription may have expired, run out of traffic or reached its device limit. Contact the provider.';
  }

  @override
  String get failureLinkRemoved => 'Link removed';

  @override
  String failureLinkRemovedText(String provider) {
    return '$provider removed or changed this link. Ask the provider for a new one.';
  }

  @override
  String get failureEncrypted => 'Encrypted for another app';

  @override
  String failureEncryptedText(String provider) {
    return '$provider encrypted this subscription for another app, such as Happ, and Elarni cannot read it. Ask the provider for a link without encryption.';
  }

  @override
  String get failureUnsupported => 'Unsupported content';

  @override
  String failureUnsupportedText(String provider) {
    return '$provider sent nothing Elarni can read: the format or one of its settings is not supported.';
  }

  @override
  String get failureUnencrypted => 'Servers without encryption';

  @override
  String failureUnencryptedText(String provider) {
    return '$provider sent only servers without TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network.';
  }

  @override
  String failureDeviceLimitText(String provider) {
    return '$provider reached this subscription’s device limit. Remove a device in your account with the provider, or contact the provider.';
  }

  @override
  String failureDeviceRequiredText(String provider) {
    return '$provider requires device registration. Open your account with the provider, or contact the provider.';
  }

  @override
  String reductionStatus(Object status) {
    return 'Reduction: $status';
  }

  @override
  String routingDataStatus(Object status) {
    return 'Routing data: $status';
  }

  @override
  String get routingDataReady => 'Ready';

  @override
  String get routingDataPending => 'Pending';

  @override
  String get routingDataFailed => 'Failed';

  @override
  String get reductionReady => 'Reduced to the codes in use';

  @override
  String get reductionFullFileFallback => 'Using complete files';

  @override
  String get routingProfileGone => 'This routing profile no longer exists.';

  @override
  String get routingProfileRemoved => 'Routing profile removed';

  @override
  String get happRoutingJson => 'Happ routing JSON';

  @override
  String editNamed(Object name) {
    return 'Edit $name';
  }

  @override
  String get deleteFailed => 'Delete failed.';

  @override
  String deleteSubscriptionNamedQuestion(Object name) {
    return 'Delete $name and its stored nodes?';
  }

  @override
  String get deleteSubscriptionQuestion => 'Delete subscription?';

  @override
  String get showFailed => 'Show failed.';

  @override
  String get hiddenServers => 'Hidden servers';

  @override
  String get deviceIdNotReset => 'Device ID not reset.';

  @override
  String deviceIdResetHelp(Object name) {
    return '$name will see this device as new. If it limits devices, the new ID needs a free slot, and the old one may hold a slot until $name removes it. Your other subscriptions keep their IDs.';
  }

  @override
  String resetDeviceIdQuestion(Object name) {
    return 'Reset device ID for $name?';
  }

  @override
  String get hideFailed => 'Hide failed.';

  @override
  String get serversStayHidden =>
      'They stay hidden after refreshes. Show them again from Hidden servers.';

  @override
  String serversRemovedFrom(Object name) {
    return 'They are removed from $name.';
  }

  @override
  String deleteCountQuestion(Object count) {
    return 'Delete $count?';
  }

  @override
  String hideCountQuestion(Object count) {
    return 'Hide $count?';
  }

  @override
  String serverStaysHidden(Object name) {
    return '$name stays hidden after refreshes. Show it again from Hidden servers.';
  }

  @override
  String deleteNamedQuestion(Object name) {
    return 'Delete $name?';
  }

  @override
  String get deleteServerQuestion => 'Delete server?';

  @override
  String perAppTargetsFollowRouting(String apps) {
    return 'Per-app routing sends these apps through it: $apps. They will follow the routing rules instead.';
  }

  @override
  String perAppTargetsNotRestored(String apps) {
    return 'Per-app routing was not restored: $apps still follow the routing rules. Choose their server again in Per-app routing.';
  }

  @override
  String get deleteSelectedRefused =>
      'Delete failed. The selected server cannot be deleted: select another server first.';

  @override
  String get hideSelectedRefused =>
      'Hide failed. The selected server cannot be hidden: select another server first.';

  @override
  String get deleteServersChanged =>
      'Delete failed: the server list changed meanwhile. Check it, then delete again.';

  @override
  String get hideServersChanged =>
      'Hide failed: the server list changed meanwhile. Check it, then hide again.';

  @override
  String get deleteBusy =>
      'Delete failed. Another operation is in progress. Wait for it to finish, then delete again.';

  @override
  String get hideBusy =>
      'Hide failed. Another operation is in progress. Wait for it to finish, then hide again.';

  @override
  String get deleteCancelled =>
      'Delete was stopped by another action, and nothing was deleted. Delete again.';

  @override
  String get hideCancelled =>
      'Hide was stopped by another action, and nothing was hidden. Hide again.';

  @override
  String get hideServerQuestion => 'Hide server?';

  @override
  String get configNotSaved =>
      'Config not saved. It must be valid Xray JSON for one server.';

  @override
  String get copyConfigFailed => 'Could not copy the config.';

  @override
  String nextRefreshReplacesEdits(Object name) {
    return '$name’s next refresh replaces your edits.';
  }

  @override
  String get serverConfigUnavailable => 'Server config unavailable.';

  @override
  String refreshToShowConfig(Object name) {
    return 'Refresh $name to show this server’s config.';
  }

  @override
  String get providerHidesConfig => 'The provider hides this server’s config.';

  @override
  String get renameFailed => 'Rename failed.';

  @override
  String get emptyUsesProviderName => 'Leave empty to use the provider’s name.';

  @override
  String get renameSubscription => 'Rename subscription';

  @override
  String get downloadOptionsNotSaved =>
      'Subscription download options could not be saved.';

  @override
  String get checkHostsAndRanges =>
      'Check the host names and fragmentation ranges.';

  @override
  String get refreshWholeHours => 'Refresh takes whole hours from 1 to 168.';

  @override
  String get fragmentIntervalRangeHelp => '0–1000, or a range such as 10-100';

  @override
  String get fragmentIntervalMs => 'Fragment interval (ms)';

  @override
  String get fragmentLengthRangeHelp => '1–65535, or a range such as 80-250';

  @override
  String get fragmentLengthBytes => 'Fragment length (bytes)';

  @override
  String get fragmentClientHello => 'Fragment TLS ClientHello';

  @override
  String get fragmentClientHelloHelp =>
      'Splits the first TLS packet of the download so filters that match on it miss the hostname.';

  @override
  String get httpHostHelp =>
      'Provider host for domain fronting. HTTPS subscriptions only.';

  @override
  String get httpHost => 'HTTP Host';

  @override
  String get connectAddressHelp =>
      'Provider host or IP; TLS still verifies the subscription hostname.';

  @override
  String get connectAddress => 'Connect address';

  @override
  String get userAgentHelp =>
      'For providers that serve only the clients they recognize.';

  @override
  String get userAgent => 'User agent';

  @override
  String get appDefault => 'App default';

  @override
  String get sameAsLink => 'Same as the link';

  @override
  String get subscriptionAdvancedSubtitle =>
      'If downloads are blocked or filtered';

  @override
  String get noneSet => 'None set';

  @override
  String countSet(int count) {
    return '$count set';
  }

  @override
  String get fallbackHostsTokenWarning =>
      'Your subscription link and token are sent to these hosts. Add only hosts your provider gave you.';

  @override
  String get oneHostPerLine => 'One host per line';

  @override
  String get fallbackHostsHelp =>
      'Tried in order when the download fails. One host per line, up to eight, without scheme, port or path. HTTP 404 and 410 stop retries.';

  @override
  String get fallbackHosts => 'Fallback hosts';

  @override
  String get subscriptionRefresh => 'Refresh';

  @override
  String get providerSchedule => 'Provider\'s schedule';

  @override
  String get appSchedule => 'App\'s schedule';

  @override
  String everyHoursFull(int hours) {
    String _temp0 = intl.Intl.pluralLogic(
      hours,
      locale: localeName,
      other: 'Every $hours hours',
      one: 'Every hour',
    );
    return '$_temp0';
  }

  @override
  String get myOwn => 'My own';

  @override
  String get hoursRange => 'Hours (1–168)';

  @override
  String get sharingUnavailable =>
      'Sharing unavailable. Refresh the subscription and check whether the provider allows sharing.';

  @override
  String get copyDetailsFailed => 'Could not copy connection details.';

  @override
  String get anyoneCanUseDetails =>
      'Anyone with this code or copied text can use these connection details.';

  @override
  String get configTooLargeForQr =>
      'This configuration is too large for a QR code. Use Copy.';

  @override
  String get connectionQrCode => 'Connection QR code';

  @override
  String get backupNotSaved => 'Backup could not be saved.';

  @override
  String get backupNotRestored => 'Backup could not be restored.';

  @override
  String get backupNotSavedCheck =>
      'Backup could not be saved. Refresh subscriptions and check provider sharing restrictions.';

  @override
  String get restoreFailedCheck =>
      'Restore failed. Check the password and backup file.';

  @override
  String get backupUnsupported =>
      'This catalog cannot be backed up: a restore accepts at most 4,096 servers and names up to 1,024 bytes.';

  @override
  String get restoreRollbackFailed =>
      'Restore failed and recovery is incomplete. Restart Elarni.';

  @override
  String get refreshBeforeBackup =>
      'Refresh every subscription before creating a backup.';

  @override
  String get sharingDisabledByProvider =>
      'A provider has disabled sharing and backups.';

  @override
  String get encryptedBackupSaved => 'Encrypted backup saved.';

  @override
  String backupSavedWithoutForbidden(int count, String names) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Backup saved without $count subscriptions: $names. Their providers do not allow backups.',
      one:
          'Backup saved without 1 subscription: $names. Its provider does not allow backups.',
    );
    return '$_temp0';
  }

  @override
  String backupSavedWithoutUnrefreshed(int count, String names) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Backup saved without $count subscriptions: $names. Update them once first.',
      one: 'Backup saved without 1 subscription: $names. Update it once first.',
    );
    return '$_temp0';
  }

  @override
  String backupAlsoWithoutUnrefreshed(int count, String names) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Also left out $count subscriptions that were never updated: $names. Update them once first.',
      one:
          'Also left out 1 subscription that was never updated: $names. Update it once first.',
    );
    return '$_temp0';
  }

  @override
  String get backupRestored =>
      'Backup restored. Refresh subscription and routing data before connecting.';

  @override
  String backupRestoredPerAppTargets(String apps) {
    return 'These apps were routed through servers the backup does not have: $apps. They follow the routing rules now.';
  }

  @override
  String get resetElarni => 'Reset Elarni';

  @override
  String get resetElarniHelp =>
      'Saved data cannot be read. Reset sets it aside and starts empty.';

  @override
  String get resetElarniQuestion => 'Reset Elarni?';

  @override
  String get resetElarniBody =>
      'Elarni’s saved data on this computer cannot be read. Reset keeps the unreadable file and starts with an empty list: subscriptions, servers and settings must be restored from a backup or added again. Providers that count devices will see this computer as a new device.';

  @override
  String get elarniWasReset =>
      'Elarni was reset. Restore a backup or add a subscription.';

  @override
  String get chooseBackupAndRestore => 'Choose backup and restore';

  @override
  String get saveBackup => 'Save backup';

  @override
  String get backupPasswordRules =>
      'Use at least 12 characters and matching passwords.';

  @override
  String get confirmPassword => 'Confirm password';

  @override
  String get atLeast12Characters => 'At least 12 characters';

  @override
  String get backupPassword => 'Backup password';

  @override
  String get createBackupSummary =>
      'Subscriptions, servers and routing in one file';

  @override
  String get createBackupDetails =>
      'Also group choices. Leaves out subscriptions whose provider disables sharing and ones never updated.';

  @override
  String get backupPasswordWarning =>
      'Keep this password. It cannot be recovered.';

  @override
  String get restoreBackupWarning =>
      'Replaces subscriptions, servers and routing on this computer.';

  @override
  String get restoreBackupReplacesHelp =>
      'Automatic failover is disabled. Refresh subscriptions and downloaded routing data afterward. Tunnel settings and login credentials stay on this device.';

  @override
  String get trustedWifiRules =>
      'Use up to 64 names of at most 32 bytes each, without tabs.';

  @override
  String get oneNetworkPerLine => 'One network name per line';

  @override
  String get wifiConnectedNow => 'Connected now';

  @override
  String get trustWifi => 'Trust';

  @override
  String get wifiNotTrustedHere => 'Not trusted. The VPN connects here.';

  @override
  String get wifiTrustedHere => 'Trusted. The VPN stays as it is here.';

  @override
  String get oneCidrPerLine => 'One CIDR per line';

  @override
  String get icmpDisconnectsTunnel =>
      'Elarni will disconnect the tunnel for this test and restore it afterward.';

  @override
  String get runIcmpTestQuestion => 'Run ICMP test?';

  @override
  String get credentialsNotApplied => 'Credentials could not be applied.';

  @override
  String get saveAndEnable => 'Save and enable';

  @override
  String get credentialRules =>
      'Use 1–255 bytes per field, without control characters; usernames cannot contain a colon.';

  @override
  String get enterPassword => 'Enter password';

  @override
  String get password => 'Password';

  @override
  String get enterUsername => 'Enter username';

  @override
  String get username => 'Username';

  @override
  String get setProxyCredentials =>
      'Set credentials for SOCKS5 and HTTP connections.';

  @override
  String get copyUsername => 'Copy username';

  @override
  String get copyPassword => 'Copy password';

  @override
  String get proxyCredentialsStored =>
      'Stored securely for your account. Saving replaces the existing login.';

  @override
  String get useValidRanges =>
      'Use valid increasing ranges within the displayed limits.';

  @override
  String get fragmentIntervalHelp => 'A value or range from 0 to 1000';

  @override
  String get intervalMs => 'Interval (ms)';

  @override
  String get fragmentLengthHelp => 'A value or range from 1 to 65535';

  @override
  String get fragmentPacketsHelp => 'tlshello or a packet range, such as 1-3';

  @override
  String get fragmentPackets => 'Packets';

  @override
  String get feedNotSaved => 'The feed could not be saved.';

  @override
  String get feedNeedsHttps =>
      'Enter an https:// address, or leave it empty to turn the check off.';

  @override
  String get feedEmptyTurnsOff => 'Leave empty to turn the check off.';

  @override
  String get feedAddress => 'Feed address';

  @override
  String get useDifferentPorts => 'Use different ports between 1 and 65535.';

  @override
  String get httpPort => 'HTTP port';

  @override
  String get socksPort => 'SOCKS5 port';

  @override
  String get retrySelectedServer => 'Retry selected server';

  @override
  String get checkConnection => 'Check connection';

  @override
  String get refreshStatus => 'Refresh status';

  @override
  String get diagnosticsContents =>
      'Diagnostics contain connection state and selected runtime counters. Credentials, subscription URLs and browsing destinations are excluded. Nothing is uploaded.';

  @override
  String get recoveryTriesAllowedBackups =>
      'Only your allowed backup servers may be tried.';

  @override
  String get recoveryStaysOnServer => 'Recovery stays on your selected server.';

  @override
  String get passingCheckScope =>
      'A passing check verifies one target at that time. It does not verify every app or website.';

  @override
  String connectionStateLine(Object state) {
    return 'Connection: $state';
  }

  @override
  String get connectionTroubleshooting => 'Connection troubleshooting';

  @override
  String get subscriptionProfile => 'Subscription profile';

  @override
  String get customProfile => 'Custom profile';

  @override
  String get originalVersion => 'Original version';

  @override
  String skippedGeodata(String codes) {
    return 'Direct, Block and domestic DNS rules skip codes the geofiles lack: $codes.';
  }

  @override
  String geofileDetails(String bytes, String original, String updated) {
    return '$bytes · Original $original\nUpdated $updated';
  }

  @override
  String get unknown => 'Unknown';

  @override
  String managedListsError(String error) {
    return 'Managed lists: $error';
  }

  @override
  String get diagnosticsSection => 'Diagnostics';

  @override
  String get recordConnectionDiagnostics => 'Record connection diagnostics';

  @override
  String get recordConnectionDiagnosticsHelp =>
      'Records connection timing, byte counts and errors while connected, so a problem can be traced. No sites, addresses, credentials or content. Uses little CPU; changing it reconnects.';

  @override
  String get markAction => 'Mark';

  @override
  String get markProblemNow => 'Mark a problem now';

  @override
  String get markProblemNowHelp => 'Also on the main screen while recording.';

  @override
  String get saveRecordingAsZip => 'Save recording as ZIP';

  @override
  String problemMarkedAt(String time) {
    return 'Problem marked at $time. Export the recording when you are done.';
  }

  @override
  String get markNotSaved => 'The mark could not be saved.';

  @override
  String get recordingSaved => 'Recording saved.';

  @override
  String get recordingEmpty =>
      'Nothing is recorded yet. Turn on Record connection diagnostics, reproduce the problem, then export.';

  @override
  String get recordingNotSaved =>
      'The recording could not be saved. Choose a writable location and retry.';

  @override
  String get recordingConnectionDiagnostics =>
      'Recording connection diagnostics';

  @override
  String get markProblem => 'Mark problem';

  @override
  String get perAppUnknownOwner => 'Unidentified traffic';

  @override
  String get perAppUnknownOwnerHelp =>
      'Traffic without an app: WSL, virtual machines, closed connections';

  @override
  String perAppRunningNow(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count programs running',
      one: '1 program running',
    );
    return '$_temp0';
  }

  @override
  String get perAppNotRunning => 'Not running now';

  @override
  String get perAppWarningMissing => 'Not found on this computer.';

  @override
  String get perAppWarningFolder =>
      'This is a folder. A folder rule ends with a separator and matches the programs inside.';

  @override
  String get perAppWarningNotFolder => 'This is a file, not a folder.';

  @override
  String get perAppWarningScript =>
      'A script: its interpreter runs, not the script. Add the program it starts.';

  @override
  String get perAppWarningSymlink =>
      'A link: the program runs as the file it points to.';

  @override
  String get perAppWarningCase =>
      'The letter case differs from the file on disk, and rules compare it.';

  @override
  String get perAppWarningLauncher =>
      'A launcher: it starts another program, which this rule does not match.';

  @override
  String get perAppWarningWsl =>
      'Linux programs in WSL do not send their traffic as this program, so this rule does not catch them. The Unidentified traffic row does.';

  @override
  String get perAppWarningBundleName =>
      'A bare name matches a program file, not an app bundle. Pick the app from the list.';

  @override
  String get perAppWarningMoved =>
      'Not found here. The same program now runs from another folder.';

  @override
  String get perAppWarningUnknown => 'This rule may not match any program.';

  @override
  String perAppSuggestedRule(String rule) {
    return 'Suggested rule: $rule';
  }

  @override
  String get perAppUseSuggested => 'Use suggested rule';

  @override
  String perAppAlsoMatches(String path) {
    return 'Also matches $path';
  }

  @override
  String perAppAlsoMatchesMore(String path, int count) {
    return 'Also matches $path and $count more';
  }

  @override
  String get perAppOnlyThisVersion => 'Only this version';

  @override
  String get perAppFollowUpdates => 'Follow updates';

  @override
  String get perAppFollowUpdatesHelp =>
      'Also match this app\'s other versions. Off: only this exact path.';

  @override
  String perAppMatchesNow(String paths) {
    return 'Matches now: $paths';
  }

  @override
  String get perAppConnections => 'Recent connections';

  @override
  String get perAppConnectionsHelp =>
      'Connections apps opened while Elarni is connected, newest first, with where each one went. It names the program behind an app\'s traffic, such as a helper or updater, so you can add it. Kept in memory until you disconnect.';

  @override
  String get perAppConnectionsDisconnected =>
      'Connect to see which apps open connections and where they go.';

  @override
  String get perAppConnectionsOff =>
      'Per-app routing is off, so apps are not named. Turn it on and save to see them.';

  @override
  String get perAppConnectionsNotApplied =>
      'Per-app routing does not apply now, so apps are not named.';

  @override
  String get perAppConnectionsEmpty => 'No connections yet.';

  @override
  String get perAppConnectionsSearch => 'Search apps and addresses';

  @override
  String get perAppConnectionNoApp => 'App not looked up';

  @override
  String get perAppConnectionDirect => 'Direct';

  @override
  String get perAppConnectionProxy => 'Through a server';

  @override
  String perAppConnectionServer(String name) {
    return 'Through $name';
  }

  @override
  String perAppConnectionLocalProxy(String address) {
    return 'Through the proxy $address';
  }

  @override
  String get perAppConnectionBlocked => 'Blocked';

  @override
  String get perAppConnectionDns => 'DNS';

  @override
  String get perAppConnectionRouting => 'Routing';

  @override
  String get perAppConnectionListed => 'Per-app rule';

  @override
  String get perAppConnectionNotListed => 'Not listed';

  @override
  String get perAppConnectionAdd => 'Add to list';

  @override
  String get perAppConnectionServiceHost =>
      'A shared Windows service host. Add the service itself from Add apps.';

  @override
  String perAppConnectionAdded(String name) {
    return '$name added. Save changes to apply.';
  }

  @override
  String get perAppConnectionOpenedReset =>
      'Open before Elarni connected · Closed, so the app reconnects through per-app routing';

  @override
  String get perAppConnectionOpenedKept =>
      'Open before Elarni connected · Skips per-app routing until the app reconnects';

  @override
  String perAppConnectionsRestart(String apps) {
    return 'Restart $apps: their connections opened before Elarni connected skip per-app routing until they reconnect.';
  }

  @override
  String trafficRates(String download, String upload) {
    return '↓ $download/s · ↑ $upload/s';
  }

  @override
  String kilobytesValue(String value) {
    return '$value KB';
  }

  @override
  String bytesValue(String value) {
    return '$value B';
  }

  @override
  String get geoipUrl => 'GeoIP URL';

  @override
  String get geositeUrl => 'GeoSite URL';

  @override
  String get managedDomainLists => 'Managed domain lists';

  @override
  String get managedDomainListsHelp =>
      'Use a trusted public HTTPS source with one domain per line, a hosts file, or supported domain rules. A DNS list chooses domains for direct DNS. Private-network URLs are rejected.';

  @override
  String get listUrl => 'List URL';

  @override
  String get useDomainsFor => 'Use domains for';

  @override
  String get managedMatch => 'Match';

  @override
  String get exactDomains => 'Exact domains';

  @override
  String get includeSubdomains => 'Include subdomains';

  @override
  String get removeList => 'Remove list';

  @override
  String get addDomainList => 'Add domain list';

  @override
  String get staticDnsHosts => 'Static DNS hosts';

  @override
  String get hostname => 'Hostname';

  @override
  String get ipv4OrIpv6Address => 'IPv4 or IPv6 address';

  @override
  String get removeHost => 'Remove host';

  @override
  String get addDnsHost => 'Add DNS host';

  @override
  String get dnsHostsInvalid =>
      'Enter a unique hostname and an IP address for each DNS host.';

  @override
  String get shareServer => 'Share server';

  @override
  String get refreshAllSubscriptions => 'Refresh all subscriptions';

  @override
  String get sortServers => 'Sort';

  @override
  String get serverLocation => 'Location';

  @override
  String get allLocations => 'All locations';

  @override
  String get shareRoutingProfile => 'Share routing profile';

  @override
  String get useLastSuccessfulServer => 'Use last successful server';

  @override
  String get licensesAndNotices => 'Licenses and notices';

  @override
  String get cancelTests => 'Cancel tests';

  @override
  String get refreshLists => 'Refresh lists';

  @override
  String get saveToFile => 'Save to file…';

  @override
  String get saveQrImage => 'Save QR image…';

  @override
  String get exportJson => 'Export JSON…';

  @override
  String get fileSaved => 'File saved.';

  @override
  String get fileNotSaved =>
      'The file could not be saved. Choose a writable location and retry.';

  @override
  String get share => 'Share';

  @override
  String get shareServers => 'Share servers';

  @override
  String serverHasNoShareLink(Object name) {
    return '$name has no share link that keeps all its settings. Share it with Share server in its menu.';
  }

  @override
  String ruleSiteList(String size, String examples) {
    return 'A list in the profile’s site file: $size, such as $examples.';
  }

  @override
  String ruleSiteListSize(String size) {
    return 'A list in the profile’s site file: $size.';
  }

  @override
  String ruleNetworkList(String size, String examples) {
    return 'A list in the profile’s network file: $size, such as $examples.';
  }

  @override
  String ruleNetworkListSize(String size) {
    return 'A list in the profile’s network file: $size.';
  }

  @override
  String ruleListMissing(String code) {
    return 'The profile’s file has no list named $code, so this rule matches nothing.';
  }

  @override
  String get ruleSiteListNotRead =>
      'A list in the profile’s site file, which is not downloaded yet.';

  @override
  String get ruleNetworkListNotRead =>
      'A list in the profile’s network file, which is not downloaded yet.';

  @override
  String get ruleOutsideList => 'Every address outside this list.';

  @override
  String ruleExtFile(String file) {
    return 'A list from the file $file.';
  }

  @override
  String ruleNotNetwork(String network) {
    return 'Every address outside $network.';
  }

  @override
  String ruleNetwork(String network) {
    return 'Addresses in $network.';
  }

  @override
  String ruleAddress(String address) {
    return 'The address $address.';
  }

  @override
  String ruleRegexp(String pattern) {
    return 'Names that match the pattern $pattern.';
  }

  @override
  String ruleTld(String tld) {
    return 'Every name that ends in .$tld.';
  }

  @override
  String ruleDomain(String domain) {
    return '$domain and its subdomains.';
  }

  @override
  String ruleFull(String domain) {
    return 'Only $domain, not its subdomains.';
  }

  @override
  String ruleKeyword(String text) {
    return 'Names that contain “$text”.';
  }

  @override
  String ruleDotless(String text) {
    return 'Names without a dot that contain “$text”.';
  }

  @override
  String rulePlain(String text) {
    return 'Names that contain “$text”, such as www.$text, and also $text.example.net.';
  }

  @override
  String rulePlainHint(String text) {
    return 'For the site and its subdomains only, use domain:$text.';
  }

  @override
  String ruleInvalidAddress(String rule) {
    return '$rule is not an address, a network or a geoip: list.';
  }

  @override
  String get routingListLimit =>
      'No more downloaded lists fit in this profile.';

  @override
  String get routingLanesHint =>
      'Checked from the top; the first group that matches decides. Drag a group to change the order.';

  @override
  String get dragToReorder =>
      'Drag, or focus and press ↑ ↓, to change the order';

  @override
  String get moveGroupUp => 'Move up';

  @override
  String get moveGroupDown => 'Move down';

  @override
  String routingRuleCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count rules',
      one: '1 rule',
      zero: 'No rules',
    );
    return '$_temp0';
  }

  @override
  String get showRules => 'Show as rules';

  @override
  String get editAsText => 'Edit as text';

  @override
  String get routingContains => 'contains';

  @override
  String get routingDownloadedList => 'downloaded list';

  @override
  String routingMoreRules(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count more',
      one: '1 more',
    );
    return '$_temp0';
  }

  @override
  String ruleManaged(String url, String match) {
    return 'A list downloaded from $url ($match).';
  }

  @override
  String useRule(String rule) {
    return 'Use $rule';
  }

  @override
  String get addRuleHint => 'Add a site, an address or a list…';

  @override
  String get addRule => 'Add';

  @override
  String get addList => 'Add a list';

  @override
  String addListTo(String group) {
    return 'Add a list to $group';
  }

  @override
  String get listSectionSites => 'Sites';

  @override
  String get listSectionNetworks => 'Networks';

  @override
  String inGroup(String group) {
    return 'in $group';
  }

  @override
  String get searchLists => 'Search lists';

  @override
  String get listsNotRead =>
      'The profile’s list files are not downloaded yet. Type a list as geosite:name or geoip:name.';

  @override
  String removeRule(String rule) {
    return 'Remove $rule';
  }

  @override
  String get checkASite => 'Check a site';

  @override
  String get checkHint => 'A site or an address';

  @override
  String get checkNoRule =>
      'No rule takes it, so it goes where everything else goes.';

  @override
  String checkBy(String rule) {
    return 'by $rule';
  }

  @override
  String checkAlso(String rule, String group, String winner) {
    return '$rule in $group also has it, but $winner is checked first.';
  }

  @override
  String get checkAddressNext =>
      'No site rule takes it, so Xray checks its address against the network rules next. Enter the address to check that.';

  @override
  String get checkAddressFirst =>
      'Network rules above are checked against its address first. Enter the address to check them.';

  @override
  String get checkReading => 'Reading lists…';

  @override
  String get checkUnreadable =>
      'The rules as edited can\'t be read, so the check can\'t run.';

  @override
  String checkUnchecked(String rules) {
    return 'Not checked, their contents are not read: $rules';
  }

  @override
  String get checkInvalid => 'Enter a site name or an address.';

  @override
  String get routingCheckHintApps => 'Check a site, an address or an app';

  @override
  String get checkInvalidApps =>
      'Enter a site, an address or an app from the Apps list.';

  @override
  String checkAppListed(String app) {
    return '$app is in the Apps list.';
  }

  @override
  String checkAppFollows(String app) {
    return '$app is in the Apps list and follows the rules: its connections go on to step 3.';
  }

  @override
  String get checkAppTypeSite => 'Type a site to see where it goes.';

  @override
  String checkNotListedOwn(String name) {
    return '“$name” is not in the Apps list, and other apps go this way.';
  }

  @override
  String checkNoNamedRules(String name) {
    return 'No rule has “$name” in its name.';
  }

  @override
  String checkNothingNamed(String name) {
    return 'Neither the Apps list nor the rules have “$name”.';
  }

  @override
  String checkAppOff(String app, String mode) {
    return '$app is in the Apps list, but per-app routing works only in the $mode connection mode.';
  }

  @override
  String changeAdded(String rule, String group) {
    return '$rule, in $group';
  }

  @override
  String changeMoved(String rule, String from, String to) {
    return '$rule: $from to $to';
  }

  @override
  String changeRemoved(String rule, String group) {
    return '$rule, from $group';
  }

  @override
  String changeSetting(String setting) {
    return '$setting changed';
  }

  @override
  String changeOrder(String order) {
    return 'Order: $order';
  }

  @override
  String get changeManagedOrder => 'Downloaded lists order changed';

  @override
  String changeFallback(String choice) {
    return 'Everything else: $choice';
  }

  @override
  String routingChanges(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count changes',
      one: '1 change',
      zero: 'No changes',
    );
    return '$_temp0';
  }

  @override
  String get discardRoutingChanges => 'Discard changes?';

  @override
  String discardRoutingChangesMessage(String name) {
    return 'Changes to $name are not saved yet.';
  }

  @override
  String get discard => 'Discard';

  @override
  String get routingDnsLookups => 'Lookups';

  @override
  String get routingDnsSecond => 'Used when the first fails or takes over 2 s';

  @override
  String get routingDnsNoSites => 'Used for no site: its site list is empty';

  @override
  String routingDnsFor(String names) {
    return 'For $names';
  }

  @override
  String get routingDnsFixed => 'Fixed';

  @override
  String get routingDnsFake => 'Fake DNS';

  @override
  String get fakeDnsHelp =>
      'Apps get stand-in addresses, so the rules always see the site\'s name.';

  @override
  String get switchOn => 'On';

  @override
  String get remove => 'Remove';

  @override
  String get routingNetworkAsIs =>
      'Network lists match only connections made to an address';

  @override
  String get routingNetworkIfNoMatch =>
      'Network lists also match a site\'s address when no rule matches its name';

  @override
  String get routingNetworkOnDemand =>
      'Network lists match a site\'s address, looked up when they are checked';

  @override
  String routingNetworkHelp(String setting, String tab) {
    return 'Set by “$setting” on the profile\'s $tab tab.';
  }

  @override
  String overlapSites(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count sites go elsewhere first:',
      one: '1 site goes elsewhere first:',
    );
    return '$_temp0';
  }

  @override
  String overlapNetworks(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count networks go elsewhere first:',
      one: '1 network goes elsewhere first:',
    );
    return '$_temp0';
  }

  @override
  String get overlapNever => 'Never applies: a group above takes all of it.';

  @override
  String get overlapNeverShort => 'never applies';

  @override
  String overlapMore(int count) {
    return 'and $count more';
  }

  @override
  String overlapExample(String item, String group, String rule) {
    return '$item → $group, by $rule';
  }

  @override
  String overlapLabel(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count go elsewhere first',
      one: '1 goes elsewhere first',
    );
    return '$_temp0';
  }

  @override
  String get undoChange => 'Undo';

  @override
  String get dnsLookupsHint => 'asked in this order';

  @override
  String get dnsAskedFirst => 'Asked first';

  @override
  String get dnsAskedForSites => 'Asked for these sites only';

  @override
  String get dnsTypeDoh => 'DoH';

  @override
  String get dnsTypeUdp => 'UDP';

  @override
  String get dnsLookupsGo => 'its lookups go';

  @override
  String get dnsOnlySomeSites => 'Use it only for some sites';

  @override
  String get dnsOnlySomeSitesHelp =>
      'On: it answers only these sites and its DNS lists, and no later resolver is asked for them. Off: it is asked for every other site, in turn.';

  @override
  String get dnsAddSiteHint => 'Add a site or a list…';

  @override
  String get dnsFixedAddresses => 'Fixed addresses';

  @override
  String get dnsFixedHint => 'answered without a lookup';

  @override
  String get dnsHostSite => 'Site';

  @override
  String get dnsHostAddress => 'Address';

  @override
  String get networkListsTitle => 'Network lists';

  @override
  String get networkListsHelp =>
      'Network lists (geoip: lists, addresses and networks) see a connection\'s address. A site\'s name has none until it is looked up; this says when that happens.';

  @override
  String get strategyAsIs => 'Match only connections made to an address';

  @override
  String get strategyIfNoMatch =>
      'Also match a site\'s address when no rule matches its name';

  @override
  String get strategyIfNoMatchNote => 'Looks up the address of each such site';

  @override
  String get strategyOnDemand =>
      'Match a site\'s address, looked up when a network list is checked';

  @override
  String get listFilesTitle => 'List files';

  @override
  String get downloadedLists => 'Downloaded domain lists';

  @override
  String get downloadedListsNone =>
      'None. A list from a URL adds its sites to a group.';

  @override
  String get sitesGoTo => 'Sites go to';

  @override
  String checkStopsAt(int step) {
    return 'Stops at step $step:';
  }

  @override
  String checkMayStopAt(int step) {
    return 'May stop at step $step:';
  }

  @override
  String get checkMayBe => 'May be';

  @override
  String checkNamedRule(int step) {
    return 'Matching rule in step $step:';
  }

  @override
  String get checkNamedRuleOverridden => 'Earlier rules take all of it.';

  @override
  String get checkNamedRulePartial => 'Earlier rules take some of it.';

  @override
  String routingOutside(String name) {
    return 'Not $name';
  }

  @override
  String get checkOutsideVpn => 'this address does not go into the VPN.';

  @override
  String get checkStopsNoRule => 'no rule takes it.';

  @override
  String get checkOnlyListedApps =>
      'Only the apps in the list reach the rules; other apps go directly.';

  @override
  String get clearCheck => 'Clear';

  @override
  String get noMatchingLists => 'No matching lists.';

  @override
  String get recoverySelectServerFirst => 'Select a server first.';

  @override
  String get autoUpdateNeedsFeed =>
      'Set an update feed address above to turn on automatic updates.';

  @override
  String get enterSubscriptionUrl => 'Enter subscription URL';

  @override
  String get subscriptionUrlLabel => 'Subscription URL';

  @override
  String get addSubscriptionAction => 'Add';

  @override
  String get enterSubscriptionLink =>
      'Enter the subscription link your provider gave you.';

  @override
  String get notSubscriptionLink =>
      'This is not a subscription link. A link without a path is an HTTP proxy, and a server\'s link goes in through Import.';

  @override
  String get invalidSubscriptionUrl =>
      'This is not a valid link. Use the https:// or http:// address your provider gave you.';

  @override
  String get newRoutingProfile => 'New profile';

  @override
  String get newServer => 'New server';

  @override
  String get newServerHelp =>
      'Type the details of a server you run or your provider gave you. Nothing is downloaded.';

  @override
  String get serverFormFields => 'Fields';

  @override
  String get serverFormAdvanced => 'Advanced';

  @override
  String get serverName => 'Name';

  @override
  String get serverProtocol => 'Protocol';

  @override
  String get serverHost => 'Address';

  @override
  String get serverPort => 'Port';

  @override
  String get serverUsername => 'User name';

  @override
  String get serverPassword => 'Password';

  @override
  String get serverUuid => 'UUID';

  @override
  String get serverFlow => 'Flow';

  @override
  String get serverTransport => 'Transport';

  @override
  String get serverPath => 'Path';

  @override
  String get serverHostHeader => 'Host header';

  @override
  String get serverServiceName => 'Service name';

  @override
  String get serverSecurity => 'Security';

  @override
  String get serverSni => 'Server name (SNI)';

  @override
  String get serverFingerprint => 'Fingerprint';

  @override
  String get serverPublicKey => 'Public key';

  @override
  String get serverShortId => 'Short ID';

  @override
  String get serverCipher => 'Cipher';

  @override
  String get serverNone => 'None';

  @override
  String get serverConfigLabel => 'Server link or Xray configuration';

  @override
  String get serverFieldRequired => 'Required';

  @override
  String get serverFieldInvalid => 'Check this value';

  @override
  String get serverPortInvalid => 'Use a port from 1 to 65535';

  @override
  String get serverNotUsable =>
      'These settings do not make a server Elarni can use.';

  @override
  String get serverConfigInvalid =>
      'Enter one server link or one Xray configuration with one server. A subscription link goes in Enter subscription URL.';

  @override
  String get routingDnsLater =>
      'Used when the ones before fail or take over 2 s';

  @override
  String get dnsAskedForOthers => 'Asked for every other site';

  @override
  String dnsResolverNumber(int number) {
    return 'Resolver $number';
  }

  @override
  String get dnsMoveUp => 'Move up';

  @override
  String get dnsMoveDown => 'Move down';

  @override
  String get dnsKeepOneGeneral =>
      'Keep one resolver for every other site: add another before removing this one or giving it only some sites.';

  @override
  String get dnsMoveListsFirst =>
      'Its downloaded DNS lists need another resolver first: move them, or remove them under Advanced.';

  @override
  String get dnsRemoveResolver => 'Remove resolver';

  @override
  String dnsListAnsweredBy(int number) {
    return 'Answered by resolver $number';
  }

  @override
  String get dnsListOnlyHere =>
      'Answered by this resolver: no other one has sites of its own';

  @override
  String get dnsListMove => 'Choose the resolver that answers this list';

  @override
  String dnsNameInvalid(String name) {
    return '\"$name\" is not a site name: use one like nas.home.arpa or *.internal.lan.';
  }

  @override
  String get dnsSystemTitle => 'System DNS';

  @override
  String get dnsSystemRemove => 'Remove System DNS';

  @override
  String get dnsSystemOnly =>
      'Only these domains · DNS goes directly to your network';

  @override
  String get dnsSystemFallback =>
      'If the network cannot answer, the next resolver may see this name.';

  @override
  String get dnsSystemEncryptedProtected =>
      'Windows encrypts DNS on this network, and the kill switch, Include all networks or Enforce tunnel routes blocks it outside the VPN: while they are on, these names go to the resolvers below. The list stays saved.';

  @override
  String get dnsSystemEncryptedNoNative =>
      'Windows encrypts DNS on this network, and this version of Windows cannot take lookups from the VPN: these names go to the resolvers below. The list stays saved.';

  @override
  String get dnsSystemNoNetwork =>
      'Your network has no DNS server right now: these names go to the resolvers below. The list stays saved.';

  @override
  String get dnsSystemStrict =>
      'The Strict kill switch keeps lookups off your network: until you choose Standard or Off, these names go to the resolvers below. The list stays saved.';

  @override
  String get dnsSystemAddHint => 'Add a name, like *.internal.lan';

  @override
  String get dnsSystemNeedsName => 'System DNS needs at least one name.';

  @override
  String dnsSystemTooMany(int count) {
    return 'System DNS takes at most $count names.';
  }

  @override
  String get dnsAddResolver => 'Resolver';

  @override
  String get dnsAddLookup => 'Add lookup';

  @override
  String get dnsListsNeedSites =>
      'Downloaded DNS lists are used only by a resolver that answers some sites.';

  @override
  String get dnsHostNameHint => 'example.com or *.internal.lan';

  @override
  String checkDnsFixed(String address, String name) {
    return 'DNS: $address from the fixed address $name; nothing is asked.';
  }

  @override
  String checkDnsSystem(String name, String resolvers) {
    return 'DNS: your network first ($name), then $resolvers.';
  }

  @override
  String checkDnsResolvers(String resolvers) {
    return 'DNS: $resolvers.';
  }

  @override
  String get checkDnsFake => 'Apps get a Fake DNS address first.';

  @override
  String get checkDnsUncertain => 'A list not read yet may change this.';

  @override
  String get trayShowElarni => 'Show Elarni';

  @override
  String get trayQuitElarni => 'Quit Elarni';

  @override
  String get trayStateDisconnected => 'disconnected';

  @override
  String get trayStatePreparing => 'preparing';

  @override
  String get trayStatePrepared => 'prepared';

  @override
  String get trayStateConnecting => 'connecting';

  @override
  String get trayStateConnected => 'connected';

  @override
  String get trayStateDisconnecting => 'disconnecting';

  @override
  String get trayStateReasserting => 'reasserting';

  @override
  String get trayStateReconnecting => 'reconnecting';

  @override
  String get trayStateInvalid => 'invalid';

  @override
  String get trayStateFailed => 'failed';

  @override
  String get trayStateConnectedNoTraffic => 'connected, no traffic';

  @override
  String get trayStateConnectedTransfersCutOff =>
      'connected, transfers cut off';

  @override
  String get expiryReminderTitle => 'Subscription expires soon';

  @override
  String expiryReminderBody(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          '$count subscriptions expire within three days. Open Elarni for details.',
      one: '1 subscription expires within three days. Open Elarni for details.',
    );
    return '$_temp0';
  }

  @override
  String get policyDefaultProxy => 'Default proxy';

  @override
  String get policyTargetServer => 'Server';

  @override
  String get policyTargetServerGroup => 'Server group';

  @override
  String get policyServerGroups => 'Server groups';

  @override
  String get policyStrategySelect => 'Manual selection';

  @override
  String get policyStrategyFallback => 'Ordered fallback';

  @override
  String get policyStrategyUrlTest => 'Fastest available';

  @override
  String get policyActiveServer => 'Active server';

  @override
  String get policyNoAvailableServers => 'No available servers';

  @override
  String get policyTrafficIsBlocked => 'Traffic is blocked';

  @override
  String get policyChooseReplacement => 'Choose a replacement';

  @override
  String get policyUsingPreviousConfiguration => 'Using previous configuration';

  @override
  String get policyConfirmServerChange => 'Confirm server change';

  @override
  String get policyManageGroups => 'Manage server groups';

  @override
  String get policyNewGroup => 'New server group';

  @override
  String get policyEditGroup => 'Edit server group';

  @override
  String get policyGroupName => 'Group name';

  @override
  String get policyGroupNameHint => 'Media, Office, …';

  @override
  String get policyGroupNameInvalid =>
      'Enter a group name up to 128 UTF-8 bytes without control characters.';

  @override
  String policyGroupNameBytes(int used, int limit) {
    return '$used / $limit bytes';
  }

  @override
  String get policyGroupStrategy => 'Selection strategy';

  @override
  String get policyGroupMembers => 'Servers';

  @override
  String get policyGroupAddServer => 'Add server';

  @override
  String get policyGroupEmptyError =>
      'Add at least one eligible server to the group.';

  @override
  String get policyGroupNeedsSelection =>
      'Choose an active server for manual selection.';

  @override
  String get policyGroupLastMemberWarning =>
      'A group must keep at least one server. Delete the group instead if you no longer need it.';

  @override
  String policyGroupLinkedProfiles(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'Used by $count routing profiles',
      one: 'Used by 1 routing profile',
      zero: 'Not used by any routing profile',
    );
    return '$_temp0';
  }

  @override
  String policyGroupMemberCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count servers',
      one: '1 server',
    );
    return '$_temp0';
  }

  @override
  String policyGroupBlockedBanner(String name) {
    return '$name has no available servers. Traffic is blocked.';
  }

  @override
  String get policyGroupNoneYet =>
      'No server groups yet. Create one to share manual selection, fallback, or latency switching across profiles.';

  @override
  String get policyPickServer => 'Choose a server';

  @override
  String get policyEmptyCatalog =>
      'No servers in your catalog yet. Add a subscription or server first.';

  @override
  String get policyNoMatchingServers => 'No matching servers.';

  @override
  String get policyServerDisabledChained =>
      'Unavailable: chained server (dialer proxy, ECH sockopt, or split-HTTP download proxy).';

  @override
  String get policyServerDisabledAmbiguous =>
      'Unavailable: multi-outbound or balancer profile cannot be targeted directly.';

  @override
  String get policyServerDisabledHidden => 'Unavailable: hidden server.';

  @override
  String get policyServerDisabledIneligible =>
      'Unavailable: unsupported server type for per-rule routing.';

  @override
  String get policyServerDisabledIdentityChanged =>
      'Unavailable: server identity changed and needs confirmation.';

  @override
  String get policyServerAlreadyInGroup => 'Already in this group.';

  @override
  String get policyAddCustomRule => 'Add custom rule';

  @override
  String get policyEditCustomRule => 'Edit custom rule';

  @override
  String get policyCustomRuleTitle => 'Custom rule';

  @override
  String get policyCustomRuleMatchersHint =>
      'Domains, geosite:…, IPs, CIDRs, or geoip:…';

  @override
  String get policyCustomRuleNeedsMatcher =>
      'Add at least one valid domain, geosite, IP, CIDR, or geoip rule.';

  @override
  String get policyDestination => 'Destination';

  @override
  String get policyChangeDestination => 'Change destination';

  @override
  String get policyRedo => 'Redo';

  @override
  String policyPendingChanges(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count unsaved changes',
      one: '1 unsaved change',
    );
    return '$_temp0';
  }

  @override
  String policyChangeCustomAdded(String target) {
    return 'Custom rule → $target';
  }

  @override
  String policyChangeCustomRemoved(String target) {
    return 'Custom rule ($target)';
  }

  @override
  String policyChangeTargetChanged(String rule, String from, String to) {
    return '$rule: $from → $to';
  }

  @override
  String get policyChangeRuleOrder => 'Rule order changed';

  @override
  String get policyReasonMissing => 'Server missing';

  @override
  String get policyReasonIdentityChanged => 'Server identity changed';

  @override
  String get policyReasonUnsupportedChain => 'Unsupported chained server';

  @override
  String get policyReasonExcluded => 'Excluded server';

  @override
  String get policyTargetMissingServer => 'Missing server';

  @override
  String get policyTargetMissingGroup => 'Missing server group';

  @override
  String get policyRepairTitle => 'Repair routing targets';

  @override
  String get policyRepairAction => 'Repair';

  @override
  String policyRepairSummary(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count targets need attention',
      one: '1 target needs attention',
    );
    return '$_temp0';
  }

  @override
  String get policyRepairKeepBlocked => 'Block matching traffic';

  @override
  String policyRepairConfirmCandidate(String name) {
    return 'Confirm server change to $name';
  }

  @override
  String get policyRepairNoPending => 'All routing targets are valid.';

  @override
  String get policyImpactTitle => 'Affected routing rules';

  @override
  String get policyImpactSummary =>
      'This change affects saved routing rules or server groups.';

  @override
  String policyImpactAffectedProfiles(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count routing profiles affected',
      one: '1 routing profile affected',
    );
    return '$_temp0';
  }

  @override
  String policyImpactAffectedGroups(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count server groups affected',
      one: '1 server group affected',
    );
    return '$_temp0';
  }

  @override
  String policyImpactGroupContinues(String name) {
    return '$name: continues with remaining servers';
  }

  @override
  String policyImpactGroupSelectedLost(String name) {
    return '$name: active server lost (traffic will be blocked until repaired)';
  }

  @override
  String policyImpactGroupEmpty(String name) {
    return '$name: becomes empty (traffic will be blocked until repaired)';
  }

  @override
  String policyImpactProfileLine(String name, int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count rules',
      one: '1 rule',
    );
    return '$name ($_temp0)';
  }

  @override
  String get policyImpactChooseResolution =>
      'Choose what should happen to affected rules:';

  @override
  String get policyImpactResolutionBlock => 'Block matching traffic';

  @override
  String get policyImpactResolutionReplace => 'Choose a replacement';

  @override
  String policyImpactReplacementSelected(String name) {
    return 'Replacement: $name';
  }

  @override
  String get policyExportConsentTitle => 'Export portable routing profile';

  @override
  String get policyExportConsentIntro =>
      'Public export removes local servers, server groups, labels, and private metadata. The saved profile is not changed.';

  @override
  String policyExportDowngradeServers(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count fixed server rules will become Block.',
      one: '1 fixed server rule will become Block.',
    );
    return '$_temp0';
  }

  @override
  String policyExportDowngradeGroups(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count server group rules will become Block.',
      one: '1 server group rule will become Block.',
    );
    return '$_temp0';
  }

  @override
  String policyExportDowngradeUnavailable(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count unavailable rules will become Block.',
      one: '1 unavailable rule will become Block.',
    );
    return '$_temp0';
  }

  @override
  String policyExportDowngradeManaged(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count downloaded list rules',
      one: '1 downloaded list rule',
    );
    return 'Includes $_temp0.';
  }

  @override
  String get policyExportAcceptLoss =>
      'I understand that local server and group rules will be exported as Block.';

  @override
  String policyExportAcceptSnapshot(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other:
          'Include a static snapshot of $count downloaded lists in the exported profile.',
      one:
          'Include a static snapshot of 1 downloaded list in the exported profile.',
    );
    return '$_temp0';
  }

  @override
  String get policyExportContinue => 'Export';

  @override
  String policyResetPreviewDetails(String name, int custom, int managed) {
    String _temp0 = intl.Intl.pluralLogic(
      custom,
      locale: localeName,
      other: '$custom custom rules',
      one: '1 custom rule',
      zero: 'no custom rules',
    );
    String _temp1 = intl.Intl.pluralLogic(
      managed,
      locale: localeName,
      other: '$managed local list bindings',
      one: '1 local list binding',
      zero: 'no local list bindings',
    );
    return 'Resetting $name discards $_temp0 and $_temp1.';
  }

  @override
  String get policyRawEditNotice =>
      'Raw JSON edits apply to the portable Happ profile only. Local server and group rules stay separate.';

  @override
  String get policyRawEditDiscardTitle => 'Discard local routing rules?';

  @override
  String policyRawEditDiscardBody(String name) {
    return 'These JSON changes conflict with local server or group rules on $name. Save anyway and discard the local rules?';
  }

  @override
  String get policyRawEditDiscardAction => 'Discard local rules';

  @override
  String get policyReload => 'Reload';

  @override
  String get policyErrorBudgetExceeded =>
      'Routing policy limit exceeded. Reduce the number of groups, servers, or rules and try again.';

  @override
  String get policyErrorRevisionConflict =>
      'The routing configuration changed elsewhere. Reload to get the latest version before saving.';

  @override
  String get policyErrorDnsConflict =>
      'Selected server transport is incompatible with the profile\'s UDP-only DNS resolver. Configure a DoH or TCP resolver first.';

  @override
  String get policyErrorGroupInUse =>
      'This server group is still used by routing rules. Choose a replacement or block those rules before deleting.';

  @override
  String get policyErrorExportNotRepresentable =>
      'This routing profile cannot be exported safely in portable Happ format without changing rule precedence or exposing private data.';

  @override
  String get policyErrorTargetChained =>
      'Chained servers cannot be used as per-rule or group targets.';

  @override
  String get policyErrorTargetAmbiguous =>
      'Ambiguous multi-outbound servers cannot be used as per-rule or group targets.';

  @override
  String get policyErrorReferenceMissing =>
      'One or more referenced servers or groups are missing or hidden.';

  @override
  String get policyErrorIdentityChanged =>
      'A referenced server changed identity and must be confirmed or replaced before saving.';

  @override
  String get policyErrorMemberUnavailable =>
      'The selected group member is unavailable.';

  @override
  String get policyErrorStrategyUnsupported =>
      'This group selection strategy is not supported.';

  @override
  String get policyErrorGroupCycle =>
      'Server groups cannot reference each other in a cycle.';

  @override
  String get policyErrorAssetsMissing =>
      'Required routing lists or geodata are missing. Refresh them and try again.';

  @override
  String get policyErrorRuntimeUnsupported =>
      'This runtime version does not support the requested routing policy feature.';

  @override
  String get policyErrorAutoGroupImportDisabled =>
      'Importing automatic Clash/Mihomo server groups (fallback or url-test) is disabled in this build.';

  @override
  String get policyErrorInvalid =>
      'The routing policy or group settings are invalid. Check your entries and try again.';

  @override
  String get policyErrorSessionChanged =>
      'The active tunnel session changed. Refresh and try again.';

  @override
  String connectionPolicyGroupExit(String group, String server) {
    return '$group → $server';
  }

  @override
  String connectionPolicyGroupBlocked(String group) {
    return '$group · Blocked';
  }

  @override
  String connectionPolicyServerBlocked(String server) {
    return '$server · Blocked';
  }

  @override
  String get policyConnectionHistoricalUnavailable =>
      'Previous route (unavailable)';

  @override
  String get policyLiveSnapshotStale =>
      'Live server group status may be out of date. Refresh before changing selections.';

  @override
  String get policyLiveSnapshotUnknown =>
      'Live server group status is unavailable or unreadable. Live controls are disabled.';

  @override
  String get policyLiveUsingPreviousDetail =>
      'Pending routing changes are not yet active in the running tunnel. Live group switching is paused until applied.';

  @override
  String get policyLivePreviewDisabled =>
      'Previewing another profile. Live server group controls apply only to the assigned profile.';

  @override
  String get policyLiveCheckNow => 'Check now';

  @override
  String get policyLiveChecking => 'Checking…';

  @override
  String get policyLiveStateReady => 'Ready';

  @override
  String get policyLiveStateDegraded => 'Degraded';

  @override
  String get policyLiveStateChecking => 'Checking';

  @override
  String get policyLiveStateBlocked => 'Blocked';

  @override
  String get policyLiveStateInactive => 'Inactive';

  @override
  String get policyLiveStateUnknown => 'Unknown';

  @override
  String get policyMemberStateActive => 'Active';

  @override
  String get policyMemberStateAvailable => 'Available';

  @override
  String get policyMemberStateUnavailable => 'Unavailable';

  @override
  String policyLiveLatencyMs(int ms) {
    return '$ms ms';
  }

  @override
  String get policyRuleOriginBuiltin => 'Built-in';

  @override
  String get policyRuleOriginCustom => 'Custom';

  @override
  String get policyRuleOriginManaged => 'Managed list';

  @override
  String policyOverlapConflict(String rule) {
    return 'Conflicts with earlier rule ($rule) using another destination.';
  }

  @override
  String policyOverlapShadowed(String rule) {
    return 'Partly or fully shadowed by earlier rule ($rule).';
  }

  @override
  String policyOverlapDuplicate(String rule) {
    return 'Duplicate of earlier rule ($rule) with the same destination.';
  }

  @override
  String policyCheckAlsoMatches(String summary) {
    return 'Also matches later rules: $summary';
  }

  @override
  String get policyCheckPerAppOverlapBypass =>
      'Apps with their own Per-App target stop at step 2 before site rules run.';

  @override
  String get policyCheckPerAppOverlapProxyOnly =>
      'Listed apps with their own target stop at step 2; apps set to follow routing rules use this rule.';

  @override
  String get policyCheckSiteErrorKept =>
      'Site rules could not be read, so only step 2 (Apps) could be evaluated.';

  @override
  String policyDnsPathFixed(String name, String address) {
    return 'DNS: fixed address $address for $name.';
  }

  @override
  String get policyDnsPathFake => 'DNS: answered locally by FakeDNS.';

  @override
  String policyDnsPathPinned(String target) {
    return 'DNS: pinned through $target.';
  }

  @override
  String get policyDnsPathPreliminary =>
      'DNS: preliminary remote lookup before routing.';

  @override
  String get policyDnsPathBlocked => 'DNS: blocked by policy.';

  @override
  String policyDnsSystemSuppressed(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count System DNS domains suppressed for protected routing',
      one: '1 System DNS domain suppressed for protected routing',
    );
    return '$_temp0';
  }

  @override
  String get policyDnsPreliminaryNote =>
      'Some rules may trigger a preliminary remote DNS lookup.';

  @override
  String get directSourcesUserLabel => 'Your routing & app rules';

  @override
  String get directSourcesProfileOwnLabel =>
      'Provider profile\'s own Direct routes';

  @override
  String get directSourcesPossibleLoopbackNote =>
      'Includes possible indirect paths (such as profile loopback re-entry, unread lists, or alternate group choices).';

  @override
  String get directSourcesStandardTitle =>
      'Direct traffic is allowed in Standard mode';

  @override
  String directSourcesStandardBody(String sources) {
    return 'Going Direct: $sources. Standard mode keeps Direct routes working; Strict mode would block them.';
  }

  @override
  String policyGroupBlockedShort(String name) {
    return '$name · Traffic is blocked';
  }

  @override
  String policyLiveActiveLabel(String server) {
    return 'Active server: $server';
  }

  @override
  String policyLiveSavedChoice(String server) {
    return 'Saved choice: $server';
  }

  @override
  String get policyLiveRefresh => 'Refresh';
}
