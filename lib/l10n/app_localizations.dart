import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_ru.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations)!;
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('ru'),
  ];

  /// No description provided for @noLogLinesYet.
  ///
  /// In en, this message translates to:
  /// **'No log lines yet. The core records them while it runs.'**
  String get noLogLinesYet;

  /// No description provided for @loggingOff.
  ///
  /// In en, this message translates to:
  /// **'Logging is off. Choose a level to record the core log.'**
  String get loggingOff;

  /// No description provided for @saveEllipsis.
  ///
  /// In en, this message translates to:
  /// **'Save…'**
  String get saveEllipsis;

  /// No description provided for @copy.
  ///
  /// In en, this message translates to:
  /// **'Copy'**
  String get copy;

  /// No description provided for @logLevel.
  ///
  /// In en, this message translates to:
  /// **'Level'**
  String get logLevel;

  /// No description provided for @logNotSaved.
  ///
  /// In en, this message translates to:
  /// **'The log could not be saved.'**
  String get logNotSaved;

  /// No description provided for @saved.
  ///
  /// In en, this message translates to:
  /// **'Saved'**
  String get saved;

  /// No description provided for @copied.
  ///
  /// In en, this message translates to:
  /// **'Copied'**
  String get copied;

  /// No description provided for @logLevelNotSaved.
  ///
  /// In en, this message translates to:
  /// **'The log level could not be saved.'**
  String get logLevelNotSaved;

  /// No description provided for @logLevelAppliesNextConnection.
  ///
  /// In en, this message translates to:
  /// **'The level applies from the next connection.'**
  String get logLevelAppliesNextConnection;

  /// No description provided for @close.
  ///
  /// In en, this message translates to:
  /// **'Close'**
  String get close;

  /// No description provided for @logs.
  ///
  /// In en, this message translates to:
  /// **'Logs'**
  String get logs;

  /// No description provided for @logLevelDebug.
  ///
  /// In en, this message translates to:
  /// **'Debug'**
  String get logLevelDebug;

  /// No description provided for @logLevelInfo.
  ///
  /// In en, this message translates to:
  /// **'Info'**
  String get logLevelInfo;

  /// No description provided for @logLevelWarning.
  ///
  /// In en, this message translates to:
  /// **'Warning'**
  String get logLevelWarning;

  /// No description provided for @logLevelError.
  ///
  /// In en, this message translates to:
  /// **'Error'**
  String get logLevelError;

  /// No description provided for @logLevelOff.
  ///
  /// In en, this message translates to:
  /// **'Off'**
  String get logLevelOff;

  /// No description provided for @issueOperationFailedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Refresh status and retry the selected server. Export diagnostics if it keeps failing.'**
  String get issueOperationFailedRemedy;

  /// No description provided for @issueOperationFailed.
  ///
  /// In en, this message translates to:
  /// **'The connection operation failed.'**
  String get issueOperationFailed;

  /// No description provided for @issueCancelledRemedy.
  ///
  /// In en, this message translates to:
  /// **'Your manual action takes priority.'**
  String get issueCancelledRemedy;

  /// No description provided for @issueCancelled.
  ///
  /// In en, this message translates to:
  /// **'The operation was cancelled.'**
  String get issueCancelled;

  /// No description provided for @issuePerAppTargetMissingRemedy.
  ///
  /// In en, this message translates to:
  /// **'Choose another target for it in Per-app routing.'**
  String get issuePerAppTargetMissingRemedy;

  /// No description provided for @issuePerAppTargetMissing.
  ///
  /// In en, this message translates to:
  /// **'An app in Per-app routing uses a server that no longer exists.'**
  String get issuePerAppTargetMissing;

  /// No description provided for @issuePerAppTargetMissingNamed.
  ///
  /// In en, this message translates to:
  /// **'{apps} in Per-app routing: the server no longer exists.'**
  String issuePerAppTargetMissingNamed(String apps);

  /// No description provided for @issuePerAppTargetChainedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Choose another server for that app in Per-app routing.'**
  String get issuePerAppTargetChainedRemedy;

  /// No description provided for @issuePerAppTargetChained.
  ///
  /// In en, this message translates to:
  /// **'An app in Per-app routing is routed through a server that connects through another server. Such a server cannot be an app\'s target.'**
  String get issuePerAppTargetChained;

  /// No description provided for @issuePerAppTargetChainedNamed.
  ///
  /// In en, this message translates to:
  /// **'{apps} in Per-app routing: the server connects through another server, so it cannot be an app\'s target.'**
  String issuePerAppTargetChainedNamed(String apps);

  /// No description provided for @issueAssetsMissingRemedy.
  ///
  /// In en, this message translates to:
  /// **'Open Routing and use Refresh routing data, then connect again.'**
  String get issueAssetsMissingRemedy;

  /// No description provided for @issueAssetsMissing.
  ///
  /// In en, this message translates to:
  /// **'The routing profile’s geofiles are missing.'**
  String get issueAssetsMissing;

  /// No description provided for @issueMissingGeodataRemedy.
  ///
  /// In en, this message translates to:
  /// **'Open Routing and use Refresh routing data, then connect again. If that does not help, fix the profile or its geofile links.'**
  String get issueMissingGeodataRemedy;

  /// No description provided for @issueMissingGeodata.
  ///
  /// In en, this message translates to:
  /// **'The routing profile’s geofiles lack codes that its proxy rules or servers need.'**
  String get issueMissingGeodata;

  /// No description provided for @issueInvalidRouteEnforcementRemedy.
  ///
  /// In en, this message translates to:
  /// **'Replace 0.0.0.0/0 and ::/0 with specific routes, or turn enforcement off. For a full tunnel, turn enforcement off and use the kill switch.'**
  String get issueInvalidRouteEnforcementRemedy;

  /// No description provided for @issueInvalidRouteEnforcement.
  ///
  /// In en, this message translates to:
  /// **'Enforce tunnel routes needs specific included routes and cannot be combined with the kill switch.'**
  String get issueInvalidRouteEnforcement;

  /// No description provided for @issueRouteModelTooLargeRemedy.
  ///
  /// In en, this message translates to:
  /// **'Remove some rules or managed lists, then connect again.'**
  String get issueRouteModelTooLargeRemedy;

  /// No description provided for @issueRouteModelTooLarge.
  ///
  /// In en, this message translates to:
  /// **'The routing profile is too large: its rules and lists exceed 8 MB.'**
  String get issueRouteModelTooLarge;

  /// No description provided for @issueStorageUnavailableRemedy.
  ///
  /// In en, this message translates to:
  /// **'Restart Elarni and check the free disk space.'**
  String get issueStorageUnavailableRemedy;

  /// No description provided for @issueStorageUnavailableLinuxRemedy.
  ///
  /// In en, this message translates to:
  /// **'Unlock your keyring and check that secret-tool is installed, then restart Elarni.'**
  String get issueStorageUnavailableLinuxRemedy;

  /// No description provided for @issueStorageUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Elarni could not read or save its data.'**
  String get issueStorageUnavailable;

  /// No description provided for @issueStorageBusyRemedy.
  ///
  /// In en, this message translates to:
  /// **'Close the other copy or stop its background service. Elarni tries again by itself.'**
  String get issueStorageBusyRemedy;

  /// No description provided for @issueStorageBusy.
  ///
  /// In en, this message translates to:
  /// **'Elarni’s data is in use by another copy of Elarni.'**
  String get issueStorageBusy;

  /// No description provided for @issueStorageCorruptRemedy.
  ///
  /// In en, this message translates to:
  /// **'Reset Elarni in Settings › Backup and repair, then restore a backup or add your subscriptions again.'**
  String get issueStorageCorruptRemedy;

  /// No description provided for @issueStorageCorrupt.
  ///
  /// In en, this message translates to:
  /// **'Elarni cannot read its saved data on this computer.'**
  String get issueStorageCorrupt;

  /// No description provided for @issueBusyRemedy.
  ///
  /// In en, this message translates to:
  /// **'Wait for it to finish, then retry.'**
  String get issueBusyRemedy;

  /// No description provided for @issueBusy.
  ///
  /// In en, this message translates to:
  /// **'Another operation is in progress.'**
  String get issueBusy;

  /// No description provided for @issueSettingsBusyConnectingRemedy.
  ///
  /// In en, this message translates to:
  /// **'Wait until it connects, or disconnect first, then change the setting.'**
  String get issueSettingsBusyConnectingRemedy;

  /// No description provided for @issueSettingsBusyConnecting.
  ///
  /// In en, this message translates to:
  /// **'The connection is still starting, so its settings cannot change now.'**
  String get issueSettingsBusyConnecting;

  /// No description provided for @issueVpnGuardStaleRemedy.
  ///
  /// In en, this message translates to:
  /// **'Use Repair VPN setup and allow the administrator permission request.'**
  String get issueVpnGuardStaleRemedy;

  /// No description provided for @issueVpnGuardStale.
  ///
  /// In en, this message translates to:
  /// **'DNS is blocked by a crashed tunnel.'**
  String get issueVpnGuardStale;

  /// No description provided for @issueVpnGuardBusyRemedy.
  ///
  /// In en, this message translates to:
  /// **'Disconnect the other user or the system service, then retry.'**
  String get issueVpnGuardBusyRemedy;

  /// No description provided for @issueVpnGuardBusy.
  ///
  /// In en, this message translates to:
  /// **'Another Elarni VPN is connected on this computer.'**
  String get issueVpnGuardBusy;

  /// No description provided for @issueVpnFirewallUnavailableRemedy.
  ///
  /// In en, this message translates to:
  /// **'Install nftables (the nft command), then retry.'**
  String get issueVpnFirewallUnavailableRemedy;

  /// No description provided for @issueVpnFirewallUnavailable.
  ///
  /// In en, this message translates to:
  /// **'The VPN firewall tool is missing.'**
  String get issueVpnFirewallUnavailable;

  /// No description provided for @issueWintunFailedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Antivirus software or a device installation policy can cause this. Reinstall Elarni, or use System proxy mode.'**
  String get issueWintunFailedRemedy;

  /// No description provided for @issueWintunFailed.
  ///
  /// In en, this message translates to:
  /// **'The Windows network driver (Wintun) could not be loaded, or its network adapter could not be created.'**
  String get issueWintunFailed;

  /// No description provided for @issueDisconnectUnconfirmedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Refresh status before reconnecting, or use Repair VPN setup.'**
  String get issueDisconnectUnconfirmedRemedy;

  /// No description provided for @issueDisconnectUnconfirmed.
  ///
  /// In en, this message translates to:
  /// **'Disconnection could not be confirmed.'**
  String get issueDisconnectUnconfirmed;

  /// No description provided for @issueProviderUnavailableRemedy.
  ///
  /// In en, this message translates to:
  /// **'Retry the selected server. If the problem continues, use Repair VPN setup.'**
  String get issueProviderUnavailableRemedy;

  /// No description provided for @issueProviderUnavailable.
  ///
  /// In en, this message translates to:
  /// **'The VPN runtime is unavailable.'**
  String get issueProviderUnavailable;

  /// No description provided for @issueCheckFailedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Retry the check. A timeout, target failure or authentication problem may need different action.'**
  String get issueCheckFailedRemedy;

  /// No description provided for @issueCheckFailed.
  ///
  /// In en, this message translates to:
  /// **'The connection check failed.'**
  String get issueCheckFailed;

  /// No description provided for @issueStatusUnavailableRemedy.
  ///
  /// In en, this message translates to:
  /// **'Refresh status. The last known state does not confirm the current connection.'**
  String get issueStatusUnavailableRemedy;

  /// No description provided for @issueStatusUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Connection status is unavailable.'**
  String get issueStatusUnavailable;

  /// No description provided for @issuePreviousRestoredRemedy.
  ///
  /// In en, this message translates to:
  /// **'Check access before retrying another server.'**
  String get issuePreviousRestoredRemedy;

  /// No description provided for @issuePreviousRestored.
  ///
  /// In en, this message translates to:
  /// **'The replacement failed; the previous configuration was restored.'**
  String get issuePreviousRestored;

  /// No description provided for @issueRecoveryRequiredRemedy.
  ///
  /// In en, this message translates to:
  /// **'Disconnect before retrying. If that fails, use Repair VPN setup.'**
  String get issueRecoveryRequiredRemedy;

  /// No description provided for @issueRecoveryRequired.
  ///
  /// In en, this message translates to:
  /// **'The connection could not be restored safely.'**
  String get issueRecoveryRequired;

  /// No description provided for @issueInvalidConfigurationRemedy.
  ///
  /// In en, this message translates to:
  /// **'Review its settings or refresh the affected subscription.'**
  String get issueInvalidConfigurationRemedy;

  /// No description provided for @issueInvalidConfiguration.
  ///
  /// In en, this message translates to:
  /// **'The selected configuration cannot be used.'**
  String get issueInvalidConfiguration;

  /// No description provided for @issueInvalidRecoveryRemedy.
  ///
  /// In en, this message translates to:
  /// **'Choose the current server, allowed backups and connection-check targets again.'**
  String get issueInvalidRecoveryRemedy;

  /// No description provided for @issueInvalidRecovery.
  ///
  /// In en, this message translates to:
  /// **'The recovery settings are incomplete or no longer valid.'**
  String get issueInvalidRecovery;

  /// No description provided for @issueMissingCredentialsRemedy.
  ///
  /// In en, this message translates to:
  /// **'Refresh or import the affected subscription again.'**
  String get issueMissingCredentialsRemedy;

  /// No description provided for @issueMissingCredentials.
  ///
  /// In en, this message translates to:
  /// **'The server credentials are unavailable.'**
  String get issueMissingCredentials;

  /// No description provided for @issueRecoveryExhaustedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Retry the selected server or review the backups you allowed.'**
  String get issueRecoveryExhaustedRemedy;

  /// No description provided for @issueRecoveryExhausted.
  ///
  /// In en, this message translates to:
  /// **'Automatic recovery could not find working access.'**
  String get issueRecoveryExhausted;

  /// No description provided for @issueUnsupportedPolicyRemedy.
  ///
  /// In en, this message translates to:
  /// **'On macOS, checks require the kill switch set to Strict, a full tunnel without route exclusions or custom rules, and Xray TUN off. Your routing settings were preserved.'**
  String get issueUnsupportedPolicyRemedy;

  /// No description provided for @issueUnsupportedPolicy.
  ///
  /// In en, this message translates to:
  /// **'Automatic traffic checks do not support this routing setup.'**
  String get issueUnsupportedPolicy;

  /// No description provided for @issueConnectionFailedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Retry this server and check its configuration or subscription.'**
  String get issueConnectionFailedRemedy;

  /// No description provided for @issueConnectionFailed.
  ///
  /// In en, this message translates to:
  /// **'The selected server could not establish working access.'**
  String get issueConnectionFailed;

  /// No description provided for @issueCheckTargetFailedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Check the test URL and DNS settings. This does not prove the server is down.'**
  String get issueCheckTargetFailedRemedy;

  /// No description provided for @issueCheckTargetFailed.
  ///
  /// In en, this message translates to:
  /// **'The connection check could not verify its target.'**
  String get issueCheckTargetFailed;

  /// No description provided for @issueListenerUnavailableRemedy.
  ///
  /// In en, this message translates to:
  /// **'Close the conflicting app or change the listener port in Connection settings.'**
  String get issueListenerUnavailableRemedy;

  /// No description provided for @issueListenerPortUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Port {port} is occupied or unavailable. Close the program that uses it, or choose another port in Settings › Connection, under Local proxy.'**
  String issueListenerPortUnavailable(int port);

  /// No description provided for @issueListenerPortReserved.
  ///
  /// In en, this message translates to:
  /// **'Windows refused local port {port}: it is in a reserved port range (Hyper-V, WSL and Docker reserve them) or another program holds it for itself. Choose another port in Settings › Connection, under Local proxy.'**
  String issueListenerPortReserved(int port);

  /// No description provided for @issueListenerUnavailable.
  ///
  /// In en, this message translates to:
  /// **'A local proxy port is occupied or unavailable.'**
  String get issueListenerUnavailable;

  /// No description provided for @issueVpnConfigurationFailedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Review VPN permissions in system settings, then retry.'**
  String get issueVpnConfigurationFailedRemedy;

  /// No description provided for @issueVpnConfigurationFailed.
  ///
  /// In en, this message translates to:
  /// **'The system could not prepare the VPN.'**
  String get issueVpnConfigurationFailed;

  /// No description provided for @issuePermissionDeniedRemedy.
  ///
  /// In en, this message translates to:
  /// **'Retry and allow the system permission request.'**
  String get issuePermissionDeniedRemedy;

  /// No description provided for @issuePermissionDenied.
  ///
  /// In en, this message translates to:
  /// **'VPN permission was denied.'**
  String get issuePermissionDenied;

  /// No description provided for @savingEllipsis.
  ///
  /// In en, this message translates to:
  /// **'Saving…'**
  String get savingEllipsis;

  /// No description provided for @save.
  ///
  /// In en, this message translates to:
  /// **'Save'**
  String get save;

  /// No description provided for @cancel.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancel;

  /// No description provided for @create.
  ///
  /// In en, this message translates to:
  /// **'Create'**
  String get create;

  /// No description provided for @expectedHttpStatus.
  ///
  /// In en, this message translates to:
  /// **'Expected HTTP status'**
  String get expectedHttpStatus;

  /// No description provided for @checkUrl.
  ///
  /// In en, this message translates to:
  /// **'Check URL'**
  String get checkUrl;

  /// No description provided for @recoveryTcpFirstHelp.
  ///
  /// In en, this message translates to:
  /// **'When a server on UDP or a port other than 443 stops answering, TCP 443 backups go first. If only Russian-entry servers get through, they go first.'**
  String get recoveryTcpFirstHelp;

  /// No description provided for @lowestLatency.
  ///
  /// In en, this message translates to:
  /// **'Lowest latency'**
  String get lowestLatency;

  /// No description provided for @connectionRecovery.
  ///
  /// In en, this message translates to:
  /// **'Connection recovery'**
  String get connectionRecovery;

  /// No description provided for @recoveryRestoreAutomatically.
  ///
  /// In en, this message translates to:
  /// **'Restore the connection automatically'**
  String get recoveryRestoreAutomatically;

  /// No description provided for @recoveryStopCancels.
  ///
  /// In en, this message translates to:
  /// **'Stop always cancels it.'**
  String get recoveryStopCancels;

  /// No description provided for @recoveryIfDrops.
  ///
  /// In en, this message translates to:
  /// **'If the connection drops'**
  String get recoveryIfDrops;

  /// No description provided for @recoveryReconnectTo.
  ///
  /// In en, this message translates to:
  /// **'Reconnect to {server}'**
  String recoveryReconnectTo(String server);

  /// No description provided for @recoverySelectedServer.
  ///
  /// In en, this message translates to:
  /// **'Your selected server'**
  String get recoverySelectedServer;

  /// No description provided for @recoveryThenTry.
  ///
  /// In en, this message translates to:
  /// **'Then try {server}'**
  String recoveryThenTry(String server);

  /// No description provided for @recoveryAddBackup.
  ///
  /// In en, this message translates to:
  /// **'Add a backup server'**
  String get recoveryAddBackup;

  /// No description provided for @recoveryIfNoneWorks.
  ///
  /// In en, this message translates to:
  /// **'If none works, Elarni stops and tells you'**
  String get recoveryIfNoneWorks;

  /// No description provided for @recoveryUseFastestBackup.
  ///
  /// In en, this message translates to:
  /// **'Use the fastest backup instead of this order'**
  String get recoveryUseFastestBackup;

  /// No description provided for @recoveryHowChecked.
  ///
  /// In en, this message translates to:
  /// **'How the connection is checked'**
  String get recoveryHowChecked;

  /// No description provided for @recoveryCheckAutoSingle.
  ///
  /// In en, this message translates to:
  /// **'A small request to Google through the connection.'**
  String get recoveryCheckAutoSingle;

  /// No description provided for @recoveryCheckAutoPair.
  ///
  /// In en, this message translates to:
  /// **'Small requests to Google and Cloudflare through the connection. A server is replaced only when both stop answering.'**
  String get recoveryCheckAutoPair;

  /// No description provided for @recoveryCheckOwnAddress.
  ///
  /// In en, this message translates to:
  /// **'My own address'**
  String get recoveryCheckOwnAddress;

  /// No description provided for @recoverySecondCheckAuto.
  ///
  /// In en, this message translates to:
  /// **'Second check, added automatically: {host}'**
  String recoverySecondCheckAuto(String host);

  /// No description provided for @recoverySecondCheckSaved.
  ///
  /// In en, this message translates to:
  /// **'Second check: {host}'**
  String recoverySecondCheckSaved(String host);

  /// No description provided for @recoveryRemoveBackup.
  ///
  /// In en, this message translates to:
  /// **'Remove'**
  String get recoveryRemoveBackup;

  /// No description provided for @recoveryTargetInvalid.
  ///
  /// In en, this message translates to:
  /// **'Enter a valid check URL and a successful HTTP status for target {number}.'**
  String recoveryTargetInvalid(Object number);

  /// No description provided for @off.
  ///
  /// In en, this message translates to:
  /// **'Off'**
  String get off;

  /// No description provided for @proxyNeedsScheme.
  ///
  /// In en, this message translates to:
  /// **'Use a socks5:// or http:// address.'**
  String get proxyNeedsScheme;

  /// No description provided for @proxyNotLocal.
  ///
  /// In en, this message translates to:
  /// **'Use a proxy on this device, such as 127.0.0.1.'**
  String get proxyNotLocal;

  /// No description provided for @proxyNeedsPort.
  ///
  /// In en, this message translates to:
  /// **'Add the proxy port, such as 127.0.0.1:1080.'**
  String get proxyNeedsPort;

  /// No description provided for @proxyAddressOnly.
  ///
  /// In en, this message translates to:
  /// **'Use only the address and port, without a login or path.'**
  String get proxyAddressOnly;

  /// No description provided for @proxyIsOwnPort.
  ///
  /// In en, this message translates to:
  /// **'That is Elarni\'s own proxy port. Use the other app\'s port.'**
  String get proxyIsOwnPort;

  /// No description provided for @proxyHttpNoUdp.
  ///
  /// In en, this message translates to:
  /// **'An HTTP proxy carries no UDP: this app\'s UDP traffic (calls, QUIC) is dropped.'**
  String get proxyHttpNoUdp;

  /// No description provided for @routeEnforcementWithIncludeAll.
  ///
  /// In en, this message translates to:
  /// **'Enforce tunnel routes cannot be combined with Include all networks. Turn one of them off.'**
  String get routeEnforcementWithIncludeAll;

  /// No description provided for @routeEnforcementWithBlock.
  ///
  /// In en, this message translates to:
  /// **'Enforce tunnel routes cannot be combined with the kill switch. Turn one of them off.'**
  String get routeEnforcementWithBlock;

  /// No description provided for @routeEnforcementDefaultRoutes.
  ///
  /// In en, this message translates to:
  /// **'Enforce tunnel routes needs specific included routes. Replace 0.0.0.0/0 and ::/0 with specific routes, or turn enforcement off.'**
  String get routeEnforcementDefaultRoutes;

  /// No description provided for @providerAttentionLastReported.
  ///
  /// In en, this message translates to:
  /// **'Provider attention required · Last reported information'**
  String get providerAttentionLastReported;

  /// No description provided for @notDownloadedYet.
  ///
  /// In en, this message translates to:
  /// **'Not downloaded yet'**
  String get notDownloadedYet;

  /// No description provided for @refreshingLastReported.
  ///
  /// In en, this message translates to:
  /// **'Refreshing · Last reported information'**
  String get refreshingLastReported;

  /// No description provided for @refreshFailedLastReported.
  ///
  /// In en, this message translates to:
  /// **'Refresh failed · Last reported information'**
  String get refreshFailedLastReported;

  /// No description provided for @accountDisabledByProvider.
  ///
  /// In en, this message translates to:
  /// **'Account disabled by provider'**
  String get accountDisabledByProvider;

  /// No description provided for @remainingSemantics.
  ///
  /// In en, this message translates to:
  /// **'{label} remaining: {value}'**
  String remainingSemantics(Object label, Object value);

  /// No description provided for @openProviderPage.
  ///
  /// In en, this message translates to:
  /// **'Open provider page'**
  String get openProviderPage;

  /// No description provided for @messageFrom.
  ///
  /// In en, this message translates to:
  /// **'Message from {name}'**
  String messageFrom(Object name);

  /// No description provided for @latencyMs.
  ///
  /// In en, this message translates to:
  /// **'{ms} ms'**
  String latencyMs(Object ms);

  /// No description provided for @protocolTooltip.
  ///
  /// In en, this message translates to:
  /// **'Protocol: {protocol}'**
  String protocolTooltip(Object protocol);

  /// No description provided for @notProvided.
  ///
  /// In en, this message translates to:
  /// **'Not provided'**
  String get notProvided;

  /// No description provided for @lessThanDayLeft.
  ///
  /// In en, this message translates to:
  /// **'Less than a day left'**
  String get lessThanDayLeft;

  /// No description provided for @expired.
  ///
  /// In en, this message translates to:
  /// **'Expired'**
  String get expired;

  /// No description provided for @noExpiry.
  ///
  /// In en, this message translates to:
  /// **'No expiry'**
  String get noExpiry;

  /// No description provided for @dataExhausted.
  ///
  /// In en, this message translates to:
  /// **'Data exhausted'**
  String get dataExhausted;

  /// No description provided for @amountLeft.
  ///
  /// In en, this message translates to:
  /// **'{amount} left'**
  String amountLeft(Object amount);

  /// No description provided for @unlimited.
  ///
  /// In en, this message translates to:
  /// **'Unlimited'**
  String get unlimited;

  /// No description provided for @settings.
  ///
  /// In en, this message translates to:
  /// **'Settings'**
  String get settings;

  /// No description provided for @routing.
  ///
  /// In en, this message translates to:
  /// **'Routing'**
  String get routing;

  /// No description provided for @subscriptions.
  ///
  /// In en, this message translates to:
  /// **'Subscriptions'**
  String get subscriptions;

  /// No description provided for @home.
  ///
  /// In en, this message translates to:
  /// **'Home'**
  String get home;

  /// No description provided for @settingsGroupSupport.
  ///
  /// In en, this message translates to:
  /// **'Support'**
  String get settingsGroupSupport;

  /// No description provided for @settingsGroupNetwork.
  ///
  /// In en, this message translates to:
  /// **'Network'**
  String get settingsGroupNetwork;

  /// No description provided for @settingsGroupPreferences.
  ///
  /// In en, this message translates to:
  /// **'Preferences'**
  String get settingsGroupPreferences;

  /// No description provided for @settingsCategory.
  ///
  /// In en, this message translates to:
  /// **'Settings category'**
  String get settingsCategory;

  /// No description provided for @helpFor.
  ///
  /// In en, this message translates to:
  /// **'Help for {title}'**
  String helpFor(Object title);

  /// No description provided for @importingEllipsis.
  ///
  /// In en, this message translates to:
  /// **'Importing…'**
  String get importingEllipsis;

  /// No description provided for @importAction.
  ///
  /// In en, this message translates to:
  /// **'Import'**
  String get importAction;

  /// No description provided for @importScanQr.
  ///
  /// In en, this message translates to:
  /// **'Scan QR'**
  String get importScanQr;

  /// No description provided for @importFromQrImage.
  ///
  /// In en, this message translates to:
  /// **'From QR image'**
  String get importFromQrImage;

  /// No description provided for @importFromClipboard.
  ///
  /// In en, this message translates to:
  /// **'Paste from clipboard'**
  String get importFromClipboard;

  /// No description provided for @importFromFile.
  ///
  /// In en, this message translates to:
  /// **'From file'**
  String get importFromFile;

  /// No description provided for @liveCameraPreview.
  ///
  /// In en, this message translates to:
  /// **'Live camera preview'**
  String get liveCameraPreview;

  /// No description provided for @scanQrCode.
  ///
  /// In en, this message translates to:
  /// **'Scan QR code'**
  String get scanQrCode;

  /// No description provided for @cameraUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Camera unavailable. Check camera permissions and close other camera apps.'**
  String get cameraUnavailable;

  /// No description provided for @remindersUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Subscription reminders are unavailable. Check notification permissions.'**
  String get remindersUnavailable;

  /// No description provided for @appPreferencesNotSaved.
  ///
  /// In en, this message translates to:
  /// **'Desktop preferences could not be saved.'**
  String get appPreferencesNotSaved;

  /// No description provided for @appPreferencesNotLoaded.
  ///
  /// In en, this message translates to:
  /// **'Desktop preferences could not be loaded.'**
  String get appPreferencesNotLoaded;

  /// No description provided for @openElarniLink.
  ///
  /// In en, this message translates to:
  /// **'Open Elarni link?'**
  String get openElarniLink;

  /// No description provided for @select.
  ///
  /// In en, this message translates to:
  /// **'Select'**
  String get select;

  /// No description provided for @daysLeft.
  ///
  /// In en, this message translates to:
  /// **'{days, plural, =1{1 day left} other{{days} days left}}'**
  String daysLeft(int days);

  /// No description provided for @gibibytes.
  ///
  /// In en, this message translates to:
  /// **'GiB'**
  String get gibibytes;

  /// No description provided for @mebibytes.
  ///
  /// In en, this message translates to:
  /// **'MiB'**
  String get mebibytes;

  /// No description provided for @kibibytes.
  ///
  /// In en, this message translates to:
  /// **'KiB'**
  String get kibibytes;

  /// No description provided for @bytesCount.
  ///
  /// In en, this message translates to:
  /// **'{count} bytes'**
  String bytesCount(String count);

  /// No description provided for @settingsGeneral.
  ///
  /// In en, this message translates to:
  /// **'General'**
  String get settingsGeneral;

  /// No description provided for @settingsAppearance.
  ///
  /// In en, this message translates to:
  /// **'Appearance'**
  String get settingsAppearance;

  /// No description provided for @settingsConnection.
  ///
  /// In en, this message translates to:
  /// **'Connection'**
  String get settingsConnection;

  /// No description provided for @settingsAdvanced.
  ///
  /// In en, this message translates to:
  /// **'Advanced'**
  String get settingsAdvanced;

  /// No description provided for @settingsServerTests.
  ///
  /// In en, this message translates to:
  /// **'Server tests'**
  String get settingsServerTests;

  /// No description provided for @settingsBackupAndRepair.
  ///
  /// In en, this message translates to:
  /// **'Backup and repair'**
  String get settingsBackupAndRepair;

  /// No description provided for @settingsSystemInfo.
  ///
  /// In en, this message translates to:
  /// **'System info'**
  String get settingsSystemInfo;

  /// No description provided for @settingsRouteTable.
  ///
  /// In en, this message translates to:
  /// **'Route table'**
  String get settingsRouteTable;

  /// No description provided for @usageTime.
  ///
  /// In en, this message translates to:
  /// **'Time'**
  String get usageTime;

  /// No description provided for @usageData.
  ///
  /// In en, this message translates to:
  /// **'Data'**
  String get usageData;

  /// No description provided for @desktopStatusNotUpdated.
  ///
  /// In en, this message translates to:
  /// **'Desktop status could not be updated.'**
  String get desktopStatusNotUpdated;

  /// No description provided for @linkAsksConnect.
  ///
  /// In en, this message translates to:
  /// **'A link asks Elarni to connect.'**
  String get linkAsksConnect;

  /// No description provided for @linkAsksDisconnect.
  ///
  /// In en, this message translates to:
  /// **'A link asks Elarni to disconnect.'**
  String get linkAsksDisconnect;

  /// No description provided for @linkImportsRoutingProfile.
  ///
  /// In en, this message translates to:
  /// **'A link wants to import a routing profile.'**
  String get linkImportsRoutingProfile;

  /// No description provided for @linkImportsClientProfile.
  ///
  /// In en, this message translates to:
  /// **'A link wants to import a client profile.'**
  String get linkImportsClientProfile;

  /// No description provided for @disconnect.
  ///
  /// In en, this message translates to:
  /// **'Disconnect'**
  String get disconnect;

  /// No description provided for @appRoutingUses.
  ///
  /// In en, this message translates to:
  /// **'App routing uses {engine}. Unlisted apps connect directly in only-selected mode and follow normal routing in bypass mode. Traffic Elarni cannot link to an app (WSL, virtual machines, containers, connections that closed early) may come from a listed app: in only-selected mode it follows normal routing. Add Unidentified traffic to the list to choose where it goes.'**
  String appRoutingUses(String engine);

  /// No description provided for @systemWideVpn.
  ///
  /// In en, this message translates to:
  /// **'System-wide VPN'**
  String get systemWideVpn;

  /// No description provided for @connectionMode.
  ///
  /// In en, this message translates to:
  /// **'Connection mode'**
  String get connectionMode;

  /// No description provided for @connectionModeHelp.
  ///
  /// In en, this message translates to:
  /// **'System-wide VPN connects all apps; administrator approval is requested on the first VPN connection in this app session. System proxy points this computer\'s proxy setting at Elarni without administrator approval; only apps that follow it, such as browsers, go through Elarni; games, calls and other UDP traffic connect directly. Local proxy only opens the ports below for apps you set up yourself.'**
  String get connectionModeHelp;

  /// No description provided for @connectionModeServiceHelp.
  ///
  /// In en, this message translates to:
  /// **'System-wide VPN connects all apps; administrator approval is requested on the first VPN connection in this app session, unless Connect without administrator approval is on. System proxy points this computer\'s proxy setting at Elarni without administrator approval; only apps that follow it, such as browsers, go through Elarni; games, calls and other UDP traffic connect directly. Local proxy only opens the ports below for apps you set up yourself.'**
  String get connectionModeServiceHelp;

  /// No description provided for @systemProxy.
  ///
  /// In en, this message translates to:
  /// **'System proxy'**
  String get systemProxy;

  /// No description provided for @localProxyOnly.
  ///
  /// In en, this message translates to:
  /// **'Local proxy only'**
  String get localProxyOnly;

  /// No description provided for @systemProxyMode.
  ///
  /// In en, this message translates to:
  /// **'System proxy mode'**
  String get systemProxyMode;

  /// No description provided for @systemProxyListeners.
  ///
  /// In en, this message translates to:
  /// **'In System proxy mode, apps on this computer use the HTTP port without a login.'**
  String get systemProxyListeners;

  /// No description provided for @updateDraft.
  ///
  /// In en, this message translates to:
  /// **'Update draft'**
  String get updateDraft;

  /// No description provided for @loadProfile.
  ///
  /// In en, this message translates to:
  /// **'Load profile'**
  String get loadProfile;

  /// No description provided for @perAppProfileLoaded.
  ///
  /// In en, this message translates to:
  /// **'{platform} profile loaded. Review the apps and choose Save changes to apply.'**
  String perAppProfileLoaded(Object platform);

  /// No description provided for @backToApps.
  ///
  /// In en, this message translates to:
  /// **'Back to apps'**
  String get backToApps;

  /// No description provided for @backToAddApps.
  ///
  /// In en, this message translates to:
  /// **'Back to Add apps'**
  String get backToAddApps;

  /// No description provided for @routingProfileJson.
  ///
  /// In en, this message translates to:
  /// **'Routing profile JSON'**
  String get routingProfileJson;

  /// No description provided for @executableNamesOrPaths.
  ///
  /// In en, this message translates to:
  /// **'Executable names or full paths'**
  String get executableNamesOrPaths;

  /// No description provided for @loadRoutingProfileHelp.
  ///
  /// In en, this message translates to:
  /// **'Load a {platform} routing profile into this draft. Save changes applies it.'**
  String loadRoutingProfileHelp(Object platform);

  /// No description provided for @executableRulesHelp.
  ///
  /// In en, this message translates to:
  /// **'One executable name or path per line, up to 256. A folder ending in / includes executables inside it.'**
  String get executableRulesHelp;

  /// No description provided for @routingProfileContents.
  ///
  /// In en, this message translates to:
  /// **'Routing profiles contain only the mode, executable rules and app targets other than servers. Share with another {platform} device; paths may need updating.'**
  String routingProfileContents(Object platform);

  /// No description provided for @appRoutingNotFirewall.
  ///
  /// In en, this message translates to:
  /// **'DNS and local SOCKS/HTTP listeners keep their existing rules. App routing is not a firewall or a kill switch.'**
  String get appRoutingNotFirewall;

  /// No description provided for @macMatchingHelp.
  ///
  /// In en, this message translates to:
  /// **'Selecting an .app includes every executable inside its bundle. Other names and paths are case-sensitive.'**
  String get macMatchingHelp;

  /// No description provided for @windowsMatchingHelp.
  ///
  /// In en, this message translates to:
  /// **'Windows matches .exe names and full paths case-insensitively. Select helper executables separately.'**
  String get windowsMatchingHelp;

  /// No description provided for @linuxMatchingHelp.
  ///
  /// In en, this message translates to:
  /// **'Linux matches executable names and paths case-sensitively. Select helper processes separately.'**
  String get linuxMatchingHelp;

  /// No description provided for @pasteRoutingProfile.
  ///
  /// In en, this message translates to:
  /// **'Paste routing profile'**
  String get pasteRoutingProfile;

  /// No description provided for @editExecutableRules.
  ///
  /// In en, this message translates to:
  /// **'Edit executable rules'**
  String get editExecutableRules;

  /// No description provided for @howAppRoutingWorks.
  ///
  /// In en, this message translates to:
  /// **'How app routing works'**
  String get howAppRoutingWorks;

  /// No description provided for @done.
  ///
  /// In en, this message translates to:
  /// **'Done'**
  String get done;

  /// No description provided for @chooseAppFile.
  ///
  /// In en, this message translates to:
  /// **'Choose app file'**
  String get chooseAppFile;

  /// No description provided for @copyRoutingProfile.
  ///
  /// In en, this message translates to:
  /// **'Copy routing profile'**
  String get copyRoutingProfile;

  /// No description provided for @perAppProfileCopied.
  ///
  /// In en, this message translates to:
  /// **'{platform} profile copied, including application names and paths.'**
  String perAppProfileCopied(Object platform);

  /// No description provided for @profileAndExecutableTools.
  ///
  /// In en, this message translates to:
  /// **'Profile & executable tools'**
  String get profileAndExecutableTools;

  /// No description provided for @noMatchingApps.
  ///
  /// In en, this message translates to:
  /// **'No matching apps.'**
  String get noMatchingApps;

  /// No description provided for @noAppsFound.
  ///
  /// In en, this message translates to:
  /// **'No apps found. Choose an app file below.'**
  String get noAppsFound;

  /// No description provided for @loadingApps.
  ///
  /// In en, this message translates to:
  /// **'Loading apps…'**
  String get loadingApps;

  /// No description provided for @installedAndRunningApps.
  ///
  /// In en, this message translates to:
  /// **'Installed and running apps'**
  String get installedAndRunningApps;

  /// No description provided for @perAppGroupApps.
  ///
  /// In en, this message translates to:
  /// **'Apps'**
  String get perAppGroupApps;

  /// No description provided for @perAppGroupRunning.
  ///
  /// In en, this message translates to:
  /// **'Running'**
  String get perAppGroupRunning;

  /// No description provided for @perAppGroupServices.
  ///
  /// In en, this message translates to:
  /// **'Services'**
  String get perAppGroupServices;

  /// No description provided for @refreshAppList.
  ///
  /// In en, this message translates to:
  /// **'Refresh app list'**
  String get refreshAppList;

  /// No description provided for @searchApps.
  ///
  /// In en, this message translates to:
  /// **'Search apps'**
  String get searchApps;

  /// No description provided for @addApps.
  ///
  /// In en, this message translates to:
  /// **'Add apps'**
  String get addApps;

  /// No description provided for @saveChanges.
  ///
  /// In en, this message translates to:
  /// **'Save changes'**
  String get saveChanges;

  /// No description provided for @networkRoutes.
  ///
  /// In en, this message translates to:
  /// **'Network routes'**
  String get networkRoutes;

  /// No description provided for @networkRoutesHelp.
  ///
  /// In en, this message translates to:
  /// **'Which addresses go into the VPN, for every app. Routing profiles and per-app targets act only on traffic that goes into it.'**
  String get networkRoutesHelp;

  /// No description provided for @networkRoutesInMode.
  ///
  /// In en, this message translates to:
  /// **'Used only in the {mode} connection mode.'**
  String networkRoutesInMode(String mode);

  /// No description provided for @routingStepApps.
  ///
  /// In en, this message translates to:
  /// **'Apps'**
  String get routingStepApps;

  /// No description provided for @routingStepRules.
  ///
  /// In en, this message translates to:
  /// **'Rules'**
  String get routingStepRules;

  /// No description provided for @routingStepOther.
  ///
  /// In en, this message translates to:
  /// **'Everything else'**
  String get routingStepOther;

  /// Step 4 of the Routing page when the chosen server is a full Xray configuration and no profile runs: its own routing decides.
  ///
  /// In en, this message translates to:
  /// **'By the server configuration\'s rules'**
  String get routingServerRules;

  /// Heading over a routing profile's downloaded lists: the core checks them after all of its own rules.
  ///
  /// In en, this message translates to:
  /// **'Downloaded lists — checked after the rules above, in this order'**
  String get routingManagedSection;

  /// No description provided for @networkRoutesAll.
  ///
  /// In en, this message translates to:
  /// **'All addresses go into the VPN.'**
  String get networkRoutesAll;

  /// No description provided for @networkRoutesAllAddresses.
  ///
  /// In en, this message translates to:
  /// **'All addresses'**
  String get networkRoutesAllAddresses;

  /// No description provided for @perAppAllFollowRules.
  ///
  /// In en, this message translates to:
  /// **'All apps follow the rules below.'**
  String get perAppAllFollowRules;

  /// Tag of the Routing page's Apps step row whose apps go on to the rules.
  ///
  /// In en, this message translates to:
  /// **'By the rules'**
  String get routingByRules;

  /// Last chip of the Routing page's Apps step: every app the Apps list does not name.
  ///
  /// In en, this message translates to:
  /// **'All other apps'**
  String get allOtherApps;

  /// Between the Apps and Rules steps in Only selected mode: the listed apps that go on to the rules, by name; count is how many.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Only {apps} goes on.} other{Only {apps} go on.}}'**
  String routingForkOnly(int count, String apps);

  /// Between the Apps and Rules steps in Only selected mode, when more than three listed apps go on to the rules.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Only 1 app from the list goes on.} other{Only {count} apps from the list go on.}}'**
  String routingForkOnlyCount(int count);

  /// After routingForkOnly or routingForkOnlyCount: apps outside the list connect directly.
  ///
  /// In en, this message translates to:
  /// **'Other apps do not reach the rules.'**
  String get routingForkOthersStop;

  /// Between the Apps and Rules steps in Only selected mode, when every listed app has a target of its own.
  ///
  /// In en, this message translates to:
  /// **'No app goes on: every selected app has its own target.'**
  String get routingForkNone;

  /// Between the Apps and Rules steps in Bypass selected mode: the listed apps that do not go on to the rules, by name.
  ///
  /// In en, this message translates to:
  /// **'All apps go on, except {apps}.'**
  String routingForkExcept(String apps);

  /// Between the Apps and Rules steps in Bypass selected mode, when more than three listed apps do not go on to the rules.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{All apps go on, except 1 selected.} other{All apps go on, except {count} selected.}}'**
  String routingForkExceptCount(int count);

  /// Between the Apps and Rules steps in Bypass selected mode, when every listed app follows the rules.
  ///
  /// In en, this message translates to:
  /// **'All apps go on.'**
  String get routingForkAll;

  /// No description provided for @routingNoServer.
  ///
  /// In en, this message translates to:
  /// **'Choose a server to see the rules it uses.'**
  String get routingNoServer;

  /// No description provided for @routingNoProfile.
  ///
  /// In en, this message translates to:
  /// **'No routing profile: all traffic goes to the server, unless the server’s own configuration has rules.'**
  String get routingNoProfile;

  /// No description provided for @routingProfileOff.
  ///
  /// In en, this message translates to:
  /// **'{name} is turned off, so its rules don’t apply.'**
  String routingProfileOff(String name);

  /// No description provided for @routingForSubscription.
  ///
  /// In en, this message translates to:
  /// **'For {subscription}'**
  String routingForSubscription(String subscription);

  /// On the routing profile the chosen server's subscription runs.
  ///
  /// In en, this message translates to:
  /// **'In use'**
  String get profileInUse;

  /// The subscriptions that use a routing profile.
  ///
  /// In en, this message translates to:
  /// **'for {names}'**
  String profileUsedFor(String names);

  /// No subscription uses this routing profile.
  ///
  /// In en, this message translates to:
  /// **'not used'**
  String get profileNotUsed;

  /// No description provided for @profileTurnedOff.
  ///
  /// In en, this message translates to:
  /// **'turned off'**
  String get profileTurnedOff;

  /// No description provided for @turnOffProfile.
  ///
  /// In en, this message translates to:
  /// **'Turn off profile'**
  String get turnOffProfile;

  /// No description provided for @turnOnProfile.
  ///
  /// In en, this message translates to:
  /// **'Turn on profile'**
  String get turnOnProfile;

  /// No description provided for @profileOff.
  ///
  /// In en, this message translates to:
  /// **'Off'**
  String get profileOff;

  /// No description provided for @profileRuleCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{no rules} =1{1 rule} other{{count} rules}}'**
  String profileRuleCount(int count);

  /// No description provided for @routingViewing.
  ///
  /// In en, this message translates to:
  /// **'You are looking at “{viewed}”. {subscription} runs “{active}” now.'**
  String routingViewing(String viewed, String subscription, String active);

  /// No description provided for @routingViewingNone.
  ///
  /// In en, this message translates to:
  /// **'You are looking at “{viewed}”. {subscription} has no routing profile now.'**
  String routingViewingNone(String viewed, String subscription);

  /// No description provided for @routingUseFor.
  ///
  /// In en, this message translates to:
  /// **'Use for {subscription}'**
  String routingUseFor(String subscription);

  /// No description provided for @routingStopUsingFor.
  ///
  /// In en, this message translates to:
  /// **'Stop using for {subscription}'**
  String routingStopUsingFor(String subscription);

  /// No description provided for @routingViewingOff.
  ///
  /// In en, this message translates to:
  /// **'You are looking at “{viewed}”. {subscription} has “{active}”, which is turned off.'**
  String routingViewingOff(String viewed, String subscription, String active);

  /// No description provided for @routingTurnOnAndUseFor.
  ///
  /// In en, this message translates to:
  /// **'Turn on and use for {subscription}'**
  String routingTurnOnAndUseFor(String subscription);

  /// Shows the routing the chosen server's subscription runs again, after looking at another profile.
  ///
  /// In en, this message translates to:
  /// **'Back to current'**
  String get routingBackToCurrent;

  /// No description provided for @routingViewProfileHint.
  ///
  /// In en, this message translates to:
  /// **'Choose a profile to see its rules'**
  String get routingViewProfileHint;

  /// The Routing page's rules step for a profile without rules.
  ///
  /// In en, this message translates to:
  /// **'No rules: every connection goes on to step 4.'**
  String get routingProfileEmpty;

  /// No description provided for @routingMore.
  ///
  /// In en, this message translates to:
  /// **'{first} and {count} more'**
  String routingMore(String first, int count);

  /// No description provided for @routingMoreApps.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 more app} other{{count} more apps}}'**
  String routingMoreApps(int count);

  /// No description provided for @routingMoreHosts.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 more name} other{{count} more names}}'**
  String routingMoreHosts(int count);

  /// No description provided for @routingManagedList.
  ///
  /// In en, this message translates to:
  /// **'List from {host}'**
  String routingManagedList(String host);

  /// No description provided for @routingEntryCount.
  ///
  /// In en, this message translates to:
  /// **'{count}'**
  String routingEntryCount(int count);

  /// No description provided for @allTldSites.
  ///
  /// In en, this message translates to:
  /// **'All .{tld} sites'**
  String allTldSites(String tld);

  /// No description provided for @routingDnsFromSettings.
  ///
  /// In en, this message translates to:
  /// **'1.1.1.1, chosen in Settings → DNS.'**
  String get routingDnsFromSettings;

  /// No description provided for @routingDnsNoProfile.
  ///
  /// In en, this message translates to:
  /// **'From the server’s configuration, else 1.1.1.1.'**
  String get routingDnsNoProfile;

  /// No description provided for @customDns.
  ///
  /// In en, this message translates to:
  /// **'Custom DNS'**
  String get customDns;

  /// No description provided for @customDnsHelp.
  ///
  /// In en, this message translates to:
  /// **'Your own DNS servers for every server and routing profile, used while Custom DNS is chosen above. It needs no routing profile.'**
  String get customDnsHelp;

  /// No description provided for @customDnsScope.
  ///
  /// In en, this message translates to:
  /// **'Used for every server and routing profile while Custom DNS is chosen in Settings → DNS. Saving chooses it; rules and profile assignments stay as they are.'**
  String get customDnsScope;

  /// No description provided for @customDnsNotSet.
  ///
  /// In en, this message translates to:
  /// **'Not set up yet'**
  String get customDnsNotSet;

  /// No description provided for @setUp.
  ///
  /// In en, this message translates to:
  /// **'Set up'**
  String get setUp;

  /// No description provided for @routingDnsCustom.
  ///
  /// In en, this message translates to:
  /// **'Custom DNS, chosen in Settings → DNS.'**
  String get routingDnsCustom;

  /// No description provided for @editProfileDns.
  ///
  /// In en, this message translates to:
  /// **'Edit profile DNS'**
  String get editProfileDns;

  /// No description provided for @routingProfilesCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 profile} other{{count} profiles}}, {enabled} enabled'**
  String routingProfilesCount(int count, int enabled);

  /// No description provided for @localNetwork.
  ///
  /// In en, this message translates to:
  /// **'Local network'**
  String get localNetwork;

  /// No description provided for @routingListLabel.
  ///
  /// In en, this message translates to:
  /// **'{name} · {size}'**
  String routingListLabel(String name, String size);

  /// No description provided for @routingSitesKind.
  ///
  /// In en, this message translates to:
  /// **'sites'**
  String get routingSitesKind;

  /// No description provided for @routingNetworksKind.
  ///
  /// In en, this message translates to:
  /// **'networks'**
  String get routingNetworksKind;

  /// No description provided for @routingSitesCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{{formatted} site} other{{formatted} sites}}'**
  String routingSitesCount(int count, String formatted);

  /// No description provided for @routingNetworksCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{{formatted} network} other{{formatted} networks}}'**
  String routingNetworksCount(int count, String formatted);

  /// No description provided for @backToRouting.
  ///
  /// In en, this message translates to:
  /// **'Back to Routing'**
  String get backToRouting;

  /// No description provided for @backToSettings.
  ///
  /// In en, this message translates to:
  /// **'Back to Settings'**
  String get backToSettings;

  /// No description provided for @perAppTargetsHelp.
  ///
  /// In en, this message translates to:
  /// **'Each app can connect directly, follow your routing rules, be blocked, use a server from any subscription, or use a local SOCKS5 or HTTP proxy such as ByeByeDPI. VPN traffic only; DNS and local proxy rules are unchanged.'**
  String get perAppTargetsHelp;

  /// No description provided for @perAppRoutesNarrowed.
  ///
  /// In en, this message translates to:
  /// **'Your included or excluded routes keep some addresses outside the VPN. Block, server and local proxy targets act only on traffic that goes through the VPN. When the routing profile uses Fake DNS, connections by name go through it too.'**
  String get perAppRoutesNarrowed;

  /// No description provided for @targetDirect.
  ///
  /// In en, this message translates to:
  /// **'Direct'**
  String get targetDirect;

  /// No description provided for @targetFollowRouting.
  ///
  /// In en, this message translates to:
  /// **'Follow routing rules'**
  String get targetFollowRouting;

  /// No description provided for @otherApps.
  ///
  /// In en, this message translates to:
  /// **'Other apps'**
  String get otherApps;

  /// No description provided for @removeApp.
  ///
  /// In en, this message translates to:
  /// **'Remove {name}'**
  String removeApp(Object name);

  /// No description provided for @details.
  ///
  /// In en, this message translates to:
  /// **'Details'**
  String get details;

  /// No description provided for @executableRule.
  ///
  /// In en, this message translates to:
  /// **'Executable rule'**
  String get executableRule;

  /// No description provided for @appBundleIncludesHelpers.
  ///
  /// In en, this message translates to:
  /// **'App bundle · includes helpers'**
  String get appBundleIncludesHelpers;

  /// No description provided for @noAppsSelected.
  ///
  /// In en, this message translates to:
  /// **'No apps selected. Add apps to create a routing rule.'**
  String get noAppsSelected;

  /// No description provided for @selectedAppsCount.
  ///
  /// In en, this message translates to:
  /// **'Selected apps · {count}'**
  String selectedAppsCount(int count);

  /// No description provided for @perAppUnsaved.
  ///
  /// In en, this message translates to:
  /// **'Not saved:'**
  String get perAppUnsaved;

  /// No description provided for @perAppNotSavedTag.
  ///
  /// In en, this message translates to:
  /// **'Not saved'**
  String get perAppNotSavedTag;

  /// No description provided for @perAppInList.
  ///
  /// In en, this message translates to:
  /// **'In list'**
  String get perAppInList;

  /// No description provided for @perAppWillBeRemoved.
  ///
  /// In en, this message translates to:
  /// **'Will be removed on save'**
  String get perAppWillBeRemoved;

  /// No description provided for @perAppRestore.
  ///
  /// In en, this message translates to:
  /// **'Restore'**
  String get perAppRestore;

  /// No description provided for @perAppDiscardAll.
  ///
  /// In en, this message translates to:
  /// **'Discard all'**
  String get perAppDiscardAll;

  /// No description provided for @perAppSavedMark.
  ///
  /// In en, this message translates to:
  /// **'✓ Saved'**
  String get perAppSavedMark;

  /// No description provided for @perAppSummaryMode.
  ///
  /// In en, this message translates to:
  /// **'mode: {mode}'**
  String perAppSummaryMode(String mode);

  /// No description provided for @perAppSummaryTarget.
  ///
  /// In en, this message translates to:
  /// **'target of {apps}'**
  String perAppSummaryTarget(String apps);

  /// No description provided for @perAppSummaryRule.
  ///
  /// In en, this message translates to:
  /// **'rule of {apps}'**
  String perAppSummaryRule(String apps);

  /// No description provided for @perAppSummaryMore.
  ///
  /// In en, this message translates to:
  /// **'{names} and {count} more'**
  String perAppSummaryMore(String names, int count);

  /// No description provided for @perAppSummaryList.
  ///
  /// In en, this message translates to:
  /// **'app list'**
  String get perAppSummaryList;

  /// No description provided for @perAppSaveReconnectsApps.
  ///
  /// In en, this message translates to:
  /// **'Saving reconnects the apps whose route changes. Other apps keep their connections.'**
  String get perAppSaveReconnectsApps;

  /// No description provided for @perAppSaveRestarts.
  ///
  /// In en, this message translates to:
  /// **'Saving restarts the connection for a few seconds; open connections drop.'**
  String get perAppSaveRestarts;

  /// No description provided for @perAppLeaveTitle.
  ///
  /// In en, this message translates to:
  /// **'Save changes?'**
  String get perAppLeaveTitle;

  /// No description provided for @perAppLeaveStay.
  ///
  /// In en, this message translates to:
  /// **'Stay'**
  String get perAppLeaveStay;

  /// No description provided for @perAppLeaveDiscard.
  ///
  /// In en, this message translates to:
  /// **'Don\'t save'**
  String get perAppLeaveDiscard;

  /// No description provided for @networkRouteSummaryOn.
  ///
  /// In en, this message translates to:
  /// **'{name} → on'**
  String networkRouteSummaryOn(String name);

  /// No description provided for @networkRouteSummaryOff.
  ///
  /// In en, this message translates to:
  /// **'{name} → off'**
  String networkRouteSummaryOff(String name);

  /// No description provided for @perAppOnlySelected.
  ///
  /// In en, this message translates to:
  /// **'Only selected'**
  String get perAppOnlySelected;

  /// No description provided for @perAppBypassSelected.
  ///
  /// In en, this message translates to:
  /// **'Bypass selected'**
  String get perAppBypassSelected;

  /// No description provided for @perAppRouting.
  ///
  /// In en, this message translates to:
  /// **'Per-app routing'**
  String get perAppRouting;

  /// No description provided for @perAppOffHelp.
  ///
  /// In en, this message translates to:
  /// **'All apps follow your routing rules. Your app selections are kept.'**
  String get perAppOffHelp;

  /// No description provided for @perAppNeedsVpnMode.
  ///
  /// In en, this message translates to:
  /// **'Per-app routing works only in the {mode} connection mode. What you set here is saved and starts to apply when you switch to it.'**
  String perAppNeedsVpnMode(String mode);

  /// No description provided for @perAppNeedsXrayTun.
  ///
  /// In en, this message translates to:
  /// **'Per-app routing works only with Xray TUN on. What you set here is saved and starts to apply when you turn it on.'**
  String get perAppNeedsXrayTun;

  /// No description provided for @perAppOnlyHelp.
  ///
  /// In en, this message translates to:
  /// **'Selected apps follow your routing rules unless you choose another target for them. All other apps connect directly.'**
  String get perAppOnlyHelp;

  /// No description provided for @perAppBypassHelp.
  ///
  /// In en, this message translates to:
  /// **'Selected apps connect directly unless you choose another target for them. Other apps follow your routing rules.'**
  String get perAppBypassHelp;

  /// No description provided for @macRulesCaseSensitive.
  ///
  /// In en, this message translates to:
  /// **'Names and paths are case-sensitive. A path ending in / includes executables inside that folder.'**
  String get macRulesCaseSensitive;

  /// No description provided for @macBundleRuleHelp.
  ///
  /// In en, this message translates to:
  /// **'This rule includes every executable inside the app bundle.'**
  String get macBundleRuleHelp;

  /// No description provided for @windowsRulesCaseInsensitive.
  ///
  /// In en, this message translates to:
  /// **'Executable names and paths are case-insensitive. Select other helper executables separately.'**
  String get windowsRulesCaseInsensitive;

  /// No description provided for @linuxRulesCaseSensitive.
  ///
  /// In en, this message translates to:
  /// **'Names and paths are case-sensitive. Select any helper executables separately.'**
  String get linuxRulesCaseSensitive;

  /// No description provided for @appListUnavailable.
  ///
  /// In en, this message translates to:
  /// **'The app list is unavailable. Choose an app file or edit executable rules.'**
  String get appListUnavailable;

  /// No description provided for @localProxyEllipsis.
  ///
  /// In en, this message translates to:
  /// **'Local proxy…'**
  String get localProxyEllipsis;

  /// No description provided for @targetMissingServer.
  ///
  /// In en, this message translates to:
  /// **'Missing server'**
  String get targetMissingServer;

  /// No description provided for @targetServer.
  ///
  /// In en, this message translates to:
  /// **'Server · {name}'**
  String targetServer(Object name);

  /// No description provided for @serverInSubscription.
  ///
  /// In en, this message translates to:
  /// **'{name} ({subscription})'**
  String serverInSubscription(String name, String subscription);

  /// No description provided for @serverPlace.
  ///
  /// In en, this message translates to:
  /// **'#{place}'**
  String serverPlace(int place);

  /// No description provided for @targetLocalProxy.
  ///
  /// In en, this message translates to:
  /// **'Local proxy · {address}'**
  String targetLocalProxy(Object address);

  /// No description provided for @perAppOperationFailed.
  ///
  /// In en, this message translates to:
  /// **'The operation failed. Try again; your draft is kept.'**
  String get perAppOperationFailed;

  /// No description provided for @perAppLauncherRule.
  ///
  /// In en, this message translates to:
  /// **'Snap, Flatpak and script launchers start another program, so their rules match nothing. Choose the app from the app list; start a Snap or script app first.'**
  String get perAppLauncherRule;

  /// No description provided for @useProxy.
  ///
  /// In en, this message translates to:
  /// **'Use proxy'**
  String get useProxy;

  /// No description provided for @proxyAddress.
  ///
  /// In en, this message translates to:
  /// **'Proxy address'**
  String get proxyAddress;

  /// No description provided for @localProxyHelp.
  ///
  /// In en, this message translates to:
  /// **'Another app\'s SOCKS5 or HTTP proxy, such as ByeByeDPI.'**
  String get localProxyHelp;

  /// No description provided for @localProxy.
  ///
  /// In en, this message translates to:
  /// **'Local proxy'**
  String get localProxy;

  /// No description provided for @perAppOtherPlatformProfile.
  ///
  /// In en, this message translates to:
  /// **'This is a {profilePlatform} profile. Import a {platform} profile or select the apps on this device.'**
  String perAppOtherPlatformProfile(Object profilePlatform, Object platform);

  /// No description provided for @perAppUnsupportedProfile.
  ///
  /// In en, this message translates to:
  /// **'Unsupported per-app routing profile.'**
  String get perAppUnsupportedProfile;

  /// No description provided for @perAppProfileTooLarge.
  ///
  /// In en, this message translates to:
  /// **'The profile exceeds 2 MB.'**
  String get perAppProfileTooLarge;

  /// No description provided for @perAppUnixPathsOnWindows.
  ///
  /// In en, this message translates to:
  /// **'macOS or Unix executable paths cannot be used in a Windows profile. Select the apps on this PC.'**
  String get perAppUnixPathsOnWindows;

  /// No description provided for @perAppMacBundlesOnLinux.
  ///
  /// In en, this message translates to:
  /// **'macOS app bundles cannot be used in a Linux profile. Select the Linux executables.'**
  String get perAppMacBundlesOnLinux;

  /// No description provided for @perAppWindowsPathsElsewhere.
  ///
  /// In en, this message translates to:
  /// **'Windows executable paths cannot be used in a {platform} profile. Select the apps on this device.'**
  String perAppWindowsPathsElsewhere(Object platform);

  /// No description provided for @perAppLinuxRulesElsewhere.
  ///
  /// In en, this message translates to:
  /// **'Flatpak and AppImage rules name Linux apps and cannot be used in a {platform} profile.'**
  String perAppLinuxRulesElsewhere(Object platform);

  /// No description provided for @perAppServiceRulesElsewhere.
  ///
  /// In en, this message translates to:
  /// **'Service rules name Windows services and cannot be used in a {platform} profile.'**
  String perAppServiceRulesElsewhere(Object platform);

  /// No description provided for @perAppFlatpakRule.
  ///
  /// In en, this message translates to:
  /// **'Flatpak app: also its other programs in the sandbox'**
  String get perAppFlatpakRule;

  /// No description provided for @perAppAppImageRule.
  ///
  /// In en, this message translates to:
  /// **'AppImage: the programs in that image file'**
  String get perAppAppImageRule;

  /// No description provided for @perAppServiceRule.
  ///
  /// In en, this message translates to:
  /// **'Windows service: also the services that share its process'**
  String get perAppServiceRule;

  /// No description provided for @perAppKindService.
  ///
  /// In en, this message translates to:
  /// **'Windows service'**
  String get perAppKindService;

  /// No description provided for @perAppIncludeChildren.
  ///
  /// In en, this message translates to:
  /// **'Include programs it starts'**
  String get perAppIncludeChildren;

  /// No description provided for @perAppIncludeChildrenHelp.
  ///
  /// In en, this message translates to:
  /// **'Also routes the programs this app starts, and theirs, such as helpers, updaters and command-line tools. A program listed on its own keeps its own target. A browser the app starts is included too, but not one that was already running.'**
  String get perAppIncludeChildrenHelp;

  /// No description provided for @perAppIncludeChildrenSubtitle.
  ///
  /// In en, this message translates to:
  /// **'Helpers, updaters, command-line tools'**
  String get perAppIncludeChildrenSubtitle;

  /// No description provided for @ruleOnPlatform.
  ///
  /// In en, this message translates to:
  /// **'Rule on {platform}'**
  String ruleOnPlatform(String platform);

  /// No description provided for @perAppWithChildren.
  ///
  /// In en, this message translates to:
  /// **'with the programs it starts'**
  String get perAppWithChildren;

  /// No description provided for @perAppPresets.
  ///
  /// In en, this message translates to:
  /// **'Presets'**
  String get perAppPresets;

  /// No description provided for @perAppPresetSteam.
  ///
  /// In en, this message translates to:
  /// **'Steam and games'**
  String get perAppPresetSteam;

  /// No description provided for @perAppPresetBrowsers.
  ///
  /// In en, this message translates to:
  /// **'Browsers'**
  String get perAppPresetBrowsers;

  /// No description provided for @perAppPresetAdded.
  ///
  /// In en, this message translates to:
  /// **'Added'**
  String get perAppPresetAdded;

  /// No description provided for @perAppPresetNotFound.
  ///
  /// In en, this message translates to:
  /// **'Not found'**
  String get perAppPresetNotFound;

  /// No description provided for @perAppPresetWithChildren.
  ///
  /// In en, this message translates to:
  /// **'With the programs it starts'**
  String get perAppPresetWithChildren;

  /// No description provided for @perAppPresetsHelp.
  ///
  /// In en, this message translates to:
  /// **'A preset offers the apps the app list found, each with the rule this computer gives it. For an app it does not find, use Choose app file.'**
  String get perAppPresetsHelp;

  /// No description provided for @perAppAddPresetApps.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Add 1 app} other{Add {count} apps}}'**
  String perAppAddPresetApps(int count);

  /// No description provided for @perAppConnectionStartedBy.
  ///
  /// In en, this message translates to:
  /// **'Started by {name}'**
  String perAppConnectionStartedBy(String name);

  /// No description provided for @perAppAndroidPackages.
  ///
  /// In en, this message translates to:
  /// **'Use Android package names such as com.example.app. Select the apps on this device.'**
  String get perAppAndroidPackages;

  /// No description provided for @perAppInvalidProfile.
  ///
  /// In en, this message translates to:
  /// **'Use a supported mode and up to 256 names or paths, each at most 1024 bytes without control characters, with targets only for listed apps. An active mode needs at least one app.'**
  String get perAppInvalidProfile;

  /// No description provided for @perAppNeedsOneApp.
  ///
  /// In en, this message translates to:
  /// **'Add at least one app, or set the mode to Off.'**
  String get perAppNeedsOneApp;

  /// No description provided for @perAppTooManyRules.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, one{This list has {count} name or path; the limit is 256. Remove some to save.} other{This list has {count} names or paths; the limit is 256. Remove some to save.}}'**
  String perAppTooManyRules(int count);

  /// No description provided for @perAppTargetOwnPort.
  ///
  /// In en, this message translates to:
  /// **'{app}: the proxy address is Elarni\'s own proxy port. Use the other app\'s port.'**
  String perAppTargetOwnPort(String app);

  /// No description provided for @perAppPickerRefused.
  ///
  /// In en, this message translates to:
  /// **'Those files could not be added. Choose up to 256 program files at a time, each with a path of at most 1024 bytes.'**
  String get perAppPickerRefused;

  /// No description provided for @perAppNotSaved.
  ///
  /// In en, this message translates to:
  /// **'Not saved. {reason} Your draft is kept.'**
  String perAppNotSaved(String reason);

  /// No description provided for @perAppUnsupportedPlatform.
  ///
  /// In en, this message translates to:
  /// **'Unsupported profile platform.'**
  String get perAppUnsupportedPlatform;

  /// No description provided for @targetBlock.
  ///
  /// In en, this message translates to:
  /// **'Block'**
  String get targetBlock;

  /// No description provided for @validateAndSave.
  ///
  /// In en, this message translates to:
  /// **'Validate and save'**
  String get validateAndSave;

  /// No description provided for @rulesTab.
  ///
  /// In en, this message translates to:
  /// **'Rules'**
  String get rulesTab;

  /// No description provided for @routingAndDns.
  ///
  /// In en, this message translates to:
  /// **'Routing and DNS'**
  String get routingAndDns;

  /// No description provided for @reduceRoutingDataHelp.
  ///
  /// In en, this message translates to:
  /// **'Applied when routing data refreshes. Keeps complete matching records and preserves originals; falls back to full files on failure.'**
  String get reduceRoutingDataHelp;

  /// No description provided for @reduceRoutingDataSize.
  ///
  /// In en, this message translates to:
  /// **'Reduce routing-data size'**
  String get reduceRoutingDataSize;

  /// No description provided for @resolveWhenNeeded.
  ///
  /// In en, this message translates to:
  /// **'Resolve when needed'**
  String get resolveWhenNeeded;

  /// No description provided for @resolveIfNoRuleMatches.
  ///
  /// In en, this message translates to:
  /// **'Resolve if no rule matches'**
  String get resolveIfNoRuleMatches;

  /// No description provided for @keepDomainNames.
  ///
  /// In en, this message translates to:
  /// **'Keep domain names'**
  String get keepDomainNames;

  /// No description provided for @resolveDomainsForRouting.
  ///
  /// In en, this message translates to:
  /// **'Resolve domains for routing'**
  String get resolveDomainsForRouting;

  /// No description provided for @ruleGroupOrder.
  ///
  /// In en, this message translates to:
  /// **'Rule group order'**
  String get ruleGroupOrder;

  /// No description provided for @profileName.
  ///
  /// In en, this message translates to:
  /// **'Profile name'**
  String get profileName;

  /// No description provided for @directDnsDomainsHint.
  ///
  /// In en, this message translates to:
  /// **'One domain, domain: suffix, full: name, or geosite: tag per line.'**
  String get directDnsDomainsHint;

  /// No description provided for @domainsUsingDirectDns.
  ///
  /// In en, this message translates to:
  /// **'Domains using direct DNS'**
  String get domainsUsingDirectDns;

  /// No description provided for @explicitDomainRulesHelp.
  ///
  /// In en, this message translates to:
  /// **'Matching domains use direct DNS; all others use remote DNS. Off preserves legacy ordered fallback. DoH bootstrap connects through the selected proxy.'**
  String get explicitDomainRulesHelp;

  /// No description provided for @useExplicitDomainRules.
  ///
  /// In en, this message translates to:
  /// **'Use explicit domain rules'**
  String get useExplicitDomainRules;

  /// No description provided for @chooseDnsByDomain.
  ///
  /// In en, this message translates to:
  /// **'Choose DNS by domain'**
  String get chooseDnsByDomain;

  /// No description provided for @resolverIp.
  ///
  /// In en, this message translates to:
  /// **'Resolver IP'**
  String get resolverIp;

  /// No description provided for @bootstrapIp.
  ///
  /// In en, this message translates to:
  /// **'Bootstrap IP'**
  String get bootstrapIp;

  /// No description provided for @resolverType.
  ///
  /// In en, this message translates to:
  /// **'Resolver type'**
  String get resolverType;

  /// No description provided for @remoteDns.
  ///
  /// In en, this message translates to:
  /// **'Remote DNS'**
  String get remoteDns;

  /// No description provided for @directDns.
  ///
  /// In en, this message translates to:
  /// **'Direct DNS'**
  String get directDns;

  /// No description provided for @keepDomainIdentityHelp.
  ///
  /// In en, this message translates to:
  /// **'Uses Fake DNS. With real DNS, domain rules depend on supported HTTP/TLS/QUIC sniffing; encrypted hostnames and other protocols may require IP rules.'**
  String get keepDomainIdentityHelp;

  /// No description provided for @keepDomainIdentity.
  ///
  /// In en, this message translates to:
  /// **'Keep domain identity for routing'**
  String get keepDomainIdentity;

  /// No description provided for @ipRulesHint.
  ///
  /// In en, this message translates to:
  /// **'One IPv4/IPv6 address, CIDR, or geoip: target per line.'**
  String get ipRulesHint;

  /// No description provided for @ipAddressesAndNetworks.
  ///
  /// In en, this message translates to:
  /// **'IP addresses and networks'**
  String get ipAddressesAndNetworks;

  /// No description provided for @domainRulesHint.
  ///
  /// In en, this message translates to:
  /// **'One domain, full:, domain:, regexp:, or geosite: target per line.'**
  String get domainRulesHint;

  /// No description provided for @domains.
  ///
  /// In en, this message translates to:
  /// **'Domains'**
  String get domains;

  /// No description provided for @addPreset.
  ///
  /// In en, this message translates to:
  /// **'Add preset'**
  String get addPreset;

  /// No description provided for @russianSitesPresetHelp.
  ///
  /// In en, this message translates to:
  /// **'.ru, .рф, .su and these services\' other domains'**
  String get russianSitesPresetHelp;

  /// No description provided for @russianSitesDirect.
  ///
  /// In en, this message translates to:
  /// **'Russian sites direct'**
  String get russianSitesDirect;

  /// No description provided for @connectDirectly.
  ///
  /// In en, this message translates to:
  /// **'Connect directly'**
  String get connectDirectly;

  /// No description provided for @unmatchedTraffic.
  ///
  /// In en, this message translates to:
  /// **'Unmatched traffic'**
  String get unmatchedTraffic;

  /// No description provided for @routingChangeFailed.
  ///
  /// In en, this message translates to:
  /// **'Routing change failed. The last working profile was kept.'**
  String get routingChangeFailed;

  /// No description provided for @routingIpTargetsInvalid.
  ///
  /// In en, this message translates to:
  /// **'{field} needs IP addresses, valid CIDRs, or geoip: references.'**
  String routingIpTargetsInvalid(String field);

  /// No description provided for @routingDnsNeedsResolver.
  ///
  /// In en, this message translates to:
  /// **'{dns} needs a resolver type and IP address.'**
  String routingDnsNeedsResolver(String dns);

  /// No description provided for @routingDnsNeedsHttpsUrl.
  ///
  /// In en, this message translates to:
  /// **'{dns} needs an HTTPS URL without credentials or a fragment.'**
  String routingDnsNeedsHttpsUrl(String dns);

  /// No description provided for @domesticDns.
  ///
  /// In en, this message translates to:
  /// **'Domestic DNS'**
  String get domesticDns;

  /// No description provided for @directRules.
  ///
  /// In en, this message translates to:
  /// **'Direct rules'**
  String get directRules;

  /// No description provided for @proxyRules.
  ///
  /// In en, this message translates to:
  /// **'Proxy rules'**
  String get proxyRules;

  /// No description provided for @blockRules.
  ///
  /// In en, this message translates to:
  /// **'Block rules'**
  String get blockRules;

  /// No description provided for @ruleGroupBlock.
  ///
  /// In en, this message translates to:
  /// **'Block'**
  String get ruleGroupBlock;

  /// No description provided for @ruleGroupDirect.
  ///
  /// In en, this message translates to:
  /// **'Direct'**
  String get ruleGroupDirect;

  /// No description provided for @ruleGroupProxy.
  ///
  /// In en, this message translates to:
  /// **'Proxy'**
  String get ruleGroupProxy;

  /// No description provided for @httpsUrl.
  ///
  /// In en, this message translates to:
  /// **'HTTPS URL'**
  String get httpsUrl;

  /// No description provided for @routingProfilesNotLoaded.
  ///
  /// In en, this message translates to:
  /// **'Routing profiles could not be loaded.'**
  String get routingProfilesNotLoaded;

  /// No description provided for @connectionStoppedUnexpectedly.
  ///
  /// In en, this message translates to:
  /// **'Connection stopped unexpectedly. Reconnect to retry.'**
  String get connectionStoppedUnexpectedly;

  /// No description provided for @connectionStoppedRepair.
  ///
  /// In en, this message translates to:
  /// **'Connection stopped unexpectedly. Reconnect to retry; if sites stay unreachable, use Repair VPN setup.'**
  String get connectionStoppedRepair;

  /// No description provided for @connectionStoppedProxyBlocked.
  ///
  /// In en, this message translates to:
  /// **'Connection stopped unexpectedly. The kill switch keeps the system proxy on Elarni, so apps that follow it have no connection until you reconnect. Disconnect to lift the block.'**
  String get connectionStoppedProxyBlocked;

  /// No description provided for @connectionStoppedBlocked.
  ///
  /// In en, this message translates to:
  /// **'Connection stopped unexpectedly. The kill switch keeps traffic blocked until you reconnect. Disconnecting, quitting Elarni or Repair VPN setup lifts the block.'**
  String get connectionStoppedBlocked;

  /// No description provided for @windowsDnsNotRestored.
  ///
  /// In en, this message translates to:
  /// **'Disconnected, but Windows DNS could not be restored yet. If sites stay unreachable, use Repair VPN setup.'**
  String get windowsDnsNotRestored;

  /// No description provided for @systemProxyNotRestored.
  ///
  /// In en, this message translates to:
  /// **'The system proxy setting could not be restored. Check it in your system network settings.'**
  String get systemProxyNotRestored;

  /// No description provided for @systemProxyNotSet.
  ///
  /// In en, this message translates to:
  /// **'The system proxy could not be set. Apps can still use the HTTP proxy at 127.0.0.1:{port}.'**
  String systemProxyNotSet(Object port);

  /// No description provided for @otherVpnBlocked.
  ///
  /// In en, this message translates to:
  /// **'The kill switch blocks {name}: nothing gets through it while Elarni is connected. To use both, turn the kill switch off.'**
  String otherVpnBlocked(String name);

  /// No description provided for @otherVpnFullTunnel.
  ///
  /// In en, this message translates to:
  /// **'{name} takes all traffic, and so does Elarni. Two VPNs cannot both do that: sites or the network of {name} may stop opening. Set {name} to carry only its own network, or disconnect one of the two.'**
  String otherVpnFullTunnel(String name);

  /// No description provided for @systemProxyChanged.
  ///
  /// In en, this message translates to:
  /// **'Another program changed the system proxy. Elarni set it again.'**
  String get systemProxyChanged;

  /// No description provided for @systemProxyTaken.
  ///
  /// In en, this message translates to:
  /// **'Another program keeps changing the system proxy, so Elarni left it. Apps that follow the system proxy may not use the VPN. Use VPN mode, or stop the other program.'**
  String get systemProxyTaken;

  /// No description provided for @scheduledRefreshFailed.
  ///
  /// In en, this message translates to:
  /// **'A scheduled subscription or routing refresh failed.'**
  String get scheduledRefreshFailed;

  /// No description provided for @scheduledRefreshNeedsReview.
  ///
  /// In en, this message translates to:
  /// **'A subscription was not updated because the network answered unexpectedly. Elarni tries again in two hours; open Subscriptions to review it now.'**
  String get scheduledRefreshNeedsReview;

  /// No description provided for @perAppTargetGoneKept.
  ///
  /// In en, this message translates to:
  /// **'A server that an app is routed through is gone from its subscription. The connection keeps the old settings; choose another server for that app in Per-app routing.'**
  String get perAppTargetGoneKept;

  /// No description provided for @perAppTargetGone.
  ///
  /// In en, this message translates to:
  /// **'A server that an app is routed through is gone from its subscription. Choose another server for that app in Per-app routing.'**
  String get perAppTargetGone;

  /// No description provided for @perAppTargetChainedKept.
  ///
  /// In en, this message translates to:
  /// **'A server that an app is routed through now connects through another server, so it cannot be an app\'s target. The connection keeps the old settings; choose another server for that app in Per-app routing.'**
  String get perAppTargetChainedKept;

  /// No description provided for @perAppTargetChainedKeptNamed.
  ///
  /// In en, this message translates to:
  /// **'{apps} in Per-app routing: the server now connects through another server, so it cannot be an app\'s target. The connection keeps the old settings; choose another server in Per-app routing.'**
  String perAppTargetChainedKeptNamed(String apps);

  /// No description provided for @perAppTargetChained.
  ///
  /// In en, this message translates to:
  /// **'A server that an app is routed through now connects through another server, so it cannot be an app\'s target. Choose another server for that app in Per-app routing.'**
  String get perAppTargetChained;

  /// No description provided for @perAppTargetChainedNamed.
  ///
  /// In en, this message translates to:
  /// **'{apps} in Per-app routing: the server now connects through another server, so it cannot be an app\'s target. Choose another server in Per-app routing.'**
  String perAppTargetChainedNamed(String apps);

  /// No description provided for @perAppTargetUnresolved.
  ///
  /// In en, this message translates to:
  /// **'A server that an app is routed through could not be found by its address. That app has no network until you reconnect or choose another server for it in Per-app routing.'**
  String get perAppTargetUnresolved;

  /// No description provided for @selectedServerReplaced.
  ///
  /// In en, this message translates to:
  /// **'The server you had selected is gone from its subscription. Elarni selected another server.'**
  String get selectedServerReplaced;

  /// No description provided for @managedListMissing.
  ///
  /// In en, this message translates to:
  /// **'A domain list of the routing profile is not downloaded yet, so its rules do not apply. Elarni downloads it now that the connection is up.'**
  String get managedListMissing;

  /// No description provided for @groupSelectionFailed.
  ///
  /// In en, this message translates to:
  /// **'Group selection failed. The saved selection was restored.'**
  String get groupSelectionFailed;

  /// No description provided for @serverIpPreferenceNotApplied.
  ///
  /// In en, this message translates to:
  /// **'Could not apply the server IP preference.'**
  String get serverIpPreferenceNotApplied;

  /// No description provided for @telegramNotOpened.
  ///
  /// In en, this message translates to:
  /// **'Telegram could not be opened. Check that it is installed.'**
  String get telegramNotOpened;

  /// No description provided for @couldNotImport.
  ///
  /// In en, this message translates to:
  /// **'Could not import. Use a subscription link, client configuration, or routing profile.'**
  String get couldNotImport;

  /// No description provided for @selectServerFirstRoutingLink.
  ///
  /// In en, this message translates to:
  /// **'Select a server first. This routing link turns its profile on for the selected server’s subscription.'**
  String get selectServerFirstRoutingLink;

  /// No description provided for @clientLinksNotHandled.
  ///
  /// In en, this message translates to:
  /// **'One or more client links could not be handled.'**
  String get clientLinksNotHandled;

  /// No description provided for @clientLinkNotImported.
  ///
  /// In en, this message translates to:
  /// **'The client link could not be imported.'**
  String get clientLinkNotImported;

  /// No description provided for @unsupportedProfileTryJson.
  ///
  /// In en, this message translates to:
  /// **'This profile uses unsupported settings. Try the provider’s Xray JSON format.'**
  String get unsupportedProfileTryJson;

  /// No description provided for @unencryptedServer.
  ///
  /// In en, this message translates to:
  /// **'This server has no encryption: no TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network.'**
  String get unencryptedServer;

  /// No description provided for @subscriptionAddedFirstDownloadFailed.
  ///
  /// In en, this message translates to:
  /// **'Subscription added, but the first download failed. Refresh to retry.'**
  String get subscriptionAddedFirstDownloadFailed;

  /// No description provided for @subscriptionAddedUnencrypted.
  ///
  /// In en, this message translates to:
  /// **'Subscription added, but its servers have no encryption: no TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network. Ask the provider for a server with encryption.'**
  String get subscriptionAddedUnencrypted;

  /// No description provided for @subscriptionAddedUnreadable.
  ///
  /// In en, this message translates to:
  /// **'Subscription added, but Elarni cannot read what the provider sent: its format or one of its settings is not supported. Try the provider’s Xray JSON link, or ask the provider.'**
  String get subscriptionAddedUnreadable;

  /// No description provided for @importFileTooLarge.
  ///
  /// In en, this message translates to:
  /// **'The file is larger than Elarni can import.'**
  String get importFileTooLarge;

  /// No description provided for @noQrCodeInImage.
  ///
  /// In en, this message translates to:
  /// **'No QR code was found in this image.'**
  String get noQrCodeInImage;

  /// No description provided for @clipboardEmpty.
  ///
  /// In en, this message translates to:
  /// **'The clipboard is empty. Copy a link or configuration first.'**
  String get clipboardEmpty;

  /// No description provided for @downloadPageNotOpened.
  ///
  /// In en, this message translates to:
  /// **'The download page could not be opened.'**
  String get downloadPageNotOpened;

  /// No description provided for @providerLinkNotOpened.
  ///
  /// In en, this message translates to:
  /// **'The provider link could not be opened.'**
  String get providerLinkNotOpened;

  /// No description provided for @continueAction.
  ///
  /// In en, this message translates to:
  /// **'Continue'**
  String get continueAction;

  /// No description provided for @approveUnsafeSubscription.
  ///
  /// In en, this message translates to:
  /// **'Approve unsafe subscription?'**
  String get approveUnsafeSubscription;

  /// No description provided for @contactProvider.
  ///
  /// In en, this message translates to:
  /// **'Contact provider'**
  String get contactProvider;

  /// No description provided for @vpnSetupNotRepaired.
  ///
  /// In en, this message translates to:
  /// **'VPN setup could not be repaired.'**
  String get vpnSetupNotRepaired;

  /// No description provided for @vpnSetupReset.
  ///
  /// In en, this message translates to:
  /// **'VPN setup reset. Connect to try again.'**
  String get vpnSetupReset;

  /// No description provided for @repair.
  ///
  /// In en, this message translates to:
  /// **'Repair'**
  String get repair;

  /// No description provided for @repairVpnMacBody.
  ///
  /// In en, this message translates to:
  /// **'Stops the connection and removes the saved macOS VPN setup. Connect recreates it using your selected server and settings.'**
  String get repairVpnMacBody;

  /// No description provided for @repairVpnDesktopBody.
  ///
  /// In en, this message translates to:
  /// **'Stops the connection and closes the tunnel helper. On Windows it also removes a DNS block left by a helper that stopped unexpectedly, which asks for administrator permission. The next VPN connection starts a fresh helper and may ask for it too.'**
  String get repairVpnDesktopBody;

  /// No description provided for @repairVpnSetupQuestion.
  ///
  /// In en, this message translates to:
  /// **'Repair VPN setup?'**
  String get repairVpnSetupQuestion;

  /// No description provided for @favoriteNotSaved.
  ///
  /// In en, this message translates to:
  /// **'The favorite could not be saved. Try again.'**
  String get favoriteNotSaved;

  /// No description provided for @subscriptionsNotLoaded.
  ///
  /// In en, this message translates to:
  /// **'Subscriptions could not be loaded.'**
  String get subscriptionsNotLoaded;

  /// No description provided for @hideVpnIconBody.
  ///
  /// In en, this message translates to:
  /// **'This changes excluded network routes; it does not only hide interface chrome.'**
  String get hideVpnIconBody;

  /// No description provided for @hideVpnIconQuestion.
  ///
  /// In en, this message translates to:
  /// **'Hide VPN icon?'**
  String get hideVpnIconQuestion;

  /// No description provided for @settingNotApplied.
  ///
  /// In en, this message translates to:
  /// **'Setting could not be applied. {details}'**
  String settingNotApplied(Object details);

  /// No description provided for @settingNotAppliedCheck.
  ///
  /// In en, this message translates to:
  /// **'Setting could not be applied. Check the current settings and tunnel state before reconnecting.'**
  String get settingNotAppliedCheck;

  /// No description provided for @settingsReloaded.
  ///
  /// In en, this message translates to:
  /// **'Settings were reloaded. Make the change again.'**
  String get settingsReloaded;

  /// No description provided for @settingsReloadedSaveAgain.
  ///
  /// In en, this message translates to:
  /// **'Settings were reloaded. Save again.'**
  String get settingsReloadedSaveAgain;

  /// No description provided for @pingFailedForNode.
  ///
  /// In en, this message translates to:
  /// **'Ping failed for this node.'**
  String get pingFailedForNode;

  /// No description provided for @pingIcmpRestoreFailed.
  ///
  /// In en, this message translates to:
  /// **'ICMP finished, but the previous tunnel connection could not be restored.'**
  String get pingIcmpRestoreFailed;

  /// No description provided for @pingIcmpNoReplyRestored.
  ///
  /// In en, this message translates to:
  /// **'No ICMP reply. The previous tunnel connection was restored.'**
  String get pingIcmpNoReplyRestored;

  /// No description provided for @pingIcmpUnavailable.
  ///
  /// In en, this message translates to:
  /// **'ICMP is unavailable while system VPN is connected. Use TCP or HTTP testing.'**
  String get pingIcmpUnavailable;

  /// No description provided for @pingDirectTcpUnsupported.
  ///
  /// In en, this message translates to:
  /// **'Skipped: Direct TCP is not supported by this endpoint’s transport. Use Proxy testing.'**
  String get pingDirectTcpUnsupported;

  /// No description provided for @pingNeedsDisconnect.
  ///
  /// In en, this message translates to:
  /// **'Skipped: while connected, this test can’t reach the server. Disconnect to test it.'**
  String get pingNeedsDisconnect;

  /// No description provided for @routeTableUnreadable.
  ///
  /// In en, this message translates to:
  /// **'The current route table could not be read.'**
  String get routeTableUnreadable;

  /// No description provided for @systemInfoUnavailable.
  ///
  /// In en, this message translates to:
  /// **'System information is unavailable.'**
  String get systemInfoUnavailable;

  /// No description provided for @systemSettingsNotLoaded.
  ///
  /// In en, this message translates to:
  /// **'System settings could not be loaded.'**
  String get systemSettingsNotLoaded;

  /// No description provided for @allowWithoutLogin.
  ///
  /// In en, this message translates to:
  /// **'Allow without login'**
  String get allowWithoutLogin;

  /// No description provided for @allowWithoutLoginBody.
  ///
  /// In en, this message translates to:
  /// **'In local-proxy mode, any program on this device, including malware and other users\' programs, can then send traffic through your server on {ports}. LAN access turns off.'**
  String allowWithoutLoginBody(Object ports);

  /// No description provided for @allowAppsWithoutLogin.
  ///
  /// In en, this message translates to:
  /// **'Allow apps without a login?'**
  String get allowAppsWithoutLogin;

  /// No description provided for @portSingle.
  ///
  /// In en, this message translates to:
  /// **'port {port}'**
  String portSingle(Object port);

  /// No description provided for @portsPair.
  ///
  /// In en, this message translates to:
  /// **'ports {socks} and {http}'**
  String portsPair(Object socks, Object http);

  /// No description provided for @tunnelSettingsNotLoaded.
  ///
  /// In en, this message translates to:
  /// **'Tunnel settings could not be loaded.'**
  String get tunnelSettingsNotLoaded;

  /// No description provided for @chooseWritableLocation.
  ///
  /// In en, this message translates to:
  /// **'Choose a writable location and retry.'**
  String get chooseWritableLocation;

  /// No description provided for @diagnosticsNotSaved.
  ///
  /// In en, this message translates to:
  /// **'Diagnostics could not be saved.'**
  String get diagnosticsNotSaved;

  /// No description provided for @pingTested.
  ///
  /// In en, this message translates to:
  /// **'Tested {tested} of {total} nodes.'**
  String pingTested(int tested, int total);

  /// No description provided for @pingSkippedIncompatible.
  ///
  /// In en, this message translates to:
  /// **'Skipped {count}: incompatible with this test method.'**
  String pingSkippedIncompatible(int count);

  /// No description provided for @pingSkippedWhileConnected.
  ///
  /// In en, this message translates to:
  /// **'Skipped {count}: disconnect to test them.'**
  String pingSkippedWhileConnected(int count);

  /// No description provided for @refreshFailedSentence.
  ///
  /// In en, this message translates to:
  /// **'Refresh failed.'**
  String get refreshFailedSentence;

  /// No description provided for @lastWorkingServersKept.
  ///
  /// In en, this message translates to:
  /// **'The last working servers were kept.'**
  String get lastWorkingServersKept;

  /// No description provided for @catalogLimit.
  ///
  /// In en, this message translates to:
  /// **'Elarni keeps up to 1,024 subscriptions and 256 routing profiles. Delete some, then retry.'**
  String get catalogLimit;

  /// No description provided for @dismissMessage.
  ///
  /// In en, this message translates to:
  /// **'Dismiss message'**
  String get dismissMessage;

  /// No description provided for @addSubscriptionToStart.
  ///
  /// In en, this message translates to:
  /// **'Add a subscription or import a profile to get started.'**
  String get addSubscriptionToStart;

  /// No description provided for @noSubscriptionsYet.
  ///
  /// In en, this message translates to:
  /// **'No subscriptions yet'**
  String get noSubscriptionsYet;

  /// No description provided for @refreshProfiles.
  ///
  /// In en, this message translates to:
  /// **'Refresh profiles'**
  String get refreshProfiles;

  /// No description provided for @routeTableHelp.
  ///
  /// In en, this message translates to:
  /// **'Current numeric IPv4 and IPv6 routes.'**
  String get routeTableHelp;

  /// No description provided for @serverList.
  ///
  /// In en, this message translates to:
  /// **'Server list'**
  String get serverList;

  /// No description provided for @runTestsThere.
  ///
  /// In en, this message translates to:
  /// **'Run the tests there'**
  String get runTestsThere;

  /// No description provided for @expectedBodyHelp.
  ///
  /// In en, this message translates to:
  /// **'Exact text; leave empty for HTTP 204 or HEAD.'**
  String get expectedBodyHelp;

  /// No description provided for @expectedResponseBody.
  ///
  /// In en, this message translates to:
  /// **'Expected response body'**
  String get expectedResponseBody;

  /// No description provided for @testUrl.
  ///
  /// In en, this message translates to:
  /// **'Test URL'**
  String get testUrl;

  /// No description provided for @httpRequest.
  ///
  /// In en, this message translates to:
  /// **'HTTP request'**
  String get httpRequest;

  /// No description provided for @secondsTimeout.
  ///
  /// In en, this message translates to:
  /// **'{seconds} s'**
  String secondsTimeout(Object seconds);

  /// No description provided for @timeout.
  ///
  /// In en, this message translates to:
  /// **'Timeout'**
  String get timeout;

  /// No description provided for @testMode.
  ///
  /// In en, this message translates to:
  /// **'Test mode'**
  String get testMode;

  /// No description provided for @httpMethod.
  ///
  /// In en, this message translates to:
  /// **'HTTP method'**
  String get httpMethod;

  /// No description provided for @testType.
  ///
  /// In en, this message translates to:
  /// **'Test type'**
  String get testType;

  /// No description provided for @refreshingEllipsis.
  ///
  /// In en, this message translates to:
  /// **'Refreshing…'**
  String get refreshingEllipsis;

  /// No description provided for @refresh.
  ///
  /// In en, this message translates to:
  /// **'Refresh'**
  String get refresh;

  /// No description provided for @exportDiagnostics.
  ///
  /// In en, this message translates to:
  /// **'Export diagnostics'**
  String get exportDiagnostics;

  /// No description provided for @troubleshootConnection.
  ///
  /// In en, this message translates to:
  /// **'Troubleshoot connection'**
  String get troubleshootConnection;

  /// No description provided for @versions.
  ///
  /// In en, this message translates to:
  /// **'Versions'**
  String get versions;

  /// No description provided for @xrayCoreVersion.
  ///
  /// In en, this message translates to:
  /// **'Xray core {version}'**
  String xrayCoreVersion(Object version);

  /// No description provided for @unavailable.
  ///
  /// In en, this message translates to:
  /// **'Unavailable'**
  String get unavailable;

  /// No description provided for @physicalMemory.
  ///
  /// In en, this message translates to:
  /// **'Physical memory'**
  String get physicalMemory;

  /// No description provided for @activeCpus.
  ///
  /// In en, this message translates to:
  /// **'Active CPUs'**
  String get activeCpus;

  /// No description provided for @cpuCount.
  ///
  /// In en, this message translates to:
  /// **'CPU count'**
  String get cpuCount;

  /// No description provided for @appArchitecture.
  ///
  /// In en, this message translates to:
  /// **'App architecture'**
  String get appArchitecture;

  /// No description provided for @operatingSystem.
  ///
  /// In en, this message translates to:
  /// **'Operating system'**
  String get operatingSystem;

  /// No description provided for @repairVpnSetup.
  ///
  /// In en, this message translates to:
  /// **'Repair VPN setup'**
  String get repairVpnSetup;

  /// No description provided for @reviewRepair.
  ///
  /// In en, this message translates to:
  /// **'Review repair'**
  String get reviewRepair;

  /// No description provided for @connectionRepair.
  ///
  /// In en, this message translates to:
  /// **'Connection repair'**
  String get connectionRepair;

  /// No description provided for @restoreBackupHelp.
  ///
  /// In en, this message translates to:
  /// **'Disconnect before replacing saved profiles and routing.'**
  String get restoreBackupHelp;

  /// No description provided for @restoreBackup.
  ///
  /// In en, this message translates to:
  /// **'Restore backup'**
  String get restoreBackup;

  /// No description provided for @restore.
  ///
  /// In en, this message translates to:
  /// **'Restore'**
  String get restore;

  /// No description provided for @createEncryptedBackup.
  ///
  /// In en, this message translates to:
  /// **'Create encrypted backup'**
  String get createEncryptedBackup;

  /// No description provided for @export.
  ///
  /// In en, this message translates to:
  /// **'Export'**
  String get export;

  /// No description provided for @backups.
  ///
  /// In en, this message translates to:
  /// **'Backups'**
  String get backups;

  /// No description provided for @showMonitoringOnMain.
  ///
  /// In en, this message translates to:
  /// **'Show monitoring on main screen'**
  String get showMonitoringOnMain;

  /// No description provided for @monitoring.
  ///
  /// In en, this message translates to:
  /// **'Monitoring'**
  String get monitoring;

  /// No description provided for @enableSniffing.
  ///
  /// In en, this message translates to:
  /// **'Enable sniffing'**
  String get enableSniffing;

  /// No description provided for @udpMaxConnections.
  ///
  /// In en, this message translates to:
  /// **'UDP max connections'**
  String get udpMaxConnections;

  /// No description provided for @tcpMaxConnections.
  ///
  /// In en, this message translates to:
  /// **'TCP max connections'**
  String get tcpMaxConnections;

  /// No description provided for @connectionIdleTimeout.
  ///
  /// In en, this message translates to:
  /// **'Connection idle timeout (seconds)'**
  String get connectionIdleTimeout;

  /// No description provided for @xrayMemoryLimit.
  ///
  /// In en, this message translates to:
  /// **'Xray memory limit (MB)'**
  String get xrayMemoryLimit;

  /// No description provided for @resources.
  ///
  /// In en, this message translates to:
  /// **'Resources'**
  String get resources;

  /// No description provided for @defaultMuxHelp.
  ///
  /// In en, this message translates to:
  /// **'Imported mux settings take precedence. This preference applies only to VLESS; it does not enable mux for Hysteria.'**
  String get defaultMuxHelp;

  /// No description provided for @enableDefaultVlessMux.
  ///
  /// In en, this message translates to:
  /// **'Enable default VLESS mux'**
  String get enableDefaultVlessMux;

  /// No description provided for @tlsFingerprint.
  ///
  /// In en, this message translates to:
  /// **'TLS fingerprint'**
  String get tlsFingerprint;

  /// No description provided for @tlsFingerprintHelp.
  ///
  /// In en, this message translates to:
  /// **'Which browser a connection to a server looks like. From the server uses what each server\'s link names, or Chrome when it names none. Choose another when a network blocks that one. This applies to TLS and Reality servers over TCP; Hysteria2, TUIC, ShadowQUIC and WireGuard have no such fingerprint.'**
  String get tlsFingerprintHelp;

  /// No description provided for @tlsFingerprintServer.
  ///
  /// In en, this message translates to:
  /// **'From the server'**
  String get tlsFingerprintServer;

  /// No description provided for @tlsFingerprintRandom.
  ///
  /// In en, this message translates to:
  /// **'Random browser'**
  String get tlsFingerprintRandom;

  /// No description provided for @tlsFingerprintRandomized.
  ///
  /// In en, this message translates to:
  /// **'Randomized'**
  String get tlsFingerprintRandomized;

  /// No description provided for @fragmentationSummary.
  ///
  /// In en, this message translates to:
  /// **'{packets} · {length} bytes · {interval} ms'**
  String fragmentationSummary(Object packets, Object length, Object interval);

  /// No description provided for @fragmentationOptions.
  ///
  /// In en, this message translates to:
  /// **'Fragmentation options'**
  String get fragmentationOptions;

  /// No description provided for @edit.
  ///
  /// In en, this message translates to:
  /// **'Edit'**
  String get edit;

  /// No description provided for @fragmentationHelp.
  ///
  /// In en, this message translates to:
  /// **'VLESS over TCP or XHTTP with TLS or Reality. XHTTP over HTTP/3 and existing dialer chains are unsupported. Servers that cannot use it connect without it.'**
  String get fragmentationHelp;

  /// No description provided for @enableFragmentation.
  ///
  /// In en, this message translates to:
  /// **'Enable fragmentation'**
  String get enableFragmentation;

  /// No description provided for @transport.
  ///
  /// In en, this message translates to:
  /// **'Transport'**
  String get transport;

  /// No description provided for @resolveServerHelp.
  ///
  /// In en, this message translates to:
  /// **'Keeps server IP addresses fixed until reconnect while preserving TLS names and transport headers.'**
  String get resolveServerHelp;

  /// No description provided for @resolveServerBeforeConnecting.
  ///
  /// In en, this message translates to:
  /// **'Resolve server before connecting'**
  String get resolveServerBeforeConnecting;

  /// No description provided for @noEnabledRoutingProfiles.
  ///
  /// In en, this message translates to:
  /// **'No enabled routing profiles. Enable a profile in Routing.'**
  String get noEnabledRoutingProfiles;

  /// No description provided for @editDns.
  ///
  /// In en, this message translates to:
  /// **'Edit DNS'**
  String get editDns;

  /// No description provided for @routingProfiles.
  ///
  /// In en, this message translates to:
  /// **'Routing profiles'**
  String get routingProfiles;

  /// No description provided for @routingProfile.
  ///
  /// In en, this message translates to:
  /// **'Routing profile'**
  String get routingProfile;

  /// No description provided for @providerProfile.
  ///
  /// In en, this message translates to:
  /// **'Provider profile'**
  String get providerProfile;

  /// No description provided for @dnsSettingsHelp.
  ///
  /// In en, this message translates to:
  /// **'Choose which profile supplies DNS settings.'**
  String get dnsSettingsHelp;

  /// No description provided for @dnsSettings.
  ///
  /// In en, this message translates to:
  /// **'DNS settings'**
  String get dnsSettings;

  /// No description provided for @allowLanHelp.
  ///
  /// In en, this message translates to:
  /// **'Requires authentication. Use a trusted LAN: SOCKS5 and HTTP authentication do not encrypt the client connection.'**
  String get allowLanHelp;

  /// No description provided for @allowLan.
  ///
  /// In en, this message translates to:
  /// **'Allow LAN connections (IPv4)'**
  String get allowLan;

  /// No description provided for @requireProxyAuthHelp.
  ///
  /// In en, this message translates to:
  /// **'Both listeners use the saved credentials. Disabling authentication also disables LAN access.'**
  String get requireProxyAuthHelp;

  /// No description provided for @requireProxyAuth.
  ///
  /// In en, this message translates to:
  /// **'Require SOCKS5 and HTTP authentication'**
  String get requireProxyAuth;

  /// No description provided for @allowAppsWithoutLoginHelp.
  ///
  /// In en, this message translates to:
  /// **'In local-proxy mode, any program on this device could then use your proxy and your server. With the VPN on, the listeners still need a login. Also disables LAN access.'**
  String get allowAppsWithoutLoginHelp;

  /// No description provided for @allowAppsWithoutLoginToggle.
  ///
  /// In en, this message translates to:
  /// **'Allow apps without a login'**
  String get allowAppsWithoutLoginToggle;

  /// No description provided for @set.
  ///
  /// In en, this message translates to:
  /// **'Set'**
  String get set;

  /// No description provided for @hide.
  ///
  /// In en, this message translates to:
  /// **'Hide'**
  String get hide;

  /// No description provided for @show.
  ///
  /// In en, this message translates to:
  /// **'Show'**
  String get show;

  /// No description provided for @notConfigured.
  ///
  /// In en, this message translates to:
  /// **'Not configured'**
  String get notConfigured;

  /// No description provided for @proxyLoginHelp.
  ///
  /// In en, this message translates to:
  /// **'Apps that use the SOCKS5 or HTTP proxy sign in with this username and password.'**
  String get proxyLoginHelp;

  /// No description provided for @proxyLogin.
  ///
  /// In en, this message translates to:
  /// **'Proxy login'**
  String get proxyLogin;

  /// No description provided for @listenersHelp.
  ///
  /// In en, this message translates to:
  /// **'Listeners run while the tunnel is active on either backend. With the VPN on they always require a login: your saved credentials when authentication is on, otherwise a random one per connection, so other apps cannot use them.'**
  String get listenersHelp;

  /// No description provided for @socksAndHttpPorts.
  ///
  /// In en, this message translates to:
  /// **'SOCKS5 and HTTP ports'**
  String get socksAndHttpPorts;

  /// No description provided for @httpInbound.
  ///
  /// In en, this message translates to:
  /// **'HTTP inbound'**
  String get httpInbound;

  /// No description provided for @useAppDefault.
  ///
  /// In en, this message translates to:
  /// **'Use app default'**
  String get useAppDefault;

  /// No description provided for @serverIpType.
  ///
  /// In en, this message translates to:
  /// **'Server IP type'**
  String get serverIpType;

  /// No description provided for @shareLinkServers.
  ///
  /// In en, this message translates to:
  /// **'Share-link servers'**
  String get shareLinkServers;

  /// No description provided for @defaultIpTypeHelp.
  ///
  /// In en, this message translates to:
  /// **'Used by servers without an override.'**
  String get defaultIpTypeHelp;

  /// No description provided for @defaultIpType.
  ///
  /// In en, this message translates to:
  /// **'Default IP type'**
  String get defaultIpType;

  /// No description provided for @serverAddressing.
  ///
  /// In en, this message translates to:
  /// **'Server addressing'**
  String get serverAddressing;

  /// No description provided for @killSwitchMacHelp.
  ///
  /// In en, this message translates to:
  /// **'macOS keeps traffic inside the tunnel, including while it reconnects. Route exclusions do not apply, and devices on your local network (printers, AirPlay, file shares) may not be found or reached. From macOS 13.3, macOS itself leaves push notifications and iMessage outside the tunnel. Direct rules and directly dialled DNS do not work: macOS blocks them.'**
  String get killSwitchMacHelp;

  /// No description provided for @killSwitchDesktopHelp.
  ///
  /// In en, this message translates to:
  /// **'If the VPN stops unexpectedly, nothing leaves this device outside it until you reconnect or use Repair VPN setup. Disconnecting lifts the block. In System proxy mode the system proxy stays on Elarni instead: apps that follow it get no connection until you reconnect or disconnect, and apps that ignore it are not covered. Not available with Local proxy only; cannot be combined with Enforce tunnel routes.'**
  String get killSwitchDesktopHelp;

  /// No description provided for @killSwitch.
  ///
  /// In en, this message translates to:
  /// **'Kill switch'**
  String get killSwitch;

  /// No description provided for @killSwitchOff.
  ///
  /// In en, this message translates to:
  /// **'Off'**
  String get killSwitchOff;

  /// No description provided for @killSwitchStandard.
  ///
  /// In en, this message translates to:
  /// **'Standard'**
  String get killSwitchStandard;

  /// No description provided for @killSwitchStrict.
  ///
  /// In en, this message translates to:
  /// **'Strict'**
  String get killSwitchStrict;

  /// No description provided for @killSwitchOffLine.
  ///
  /// In en, this message translates to:
  /// **'If the VPN fails, traffic goes outside the tunnel.'**
  String get killSwitchOffLine;

  /// No description provided for @killSwitchStandardLine.
  ///
  /// In en, this message translates to:
  /// **'If the VPN fails, traffic the tunnel\'s routes cover is blocked. Direct rules work.'**
  String get killSwitchStandardLine;

  /// No description provided for @killSwitchStrictLine.
  ///
  /// In en, this message translates to:
  /// **'The system sends every connection into the tunnel. Route exclusions do not apply.'**
  String get killSwitchStrictLine;

  /// No description provided for @killSwitchOffHelp.
  ///
  /// In en, this message translates to:
  /// **'After a failure Elarni may stop and restart the tunnel; traffic can leave outside it meanwhile.'**
  String get killSwitchOffHelp;

  /// No description provided for @killSwitchStandardHelp.
  ///
  /// In en, this message translates to:
  /// **'If the tunnel fails, its routes stay in place and Elarni does not stop it by itself, so traffic those routes cover is blocked instead of leaving outside the tunnel, and the system starts the tunnel again if it is gone. Direct rules keep working. Not covered: traffic outside the tunnel\'s routes (your route exclusions, the VPN server\'s own address, apps bound to a network interface); a reconnect you start yourself (switching servers, changing settings, Reconnect); the time before the tunnel first starts, after a failed start, or with Disconnect on sleep on.'**
  String get killSwitchStandardHelp;

  /// No description provided for @strictDirectWarningTitle.
  ///
  /// In en, this message translates to:
  /// **'In Strict mode macOS blocks Direct connections'**
  String get strictDirectWarningTitle;

  /// No description provided for @strictDirectWarningBody.
  ///
  /// In en, this message translates to:
  /// **'Going Direct now: {sources}. Standard removes the system-level block and keeps Direct working.'**
  String strictDirectWarningBody(String sources);

  /// No description provided for @directSourceRules.
  ///
  /// In en, this message translates to:
  /// **'routing rules'**
  String get directSourceRules;

  /// No description provided for @directSourceDefaultRoute.
  ///
  /// In en, this message translates to:
  /// **'the default route'**
  String get directSourceDefaultRoute;

  /// No description provided for @directSourcePerApp.
  ///
  /// In en, this message translates to:
  /// **'per-app rules'**
  String get directSourcePerApp;

  /// No description provided for @directSourceProfileOwn.
  ///
  /// In en, this message translates to:
  /// **'the provider profile\'s own rules'**
  String get directSourceProfileOwn;

  /// No description provided for @directSourcePossibly.
  ///
  /// In en, this message translates to:
  /// **'{source} (possibly)'**
  String directSourcePossibly(String source);

  /// No description provided for @switchToStandard.
  ///
  /// In en, this message translates to:
  /// **'Switch to Standard'**
  String get switchToStandard;

  /// No description provided for @trafficInRoutesBlockedUntilReconnect.
  ///
  /// In en, this message translates to:
  /// **'Traffic the tunnel\'s routes cover is blocked until you reconnect'**
  String get trafficInRoutesBlockedUntilReconnect;

  /// No description provided for @connectWithoutAdminApprovalHelp.
  ///
  /// In en, this message translates to:
  /// **'The Elarni VPN service starts the VPN helper for this Windows account, so connecting asks for no approval. Turning this on or off asks for approval once.'**
  String get connectWithoutAdminApprovalHelp;

  /// No description provided for @connectWithoutAdminApproval.
  ///
  /// In en, this message translates to:
  /// **'Connect without administrator approval'**
  String get connectWithoutAdminApproval;

  /// No description provided for @connectWithoutAdminApprovalLinuxHelp.
  ///
  /// In en, this message translates to:
  /// **'A system service starts the VPN helper for this account, so connecting asks for no password. Turning this on or off asks for approval once.'**
  String get connectWithoutAdminApprovalLinuxHelp;

  /// No description provided for @accentColor.
  ///
  /// In en, this message translates to:
  /// **'Accent color'**
  String get accentColor;

  /// No description provided for @accentEvergreen.
  ///
  /// In en, this message translates to:
  /// **'Evergreen'**
  String get accentEvergreen;

  /// No description provided for @accentBlue.
  ///
  /// In en, this message translates to:
  /// **'Blue'**
  String get accentBlue;

  /// No description provided for @accentTeal.
  ///
  /// In en, this message translates to:
  /// **'Teal'**
  String get accentTeal;

  /// No description provided for @accentPurple.
  ///
  /// In en, this message translates to:
  /// **'Purple'**
  String get accentPurple;

  /// No description provided for @accentOrange.
  ///
  /// In en, this message translates to:
  /// **'Orange'**
  String get accentOrange;

  /// No description provided for @name.
  ///
  /// In en, this message translates to:
  /// **'Name'**
  String get name;

  /// No description provided for @dark.
  ///
  /// In en, this message translates to:
  /// **'Dark'**
  String get dark;

  /// No description provided for @light.
  ///
  /// In en, this message translates to:
  /// **'Light'**
  String get light;

  /// No description provided for @followSystem.
  ///
  /// In en, this message translates to:
  /// **'Follow system'**
  String get followSystem;

  /// No description provided for @theme.
  ///
  /// In en, this message translates to:
  /// **'Theme'**
  String get theme;

  /// No description provided for @language.
  ///
  /// In en, this message translates to:
  /// **'Language'**
  String get language;

  /// This language's own name, shown in the language list.
  ///
  /// In en, this message translates to:
  /// **'English'**
  String get languageName;

  /// No description provided for @feedUnreadable.
  ///
  /// In en, this message translates to:
  /// **'The feed could not be read.'**
  String get feedUnreadable;

  /// No description provided for @upToDate.
  ///
  /// In en, this message translates to:
  /// **'Up to date'**
  String get upToDate;

  /// No description provided for @updateAvailable.
  ///
  /// In en, this message translates to:
  /// **'Elarni {version} is available'**
  String updateAvailable(Object version);

  /// No description provided for @updateReady.
  ///
  /// In en, this message translates to:
  /// **'Elarni {version} is ready to install'**
  String updateReady(String version);

  /// No description provided for @updateInstall.
  ///
  /// In en, this message translates to:
  /// **'Install'**
  String get updateInstall;

  /// No description provided for @updateDownloading.
  ///
  /// In en, this message translates to:
  /// **'Downloading the update…'**
  String get updateDownloading;

  /// No description provided for @updateInstalling.
  ///
  /// In en, this message translates to:
  /// **'Installing Elarni {version}…'**
  String updateInstalling(String version);

  /// No description provided for @updateInstalled.
  ///
  /// In en, this message translates to:
  /// **'Elarni {version} is installed'**
  String updateInstalled(String version);

  /// No description provided for @updateRestartToUse.
  ///
  /// In en, this message translates to:
  /// **'Restart Elarni to use it.'**
  String get updateRestartToUse;

  /// No description provided for @updateRestart.
  ///
  /// In en, this message translates to:
  /// **'Restart'**
  String get updateRestart;

  /// No description provided for @updateReconnects.
  ///
  /// In en, this message translates to:
  /// **'The VPN reconnects after the update.'**
  String get updateReconnects;

  /// No description provided for @updateFailed.
  ///
  /// In en, this message translates to:
  /// **'Elarni {version} could not be installed. Download it from the release page.'**
  String updateFailed(String version);

  /// No description provided for @autoUpdate.
  ///
  /// In en, this message translates to:
  /// **'Install updates automatically'**
  String get autoUpdate;

  /// No description provided for @autoUpdateHelp.
  ///
  /// In en, this message translates to:
  /// **'Elarni downloads a new release in the background and checks its signature. It installs by itself only when nothing has to be approved and the VPN is off; otherwise Home offers Install.'**
  String get autoUpdateHelp;

  /// No description provided for @updateFeedHelp.
  ///
  /// In en, this message translates to:
  /// **'Elarni reads this address once a day and shows a notice on Home when it names a newer release. Only a release signed with Elarni\'s release key installs itself. Use a JSON file with \"version\" and \"url\", or a GitHub releases/latest API address; https only.'**
  String get updateFeedHelp;

  /// No description provided for @updateFeed.
  ///
  /// In en, this message translates to:
  /// **'Update feed'**
  String get updateFeed;

  /// No description provided for @updates.
  ///
  /// In en, this message translates to:
  /// **'Updates'**
  String get updates;

  /// No description provided for @favoritesFirst.
  ///
  /// In en, this message translates to:
  /// **'Favorites first'**
  String get favoritesFirst;

  /// No description provided for @alphabetical.
  ///
  /// In en, this message translates to:
  /// **'Alphabetical'**
  String get alphabetical;

  /// No description provided for @providerOrder.
  ///
  /// In en, this message translates to:
  /// **'Provider order'**
  String get providerOrder;

  /// No description provided for @serverOrder.
  ///
  /// In en, this message translates to:
  /// **'Server order'**
  String get serverOrder;

  /// No description provided for @subscriptionExpiryRemindersHelp.
  ///
  /// In en, this message translates to:
  /// **'Once a day while Elarni is running, when a subscription expires within three days.'**
  String get subscriptionExpiryRemindersHelp;

  /// No description provided for @subscriptionExpiryReminders.
  ///
  /// In en, this message translates to:
  /// **'Subscription expiry reminders'**
  String get subscriptionExpiryReminders;

  /// No description provided for @subscriptionAutoUpdateHelp.
  ///
  /// In en, this message translates to:
  /// **'Updates all subscriptions while Elarni is running. Default: 4 hours.'**
  String get subscriptionAutoUpdateHelp;

  /// No description provided for @subscriptionAutoUpdateHours.
  ///
  /// In en, this message translates to:
  /// **'Subscription auto-update (hours)'**
  String get subscriptionAutoUpdateHours;

  /// No description provided for @macDisconnectsWhenSleeping.
  ///
  /// In en, this message translates to:
  /// **'macOS disconnects when sleeping.'**
  String get macDisconnectsWhenSleeping;

  /// No description provided for @disconnectsWhenSleeps.
  ///
  /// In en, this message translates to:
  /// **'Disconnects when {platform} sleeps.'**
  String disconnectsWhenSleeps(Object platform);

  /// No description provided for @disconnectOnSleep.
  ///
  /// In en, this message translates to:
  /// **'Disconnect on sleep'**
  String get disconnectOnSleep;

  /// No description provided for @loginStateUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Registration state is unavailable.'**
  String get loginStateUnavailable;

  /// No description provided for @loginApprovalRequired.
  ///
  /// In en, this message translates to:
  /// **'Approval is required in macOS Login Items settings.'**
  String get loginApprovalRequired;

  /// No description provided for @launchAtLogin.
  ///
  /// In en, this message translates to:
  /// **'Launch app at login'**
  String get launchAtLogin;

  /// No description provided for @startHiddenInTray.
  ///
  /// In en, this message translates to:
  /// **'Start hidden in the tray'**
  String get startHiddenInTray;

  /// No description provided for @showMenuBarIcon.
  ///
  /// In en, this message translates to:
  /// **'Show icon in the menu bar'**
  String get showMenuBarIcon;

  /// No description provided for @showMenuBarIconHelp.
  ///
  /// In en, this message translates to:
  /// **'You can also remove the icon by dragging it out of the menu bar while holding Command (⌘). Turn this on to bring it back.'**
  String get showMenuBarIconHelp;

  /// No description provided for @hideDockWhenClosed.
  ///
  /// In en, this message translates to:
  /// **'Hide from the Dock when the window is closed'**
  String get hideDockWhenClosed;

  /// No description provided for @hideDockWhenClosedHelp.
  ///
  /// In en, this message translates to:
  /// **'Elarni keeps running in the menu bar and returns to the Dock when its window opens. With the menu bar icon off too, open Elarni again from Applications or Spotlight.'**
  String get hideDockWhenClosedHelp;

  /// No description provided for @startHiddenInMenuBar.
  ///
  /// In en, this message translates to:
  /// **'Start hidden in the menu bar'**
  String get startHiddenInMenuBar;

  /// No description provided for @windowsWifiLocationHelp.
  ///
  /// In en, this message translates to:
  /// **'Windows keeps the Wi-Fi name from Elarni. Turn on Location services and Let desktop apps access your location in Settings › Privacy & security › Location. Until then every Wi-Fi network counts as untrusted.'**
  String get windowsWifiLocationHelp;

  /// No description provided for @linuxWifiNameHelp.
  ///
  /// In en, this message translates to:
  /// **'Elarni cannot read the Wi-Fi name on this system: it needs NetworkManager\'s nmcli or iw. Until then every Wi-Fi network counts as untrusted.'**
  String get linuxWifiNameHelp;

  /// No description provided for @noTrustedWifi.
  ///
  /// In en, this message translates to:
  /// **'None. Every Wi-Fi network connects.'**
  String get noTrustedWifi;

  /// No description provided for @trustedWifiNetworks.
  ///
  /// In en, this message translates to:
  /// **'Trusted Wi-Fi networks'**
  String get trustedWifiNetworks;

  /// No description provided for @untrustedWifiMacHelp.
  ///
  /// In en, this message translates to:
  /// **'Joining a Wi-Fi network that is not on your trusted list connects, even before you press Connect. Trusted networks and wired connections leave the VPN as it is. Disconnect pauses this until your next Connect.'**
  String get untrustedWifiMacHelp;

  /// No description provided for @untrustedWifiDesktopHelp.
  ///
  /// In en, this message translates to:
  /// **'Joining a Wi-Fi network that is not on your trusted list connects. Trusted networks, wired and mobile connections, and a connection you stopped stay as they are until the next network.'**
  String get untrustedWifiDesktopHelp;

  /// No description provided for @connectOnUntrustedWifi.
  ///
  /// In en, this message translates to:
  /// **'Connect on untrusted Wi-Fi'**
  String get connectOnUntrustedWifi;

  /// No description provided for @onDemandMacHelp.
  ///
  /// In en, this message translates to:
  /// **'On Demand controls automatic connection when network access resumes.'**
  String get onDemandMacHelp;

  /// No description provided for @onDemand.
  ///
  /// In en, this message translates to:
  /// **'On Demand'**
  String get onDemand;

  /// No description provided for @recoveryBackupsSummary.
  ///
  /// In en, this message translates to:
  /// **'Use only your allowed backup servers.'**
  String get recoveryBackupsSummary;

  /// No description provided for @recoveryFixedSummary.
  ///
  /// In en, this message translates to:
  /// **'Reconnect to the selected server only.'**
  String get recoveryFixedSummary;

  /// No description provided for @recoveryOffSummary.
  ///
  /// In en, this message translates to:
  /// **'Off. Your server choice is preserved.'**
  String get recoveryOffSummary;

  /// No description provided for @none.
  ///
  /// In en, this message translates to:
  /// **'None'**
  String get none;

  /// No description provided for @excludedRoutes.
  ///
  /// In en, this message translates to:
  /// **'Excluded routes'**
  String get excludedRoutes;

  /// No description provided for @includedRoutes.
  ///
  /// In en, this message translates to:
  /// **'Included routes'**
  String get includedRoutes;

  /// No description provided for @compatibilityRouteExclusionsHelp.
  ///
  /// In en, this message translates to:
  /// **'Adds route exclusions used by the hide-icon workaround. Hiding the VPN icon is not verified.'**
  String get compatibilityRouteExclusionsHelp;

  /// No description provided for @compatibilityRouteExclusions.
  ///
  /// In en, this message translates to:
  /// **'Compatibility route exclusions'**
  String get compatibilityRouteExclusions;

  /// No description provided for @includeAllNetworksHelp.
  ///
  /// In en, this message translates to:
  /// **'VPN routes apply in System VPN mode. Include all networks captures both IP families and respects your exclusions.'**
  String get includeAllNetworksHelp;

  /// No description provided for @includeAllNetworks.
  ///
  /// In en, this message translates to:
  /// **'Include all networks'**
  String get includeAllNetworks;

  /// No description provided for @enforceRoutesMacHelp.
  ///
  /// In en, this message translates to:
  /// **'Enforcement requires specific included routes; default routes such as 0.0.0.0/0 and ::/0 are unsupported. For a full tunnel, turn enforcement off and use the kill switch in Connection settings. An included route that contains your local network takes its devices into the tunnel too.'**
  String get enforceRoutesMacHelp;

  /// No description provided for @enforceRoutesDesktopHelp.
  ///
  /// In en, this message translates to:
  /// **'VPN routes apply in System VPN mode. Enforcement blocks physical bypass of specific included routes while connected.'**
  String get enforceRoutesDesktopHelp;

  /// No description provided for @enforceTunnelRoutes.
  ///
  /// In en, this message translates to:
  /// **'Enforce tunnel routes'**
  String get enforceTunnelRoutes;

  /// No description provided for @memoryLimitAutomatic.
  ///
  /// In en, this message translates to:
  /// **'automatic'**
  String get memoryLimitAutomatic;

  /// No description provided for @megabytesValue.
  ///
  /// In en, this message translates to:
  /// **'{value} MB'**
  String megabytesValue(String value);

  /// No description provided for @gigabytesValue.
  ///
  /// In en, this message translates to:
  /// **'{value} GB'**
  String gigabytesValue(String value);

  /// No description provided for @extensionMemory.
  ///
  /// In en, this message translates to:
  /// **'Extension RSS: {value} MB'**
  String extensionMemory(String value);

  /// No description provided for @xrayHeap.
  ///
  /// In en, this message translates to:
  /// **'Xray heap: {heap} MB / {limit}'**
  String xrayHeap(String heap, String limit);

  /// No description provided for @softLimit.
  ///
  /// In en, this message translates to:
  /// **'(soft limit)'**
  String get softLimit;

  /// No description provided for @sessionsSummary.
  ///
  /// In en, this message translates to:
  /// **'Sessions: {tcp} TCP / {udp} UDP'**
  String sessionsSummary(Object tcp, Object udp);

  /// No description provided for @trafficSummary.
  ///
  /// In en, this message translates to:
  /// **'Traffic: {up} up / {down} down bytes'**
  String trafficSummary(Object up, Object down);

  /// No description provided for @packetsSummary.
  ///
  /// In en, this message translates to:
  /// **'Packets: {incoming} in / {outgoing} out'**
  String packetsSummary(Object incoming, Object outgoing);

  /// No description provided for @listenersSummary.
  ///
  /// In en, this message translates to:
  /// **'Configured {scope}: SOCKS5 {socks}; HTTP {http}.'**
  String listenersSummary(String scope, Object socks, String http);

  /// No description provided for @listenLan.
  ///
  /// In en, this message translates to:
  /// **'LAN IPv4'**
  String get listenLan;

  /// No description provided for @listenLoopback.
  ///
  /// In en, this message translates to:
  /// **'loopback'**
  String get listenLoopback;

  /// No description provided for @httpOff.
  ///
  /// In en, this message translates to:
  /// **'off'**
  String get httpOff;

  /// No description provided for @testModeDouble.
  ///
  /// In en, this message translates to:
  /// **'Double'**
  String get testModeDouble;

  /// No description provided for @testModeDefault.
  ///
  /// In en, this message translates to:
  /// **'Default'**
  String get testModeDefault;

  /// No description provided for @proxyHead.
  ///
  /// In en, this message translates to:
  /// **'Proxy HEAD'**
  String get proxyHead;

  /// No description provided for @proxyGet.
  ///
  /// In en, this message translates to:
  /// **'Proxy GET'**
  String get proxyGet;

  /// No description provided for @directIcmp.
  ///
  /// In en, this message translates to:
  /// **'Direct ICMP'**
  String get directIcmp;

  /// No description provided for @directTcp.
  ///
  /// In en, this message translates to:
  /// **'Direct TCP'**
  String get directTcp;

  /// No description provided for @testThroughProxy.
  ///
  /// In en, this message translates to:
  /// **'Proxy'**
  String get testThroughProxy;

  /// No description provided for @automatic.
  ///
  /// In en, this message translates to:
  /// **'Automatic'**
  String get automatic;

  /// No description provided for @useProfile.
  ///
  /// In en, this message translates to:
  /// **'Use profile'**
  String get useProfile;

  /// No description provided for @loginServiceNotFound.
  ///
  /// In en, this message translates to:
  /// **'macOS could not find this app as a login service.'**
  String get loginServiceNotFound;

  /// No description provided for @loginNotRegistered.
  ///
  /// In en, this message translates to:
  /// **'Not registered.'**
  String get loginNotRegistered;

  /// No description provided for @loginRegistered.
  ///
  /// In en, this message translates to:
  /// **'Registered for your account.'**
  String get loginRegistered;

  /// No description provided for @searchServers.
  ///
  /// In en, this message translates to:
  /// **'Search servers'**
  String get searchServers;

  /// No description provided for @filterByCountry.
  ///
  /// In en, this message translates to:
  /// **'By country'**
  String get filterByCountry;

  /// No description provided for @filterFavorites.
  ///
  /// In en, this message translates to:
  /// **'Favorites'**
  String get filterFavorites;

  /// No description provided for @filterAll.
  ///
  /// In en, this message translates to:
  /// **'All'**
  String get filterAll;

  /// No description provided for @servers.
  ///
  /// In en, this message translates to:
  /// **'Servers'**
  String get servers;

  /// No description provided for @showAgain.
  ///
  /// In en, this message translates to:
  /// **'Show again'**
  String get showAgain;

  /// No description provided for @hiddenServersCount.
  ///
  /// In en, this message translates to:
  /// **'Hidden servers · {count}'**
  String hiddenServersCount(int count);

  /// No description provided for @noMatchingServers.
  ///
  /// In en, this message translates to:
  /// **'No matching servers'**
  String get noMatchingServers;

  /// No description provided for @searchSettings.
  ///
  /// In en, this message translates to:
  /// **'Search settings'**
  String get searchSettings;

  /// No description provided for @noMatchingSettings.
  ///
  /// In en, this message translates to:
  /// **'No settings match'**
  String get noMatchingSettings;

  /// No description provided for @selectServers.
  ///
  /// In en, this message translates to:
  /// **'Select servers'**
  String get selectServers;

  /// No description provided for @testAll.
  ///
  /// In en, this message translates to:
  /// **'Test all'**
  String get testAll;

  /// No description provided for @serverColumn.
  ///
  /// In en, this message translates to:
  /// **'Server'**
  String get serverColumn;

  /// No description provided for @latencyColumn.
  ///
  /// In en, this message translates to:
  /// **'Latency'**
  String get latencyColumn;

  /// No description provided for @subscriptionCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 subscription} other{{count} subscriptions}}'**
  String subscriptionCount(int count);

  /// No description provided for @noServersInSubscription.
  ///
  /// In en, this message translates to:
  /// **'No servers in this subscription'**
  String get noServersInSubscription;

  /// No description provided for @delete.
  ///
  /// In en, this message translates to:
  /// **'Delete'**
  String get delete;

  /// No description provided for @selectUnreachable.
  ///
  /// In en, this message translates to:
  /// **'Select unreachable'**
  String get selectUnreachable;

  /// No description provided for @selectedCount.
  ///
  /// In en, this message translates to:
  /// **'{count} selected'**
  String selectedCount(int count);

  /// No description provided for @setByYourProvider.
  ///
  /// In en, this message translates to:
  /// **'Set by your provider'**
  String get setByYourProvider;

  /// No description provided for @noCustomRouting.
  ///
  /// In en, this message translates to:
  /// **'No custom routing'**
  String get noCustomRouting;

  /// No description provided for @refreshNamed.
  ///
  /// In en, this message translates to:
  /// **'Refresh {name}'**
  String refreshNamed(Object name);

  /// No description provided for @rename.
  ///
  /// In en, this message translates to:
  /// **'Rename'**
  String get rename;

  /// No description provided for @shareLinksFormat.
  ///
  /// In en, this message translates to:
  /// **'Share links'**
  String get shareLinksFormat;

  /// No description provided for @originalSubscription.
  ///
  /// In en, this message translates to:
  /// **'Original subscription'**
  String get originalSubscription;

  /// No description provided for @subscriptionFormat.
  ///
  /// In en, this message translates to:
  /// **'Subscription format'**
  String get subscriptionFormat;

  /// No description provided for @downloadOptions.
  ///
  /// In en, this message translates to:
  /// **'Download options'**
  String get downloadOptions;

  /// No description provided for @shareSubscription.
  ///
  /// In en, this message translates to:
  /// **'Share subscription'**
  String get shareSubscription;

  /// No description provided for @accountDetails.
  ///
  /// In en, this message translates to:
  /// **'Account details'**
  String get accountDetails;

  /// No description provided for @pinSubscription.
  ///
  /// In en, this message translates to:
  /// **'Pin subscription'**
  String get pinSubscription;

  /// No description provided for @unpinSubscription.
  ///
  /// In en, this message translates to:
  /// **'Unpin subscription'**
  String get unpinSubscription;

  /// No description provided for @subscriptionActions.
  ///
  /// In en, this message translates to:
  /// **'Subscription actions'**
  String get subscriptionActions;

  /// No description provided for @testSubscriptionNodes.
  ///
  /// In en, this message translates to:
  /// **'Test this subscription’s nodes'**
  String get testSubscriptionNodes;

  /// No description provided for @testAllNodes.
  ///
  /// In en, this message translates to:
  /// **'Test all nodes'**
  String get testAllNodes;

  /// No description provided for @useNodePingForIcmp.
  ///
  /// In en, this message translates to:
  /// **'Use a node’s Ping button for ICMP'**
  String get useNodePingForIcmp;

  /// No description provided for @testing.
  ///
  /// In en, this message translates to:
  /// **'Testing…'**
  String get testing;

  /// No description provided for @otherLocations.
  ///
  /// In en, this message translates to:
  /// **'Other locations'**
  String get otherLocations;

  /// No description provided for @lowestLatencySemantics.
  ///
  /// In en, this message translates to:
  /// **'{ms, plural, other{Lowest latency: {ms} milliseconds}}'**
  String lowestLatencySemantics(int ms);

  /// No description provided for @clearSearch.
  ///
  /// In en, this message translates to:
  /// **'Clear search'**
  String get clearSearch;

  /// No description provided for @noServersYet.
  ///
  /// In en, this message translates to:
  /// **'No servers yet'**
  String get noServersYet;

  /// No description provided for @showAllServers.
  ///
  /// In en, this message translates to:
  /// **'Show all servers'**
  String get showAllServers;

  /// No description provided for @noFavoriteServers.
  ///
  /// In en, this message translates to:
  /// **'No favorite servers'**
  String get noFavoriteServers;

  /// No description provided for @onboardingStep3Proxy.
  ///
  /// In en, this message translates to:
  /// **'Press Connect. Only apps set to use the local proxy go through it; turn on System-wide VPN in Settings > Connection to connect all apps.'**
  String get onboardingStep3Proxy;

  /// No description provided for @onboardingStep3Vpn.
  ///
  /// In en, this message translates to:
  /// **'Press Connect. Administrator approval is requested on the first VPN connection in this app session.'**
  String get onboardingStep3Vpn;

  /// No description provided for @onboardingStep3Mac.
  ///
  /// In en, this message translates to:
  /// **'Press Connect. macOS asks once to allow the VPN configuration.'**
  String get onboardingStep3Mac;

  /// No description provided for @openFile.
  ///
  /// In en, this message translates to:
  /// **'Open file'**
  String get openFile;

  /// No description provided for @onboardingStep2.
  ///
  /// In en, this message translates to:
  /// **'Add it here.'**
  String get onboardingStep2;

  /// No description provided for @onboardingStep1.
  ///
  /// In en, this message translates to:
  /// **'Get a subscription link or QR code from your provider. Elarni has no servers of its own.'**
  String get onboardingStep1;

  /// No description provided for @onboardingTitle.
  ///
  /// In en, this message translates to:
  /// **'Get connected in three steps'**
  String get onboardingTitle;

  /// No description provided for @serverActions.
  ///
  /// In en, this message translates to:
  /// **'Server actions'**
  String get serverActions;

  /// No description provided for @open.
  ///
  /// In en, this message translates to:
  /// **'Open'**
  String get open;

  /// No description provided for @openInTelegram.
  ///
  /// In en, this message translates to:
  /// **'Open in Telegram'**
  String get openInTelegram;

  /// No description provided for @checkExit.
  ///
  /// In en, this message translates to:
  /// **'Check exit'**
  String get checkExit;

  /// No description provided for @checking.
  ///
  /// In en, this message translates to:
  /// **'Checking…'**
  String get checking;

  /// No description provided for @serverConfig.
  ///
  /// In en, this message translates to:
  /// **'Server config'**
  String get serverConfig;

  /// No description provided for @exitMismatch.
  ///
  /// In en, this message translates to:
  /// **'{server}\'s name says {named}, but its exit is in {exit}.'**
  String exitMismatch(Object server, Object named, Object exit);

  /// No description provided for @addFavorite.
  ///
  /// In en, this message translates to:
  /// **'Add favorite'**
  String get addFavorite;

  /// No description provided for @removeFavorite.
  ///
  /// In en, this message translates to:
  /// **'Remove favorite'**
  String get removeFavorite;

  /// No description provided for @unknownLocation.
  ///
  /// In en, this message translates to:
  /// **'Unknown location'**
  String get unknownLocation;

  /// No description provided for @selectNamed.
  ///
  /// In en, this message translates to:
  /// **'Select {name}'**
  String selectNamed(Object name);

  /// No description provided for @deleteServer.
  ///
  /// In en, this message translates to:
  /// **'Delete server'**
  String get deleteServer;

  /// No description provided for @hideServer.
  ///
  /// In en, this message translates to:
  /// **'Hide server'**
  String get hideServer;

  /// No description provided for @renameServer.
  ///
  /// In en, this message translates to:
  /// **'Rename server'**
  String get renameServer;

  /// No description provided for @ping.
  ///
  /// In en, this message translates to:
  /// **'Ping'**
  String get ping;

  /// No description provided for @skipped.
  ///
  /// In en, this message translates to:
  /// **'Skipped'**
  String get skipped;

  /// No description provided for @localProxyMode.
  ///
  /// In en, this message translates to:
  /// **'Local proxy mode'**
  String get localProxyMode;

  /// No description provided for @selectServerToConnect.
  ///
  /// In en, this message translates to:
  /// **'Select a server to get connected.'**
  String get selectServerToConnect;

  /// No description provided for @chooseServer.
  ///
  /// In en, this message translates to:
  /// **'Choose a server'**
  String get chooseServer;

  /// No description provided for @stateConnectionFailed.
  ///
  /// In en, this message translates to:
  /// **'Connection failed'**
  String get stateConnectionFailed;

  /// No description provided for @stateReconnecting.
  ///
  /// In en, this message translates to:
  /// **'Reconnecting…'**
  String get stateReconnecting;

  /// No description provided for @stateDisconnecting.
  ///
  /// In en, this message translates to:
  /// **'Disconnecting…'**
  String get stateDisconnecting;

  /// No description provided for @stateConnectedNoTraffic.
  ///
  /// In en, this message translates to:
  /// **'Connected · no traffic'**
  String get stateConnectedNoTraffic;

  /// No description provided for @stateConnectedStalled.
  ///
  /// In en, this message translates to:
  /// **'Connected · transfers cut off'**
  String get stateConnectedStalled;

  /// No description provided for @stateConnected.
  ///
  /// In en, this message translates to:
  /// **'Connected'**
  String get stateConnected;

  /// No description provided for @stateConnecting.
  ///
  /// In en, this message translates to:
  /// **'Connecting…'**
  String get stateConnecting;

  /// No description provided for @statePreparing.
  ///
  /// In en, this message translates to:
  /// **'Preparing…'**
  String get statePreparing;

  /// No description provided for @stateReadyToConnect.
  ///
  /// In en, this message translates to:
  /// **'Ready to connect'**
  String get stateReadyToConnect;

  /// No description provided for @stateDisconnected.
  ///
  /// In en, this message translates to:
  /// **'Disconnected'**
  String get stateDisconnected;

  /// No description provided for @connectionStatusUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Connection status unavailable'**
  String get connectionStatusUnavailable;

  /// No description provided for @connect.
  ///
  /// In en, this message translates to:
  /// **'Connect'**
  String get connect;

  /// No description provided for @notNow.
  ///
  /// In en, this message translates to:
  /// **'Not now'**
  String get notNow;

  /// No description provided for @download.
  ///
  /// In en, this message translates to:
  /// **'Download'**
  String get download;

  /// No description provided for @requireLogin.
  ///
  /// In en, this message translates to:
  /// **'Require a login'**
  String get requireLogin;

  /// No description provided for @anyProgramCanUseProxy.
  ///
  /// In en, this message translates to:
  /// **'Any program on this device can use it.'**
  String get anyProgramCanUseProxy;

  /// No description provided for @localProxyWithoutLogin.
  ///
  /// In en, this message translates to:
  /// **'Your local proxy accepts apps without a login'**
  String get localProxyWithoutLogin;

  /// No description provided for @liftBlock.
  ///
  /// In en, this message translates to:
  /// **'Lift block'**
  String get liftBlock;

  /// No description provided for @reconnect.
  ///
  /// In en, this message translates to:
  /// **'Reconnect'**
  String get reconnect;

  /// No description provided for @connectionStoppedUnexpectedlyShort.
  ///
  /// In en, this message translates to:
  /// **'The connection stopped unexpectedly.'**
  String get connectionStoppedUnexpectedlyShort;

  /// No description provided for @trafficBlockedUntilReconnect.
  ///
  /// In en, this message translates to:
  /// **'Traffic blocked until you reconnect'**
  String get trafficBlockedUntilReconnect;

  /// No description provided for @deleteProfileAndRulesQuestion.
  ///
  /// In en, this message translates to:
  /// **'Delete {name} and its rules?'**
  String deleteProfileAndRulesQuestion(Object name);

  /// No description provided for @deleteRoutingProfileQuestion.
  ///
  /// In en, this message translates to:
  /// **'Delete routing profile?'**
  String get deleteRoutingProfileQuestion;

  /// No description provided for @reset.
  ///
  /// In en, this message translates to:
  /// **'Reset'**
  String get reset;

  /// No description provided for @replaceEditsQuestion.
  ///
  /// In en, this message translates to:
  /// **'Replace your edits to {name} with the subscription version?'**
  String replaceEditsQuestion(Object name);

  /// No description provided for @resetRoutingProfileQuestion.
  ///
  /// In en, this message translates to:
  /// **'Reset routing profile?'**
  String get resetRoutingProfileQuestion;

  /// No description provided for @resetToSubscriptionVersion.
  ///
  /// In en, this message translates to:
  /// **'Reset to subscription version'**
  String get resetToSubscriptionVersion;

  /// No description provided for @duplicate.
  ///
  /// In en, this message translates to:
  /// **'Duplicate'**
  String get duplicate;

  /// No description provided for @editJson.
  ///
  /// In en, this message translates to:
  /// **'Edit JSON'**
  String get editJson;

  /// No description provided for @refreshRoutingData.
  ///
  /// In en, this message translates to:
  /// **'Refresh routing data'**
  String get refreshRoutingData;

  /// No description provided for @profileDetails.
  ///
  /// In en, this message translates to:
  /// **'Profile details'**
  String get profileDetails;

  /// No description provided for @editRoutingAndDns.
  ///
  /// In en, this message translates to:
  /// **'Edit routing and DNS'**
  String get editRoutingAndDns;

  /// No description provided for @actionsFor.
  ///
  /// In en, this message translates to:
  /// **'Actions for {name}'**
  String actionsFor(Object name);

  /// No description provided for @managedListsNeedAttention.
  ///
  /// In en, this message translates to:
  /// **'Managed lists need attention'**
  String get managedListsNeedAttention;

  /// No description provided for @downloadNeedsAttention.
  ///
  /// In en, this message translates to:
  /// **'Download needs attention'**
  String get downloadNeedsAttention;

  /// No description provided for @otherProfiles.
  ///
  /// In en, this message translates to:
  /// **'Other profiles'**
  String get otherProfiles;

  /// No description provided for @routingEmptyHelp.
  ///
  /// In en, this message translates to:
  /// **'Create one with New profile, or use Import to add a routing file, link, or QR code.'**
  String get routingEmptyHelp;

  /// No description provided for @noRoutingProfiles.
  ///
  /// In en, this message translates to:
  /// **'No routing profiles'**
  String get noRoutingProfiles;

  /// No description provided for @deviceIdHelp.
  ///
  /// In en, this message translates to:
  /// **'Elarni sends each provider a different device ID, made from a random key on this device. Providers can\'t link your IDs to each other. A renamed subscription, a changed refresh interval and your routing choice stay after a refresh.'**
  String get deviceIdHelp;

  /// No description provided for @registeredByProvider.
  ///
  /// In en, this message translates to:
  /// **'Registered · set by your provider'**
  String get registeredByProvider;

  /// No description provided for @loading.
  ///
  /// In en, this message translates to:
  /// **'Loading'**
  String get loading;

  /// No description provided for @deviceId.
  ///
  /// In en, this message translates to:
  /// **'Device ID'**
  String get deviceId;

  /// No description provided for @everyHours.
  ///
  /// In en, this message translates to:
  /// **'{hours, plural, other{Every {hours} h}}'**
  String everyHours(int hours);

  /// No description provided for @refreshes.
  ///
  /// In en, this message translates to:
  /// **'Refreshes'**
  String get refreshes;

  /// No description provided for @appSetting.
  ///
  /// In en, this message translates to:
  /// **'App setting'**
  String get appSetting;

  /// No description provided for @yourOverride.
  ///
  /// In en, this message translates to:
  /// **'Your override'**
  String get yourOverride;

  /// No description provided for @updated.
  ///
  /// In en, this message translates to:
  /// **'Updated'**
  String get updated;

  /// No description provided for @providerNotice.
  ///
  /// In en, this message translates to:
  /// **'Provider notice'**
  String get providerNotice;

  /// No description provided for @unsupportedProviderDirectives.
  ///
  /// In en, this message translates to:
  /// **'Unsupported provider directives'**
  String get unsupportedProviderDirectives;

  /// No description provided for @providerDnsNotice.
  ///
  /// In en, this message translates to:
  /// **'The provider\'s DNS asks this device\'s resolver, outside the tunnel. Elarni uses its own DNS for these servers.'**
  String get providerDnsNotice;

  /// No description provided for @serversNotAdded.
  ///
  /// In en, this message translates to:
  /// **'Servers not added'**
  String get serversNotAdded;

  /// kinds lists the servers' protocols, such as "ssh, naive".
  ///
  /// In en, this message translates to:
  /// **'{count} ({kinds}). Elarni does not support these servers; the rest were added.'**
  String serversNotAddedText(int count, String kinds);

  /// No description provided for @providerAsksKeepSettings.
  ///
  /// In en, this message translates to:
  /// **'Your provider asks you to keep its settings. You can still change them.'**
  String get providerAsksKeepSettings;

  /// No description provided for @providerRouting.
  ///
  /// In en, this message translates to:
  /// **'Provider routing'**
  String get providerRouting;

  /// No description provided for @providerRoutingDisabled.
  ///
  /// In en, this message translates to:
  /// **'Disabled'**
  String get providerRoutingDisabled;

  /// No description provided for @expires.
  ///
  /// In en, this message translates to:
  /// **'Expires'**
  String get expires;

  /// No description provided for @online.
  ///
  /// In en, this message translates to:
  /// **'Online'**
  String get online;

  /// No description provided for @offline.
  ///
  /// In en, this message translates to:
  /// **'Offline'**
  String get offline;

  /// No description provided for @providerStatus.
  ///
  /// In en, this message translates to:
  /// **'Provider status'**
  String get providerStatus;

  /// No description provided for @updatedAgo.
  ///
  /// In en, this message translates to:
  /// **'Updated {when}'**
  String updatedAgo(String when);

  /// No description provided for @ofTotal.
  ///
  /// In en, this message translates to:
  /// **'of {total}'**
  String ofTotal(String total);

  /// No description provided for @amountUsed.
  ///
  /// In en, this message translates to:
  /// **'{amount} used'**
  String amountUsed(String amount);

  /// No description provided for @expiredDate.
  ///
  /// In en, this message translates to:
  /// **'Expired {date}'**
  String expiredDate(String date);

  /// No description provided for @valuesFrom.
  ///
  /// In en, this message translates to:
  /// **'These values are from {when}.'**
  String valuesFrom(String when);

  /// No description provided for @detailsDns.
  ///
  /// In en, this message translates to:
  /// **'DNS'**
  String get detailsDns;

  /// No description provided for @detailsPlan.
  ///
  /// In en, this message translates to:
  /// **'Plan'**
  String get detailsPlan;

  /// No description provided for @detailsNotices.
  ///
  /// In en, this message translates to:
  /// **'Notices'**
  String get detailsNotices;

  /// No description provided for @detailsUpdatesDevice.
  ///
  /// In en, this message translates to:
  /// **'Updates and this device'**
  String get detailsUpdatesDevice;

  /// No description provided for @statusReady.
  ///
  /// In en, this message translates to:
  /// **'Ready'**
  String get statusReady;

  /// No description provided for @statusDeviceLimit.
  ///
  /// In en, this message translates to:
  /// **'Provider device limit reached'**
  String get statusDeviceLimit;

  /// No description provided for @statusDeviceRequired.
  ///
  /// In en, this message translates to:
  /// **'Provider requires device registration'**
  String get statusDeviceRequired;

  /// No description provided for @statusRefreshing.
  ///
  /// In en, this message translates to:
  /// **'Refreshing'**
  String get statusRefreshing;

  /// No description provided for @refreshFailed.
  ///
  /// In en, this message translates to:
  /// **'Refresh failed'**
  String get refreshFailed;

  /// No description provided for @statusApprovalRequired.
  ///
  /// In en, this message translates to:
  /// **'Approval required'**
  String get statusApprovalRequired;

  /// No description provided for @riskPrivateTarget.
  ///
  /// In en, this message translates to:
  /// **'This subscription connects to a private or link-local network.'**
  String get riskPrivateTarget;

  /// No description provided for @riskLoopbackTarget.
  ///
  /// In en, this message translates to:
  /// **'This subscription connects to this computer.'**
  String get riskLoopbackTarget;

  /// No description provided for @riskCleartextHttp.
  ///
  /// In en, this message translates to:
  /// **'This subscription uses an unencrypted HTTP connection.'**
  String get riskCleartextHttp;

  /// No description provided for @subscriptionDestinations.
  ///
  /// In en, this message translates to:
  /// **'Destinations: {destinations}.'**
  String subscriptionDestinations(String destinations);

  /// No description provided for @connectionNotChecked.
  ///
  /// In en, this message translates to:
  /// **'Connection has not been checked'**
  String get connectionNotChecked;

  /// No description provided for @trafficPassesThroughServer.
  ///
  /// In en, this message translates to:
  /// **'Traffic passes through the server'**
  String get trafficPassesThroughServer;

  /// No description provided for @recoveryInProgress.
  ///
  /// In en, this message translates to:
  /// **'Recovery in progress…'**
  String get recoveryInProgress;

  /// No description provided for @automaticChecksUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Automatic checks unavailable for this routing setup'**
  String get automaticChecksUnavailable;

  /// No description provided for @automaticCheckFailed.
  ///
  /// In en, this message translates to:
  /// **'Automatic connection check failed'**
  String get automaticCheckFailed;

  /// No description provided for @latestAutomaticCheckPassed.
  ///
  /// In en, this message translates to:
  /// **'Latest automatic check passed'**
  String get latestAutomaticCheckPassed;

  /// No description provided for @automaticTrafficChecksUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Automatic traffic checks unavailable for this routing setup'**
  String get automaticTrafficChecksUnavailable;

  /// No description provided for @recoveryBackupsWithoutChecks.
  ///
  /// In en, this message translates to:
  /// **'With routing rules the app does not check traffic itself. The tunnel still moves to a backup server that has the same rules.'**
  String get recoveryBackupsWithoutChecks;

  /// No description provided for @serverPassedNoTraffic.
  ///
  /// In en, this message translates to:
  /// **'The server passed no traffic at {time}. Checking again each minute.'**
  String serverPassedNoTraffic(Object time);

  /// No description provided for @serverCutsTransfersOff.
  ///
  /// In en, this message translates to:
  /// **'Connected, but this server’s network cuts transfers off. Pages will not load; choose another server.'**
  String get serverCutsTransfersOff;

  /// No description provided for @connectionCheckUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Connection check unavailable for this routing setup'**
  String get connectionCheckUnavailable;

  /// No description provided for @checkingConnection.
  ///
  /// In en, this message translates to:
  /// **'Checking connection…'**
  String get checkingConnection;

  /// No description provided for @lastKnownState.
  ///
  /// In en, this message translates to:
  /// **'Last known state: {state}'**
  String lastKnownState(Object state);

  /// No description provided for @refreshStatusToCheck.
  ///
  /// In en, this message translates to:
  /// **'Refresh status to check the connection'**
  String get refreshStatusToCheck;

  /// No description provided for @whitelistModeRussianFirst.
  ///
  /// In en, this message translates to:
  /// **'Whitelist mode: Russian-entry servers first'**
  String get whitelistModeRussianFirst;

  /// No description provided for @staleHttpCheckAt.
  ///
  /// In en, this message translates to:
  /// **'Stale HTTP check at {time}'**
  String staleHttpCheckAt(String time);

  /// No description provided for @connectionCheckPassedAt.
  ///
  /// In en, this message translates to:
  /// **'Connection check passed at {time}'**
  String connectionCheckPassedAt(String time);

  /// No description provided for @connectionCheckFailedAt.
  ///
  /// In en, this message translates to:
  /// **'Connection check failed at {time}'**
  String connectionCheckFailedAt(String time);

  /// No description provided for @probeTcpEndpoint.
  ///
  /// In en, this message translates to:
  /// **'TCP endpoint'**
  String get probeTcpEndpoint;

  /// No description provided for @probeIcmpEndpoint.
  ///
  /// In en, this message translates to:
  /// **'ICMP endpoint'**
  String get probeIcmpEndpoint;

  /// No description provided for @probeActiveConnectionHttp.
  ///
  /// In en, this message translates to:
  /// **'Active connection HTTP'**
  String get probeActiveConnectionHttp;

  /// No description provided for @probeProxyHttp.
  ///
  /// In en, this message translates to:
  /// **'Proxy HTTP'**
  String get probeProxyHttp;

  /// No description provided for @timeUnavailable.
  ///
  /// In en, this message translates to:
  /// **'time unavailable'**
  String get timeUnavailable;

  /// No description provided for @secondsAgo.
  ///
  /// In en, this message translates to:
  /// **'{seconds}s ago'**
  String secondsAgo(int seconds);

  /// No description provided for @minutesAgo.
  ///
  /// In en, this message translates to:
  /// **'{minutes}m ago'**
  String minutesAgo(int minutes);

  /// No description provided for @hoursAgo.
  ///
  /// In en, this message translates to:
  /// **'{hours}h ago'**
  String hoursAgo(int hours);

  /// No description provided for @daysAgo.
  ///
  /// In en, this message translates to:
  /// **'{days}d ago'**
  String daysAgo(int days);

  /// No description provided for @stale.
  ///
  /// In en, this message translates to:
  /// **'stale'**
  String get stale;

  /// No description provided for @connectedAt.
  ///
  /// In en, this message translates to:
  /// **'Connected {when}'**
  String connectedAt(String when);

  /// No description provided for @configurationChanged.
  ///
  /// In en, this message translates to:
  /// **'configuration changed'**
  String get configurationChanged;

  /// No description provided for @shortMonths.
  ///
  /// In en, this message translates to:
  /// **'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'**
  String get shortMonths;

  /// No description provided for @expiredOn.
  ///
  /// In en, this message translates to:
  /// **'expired {date}'**
  String expiredOn(String date);

  /// No description provided for @expiresOn.
  ///
  /// In en, this message translates to:
  /// **'expires {date}'**
  String expiresOn(String date);

  /// No description provided for @profileCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 profile} other{{count} profiles}}'**
  String profileCount(int count);

  /// No description provided for @exhausted.
  ///
  /// In en, this message translates to:
  /// **'Exhausted'**
  String get exhausted;

  /// No description provided for @profileFromSubscription.
  ///
  /// In en, this message translates to:
  /// **'Subscription'**
  String get profileFromSubscription;

  /// No description provided for @profileCustom.
  ///
  /// In en, this message translates to:
  /// **'Custom'**
  String get profileCustom;

  /// No description provided for @profileEdited.
  ///
  /// In en, this message translates to:
  /// **'Edited'**
  String get profileEdited;

  /// No description provided for @youHaveVersion.
  ///
  /// In en, this message translates to:
  /// **'You have {version}. It keeps working; update when it suits you.'**
  String youHaveVersion(String version);

  /// No description provided for @connectionStateSemantics.
  ///
  /// In en, this message translates to:
  /// **'Connection state: {state}'**
  String connectionStateSemantics(String state);

  /// No description provided for @exitAt.
  ///
  /// In en, this message translates to:
  /// **'Exit: {country} · {ip}'**
  String exitAt(String country, String ip);

  /// No description provided for @unknownCountry.
  ///
  /// In en, this message translates to:
  /// **'unknown country'**
  String get unknownCountry;

  /// No description provided for @checkingExit.
  ///
  /// In en, this message translates to:
  /// **'Checking exit…'**
  String get checkingExit;

  /// No description provided for @exitCheckFailed.
  ///
  /// In en, this message translates to:
  /// **'Exit check failed'**
  String get exitCheckFailed;

  /// No description provided for @unsupportedTest.
  ///
  /// In en, this message translates to:
  /// **'Unsupported test'**
  String get unsupportedTest;

  /// No description provided for @testServerLatency.
  ///
  /// In en, this message translates to:
  /// **'Test server latency'**
  String get testServerLatency;

  /// No description provided for @serverCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 server} other{{count} servers}}'**
  String serverCount(int count);

  /// A message line of a subscription's provider, such as the traffic left, shown under the subscription's name.
  ///
  /// In en, this message translates to:
  /// **'Provider: {message}'**
  String providerMessageLine(String message);

  /// No description provided for @runtime.
  ///
  /// In en, this message translates to:
  /// **'Runtime'**
  String get runtime;

  /// No description provided for @failureFetch.
  ///
  /// In en, this message translates to:
  /// **'Download failed'**
  String get failureFetch;

  /// No description provided for @failureFetchText.
  ///
  /// In en, this message translates to:
  /// **'The download failed. Check this device’s network, then retry.'**
  String get failureFetchText;

  /// No description provided for @failureDns.
  ///
  /// In en, this message translates to:
  /// **'Address lookup failed'**
  String get failureDns;

  /// No description provided for @failureDnsText.
  ///
  /// In en, this message translates to:
  /// **'The address could not be looked up. Check this device’s network and DNS, then retry.'**
  String get failureDnsText;

  /// No description provided for @failureProviderUnreachable.
  ///
  /// In en, this message translates to:
  /// **'Provider unreachable'**
  String get failureProviderUnreachable;

  /// No description provided for @failureProviderUnreachableText.
  ///
  /// In en, this message translates to:
  /// **'{provider}’s server did not answer. Your network may block it, or it is down. Retry later or ask the provider for a mirror.'**
  String failureProviderUnreachableText(String provider);

  /// No description provided for @failureProviderError.
  ///
  /// In en, this message translates to:
  /// **'Provider error'**
  String get failureProviderError;

  /// No description provided for @failureProviderErrorText.
  ///
  /// In en, this message translates to:
  /// **'{provider}’s server reported an error. Nothing is wrong with Elarni or this device; retry later.'**
  String failureProviderErrorText(String provider);

  /// No description provided for @failureRateLimited.
  ///
  /// In en, this message translates to:
  /// **'Rate limited'**
  String get failureRateLimited;

  /// No description provided for @failureRateLimitedText.
  ///
  /// In en, this message translates to:
  /// **'{provider} is limiting requests. Elarni retries later; wait before refreshing again.'**
  String failureRateLimitedText(String provider);

  /// No description provided for @failureDenied.
  ///
  /// In en, this message translates to:
  /// **'Access refused'**
  String get failureDenied;

  /// No description provided for @failureDeniedText.
  ///
  /// In en, this message translates to:
  /// **'{provider} refused the request. The subscription may have expired, run out of traffic or reached its device limit. Contact the provider.'**
  String failureDeniedText(String provider);

  /// No description provided for @failureLinkRemoved.
  ///
  /// In en, this message translates to:
  /// **'Link removed'**
  String get failureLinkRemoved;

  /// No description provided for @failureLinkRemovedText.
  ///
  /// In en, this message translates to:
  /// **'{provider} removed or changed this link. Ask the provider for a new one.'**
  String failureLinkRemovedText(String provider);

  /// No description provided for @failureEncrypted.
  ///
  /// In en, this message translates to:
  /// **'Encrypted for another app'**
  String get failureEncrypted;

  /// No description provided for @failureEncryptedText.
  ///
  /// In en, this message translates to:
  /// **'{provider} encrypted this subscription for another app, such as Happ, and Elarni cannot read it. Ask the provider for a link without encryption.'**
  String failureEncryptedText(String provider);

  /// No description provided for @failureUnsupported.
  ///
  /// In en, this message translates to:
  /// **'Unsupported content'**
  String get failureUnsupported;

  /// No description provided for @failureUnsupportedText.
  ///
  /// In en, this message translates to:
  /// **'{provider} sent nothing Elarni can read: the format or one of its settings is not supported.'**
  String failureUnsupportedText(String provider);

  /// No description provided for @failureUnencrypted.
  ///
  /// In en, this message translates to:
  /// **'Servers without encryption'**
  String get failureUnencrypted;

  /// No description provided for @failureUnencryptedText.
  ///
  /// In en, this message translates to:
  /// **'{provider} sent only servers without TLS, REALITY or VLESS encryption. Elarni accepts such a server only on a private network.'**
  String failureUnencryptedText(String provider);

  /// No description provided for @failureDeviceLimitText.
  ///
  /// In en, this message translates to:
  /// **'{provider} reached this subscription’s device limit. Remove a device in your account with the provider, or contact the provider.'**
  String failureDeviceLimitText(String provider);

  /// No description provided for @failureDeviceRequiredText.
  ///
  /// In en, this message translates to:
  /// **'{provider} requires device registration. Open your account with the provider, or contact the provider.'**
  String failureDeviceRequiredText(String provider);

  /// No description provided for @reductionStatus.
  ///
  /// In en, this message translates to:
  /// **'Reduction: {status}'**
  String reductionStatus(Object status);

  /// No description provided for @routingDataStatus.
  ///
  /// In en, this message translates to:
  /// **'Routing data: {status}'**
  String routingDataStatus(Object status);

  /// No description provided for @routingDataReady.
  ///
  /// In en, this message translates to:
  /// **'Ready'**
  String get routingDataReady;

  /// No description provided for @routingDataPending.
  ///
  /// In en, this message translates to:
  /// **'Pending'**
  String get routingDataPending;

  /// No description provided for @routingDataFailed.
  ///
  /// In en, this message translates to:
  /// **'Failed'**
  String get routingDataFailed;

  /// No description provided for @reductionReady.
  ///
  /// In en, this message translates to:
  /// **'Reduced to the codes in use'**
  String get reductionReady;

  /// No description provided for @reductionFullFileFallback.
  ///
  /// In en, this message translates to:
  /// **'Using complete files'**
  String get reductionFullFileFallback;

  /// No description provided for @routingProfileGone.
  ///
  /// In en, this message translates to:
  /// **'This routing profile no longer exists.'**
  String get routingProfileGone;

  /// No description provided for @routingProfileRemoved.
  ///
  /// In en, this message translates to:
  /// **'Routing profile removed'**
  String get routingProfileRemoved;

  /// No description provided for @happRoutingJson.
  ///
  /// In en, this message translates to:
  /// **'Happ routing JSON'**
  String get happRoutingJson;

  /// No description provided for @editNamed.
  ///
  /// In en, this message translates to:
  /// **'Edit {name}'**
  String editNamed(Object name);

  /// No description provided for @deleteFailed.
  ///
  /// In en, this message translates to:
  /// **'Delete failed.'**
  String get deleteFailed;

  /// No description provided for @deleteSubscriptionNamedQuestion.
  ///
  /// In en, this message translates to:
  /// **'Delete {name} and its stored nodes?'**
  String deleteSubscriptionNamedQuestion(Object name);

  /// No description provided for @deleteSubscriptionQuestion.
  ///
  /// In en, this message translates to:
  /// **'Delete subscription?'**
  String get deleteSubscriptionQuestion;

  /// No description provided for @showFailed.
  ///
  /// In en, this message translates to:
  /// **'Show failed.'**
  String get showFailed;

  /// No description provided for @hiddenServers.
  ///
  /// In en, this message translates to:
  /// **'Hidden servers'**
  String get hiddenServers;

  /// No description provided for @deviceIdNotReset.
  ///
  /// In en, this message translates to:
  /// **'Device ID not reset.'**
  String get deviceIdNotReset;

  /// No description provided for @deviceIdResetHelp.
  ///
  /// In en, this message translates to:
  /// **'{name} will see this device as new. If it limits devices, the new ID needs a free slot, and the old one may hold a slot until {name} removes it. Your other subscriptions keep their IDs.'**
  String deviceIdResetHelp(Object name);

  /// No description provided for @resetDeviceIdQuestion.
  ///
  /// In en, this message translates to:
  /// **'Reset device ID for {name}?'**
  String resetDeviceIdQuestion(Object name);

  /// No description provided for @hideFailed.
  ///
  /// In en, this message translates to:
  /// **'Hide failed.'**
  String get hideFailed;

  /// No description provided for @serversStayHidden.
  ///
  /// In en, this message translates to:
  /// **'They stay hidden after refreshes. Show them again from Hidden servers.'**
  String get serversStayHidden;

  /// No description provided for @serversRemovedFrom.
  ///
  /// In en, this message translates to:
  /// **'They are removed from {name}.'**
  String serversRemovedFrom(Object name);

  /// No description provided for @deleteCountQuestion.
  ///
  /// In en, this message translates to:
  /// **'Delete {count}?'**
  String deleteCountQuestion(Object count);

  /// No description provided for @hideCountQuestion.
  ///
  /// In en, this message translates to:
  /// **'Hide {count}?'**
  String hideCountQuestion(Object count);

  /// No description provided for @serverStaysHidden.
  ///
  /// In en, this message translates to:
  /// **'{name} stays hidden after refreshes. Show it again from Hidden servers.'**
  String serverStaysHidden(Object name);

  /// No description provided for @deleteNamedQuestion.
  ///
  /// In en, this message translates to:
  /// **'Delete {name}?'**
  String deleteNamedQuestion(Object name);

  /// No description provided for @deleteServerQuestion.
  ///
  /// In en, this message translates to:
  /// **'Delete server?'**
  String get deleteServerQuestion;

  /// No description provided for @perAppTargetsFollowRouting.
  ///
  /// In en, this message translates to:
  /// **'Per-app routing sends these apps through it: {apps}. They will follow the routing rules instead.'**
  String perAppTargetsFollowRouting(String apps);

  /// No description provided for @perAppTargetsNotRestored.
  ///
  /// In en, this message translates to:
  /// **'Per-app routing was not restored: {apps} still follow the routing rules. Choose their server again in Per-app routing.'**
  String perAppTargetsNotRestored(String apps);

  /// No description provided for @deleteSelectedRefused.
  ///
  /// In en, this message translates to:
  /// **'Delete failed. The selected server cannot be deleted: select another server first.'**
  String get deleteSelectedRefused;

  /// No description provided for @hideSelectedRefused.
  ///
  /// In en, this message translates to:
  /// **'Hide failed. The selected server cannot be hidden: select another server first.'**
  String get hideSelectedRefused;

  /// No description provided for @deleteServersChanged.
  ///
  /// In en, this message translates to:
  /// **'Delete failed: the server list changed meanwhile. Check it, then delete again.'**
  String get deleteServersChanged;

  /// No description provided for @hideServersChanged.
  ///
  /// In en, this message translates to:
  /// **'Hide failed: the server list changed meanwhile. Check it, then hide again.'**
  String get hideServersChanged;

  /// No description provided for @deleteBusy.
  ///
  /// In en, this message translates to:
  /// **'Delete failed. Another operation is in progress. Wait for it to finish, then delete again.'**
  String get deleteBusy;

  /// No description provided for @hideBusy.
  ///
  /// In en, this message translates to:
  /// **'Hide failed. Another operation is in progress. Wait for it to finish, then hide again.'**
  String get hideBusy;

  /// No description provided for @deleteCancelled.
  ///
  /// In en, this message translates to:
  /// **'Delete was stopped by another action, and nothing was deleted. Delete again.'**
  String get deleteCancelled;

  /// No description provided for @hideCancelled.
  ///
  /// In en, this message translates to:
  /// **'Hide was stopped by another action, and nothing was hidden. Hide again.'**
  String get hideCancelled;

  /// No description provided for @hideServerQuestion.
  ///
  /// In en, this message translates to:
  /// **'Hide server?'**
  String get hideServerQuestion;

  /// No description provided for @configNotSaved.
  ///
  /// In en, this message translates to:
  /// **'Config not saved. It must be valid Xray JSON for one server.'**
  String get configNotSaved;

  /// No description provided for @copyConfigFailed.
  ///
  /// In en, this message translates to:
  /// **'Could not copy the config.'**
  String get copyConfigFailed;

  /// No description provided for @nextRefreshReplacesEdits.
  ///
  /// In en, this message translates to:
  /// **'{name}’s next refresh replaces your edits.'**
  String nextRefreshReplacesEdits(Object name);

  /// No description provided for @serverConfigUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Server config unavailable.'**
  String get serverConfigUnavailable;

  /// No description provided for @refreshToShowConfig.
  ///
  /// In en, this message translates to:
  /// **'Refresh {name} to show this server’s config.'**
  String refreshToShowConfig(Object name);

  /// No description provided for @providerHidesConfig.
  ///
  /// In en, this message translates to:
  /// **'The provider hides this server’s config.'**
  String get providerHidesConfig;

  /// No description provided for @renameFailed.
  ///
  /// In en, this message translates to:
  /// **'Rename failed.'**
  String get renameFailed;

  /// No description provided for @emptyUsesProviderName.
  ///
  /// In en, this message translates to:
  /// **'Leave empty to use the provider’s name.'**
  String get emptyUsesProviderName;

  /// No description provided for @renameSubscription.
  ///
  /// In en, this message translates to:
  /// **'Rename subscription'**
  String get renameSubscription;

  /// No description provided for @downloadOptionsNotSaved.
  ///
  /// In en, this message translates to:
  /// **'Subscription download options could not be saved.'**
  String get downloadOptionsNotSaved;

  /// No description provided for @checkHostsAndRanges.
  ///
  /// In en, this message translates to:
  /// **'Check the host names and fragmentation ranges.'**
  String get checkHostsAndRanges;

  /// No description provided for @refreshWholeHours.
  ///
  /// In en, this message translates to:
  /// **'Refresh takes whole hours from 1 to 168.'**
  String get refreshWholeHours;

  /// No description provided for @fragmentIntervalRangeHelp.
  ///
  /// In en, this message translates to:
  /// **'0–1000, or a range such as 10-100'**
  String get fragmentIntervalRangeHelp;

  /// No description provided for @fragmentIntervalMs.
  ///
  /// In en, this message translates to:
  /// **'Fragment interval (ms)'**
  String get fragmentIntervalMs;

  /// No description provided for @fragmentLengthRangeHelp.
  ///
  /// In en, this message translates to:
  /// **'1–65535, or a range such as 80-250'**
  String get fragmentLengthRangeHelp;

  /// No description provided for @fragmentLengthBytes.
  ///
  /// In en, this message translates to:
  /// **'Fragment length (bytes)'**
  String get fragmentLengthBytes;

  /// No description provided for @fragmentClientHello.
  ///
  /// In en, this message translates to:
  /// **'Fragment TLS ClientHello'**
  String get fragmentClientHello;

  /// No description provided for @fragmentClientHelloHelp.
  ///
  /// In en, this message translates to:
  /// **'Splits the first TLS packet of the download so filters that match on it miss the hostname.'**
  String get fragmentClientHelloHelp;

  /// No description provided for @httpHostHelp.
  ///
  /// In en, this message translates to:
  /// **'Provider host for domain fronting. HTTPS subscriptions only.'**
  String get httpHostHelp;

  /// No description provided for @httpHost.
  ///
  /// In en, this message translates to:
  /// **'HTTP Host'**
  String get httpHost;

  /// No description provided for @connectAddressHelp.
  ///
  /// In en, this message translates to:
  /// **'Provider host or IP; TLS still verifies the subscription hostname.'**
  String get connectAddressHelp;

  /// No description provided for @connectAddress.
  ///
  /// In en, this message translates to:
  /// **'Connect address'**
  String get connectAddress;

  /// No description provided for @userAgentHelp.
  ///
  /// In en, this message translates to:
  /// **'For providers that serve only the clients they recognize.'**
  String get userAgentHelp;

  /// No description provided for @userAgent.
  ///
  /// In en, this message translates to:
  /// **'User agent'**
  String get userAgent;

  /// No description provided for @appDefault.
  ///
  /// In en, this message translates to:
  /// **'App default'**
  String get appDefault;

  /// No description provided for @sameAsLink.
  ///
  /// In en, this message translates to:
  /// **'Same as the link'**
  String get sameAsLink;

  /// No description provided for @subscriptionAdvancedSubtitle.
  ///
  /// In en, this message translates to:
  /// **'If downloads are blocked or filtered'**
  String get subscriptionAdvancedSubtitle;

  /// No description provided for @noneSet.
  ///
  /// In en, this message translates to:
  /// **'None set'**
  String get noneSet;

  /// No description provided for @countSet.
  ///
  /// In en, this message translates to:
  /// **'{count} set'**
  String countSet(int count);

  /// No description provided for @fallbackHostsTokenWarning.
  ///
  /// In en, this message translates to:
  /// **'Your subscription link and token are sent to these hosts. Add only hosts your provider gave you.'**
  String get fallbackHostsTokenWarning;

  /// No description provided for @oneHostPerLine.
  ///
  /// In en, this message translates to:
  /// **'One host per line'**
  String get oneHostPerLine;

  /// No description provided for @fallbackHostsHelp.
  ///
  /// In en, this message translates to:
  /// **'Tried in order when the download fails. One host per line, up to eight, without scheme, port or path. HTTP 404 and 410 stop retries.'**
  String get fallbackHostsHelp;

  /// No description provided for @fallbackHosts.
  ///
  /// In en, this message translates to:
  /// **'Fallback hosts'**
  String get fallbackHosts;

  /// No description provided for @subscriptionRefresh.
  ///
  /// In en, this message translates to:
  /// **'Refresh'**
  String get subscriptionRefresh;

  /// No description provided for @providerSchedule.
  ///
  /// In en, this message translates to:
  /// **'Provider\'s schedule'**
  String get providerSchedule;

  /// No description provided for @appSchedule.
  ///
  /// In en, this message translates to:
  /// **'App\'s schedule'**
  String get appSchedule;

  /// No description provided for @everyHoursFull.
  ///
  /// In en, this message translates to:
  /// **'{hours, plural, =1{Every hour} other{Every {hours} hours}}'**
  String everyHoursFull(int hours);

  /// No description provided for @myOwn.
  ///
  /// In en, this message translates to:
  /// **'My own'**
  String get myOwn;

  /// No description provided for @hoursRange.
  ///
  /// In en, this message translates to:
  /// **'Hours (1–168)'**
  String get hoursRange;

  /// No description provided for @sharingUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Sharing unavailable. Refresh the subscription and check whether the provider allows sharing.'**
  String get sharingUnavailable;

  /// No description provided for @copyDetailsFailed.
  ///
  /// In en, this message translates to:
  /// **'Could not copy connection details.'**
  String get copyDetailsFailed;

  /// No description provided for @anyoneCanUseDetails.
  ///
  /// In en, this message translates to:
  /// **'Anyone with this code or copied text can use these connection details.'**
  String get anyoneCanUseDetails;

  /// No description provided for @configTooLargeForQr.
  ///
  /// In en, this message translates to:
  /// **'This configuration is too large for a QR code. Use Copy.'**
  String get configTooLargeForQr;

  /// No description provided for @connectionQrCode.
  ///
  /// In en, this message translates to:
  /// **'Connection QR code'**
  String get connectionQrCode;

  /// No description provided for @backupNotSaved.
  ///
  /// In en, this message translates to:
  /// **'Backup could not be saved.'**
  String get backupNotSaved;

  /// No description provided for @backupNotRestored.
  ///
  /// In en, this message translates to:
  /// **'Backup could not be restored.'**
  String get backupNotRestored;

  /// No description provided for @backupNotSavedCheck.
  ///
  /// In en, this message translates to:
  /// **'Backup could not be saved. Refresh subscriptions and check provider sharing restrictions.'**
  String get backupNotSavedCheck;

  /// No description provided for @restoreFailedCheck.
  ///
  /// In en, this message translates to:
  /// **'Restore failed. Check the password and backup file.'**
  String get restoreFailedCheck;

  /// No description provided for @backupUnsupported.
  ///
  /// In en, this message translates to:
  /// **'This catalog cannot be backed up: a restore accepts at most 4,096 servers and names up to 1,024 bytes.'**
  String get backupUnsupported;

  /// No description provided for @restoreRollbackFailed.
  ///
  /// In en, this message translates to:
  /// **'Restore failed and recovery is incomplete. Restart Elarni.'**
  String get restoreRollbackFailed;

  /// No description provided for @refreshBeforeBackup.
  ///
  /// In en, this message translates to:
  /// **'Refresh every subscription before creating a backup.'**
  String get refreshBeforeBackup;

  /// No description provided for @sharingDisabledByProvider.
  ///
  /// In en, this message translates to:
  /// **'A provider has disabled sharing and backups.'**
  String get sharingDisabledByProvider;

  /// No description provided for @encryptedBackupSaved.
  ///
  /// In en, this message translates to:
  /// **'Encrypted backup saved.'**
  String get encryptedBackupSaved;

  /// No description provided for @backupSavedWithoutForbidden.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Backup saved without 1 subscription: {names}. Its provider does not allow backups.} other{Backup saved without {count} subscriptions: {names}. Their providers do not allow backups.}}'**
  String backupSavedWithoutForbidden(int count, String names);

  /// No description provided for @backupSavedWithoutUnrefreshed.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Backup saved without 1 subscription: {names}. Update it once first.} other{Backup saved without {count} subscriptions: {names}. Update them once first.}}'**
  String backupSavedWithoutUnrefreshed(int count, String names);

  /// No description provided for @backupAlsoWithoutUnrefreshed.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Also left out 1 subscription that was never updated: {names}. Update it once first.} other{Also left out {count} subscriptions that were never updated: {names}. Update them once first.}}'**
  String backupAlsoWithoutUnrefreshed(int count, String names);

  /// No description provided for @backupRestored.
  ///
  /// In en, this message translates to:
  /// **'Backup restored. Refresh subscription and routing data before connecting.'**
  String get backupRestored;

  /// No description provided for @backupRestoredPerAppTargets.
  ///
  /// In en, this message translates to:
  /// **'These apps were routed through servers the backup does not have: {apps}. They follow the routing rules now.'**
  String backupRestoredPerAppTargets(String apps);

  /// No description provided for @resetElarni.
  ///
  /// In en, this message translates to:
  /// **'Reset Elarni'**
  String get resetElarni;

  /// No description provided for @resetElarniHelp.
  ///
  /// In en, this message translates to:
  /// **'Saved data cannot be read. Reset sets it aside and starts empty.'**
  String get resetElarniHelp;

  /// No description provided for @resetElarniQuestion.
  ///
  /// In en, this message translates to:
  /// **'Reset Elarni?'**
  String get resetElarniQuestion;

  /// No description provided for @resetElarniBody.
  ///
  /// In en, this message translates to:
  /// **'Elarni’s saved data on this computer cannot be read. Reset keeps the unreadable file and starts with an empty list: subscriptions, servers and settings must be restored from a backup or added again. Providers that count devices will see this computer as a new device.'**
  String get resetElarniBody;

  /// No description provided for @elarniWasReset.
  ///
  /// In en, this message translates to:
  /// **'Elarni was reset. Restore a backup or add a subscription.'**
  String get elarniWasReset;

  /// No description provided for @chooseBackupAndRestore.
  ///
  /// In en, this message translates to:
  /// **'Choose backup and restore'**
  String get chooseBackupAndRestore;

  /// No description provided for @saveBackup.
  ///
  /// In en, this message translates to:
  /// **'Save backup'**
  String get saveBackup;

  /// No description provided for @backupPasswordRules.
  ///
  /// In en, this message translates to:
  /// **'Use at least 12 characters and matching passwords.'**
  String get backupPasswordRules;

  /// No description provided for @confirmPassword.
  ///
  /// In en, this message translates to:
  /// **'Confirm password'**
  String get confirmPassword;

  /// No description provided for @atLeast12Characters.
  ///
  /// In en, this message translates to:
  /// **'At least 12 characters'**
  String get atLeast12Characters;

  /// No description provided for @backupPassword.
  ///
  /// In en, this message translates to:
  /// **'Backup password'**
  String get backupPassword;

  /// No description provided for @createBackupSummary.
  ///
  /// In en, this message translates to:
  /// **'Subscriptions, servers and routing in one file'**
  String get createBackupSummary;

  /// No description provided for @createBackupDetails.
  ///
  /// In en, this message translates to:
  /// **'Also group choices. Leaves out subscriptions whose provider disables sharing and ones never updated.'**
  String get createBackupDetails;

  /// No description provided for @backupPasswordWarning.
  ///
  /// In en, this message translates to:
  /// **'Keep this password. It cannot be recovered.'**
  String get backupPasswordWarning;

  /// No description provided for @restoreBackupWarning.
  ///
  /// In en, this message translates to:
  /// **'Replaces subscriptions, servers and routing on this computer.'**
  String get restoreBackupWarning;

  /// No description provided for @restoreBackupReplacesHelp.
  ///
  /// In en, this message translates to:
  /// **'Automatic failover is disabled. Refresh subscriptions and downloaded routing data afterward. Tunnel settings and login credentials stay on this device.'**
  String get restoreBackupReplacesHelp;

  /// No description provided for @trustedWifiRules.
  ///
  /// In en, this message translates to:
  /// **'Use up to 64 names of at most 32 bytes each, without tabs.'**
  String get trustedWifiRules;

  /// No description provided for @oneNetworkPerLine.
  ///
  /// In en, this message translates to:
  /// **'One network name per line'**
  String get oneNetworkPerLine;

  /// No description provided for @wifiConnectedNow.
  ///
  /// In en, this message translates to:
  /// **'Connected now'**
  String get wifiConnectedNow;

  /// No description provided for @trustWifi.
  ///
  /// In en, this message translates to:
  /// **'Trust'**
  String get trustWifi;

  /// No description provided for @wifiNotTrustedHere.
  ///
  /// In en, this message translates to:
  /// **'Not trusted. The VPN connects here.'**
  String get wifiNotTrustedHere;

  /// No description provided for @wifiTrustedHere.
  ///
  /// In en, this message translates to:
  /// **'Trusted. The VPN stays as it is here.'**
  String get wifiTrustedHere;

  /// No description provided for @oneCidrPerLine.
  ///
  /// In en, this message translates to:
  /// **'One CIDR per line'**
  String get oneCidrPerLine;

  /// No description provided for @icmpDisconnectsTunnel.
  ///
  /// In en, this message translates to:
  /// **'Elarni will disconnect the tunnel for this test and restore it afterward.'**
  String get icmpDisconnectsTunnel;

  /// No description provided for @runIcmpTestQuestion.
  ///
  /// In en, this message translates to:
  /// **'Run ICMP test?'**
  String get runIcmpTestQuestion;

  /// No description provided for @credentialsNotApplied.
  ///
  /// In en, this message translates to:
  /// **'Credentials could not be applied.'**
  String get credentialsNotApplied;

  /// No description provided for @saveAndEnable.
  ///
  /// In en, this message translates to:
  /// **'Save and enable'**
  String get saveAndEnable;

  /// No description provided for @credentialRules.
  ///
  /// In en, this message translates to:
  /// **'Use 1–255 bytes per field, without control characters; usernames cannot contain a colon.'**
  String get credentialRules;

  /// No description provided for @enterPassword.
  ///
  /// In en, this message translates to:
  /// **'Enter password'**
  String get enterPassword;

  /// No description provided for @password.
  ///
  /// In en, this message translates to:
  /// **'Password'**
  String get password;

  /// No description provided for @enterUsername.
  ///
  /// In en, this message translates to:
  /// **'Enter username'**
  String get enterUsername;

  /// No description provided for @username.
  ///
  /// In en, this message translates to:
  /// **'Username'**
  String get username;

  /// No description provided for @setProxyCredentials.
  ///
  /// In en, this message translates to:
  /// **'Set credentials for SOCKS5 and HTTP connections.'**
  String get setProxyCredentials;

  /// No description provided for @copyUsername.
  ///
  /// In en, this message translates to:
  /// **'Copy username'**
  String get copyUsername;

  /// No description provided for @copyPassword.
  ///
  /// In en, this message translates to:
  /// **'Copy password'**
  String get copyPassword;

  /// No description provided for @proxyCredentialsStored.
  ///
  /// In en, this message translates to:
  /// **'Stored securely for your account. Saving replaces the existing login.'**
  String get proxyCredentialsStored;

  /// No description provided for @useValidRanges.
  ///
  /// In en, this message translates to:
  /// **'Use valid increasing ranges within the displayed limits.'**
  String get useValidRanges;

  /// No description provided for @fragmentIntervalHelp.
  ///
  /// In en, this message translates to:
  /// **'A value or range from 0 to 1000'**
  String get fragmentIntervalHelp;

  /// No description provided for @intervalMs.
  ///
  /// In en, this message translates to:
  /// **'Interval (ms)'**
  String get intervalMs;

  /// No description provided for @fragmentLengthHelp.
  ///
  /// In en, this message translates to:
  /// **'A value or range from 1 to 65535'**
  String get fragmentLengthHelp;

  /// No description provided for @fragmentPacketsHelp.
  ///
  /// In en, this message translates to:
  /// **'tlshello or a packet range, such as 1-3'**
  String get fragmentPacketsHelp;

  /// No description provided for @fragmentPackets.
  ///
  /// In en, this message translates to:
  /// **'Packets'**
  String get fragmentPackets;

  /// No description provided for @feedNotSaved.
  ///
  /// In en, this message translates to:
  /// **'The feed could not be saved.'**
  String get feedNotSaved;

  /// No description provided for @feedNeedsHttps.
  ///
  /// In en, this message translates to:
  /// **'Enter an https:// address, or leave it empty to turn the check off.'**
  String get feedNeedsHttps;

  /// No description provided for @feedEmptyTurnsOff.
  ///
  /// In en, this message translates to:
  /// **'Leave empty to turn the check off.'**
  String get feedEmptyTurnsOff;

  /// No description provided for @feedAddress.
  ///
  /// In en, this message translates to:
  /// **'Feed address'**
  String get feedAddress;

  /// No description provided for @useDifferentPorts.
  ///
  /// In en, this message translates to:
  /// **'Use different ports between 1 and 65535.'**
  String get useDifferentPorts;

  /// No description provided for @httpPort.
  ///
  /// In en, this message translates to:
  /// **'HTTP port'**
  String get httpPort;

  /// No description provided for @socksPort.
  ///
  /// In en, this message translates to:
  /// **'SOCKS5 port'**
  String get socksPort;

  /// No description provided for @retrySelectedServer.
  ///
  /// In en, this message translates to:
  /// **'Retry selected server'**
  String get retrySelectedServer;

  /// No description provided for @checkConnection.
  ///
  /// In en, this message translates to:
  /// **'Check connection'**
  String get checkConnection;

  /// No description provided for @refreshStatus.
  ///
  /// In en, this message translates to:
  /// **'Refresh status'**
  String get refreshStatus;

  /// No description provided for @diagnosticsContents.
  ///
  /// In en, this message translates to:
  /// **'Diagnostics contain connection state and selected runtime counters. Credentials, subscription URLs and browsing destinations are excluded. Nothing is uploaded.'**
  String get diagnosticsContents;

  /// No description provided for @recoveryTriesAllowedBackups.
  ///
  /// In en, this message translates to:
  /// **'Only your allowed backup servers may be tried.'**
  String get recoveryTriesAllowedBackups;

  /// No description provided for @recoveryStaysOnServer.
  ///
  /// In en, this message translates to:
  /// **'Recovery stays on your selected server.'**
  String get recoveryStaysOnServer;

  /// No description provided for @passingCheckScope.
  ///
  /// In en, this message translates to:
  /// **'A passing check verifies one target at that time. It does not verify every app or website.'**
  String get passingCheckScope;

  /// No description provided for @connectionStateLine.
  ///
  /// In en, this message translates to:
  /// **'Connection: {state}'**
  String connectionStateLine(Object state);

  /// No description provided for @connectionTroubleshooting.
  ///
  /// In en, this message translates to:
  /// **'Connection troubleshooting'**
  String get connectionTroubleshooting;

  /// No description provided for @subscriptionProfile.
  ///
  /// In en, this message translates to:
  /// **'Subscription profile'**
  String get subscriptionProfile;

  /// No description provided for @customProfile.
  ///
  /// In en, this message translates to:
  /// **'Custom profile'**
  String get customProfile;

  /// No description provided for @originalVersion.
  ///
  /// In en, this message translates to:
  /// **'Original version'**
  String get originalVersion;

  /// No description provided for @skippedGeodata.
  ///
  /// In en, this message translates to:
  /// **'Direct, Block and domestic DNS rules skip codes the geofiles lack: {codes}.'**
  String skippedGeodata(String codes);

  /// No description provided for @geofileDetails.
  ///
  /// In en, this message translates to:
  /// **'{bytes} · Original {original}\nUpdated {updated}'**
  String geofileDetails(String bytes, String original, String updated);

  /// No description provided for @unknown.
  ///
  /// In en, this message translates to:
  /// **'Unknown'**
  String get unknown;

  /// No description provided for @managedListsError.
  ///
  /// In en, this message translates to:
  /// **'Managed lists: {error}'**
  String managedListsError(String error);

  /// No description provided for @diagnosticsSection.
  ///
  /// In en, this message translates to:
  /// **'Diagnostics'**
  String get diagnosticsSection;

  /// No description provided for @recordConnectionDiagnostics.
  ///
  /// In en, this message translates to:
  /// **'Record connection diagnostics'**
  String get recordConnectionDiagnostics;

  /// No description provided for @recordConnectionDiagnosticsHelp.
  ///
  /// In en, this message translates to:
  /// **'Records connection timing, byte counts and errors while connected, so a problem can be traced. No sites, addresses, credentials or content. Uses little CPU; changing it reconnects.'**
  String get recordConnectionDiagnosticsHelp;

  /// No description provided for @markAction.
  ///
  /// In en, this message translates to:
  /// **'Mark'**
  String get markAction;

  /// No description provided for @markProblemNow.
  ///
  /// In en, this message translates to:
  /// **'Mark a problem now'**
  String get markProblemNow;

  /// No description provided for @markProblemNowHelp.
  ///
  /// In en, this message translates to:
  /// **'Also on the main screen while recording.'**
  String get markProblemNowHelp;

  /// No description provided for @saveRecordingAsZip.
  ///
  /// In en, this message translates to:
  /// **'Save recording as ZIP'**
  String get saveRecordingAsZip;

  /// No description provided for @problemMarkedAt.
  ///
  /// In en, this message translates to:
  /// **'Problem marked at {time}. Export the recording when you are done.'**
  String problemMarkedAt(String time);

  /// No description provided for @markNotSaved.
  ///
  /// In en, this message translates to:
  /// **'The mark could not be saved.'**
  String get markNotSaved;

  /// No description provided for @recordingSaved.
  ///
  /// In en, this message translates to:
  /// **'Recording saved.'**
  String get recordingSaved;

  /// No description provided for @recordingEmpty.
  ///
  /// In en, this message translates to:
  /// **'Nothing is recorded yet. Turn on Record connection diagnostics, reproduce the problem, then export.'**
  String get recordingEmpty;

  /// No description provided for @recordingNotSaved.
  ///
  /// In en, this message translates to:
  /// **'The recording could not be saved. Choose a writable location and retry.'**
  String get recordingNotSaved;

  /// No description provided for @recordingConnectionDiagnostics.
  ///
  /// In en, this message translates to:
  /// **'Recording connection diagnostics'**
  String get recordingConnectionDiagnostics;

  /// No description provided for @markProblem.
  ///
  /// In en, this message translates to:
  /// **'Mark problem'**
  String get markProblem;

  /// Per-app list entry for traffic whose app could not be identified (rule "-1").
  ///
  /// In en, this message translates to:
  /// **'Unidentified traffic'**
  String get perAppUnknownOwner;

  /// No description provided for @perAppUnknownOwnerHelp.
  ///
  /// In en, this message translates to:
  /// **'Traffic without an app: WSL, virtual machines, closed connections'**
  String get perAppUnknownOwnerHelp;

  /// No description provided for @perAppRunningNow.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 program running} other{{count} programs running}}'**
  String perAppRunningNow(int count);

  /// No description provided for @perAppNotRunning.
  ///
  /// In en, this message translates to:
  /// **'Not running now'**
  String get perAppNotRunning;

  /// No description provided for @perAppWarningMissing.
  ///
  /// In en, this message translates to:
  /// **'Not found on this computer.'**
  String get perAppWarningMissing;

  /// No description provided for @perAppWarningFolder.
  ///
  /// In en, this message translates to:
  /// **'This is a folder. A folder rule ends with a separator and matches the programs inside.'**
  String get perAppWarningFolder;

  /// No description provided for @perAppWarningNotFolder.
  ///
  /// In en, this message translates to:
  /// **'This is a file, not a folder.'**
  String get perAppWarningNotFolder;

  /// No description provided for @perAppWarningScript.
  ///
  /// In en, this message translates to:
  /// **'A script: its interpreter runs, not the script. Add the program it starts.'**
  String get perAppWarningScript;

  /// No description provided for @perAppWarningSymlink.
  ///
  /// In en, this message translates to:
  /// **'A link: the program runs as the file it points to.'**
  String get perAppWarningSymlink;

  /// No description provided for @perAppWarningCase.
  ///
  /// In en, this message translates to:
  /// **'The letter case differs from the file on disk, and rules compare it.'**
  String get perAppWarningCase;

  /// No description provided for @perAppWarningLauncher.
  ///
  /// In en, this message translates to:
  /// **'A launcher: it starts another program, which this rule does not match.'**
  String get perAppWarningLauncher;

  /// No description provided for @perAppWarningWsl.
  ///
  /// In en, this message translates to:
  /// **'Linux programs in WSL do not send their traffic as this program, so this rule does not catch them. The Unidentified traffic row does.'**
  String get perAppWarningWsl;

  /// No description provided for @perAppWarningBundleName.
  ///
  /// In en, this message translates to:
  /// **'A bare name matches a program file, not an app bundle. Pick the app from the list.'**
  String get perAppWarningBundleName;

  /// No description provided for @perAppWarningMoved.
  ///
  /// In en, this message translates to:
  /// **'Not found here. The same program now runs from another folder.'**
  String get perAppWarningMoved;

  /// No description provided for @perAppWarningUnknown.
  ///
  /// In en, this message translates to:
  /// **'This rule may not match any program.'**
  String get perAppWarningUnknown;

  /// No description provided for @perAppSuggestedRule.
  ///
  /// In en, this message translates to:
  /// **'Suggested rule: {rule}'**
  String perAppSuggestedRule(String rule);

  /// No description provided for @perAppUseSuggested.
  ///
  /// In en, this message translates to:
  /// **'Use suggested rule'**
  String get perAppUseSuggested;

  /// No description provided for @perAppAlsoMatches.
  ///
  /// In en, this message translates to:
  /// **'Also matches {path}'**
  String perAppAlsoMatches(String path);

  /// No description provided for @perAppAlsoMatchesMore.
  ///
  /// In en, this message translates to:
  /// **'Also matches {path} and {count} more'**
  String perAppAlsoMatchesMore(String path, int count);

  /// No description provided for @perAppOnlyThisVersion.
  ///
  /// In en, this message translates to:
  /// **'Only this version'**
  String get perAppOnlyThisVersion;

  /// No description provided for @perAppFollowUpdates.
  ///
  /// In en, this message translates to:
  /// **'Follow updates'**
  String get perAppFollowUpdates;

  /// No description provided for @perAppFollowUpdatesHelp.
  ///
  /// In en, this message translates to:
  /// **'Also match this app\'s other versions. Off: only this exact path.'**
  String get perAppFollowUpdatesHelp;

  /// No description provided for @perAppMatchesNow.
  ///
  /// In en, this message translates to:
  /// **'Matches now: {paths}'**
  String perAppMatchesNow(String paths);

  /// No description provided for @perAppConnections.
  ///
  /// In en, this message translates to:
  /// **'Recent connections'**
  String get perAppConnections;

  /// No description provided for @perAppConnectionsHelp.
  ///
  /// In en, this message translates to:
  /// **'Connections apps opened while Elarni is connected, newest first, with where each one went. It names the program behind an app\'s traffic, such as a helper or updater, so you can add it. Kept in memory until you disconnect.'**
  String get perAppConnectionsHelp;

  /// No description provided for @perAppConnectionsDisconnected.
  ///
  /// In en, this message translates to:
  /// **'Connect to see which apps open connections and where they go.'**
  String get perAppConnectionsDisconnected;

  /// No description provided for @perAppConnectionsOff.
  ///
  /// In en, this message translates to:
  /// **'Per-app routing is off, so apps are not named. Turn it on and save to see them.'**
  String get perAppConnectionsOff;

  /// No description provided for @perAppConnectionsNotApplied.
  ///
  /// In en, this message translates to:
  /// **'Per-app routing does not apply now, so apps are not named.'**
  String get perAppConnectionsNotApplied;

  /// No description provided for @perAppConnectionsEmpty.
  ///
  /// In en, this message translates to:
  /// **'No connections yet.'**
  String get perAppConnectionsEmpty;

  /// No description provided for @perAppConnectionsSearch.
  ///
  /// In en, this message translates to:
  /// **'Search apps and addresses'**
  String get perAppConnectionsSearch;

  /// No description provided for @perAppConnectionNoApp.
  ///
  /// In en, this message translates to:
  /// **'App not looked up'**
  String get perAppConnectionNoApp;

  /// No description provided for @perAppConnectionDirect.
  ///
  /// In en, this message translates to:
  /// **'Direct'**
  String get perAppConnectionDirect;

  /// No description provided for @perAppConnectionProxy.
  ///
  /// In en, this message translates to:
  /// **'Through a server'**
  String get perAppConnectionProxy;

  /// No description provided for @perAppConnectionServer.
  ///
  /// In en, this message translates to:
  /// **'Through {name}'**
  String perAppConnectionServer(String name);

  /// No description provided for @perAppConnectionLocalProxy.
  ///
  /// In en, this message translates to:
  /// **'Through the proxy {address}'**
  String perAppConnectionLocalProxy(String address);

  /// No description provided for @perAppConnectionBlocked.
  ///
  /// In en, this message translates to:
  /// **'Blocked'**
  String get perAppConnectionBlocked;

  /// No description provided for @perAppConnectionDns.
  ///
  /// In en, this message translates to:
  /// **'DNS'**
  String get perAppConnectionDns;

  /// No description provided for @perAppConnectionRouting.
  ///
  /// In en, this message translates to:
  /// **'Routing'**
  String get perAppConnectionRouting;

  /// No description provided for @perAppConnectionListed.
  ///
  /// In en, this message translates to:
  /// **'Per-app rule'**
  String get perAppConnectionListed;

  /// No description provided for @perAppConnectionNotListed.
  ///
  /// In en, this message translates to:
  /// **'Not listed'**
  String get perAppConnectionNotListed;

  /// No description provided for @perAppConnectionAdd.
  ///
  /// In en, this message translates to:
  /// **'Add to list'**
  String get perAppConnectionAdd;

  /// No description provided for @perAppConnectionServiceHost.
  ///
  /// In en, this message translates to:
  /// **'A shared Windows service host. Add the service itself from Add apps.'**
  String get perAppConnectionServiceHost;

  /// No description provided for @perAppConnectionAdded.
  ///
  /// In en, this message translates to:
  /// **'{name} added. Save changes to apply.'**
  String perAppConnectionAdded(String name);

  /// No description provided for @perAppConnectionOpenedReset.
  ///
  /// In en, this message translates to:
  /// **'Open before Elarni connected · Closed, so the app reconnects through per-app routing'**
  String get perAppConnectionOpenedReset;

  /// No description provided for @perAppConnectionOpenedKept.
  ///
  /// In en, this message translates to:
  /// **'Open before Elarni connected · Skips per-app routing until the app reconnects'**
  String get perAppConnectionOpenedKept;

  /// No description provided for @perAppConnectionsRestart.
  ///
  /// In en, this message translates to:
  /// **'Restart {apps}: their connections opened before Elarni connected skip per-app routing until they reconnect.'**
  String perAppConnectionsRestart(String apps);

  /// No description provided for @trafficRates.
  ///
  /// In en, this message translates to:
  /// **'↓ {download}/s · ↑ {upload}/s'**
  String trafficRates(String download, String upload);

  /// No description provided for @kilobytesValue.
  ///
  /// In en, this message translates to:
  /// **'{value} KB'**
  String kilobytesValue(String value);

  /// No description provided for @bytesValue.
  ///
  /// In en, this message translates to:
  /// **'{value} B'**
  String bytesValue(String value);

  /// No description provided for @geoipUrl.
  ///
  /// In en, this message translates to:
  /// **'GeoIP URL'**
  String get geoipUrl;

  /// No description provided for @geositeUrl.
  ///
  /// In en, this message translates to:
  /// **'GeoSite URL'**
  String get geositeUrl;

  /// No description provided for @managedDomainLists.
  ///
  /// In en, this message translates to:
  /// **'Managed domain lists'**
  String get managedDomainLists;

  /// No description provided for @managedDomainListsHelp.
  ///
  /// In en, this message translates to:
  /// **'Use a trusted public HTTPS source with one domain per line, a hosts file, or supported domain rules. A DNS list chooses domains for direct DNS. Private-network URLs are rejected.'**
  String get managedDomainListsHelp;

  /// No description provided for @listUrl.
  ///
  /// In en, this message translates to:
  /// **'List URL'**
  String get listUrl;

  /// No description provided for @useDomainsFor.
  ///
  /// In en, this message translates to:
  /// **'Use domains for'**
  String get useDomainsFor;

  /// No description provided for @managedMatch.
  ///
  /// In en, this message translates to:
  /// **'Match'**
  String get managedMatch;

  /// No description provided for @exactDomains.
  ///
  /// In en, this message translates to:
  /// **'Exact domains'**
  String get exactDomains;

  /// No description provided for @includeSubdomains.
  ///
  /// In en, this message translates to:
  /// **'Include subdomains'**
  String get includeSubdomains;

  /// No description provided for @removeList.
  ///
  /// In en, this message translates to:
  /// **'Remove list'**
  String get removeList;

  /// No description provided for @addDomainList.
  ///
  /// In en, this message translates to:
  /// **'Add domain list'**
  String get addDomainList;

  /// No description provided for @staticDnsHosts.
  ///
  /// In en, this message translates to:
  /// **'Static DNS hosts'**
  String get staticDnsHosts;

  /// No description provided for @hostname.
  ///
  /// In en, this message translates to:
  /// **'Hostname'**
  String get hostname;

  /// No description provided for @ipv4OrIpv6Address.
  ///
  /// In en, this message translates to:
  /// **'IPv4 or IPv6 address'**
  String get ipv4OrIpv6Address;

  /// No description provided for @removeHost.
  ///
  /// In en, this message translates to:
  /// **'Remove host'**
  String get removeHost;

  /// No description provided for @addDnsHost.
  ///
  /// In en, this message translates to:
  /// **'Add DNS host'**
  String get addDnsHost;

  /// No description provided for @dnsHostsInvalid.
  ///
  /// In en, this message translates to:
  /// **'Enter a unique hostname and an IP address for each DNS host.'**
  String get dnsHostsInvalid;

  /// No description provided for @shareServer.
  ///
  /// In en, this message translates to:
  /// **'Share server'**
  String get shareServer;

  /// No description provided for @refreshAllSubscriptions.
  ///
  /// In en, this message translates to:
  /// **'Refresh all subscriptions'**
  String get refreshAllSubscriptions;

  /// No description provided for @sortServers.
  ///
  /// In en, this message translates to:
  /// **'Sort'**
  String get sortServers;

  /// No description provided for @serverLocation.
  ///
  /// In en, this message translates to:
  /// **'Location'**
  String get serverLocation;

  /// No description provided for @allLocations.
  ///
  /// In en, this message translates to:
  /// **'All locations'**
  String get allLocations;

  /// No description provided for @shareRoutingProfile.
  ///
  /// In en, this message translates to:
  /// **'Share routing profile'**
  String get shareRoutingProfile;

  /// No description provided for @useLastSuccessfulServer.
  ///
  /// In en, this message translates to:
  /// **'Use last successful server'**
  String get useLastSuccessfulServer;

  /// No description provided for @licensesAndNotices.
  ///
  /// In en, this message translates to:
  /// **'Licenses and notices'**
  String get licensesAndNotices;

  /// No description provided for @cancelTests.
  ///
  /// In en, this message translates to:
  /// **'Cancel tests'**
  String get cancelTests;

  /// No description provided for @refreshLists.
  ///
  /// In en, this message translates to:
  /// **'Refresh lists'**
  String get refreshLists;

  /// No description provided for @saveToFile.
  ///
  /// In en, this message translates to:
  /// **'Save to file…'**
  String get saveToFile;

  /// No description provided for @saveQrImage.
  ///
  /// In en, this message translates to:
  /// **'Save QR image…'**
  String get saveQrImage;

  /// No description provided for @exportJson.
  ///
  /// In en, this message translates to:
  /// **'Export JSON…'**
  String get exportJson;

  /// No description provided for @fileSaved.
  ///
  /// In en, this message translates to:
  /// **'File saved.'**
  String get fileSaved;

  /// No description provided for @fileNotSaved.
  ///
  /// In en, this message translates to:
  /// **'The file could not be saved. Choose a writable location and retry.'**
  String get fileNotSaved;

  /// No description provided for @share.
  ///
  /// In en, this message translates to:
  /// **'Share'**
  String get share;

  /// No description provided for @shareServers.
  ///
  /// In en, this message translates to:
  /// **'Share servers'**
  String get shareServers;

  /// No description provided for @serverHasNoShareLink.
  ///
  /// In en, this message translates to:
  /// **'{name} has no share link that keeps all its settings. Share it with Share server in its menu.'**
  String serverHasNoShareLink(Object name);

  /// No description provided for @ruleSiteList.
  ///
  /// In en, this message translates to:
  /// **'A list in the profile’s site file: {size}, such as {examples}.'**
  String ruleSiteList(String size, String examples);

  /// No description provided for @ruleSiteListSize.
  ///
  /// In en, this message translates to:
  /// **'A list in the profile’s site file: {size}.'**
  String ruleSiteListSize(String size);

  /// No description provided for @ruleNetworkList.
  ///
  /// In en, this message translates to:
  /// **'A list in the profile’s network file: {size}, such as {examples}.'**
  String ruleNetworkList(String size, String examples);

  /// No description provided for @ruleNetworkListSize.
  ///
  /// In en, this message translates to:
  /// **'A list in the profile’s network file: {size}.'**
  String ruleNetworkListSize(String size);

  /// No description provided for @ruleListMissing.
  ///
  /// In en, this message translates to:
  /// **'The profile’s file has no list named {code}, so this rule matches nothing.'**
  String ruleListMissing(String code);

  /// No description provided for @ruleSiteListNotRead.
  ///
  /// In en, this message translates to:
  /// **'A list in the profile’s site file, which is not downloaded yet.'**
  String get ruleSiteListNotRead;

  /// No description provided for @ruleNetworkListNotRead.
  ///
  /// In en, this message translates to:
  /// **'A list in the profile’s network file, which is not downloaded yet.'**
  String get ruleNetworkListNotRead;

  /// No description provided for @ruleOutsideList.
  ///
  /// In en, this message translates to:
  /// **'Every address outside this list.'**
  String get ruleOutsideList;

  /// No description provided for @ruleExtFile.
  ///
  /// In en, this message translates to:
  /// **'A list from the file {file}.'**
  String ruleExtFile(String file);

  /// No description provided for @ruleNotNetwork.
  ///
  /// In en, this message translates to:
  /// **'Every address outside {network}.'**
  String ruleNotNetwork(String network);

  /// No description provided for @ruleNetwork.
  ///
  /// In en, this message translates to:
  /// **'Addresses in {network}.'**
  String ruleNetwork(String network);

  /// No description provided for @ruleAddress.
  ///
  /// In en, this message translates to:
  /// **'The address {address}.'**
  String ruleAddress(String address);

  /// No description provided for @ruleRegexp.
  ///
  /// In en, this message translates to:
  /// **'Names that match the pattern {pattern}.'**
  String ruleRegexp(String pattern);

  /// No description provided for @ruleTld.
  ///
  /// In en, this message translates to:
  /// **'Every name that ends in .{tld}.'**
  String ruleTld(String tld);

  /// No description provided for @ruleDomain.
  ///
  /// In en, this message translates to:
  /// **'{domain} and its subdomains.'**
  String ruleDomain(String domain);

  /// No description provided for @ruleFull.
  ///
  /// In en, this message translates to:
  /// **'Only {domain}, not its subdomains.'**
  String ruleFull(String domain);

  /// No description provided for @ruleKeyword.
  ///
  /// In en, this message translates to:
  /// **'Names that contain “{text}”.'**
  String ruleKeyword(String text);

  /// No description provided for @ruleDotless.
  ///
  /// In en, this message translates to:
  /// **'Names without a dot that contain “{text}”.'**
  String ruleDotless(String text);

  /// No description provided for @rulePlain.
  ///
  /// In en, this message translates to:
  /// **'Names that contain “{text}”, such as www.{text}, and also {text}.example.net.'**
  String rulePlain(String text);

  /// No description provided for @rulePlainHint.
  ///
  /// In en, this message translates to:
  /// **'For the site and its subdomains only, use domain:{text}.'**
  String rulePlainHint(String text);

  /// No description provided for @ruleInvalidAddress.
  ///
  /// In en, this message translates to:
  /// **'{rule} is not an address, a network or a geoip: list.'**
  String ruleInvalidAddress(String rule);

  /// No description provided for @routingListLimit.
  ///
  /// In en, this message translates to:
  /// **'No more downloaded lists fit in this profile.'**
  String get routingListLimit;

  /// No description provided for @routingLanesHint.
  ///
  /// In en, this message translates to:
  /// **'Checked from the top; the first group that matches decides. Drag a group to change the order.'**
  String get routingLanesHint;

  /// No description provided for @dragToReorder.
  ///
  /// In en, this message translates to:
  /// **'Drag, or focus and press ↑ ↓, to change the order'**
  String get dragToReorder;

  /// No description provided for @moveGroupUp.
  ///
  /// In en, this message translates to:
  /// **'Move up'**
  String get moveGroupUp;

  /// No description provided for @moveGroupDown.
  ///
  /// In en, this message translates to:
  /// **'Move down'**
  String get moveGroupDown;

  /// No description provided for @routingRuleCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{No rules} =1{1 rule} other{{count} rules}}'**
  String routingRuleCount(int count);

  /// No description provided for @showRules.
  ///
  /// In en, this message translates to:
  /// **'Show as rules'**
  String get showRules;

  /// No description provided for @editAsText.
  ///
  /// In en, this message translates to:
  /// **'Edit as text'**
  String get editAsText;

  /// No description provided for @routingContains.
  ///
  /// In en, this message translates to:
  /// **'contains'**
  String get routingContains;

  /// No description provided for @routingDownloadedList.
  ///
  /// In en, this message translates to:
  /// **'downloaded list'**
  String get routingDownloadedList;

  /// No description provided for @routingMoreRules.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 more} other{{count} more}}'**
  String routingMoreRules(int count);

  /// No description provided for @ruleManaged.
  ///
  /// In en, this message translates to:
  /// **'A list downloaded from {url} ({match}).'**
  String ruleManaged(String url, String match);

  /// No description provided for @useRule.
  ///
  /// In en, this message translates to:
  /// **'Use {rule}'**
  String useRule(String rule);

  /// No description provided for @addRuleHint.
  ///
  /// In en, this message translates to:
  /// **'Add a site, an address or a list…'**
  String get addRuleHint;

  /// No description provided for @addRule.
  ///
  /// In en, this message translates to:
  /// **'Add'**
  String get addRule;

  /// No description provided for @addList.
  ///
  /// In en, this message translates to:
  /// **'Add a list'**
  String get addList;

  /// No description provided for @addListTo.
  ///
  /// In en, this message translates to:
  /// **'Add a list to {group}'**
  String addListTo(String group);

  /// No description provided for @listSectionSites.
  ///
  /// In en, this message translates to:
  /// **'Sites'**
  String get listSectionSites;

  /// No description provided for @listSectionNetworks.
  ///
  /// In en, this message translates to:
  /// **'Networks'**
  String get listSectionNetworks;

  /// No description provided for @inGroup.
  ///
  /// In en, this message translates to:
  /// **'in {group}'**
  String inGroup(String group);

  /// No description provided for @searchLists.
  ///
  /// In en, this message translates to:
  /// **'Search lists'**
  String get searchLists;

  /// No description provided for @listsNotRead.
  ///
  /// In en, this message translates to:
  /// **'The profile’s list files are not downloaded yet. Type a list as geosite:name or geoip:name.'**
  String get listsNotRead;

  /// No description provided for @removeRule.
  ///
  /// In en, this message translates to:
  /// **'Remove {rule}'**
  String removeRule(String rule);

  /// No description provided for @checkASite.
  ///
  /// In en, this message translates to:
  /// **'Check a site'**
  String get checkASite;

  /// No description provided for @checkHint.
  ///
  /// In en, this message translates to:
  /// **'A site or an address'**
  String get checkHint;

  /// No description provided for @checkNoRule.
  ///
  /// In en, this message translates to:
  /// **'No rule takes it, so it goes where everything else goes.'**
  String get checkNoRule;

  /// No description provided for @checkBy.
  ///
  /// In en, this message translates to:
  /// **'by {rule}'**
  String checkBy(String rule);

  /// No description provided for @checkAlso.
  ///
  /// In en, this message translates to:
  /// **'{rule} in {group} also has it, but {winner} is checked first.'**
  String checkAlso(String rule, String group, String winner);

  /// No description provided for @checkAddressNext.
  ///
  /// In en, this message translates to:
  /// **'No site rule takes it, so Xray checks its address against the network rules next. Enter the address to check that.'**
  String get checkAddressNext;

  /// No description provided for @checkAddressFirst.
  ///
  /// In en, this message translates to:
  /// **'Network rules above are checked against its address first. Enter the address to check them.'**
  String get checkAddressFirst;

  /// No description provided for @checkReading.
  ///
  /// In en, this message translates to:
  /// **'Reading lists…'**
  String get checkReading;

  /// No description provided for @checkUnreadable.
  ///
  /// In en, this message translates to:
  /// **'The rules as edited can\'t be read, so the check can\'t run.'**
  String get checkUnreadable;

  /// No description provided for @checkUnchecked.
  ///
  /// In en, this message translates to:
  /// **'Not checked, their contents are not read: {rules}'**
  String checkUnchecked(String rules);

  /// No description provided for @checkInvalid.
  ///
  /// In en, this message translates to:
  /// **'Enter a site name or an address.'**
  String get checkInvalid;

  /// No description provided for @routingCheckHintApps.
  ///
  /// In en, this message translates to:
  /// **'Check a site, an address or an app'**
  String get routingCheckHintApps;

  /// No description provided for @checkInvalidApps.
  ///
  /// In en, this message translates to:
  /// **'Enter a site, an address or an app from the Apps list.'**
  String get checkInvalidApps;

  /// No description provided for @checkAppListed.
  ///
  /// In en, this message translates to:
  /// **'{app} is in the Apps list.'**
  String checkAppListed(String app);

  /// No description provided for @checkAppFollows.
  ///
  /// In en, this message translates to:
  /// **'{app} is in the Apps list and follows the rules: its connections go on to step 3.'**
  String checkAppFollows(String app);

  /// No description provided for @checkAppTypeSite.
  ///
  /// In en, this message translates to:
  /// **'Type a site to see where it goes.'**
  String get checkAppTypeSite;

  /// No description provided for @checkNotListedOwn.
  ///
  /// In en, this message translates to:
  /// **'“{name}” is not in the Apps list, and other apps go this way.'**
  String checkNotListedOwn(String name);

  /// No description provided for @checkNoNamedRules.
  ///
  /// In en, this message translates to:
  /// **'No rule has “{name}” in its name.'**
  String checkNoNamedRules(String name);

  /// A word typed in the check field names no listed app and no rule.
  ///
  /// In en, this message translates to:
  /// **'Neither the Apps list nor the rules have “{name}”.'**
  String checkNothingNamed(String name);

  /// No description provided for @checkAppOff.
  ///
  /// In en, this message translates to:
  /// **'{app} is in the Apps list, but per-app routing works only in the {mode} connection mode.'**
  String checkAppOff(String app, String mode);

  /// No description provided for @changeAdded.
  ///
  /// In en, this message translates to:
  /// **'{rule}, in {group}'**
  String changeAdded(String rule, String group);

  /// No description provided for @changeMoved.
  ///
  /// In en, this message translates to:
  /// **'{rule}: {from} to {to}'**
  String changeMoved(String rule, String from, String to);

  /// No description provided for @changeRemoved.
  ///
  /// In en, this message translates to:
  /// **'{rule}, from {group}'**
  String changeRemoved(String rule, String group);

  /// No description provided for @changeSetting.
  ///
  /// In en, this message translates to:
  /// **'{setting} changed'**
  String changeSetting(String setting);

  /// No description provided for @changeOrder.
  ///
  /// In en, this message translates to:
  /// **'Order: {order}'**
  String changeOrder(String order);

  /// No description provided for @changeManagedOrder.
  ///
  /// In en, this message translates to:
  /// **'Downloaded lists order changed'**
  String get changeManagedOrder;

  /// No description provided for @changeFallback.
  ///
  /// In en, this message translates to:
  /// **'Everything else: {choice}'**
  String changeFallback(String choice);

  /// No description provided for @routingChanges.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{No changes} =1{1 change} other{{count} changes}}'**
  String routingChanges(int count);

  /// No description provided for @discardRoutingChanges.
  ///
  /// In en, this message translates to:
  /// **'Discard changes?'**
  String get discardRoutingChanges;

  /// No description provided for @discardRoutingChangesMessage.
  ///
  /// In en, this message translates to:
  /// **'Changes to {name} are not saved yet.'**
  String discardRoutingChangesMessage(String name);

  /// No description provided for @discard.
  ///
  /// In en, this message translates to:
  /// **'Discard'**
  String get discard;

  /// No description provided for @routingDnsLookups.
  ///
  /// In en, this message translates to:
  /// **'Lookups'**
  String get routingDnsLookups;

  /// No description provided for @routingDnsSecond.
  ///
  /// In en, this message translates to:
  /// **'Used when the first fails or takes over 2 s'**
  String get routingDnsSecond;

  /// The second DNS server of a routing profile whose list of sites is set but empty: the core never asks it.
  ///
  /// In en, this message translates to:
  /// **'Used for no site: its site list is empty'**
  String get routingDnsNoSites;

  /// No description provided for @routingDnsFor.
  ///
  /// In en, this message translates to:
  /// **'For {names}'**
  String routingDnsFor(String names);

  /// No description provided for @routingDnsFixed.
  ///
  /// In en, this message translates to:
  /// **'Fixed'**
  String get routingDnsFixed;

  /// No description provided for @routingDnsFake.
  ///
  /// In en, this message translates to:
  /// **'Fake DNS'**
  String get routingDnsFake;

  /// No description provided for @fakeDnsHelp.
  ///
  /// In en, this message translates to:
  /// **'Apps get stand-in addresses, so the rules always see the site\'s name.'**
  String get fakeDnsHelp;

  /// No description provided for @switchOn.
  ///
  /// In en, this message translates to:
  /// **'On'**
  String get switchOn;

  /// No description provided for @remove.
  ///
  /// In en, this message translates to:
  /// **'Remove'**
  String get remove;

  /// No description provided for @routingNetworkAsIs.
  ///
  /// In en, this message translates to:
  /// **'Network lists match only connections made to an address'**
  String get routingNetworkAsIs;

  /// No description provided for @routingNetworkIfNoMatch.
  ///
  /// In en, this message translates to:
  /// **'Network lists also match a site\'s address when no rule matches its name'**
  String get routingNetworkIfNoMatch;

  /// No description provided for @routingNetworkOnDemand.
  ///
  /// In en, this message translates to:
  /// **'Network lists match a site\'s address, looked up when they are checked'**
  String get routingNetworkOnDemand;

  /// No description provided for @routingNetworkHelp.
  ///
  /// In en, this message translates to:
  /// **'Set by “{setting}” on the profile\'s {tab} tab.'**
  String routingNetworkHelp(String setting, String tab);

  /// No description provided for @overlapSites.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 site goes elsewhere first:} other{{count} sites go elsewhere first:}}'**
  String overlapSites(int count);

  /// No description provided for @overlapNetworks.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 network goes elsewhere first:} other{{count} networks go elsewhere first:}}'**
  String overlapNetworks(int count);

  /// No description provided for @overlapNever.
  ///
  /// In en, this message translates to:
  /// **'Never applies: a group above takes all of it.'**
  String get overlapNever;

  /// No description provided for @overlapNeverShort.
  ///
  /// In en, this message translates to:
  /// **'never applies'**
  String get overlapNeverShort;

  /// No description provided for @overlapMore.
  ///
  /// In en, this message translates to:
  /// **'and {count} more'**
  String overlapMore(int count);

  /// No description provided for @overlapExample.
  ///
  /// In en, this message translates to:
  /// **'{item} → {group}, by {rule}'**
  String overlapExample(String item, String group, String rule);

  /// No description provided for @overlapLabel.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 goes elsewhere first} other{{count} go elsewhere first}}'**
  String overlapLabel(int count);

  /// No description provided for @undoChange.
  ///
  /// In en, this message translates to:
  /// **'Undo'**
  String get undoChange;

  /// No description provided for @dnsLookupsHint.
  ///
  /// In en, this message translates to:
  /// **'asked in this order'**
  String get dnsLookupsHint;

  /// No description provided for @dnsAskedFirst.
  ///
  /// In en, this message translates to:
  /// **'Asked first'**
  String get dnsAskedFirst;

  /// No description provided for @dnsAskedForSites.
  ///
  /// In en, this message translates to:
  /// **'Asked for these sites only'**
  String get dnsAskedForSites;

  /// DNS over HTTPS, as a short switch label.
  ///
  /// In en, this message translates to:
  /// **'DoH'**
  String get dnsTypeDoh;

  /// Plain DNS over UDP, as a short switch label.
  ///
  /// In en, this message translates to:
  /// **'UDP'**
  String get dnsTypeUdp;

  /// No description provided for @dnsLookupsGo.
  ///
  /// In en, this message translates to:
  /// **'its lookups go'**
  String get dnsLookupsGo;

  /// No description provided for @dnsOnlySomeSites.
  ///
  /// In en, this message translates to:
  /// **'Use it only for some sites'**
  String get dnsOnlySomeSites;

  /// No description provided for @dnsOnlySomeSitesHelp.
  ///
  /// In en, this message translates to:
  /// **'On: it answers only these sites and its DNS lists, and no later resolver is asked for them. Off: it is asked for every other site, in turn.'**
  String get dnsOnlySomeSitesHelp;

  /// No description provided for @dnsAddSiteHint.
  ///
  /// In en, this message translates to:
  /// **'Add a site or a list…'**
  String get dnsAddSiteHint;

  /// No description provided for @dnsFixedAddresses.
  ///
  /// In en, this message translates to:
  /// **'Fixed addresses'**
  String get dnsFixedAddresses;

  /// No description provided for @dnsFixedHint.
  ///
  /// In en, this message translates to:
  /// **'answered without a lookup'**
  String get dnsFixedHint;

  /// No description provided for @dnsHostSite.
  ///
  /// In en, this message translates to:
  /// **'Site'**
  String get dnsHostSite;

  /// No description provided for @dnsHostAddress.
  ///
  /// In en, this message translates to:
  /// **'Address'**
  String get dnsHostAddress;

  /// No description provided for @networkListsTitle.
  ///
  /// In en, this message translates to:
  /// **'Network lists'**
  String get networkListsTitle;

  /// No description provided for @networkListsHelp.
  ///
  /// In en, this message translates to:
  /// **'Network lists (geoip: lists, addresses and networks) see a connection\'s address. A site\'s name has none until it is looked up; this says when that happens.'**
  String get networkListsHelp;

  /// No description provided for @strategyAsIs.
  ///
  /// In en, this message translates to:
  /// **'Match only connections made to an address'**
  String get strategyAsIs;

  /// No description provided for @strategyIfNoMatch.
  ///
  /// In en, this message translates to:
  /// **'Also match a site\'s address when no rule matches its name'**
  String get strategyIfNoMatch;

  /// No description provided for @strategyIfNoMatchNote.
  ///
  /// In en, this message translates to:
  /// **'Looks up the address of each such site'**
  String get strategyIfNoMatchNote;

  /// No description provided for @strategyOnDemand.
  ///
  /// In en, this message translates to:
  /// **'Match a site\'s address, looked up when a network list is checked'**
  String get strategyOnDemand;

  /// No description provided for @listFilesTitle.
  ///
  /// In en, this message translates to:
  /// **'List files'**
  String get listFilesTitle;

  /// No description provided for @downloadedLists.
  ///
  /// In en, this message translates to:
  /// **'Downloaded domain lists'**
  String get downloadedLists;

  /// No description provided for @downloadedListsNone.
  ///
  /// In en, this message translates to:
  /// **'None. A list from a URL adds its sites to a group.'**
  String get downloadedListsNone;

  /// No description provided for @sitesGoTo.
  ///
  /// In en, this message translates to:
  /// **'Sites go to'**
  String get sitesGoTo;

  /// No description provided for @checkStopsAt.
  ///
  /// In en, this message translates to:
  /// **'Stops at step {step}:'**
  String checkStopsAt(int step);

  /// No description provided for @checkMayStopAt.
  ///
  /// In en, this message translates to:
  /// **'May stop at step {step}:'**
  String checkMayStopAt(int step);

  /// No description provided for @checkMayBe.
  ///
  /// In en, this message translates to:
  /// **'May be'**
  String get checkMayBe;

  /// No description provided for @checkNamedRule.
  ///
  /// In en, this message translates to:
  /// **'Matching rule in step {step}:'**
  String checkNamedRule(int step);

  /// No description provided for @checkNamedRuleOverridden.
  ///
  /// In en, this message translates to:
  /// **'Earlier rules take all of it.'**
  String get checkNamedRuleOverridden;

  /// No description provided for @checkNamedRulePartial.
  ///
  /// In en, this message translates to:
  /// **'Earlier rules take some of it.'**
  String get checkNamedRulePartial;

  /// No description provided for @routingOutside.
  ///
  /// In en, this message translates to:
  /// **'Not {name}'**
  String routingOutside(String name);

  /// No description provided for @checkOutsideVpn.
  ///
  /// In en, this message translates to:
  /// **'this address does not go into the VPN.'**
  String get checkOutsideVpn;

  /// No description provided for @checkStopsNoRule.
  ///
  /// In en, this message translates to:
  /// **'no rule takes it.'**
  String get checkStopsNoRule;

  /// No description provided for @checkOnlyListedApps.
  ///
  /// In en, this message translates to:
  /// **'Only the apps in the list reach the rules; other apps go directly.'**
  String get checkOnlyListedApps;

  /// No description provided for @clearCheck.
  ///
  /// In en, this message translates to:
  /// **'Clear'**
  String get clearCheck;

  /// No description provided for @noMatchingLists.
  ///
  /// In en, this message translates to:
  /// **'No matching lists.'**
  String get noMatchingLists;

  /// No description provided for @recoverySelectServerFirst.
  ///
  /// In en, this message translates to:
  /// **'Select a server first.'**
  String get recoverySelectServerFirst;

  /// No description provided for @autoUpdateNeedsFeed.
  ///
  /// In en, this message translates to:
  /// **'Set an update feed address above to turn on automatic updates.'**
  String get autoUpdateNeedsFeed;

  /// No description provided for @enterSubscriptionUrl.
  ///
  /// In en, this message translates to:
  /// **'Enter subscription URL'**
  String get enterSubscriptionUrl;

  /// No description provided for @subscriptionUrlLabel.
  ///
  /// In en, this message translates to:
  /// **'Subscription URL'**
  String get subscriptionUrlLabel;

  /// No description provided for @addSubscriptionAction.
  ///
  /// In en, this message translates to:
  /// **'Add'**
  String get addSubscriptionAction;

  /// No description provided for @enterSubscriptionLink.
  ///
  /// In en, this message translates to:
  /// **'Enter the subscription link your provider gave you.'**
  String get enterSubscriptionLink;

  /// No description provided for @notSubscriptionLink.
  ///
  /// In en, this message translates to:
  /// **'This is not a subscription link. A link without a path is an HTTP proxy, and a server\'s link goes in through Import.'**
  String get notSubscriptionLink;

  /// No description provided for @invalidSubscriptionUrl.
  ///
  /// In en, this message translates to:
  /// **'This is not a valid link. Use the https:// or http:// address your provider gave you.'**
  String get invalidSubscriptionUrl;

  /// No description provided for @newRoutingProfile.
  ///
  /// In en, this message translates to:
  /// **'New profile'**
  String get newRoutingProfile;

  /// No description provided for @newServer.
  ///
  /// In en, this message translates to:
  /// **'New server'**
  String get newServer;

  /// No description provided for @newServerHelp.
  ///
  /// In en, this message translates to:
  /// **'Type the details of a server you run or your provider gave you. Nothing is downloaded.'**
  String get newServerHelp;

  /// No description provided for @serverFormFields.
  ///
  /// In en, this message translates to:
  /// **'Fields'**
  String get serverFormFields;

  /// No description provided for @serverFormAdvanced.
  ///
  /// In en, this message translates to:
  /// **'Advanced'**
  String get serverFormAdvanced;

  /// No description provided for @serverName.
  ///
  /// In en, this message translates to:
  /// **'Name'**
  String get serverName;

  /// No description provided for @serverProtocol.
  ///
  /// In en, this message translates to:
  /// **'Protocol'**
  String get serverProtocol;

  /// No description provided for @serverHost.
  ///
  /// In en, this message translates to:
  /// **'Address'**
  String get serverHost;

  /// No description provided for @serverPort.
  ///
  /// In en, this message translates to:
  /// **'Port'**
  String get serverPort;

  /// No description provided for @serverUsername.
  ///
  /// In en, this message translates to:
  /// **'User name'**
  String get serverUsername;

  /// No description provided for @serverPassword.
  ///
  /// In en, this message translates to:
  /// **'Password'**
  String get serverPassword;

  /// No description provided for @serverUuid.
  ///
  /// In en, this message translates to:
  /// **'UUID'**
  String get serverUuid;

  /// No description provided for @serverFlow.
  ///
  /// In en, this message translates to:
  /// **'Flow'**
  String get serverFlow;

  /// No description provided for @serverTransport.
  ///
  /// In en, this message translates to:
  /// **'Transport'**
  String get serverTransport;

  /// No description provided for @serverPath.
  ///
  /// In en, this message translates to:
  /// **'Path'**
  String get serverPath;

  /// No description provided for @serverHostHeader.
  ///
  /// In en, this message translates to:
  /// **'Host header'**
  String get serverHostHeader;

  /// No description provided for @serverServiceName.
  ///
  /// In en, this message translates to:
  /// **'Service name'**
  String get serverServiceName;

  /// No description provided for @serverSecurity.
  ///
  /// In en, this message translates to:
  /// **'Security'**
  String get serverSecurity;

  /// No description provided for @serverSni.
  ///
  /// In en, this message translates to:
  /// **'Server name (SNI)'**
  String get serverSni;

  /// No description provided for @serverFingerprint.
  ///
  /// In en, this message translates to:
  /// **'Fingerprint'**
  String get serverFingerprint;

  /// No description provided for @serverPublicKey.
  ///
  /// In en, this message translates to:
  /// **'Public key'**
  String get serverPublicKey;

  /// No description provided for @serverShortId.
  ///
  /// In en, this message translates to:
  /// **'Short ID'**
  String get serverShortId;

  /// No description provided for @serverCipher.
  ///
  /// In en, this message translates to:
  /// **'Cipher'**
  String get serverCipher;

  /// No description provided for @serverNone.
  ///
  /// In en, this message translates to:
  /// **'None'**
  String get serverNone;

  /// No description provided for @serverConfigLabel.
  ///
  /// In en, this message translates to:
  /// **'Server link or Xray configuration'**
  String get serverConfigLabel;

  /// No description provided for @serverFieldRequired.
  ///
  /// In en, this message translates to:
  /// **'Required'**
  String get serverFieldRequired;

  /// No description provided for @serverFieldInvalid.
  ///
  /// In en, this message translates to:
  /// **'Check this value'**
  String get serverFieldInvalid;

  /// No description provided for @serverPortInvalid.
  ///
  /// In en, this message translates to:
  /// **'Use a port from 1 to 65535'**
  String get serverPortInvalid;

  /// No description provided for @serverNotUsable.
  ///
  /// In en, this message translates to:
  /// **'These settings do not make a server Elarni can use.'**
  String get serverNotUsable;

  /// No description provided for @serverConfigInvalid.
  ///
  /// In en, this message translates to:
  /// **'Enter one server link or one Xray configuration with one server. A subscription link goes in Enter subscription URL.'**
  String get serverConfigInvalid;

  /// No description provided for @routingDnsLater.
  ///
  /// In en, this message translates to:
  /// **'Used when the ones before fail or take over 2 s'**
  String get routingDnsLater;

  /// No description provided for @dnsAskedForOthers.
  ///
  /// In en, this message translates to:
  /// **'Asked for every other site'**
  String get dnsAskedForOthers;

  /// No description provided for @dnsResolverNumber.
  ///
  /// In en, this message translates to:
  /// **'Resolver {number}'**
  String dnsResolverNumber(int number);

  /// No description provided for @dnsMoveUp.
  ///
  /// In en, this message translates to:
  /// **'Move up'**
  String get dnsMoveUp;

  /// No description provided for @dnsMoveDown.
  ///
  /// In en, this message translates to:
  /// **'Move down'**
  String get dnsMoveDown;

  /// No description provided for @dnsKeepOneGeneral.
  ///
  /// In en, this message translates to:
  /// **'Keep one resolver for every other site: add another before removing this one or giving it only some sites.'**
  String get dnsKeepOneGeneral;

  /// No description provided for @dnsMoveListsFirst.
  ///
  /// In en, this message translates to:
  /// **'Its downloaded DNS lists need another resolver first: move them, or remove them under Advanced.'**
  String get dnsMoveListsFirst;

  /// No description provided for @dnsRemoveResolver.
  ///
  /// In en, this message translates to:
  /// **'Remove resolver'**
  String get dnsRemoveResolver;

  /// No description provided for @dnsListAnsweredBy.
  ///
  /// In en, this message translates to:
  /// **'Answered by resolver {number}'**
  String dnsListAnsweredBy(int number);

  /// No description provided for @dnsListOnlyHere.
  ///
  /// In en, this message translates to:
  /// **'Answered by this resolver: no other one has sites of its own'**
  String get dnsListOnlyHere;

  /// No description provided for @dnsListMove.
  ///
  /// In en, this message translates to:
  /// **'Choose the resolver that answers this list'**
  String get dnsListMove;

  /// No description provided for @dnsNameInvalid.
  ///
  /// In en, this message translates to:
  /// **'\"{name}\" is not a site name: use one like nas.home.arpa or *.internal.lan.'**
  String dnsNameInvalid(String name);

  /// No description provided for @dnsSystemTitle.
  ///
  /// In en, this message translates to:
  /// **'System DNS'**
  String get dnsSystemTitle;

  /// No description provided for @dnsSystemRemove.
  ///
  /// In en, this message translates to:
  /// **'Remove System DNS'**
  String get dnsSystemRemove;

  /// No description provided for @dnsSystemOnly.
  ///
  /// In en, this message translates to:
  /// **'Only these domains · DNS goes directly to your network'**
  String get dnsSystemOnly;

  /// No description provided for @dnsSystemFallback.
  ///
  /// In en, this message translates to:
  /// **'If the network cannot answer, the next resolver may see this name.'**
  String get dnsSystemFallback;

  /// No description provided for @dnsSystemEncryptedProtected.
  ///
  /// In en, this message translates to:
  /// **'Windows encrypts DNS on this network, and the kill switch, Include all networks or Enforce tunnel routes blocks it outside the VPN: while they are on, these names go to the resolvers below. The list stays saved.'**
  String get dnsSystemEncryptedProtected;

  /// No description provided for @dnsSystemEncryptedNoNative.
  ///
  /// In en, this message translates to:
  /// **'Windows encrypts DNS on this network, and this version of Windows cannot take lookups from the VPN: these names go to the resolvers below. The list stays saved.'**
  String get dnsSystemEncryptedNoNative;

  /// No description provided for @dnsSystemNoNetwork.
  ///
  /// In en, this message translates to:
  /// **'Your network has no DNS server right now: these names go to the resolvers below. The list stays saved.'**
  String get dnsSystemNoNetwork;

  /// No description provided for @dnsSystemStrict.
  ///
  /// In en, this message translates to:
  /// **'The Strict kill switch keeps lookups off your network: until you choose Standard or Off, these names go to the resolvers below. The list stays saved.'**
  String get dnsSystemStrict;

  /// No description provided for @dnsSystemAddHint.
  ///
  /// In en, this message translates to:
  /// **'Add a name, like *.internal.lan'**
  String get dnsSystemAddHint;

  /// No description provided for @dnsSystemNeedsName.
  ///
  /// In en, this message translates to:
  /// **'System DNS needs at least one name.'**
  String get dnsSystemNeedsName;

  /// No description provided for @dnsSystemTooMany.
  ///
  /// In en, this message translates to:
  /// **'System DNS takes at most {count} names.'**
  String dnsSystemTooMany(int count);

  /// No description provided for @dnsAddResolver.
  ///
  /// In en, this message translates to:
  /// **'Resolver'**
  String get dnsAddResolver;

  /// No description provided for @dnsAddLookup.
  ///
  /// In en, this message translates to:
  /// **'Add lookup'**
  String get dnsAddLookup;

  /// No description provided for @dnsListsNeedSites.
  ///
  /// In en, this message translates to:
  /// **'Downloaded DNS lists are used only by a resolver that answers some sites.'**
  String get dnsListsNeedSites;

  /// No description provided for @dnsHostNameHint.
  ///
  /// In en, this message translates to:
  /// **'example.com or *.internal.lan'**
  String get dnsHostNameHint;

  /// No description provided for @checkDnsFixed.
  ///
  /// In en, this message translates to:
  /// **'DNS: {address} from the fixed address {name}; nothing is asked.'**
  String checkDnsFixed(String address, String name);

  /// No description provided for @checkDnsSystem.
  ///
  /// In en, this message translates to:
  /// **'DNS: your network first ({name}), then {resolvers}.'**
  String checkDnsSystem(String name, String resolvers);

  /// No description provided for @checkDnsResolvers.
  ///
  /// In en, this message translates to:
  /// **'DNS: {resolvers}.'**
  String checkDnsResolvers(String resolvers);

  /// No description provided for @checkDnsFake.
  ///
  /// In en, this message translates to:
  /// **'Apps get a Fake DNS address first.'**
  String get checkDnsFake;

  /// No description provided for @checkDnsUncertain.
  ///
  /// In en, this message translates to:
  /// **'A list not read yet may change this.'**
  String get checkDnsUncertain;

  /// No description provided for @trayShowElarni.
  ///
  /// In en, this message translates to:
  /// **'Show Elarni'**
  String get trayShowElarni;

  /// No description provided for @trayQuitElarni.
  ///
  /// In en, this message translates to:
  /// **'Quit Elarni'**
  String get trayQuitElarni;

  /// No description provided for @trayStateDisconnected.
  ///
  /// In en, this message translates to:
  /// **'disconnected'**
  String get trayStateDisconnected;

  /// No description provided for @trayStatePreparing.
  ///
  /// In en, this message translates to:
  /// **'preparing'**
  String get trayStatePreparing;

  /// No description provided for @trayStatePrepared.
  ///
  /// In en, this message translates to:
  /// **'prepared'**
  String get trayStatePrepared;

  /// No description provided for @trayStateConnecting.
  ///
  /// In en, this message translates to:
  /// **'connecting'**
  String get trayStateConnecting;

  /// No description provided for @trayStateConnected.
  ///
  /// In en, this message translates to:
  /// **'connected'**
  String get trayStateConnected;

  /// No description provided for @trayStateDisconnecting.
  ///
  /// In en, this message translates to:
  /// **'disconnecting'**
  String get trayStateDisconnecting;

  /// No description provided for @trayStateReasserting.
  ///
  /// In en, this message translates to:
  /// **'reasserting'**
  String get trayStateReasserting;

  /// No description provided for @trayStateReconnecting.
  ///
  /// In en, this message translates to:
  /// **'reconnecting'**
  String get trayStateReconnecting;

  /// No description provided for @trayStateInvalid.
  ///
  /// In en, this message translates to:
  /// **'invalid'**
  String get trayStateInvalid;

  /// No description provided for @trayStateFailed.
  ///
  /// In en, this message translates to:
  /// **'failed'**
  String get trayStateFailed;

  /// No description provided for @trayStateConnectedNoTraffic.
  ///
  /// In en, this message translates to:
  /// **'connected, no traffic'**
  String get trayStateConnectedNoTraffic;

  /// No description provided for @trayStateConnectedTransfersCutOff.
  ///
  /// In en, this message translates to:
  /// **'connected, transfers cut off'**
  String get trayStateConnectedTransfersCutOff;

  /// No description provided for @expiryReminderTitle.
  ///
  /// In en, this message translates to:
  /// **'Subscription expires soon'**
  String get expiryReminderTitle;

  /// No description provided for @expiryReminderBody.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 subscription expires within three days. Open Elarni for details.} other{{count} subscriptions expire within three days. Open Elarni for details.}}'**
  String expiryReminderBody(int count);

  /// No description provided for @policyDefaultProxy.
  ///
  /// In en, this message translates to:
  /// **'Default proxy'**
  String get policyDefaultProxy;

  /// No description provided for @policyTargetServer.
  ///
  /// In en, this message translates to:
  /// **'Server'**
  String get policyTargetServer;

  /// No description provided for @policyTargetServerGroup.
  ///
  /// In en, this message translates to:
  /// **'Server group'**
  String get policyTargetServerGroup;

  /// No description provided for @policyServerGroups.
  ///
  /// In en, this message translates to:
  /// **'Server groups'**
  String get policyServerGroups;

  /// No description provided for @policyStrategySelect.
  ///
  /// In en, this message translates to:
  /// **'Manual selection'**
  String get policyStrategySelect;

  /// No description provided for @policyStrategyFallback.
  ///
  /// In en, this message translates to:
  /// **'Ordered fallback'**
  String get policyStrategyFallback;

  /// No description provided for @policyStrategyUrlTest.
  ///
  /// In en, this message translates to:
  /// **'Fastest available'**
  String get policyStrategyUrlTest;

  /// No description provided for @policyActiveServer.
  ///
  /// In en, this message translates to:
  /// **'Active server'**
  String get policyActiveServer;

  /// No description provided for @policyNoAvailableServers.
  ///
  /// In en, this message translates to:
  /// **'No available servers'**
  String get policyNoAvailableServers;

  /// No description provided for @policyTrafficIsBlocked.
  ///
  /// In en, this message translates to:
  /// **'Traffic is blocked'**
  String get policyTrafficIsBlocked;

  /// No description provided for @policyChooseReplacement.
  ///
  /// In en, this message translates to:
  /// **'Choose a replacement'**
  String get policyChooseReplacement;

  /// No description provided for @policyUsingPreviousConfiguration.
  ///
  /// In en, this message translates to:
  /// **'Using previous configuration'**
  String get policyUsingPreviousConfiguration;

  /// No description provided for @policyConfirmServerChange.
  ///
  /// In en, this message translates to:
  /// **'Confirm server change'**
  String get policyConfirmServerChange;

  /// No description provided for @policyManageGroups.
  ///
  /// In en, this message translates to:
  /// **'Manage server groups'**
  String get policyManageGroups;

  /// No description provided for @policyNewGroup.
  ///
  /// In en, this message translates to:
  /// **'New server group'**
  String get policyNewGroup;

  /// No description provided for @policyEditGroup.
  ///
  /// In en, this message translates to:
  /// **'Edit server group'**
  String get policyEditGroup;

  /// No description provided for @policyGroupName.
  ///
  /// In en, this message translates to:
  /// **'Group name'**
  String get policyGroupName;

  /// No description provided for @policyGroupNameHint.
  ///
  /// In en, this message translates to:
  /// **'Media, Office, …'**
  String get policyGroupNameHint;

  /// No description provided for @policyGroupNameInvalid.
  ///
  /// In en, this message translates to:
  /// **'Enter a group name up to 128 UTF-8 bytes without control characters.'**
  String get policyGroupNameInvalid;

  /// No description provided for @policyGroupNameBytes.
  ///
  /// In en, this message translates to:
  /// **'{used} / {limit} bytes'**
  String policyGroupNameBytes(int used, int limit);

  /// No description provided for @policyGroupStrategy.
  ///
  /// In en, this message translates to:
  /// **'Selection strategy'**
  String get policyGroupStrategy;

  /// No description provided for @policyGroupMembers.
  ///
  /// In en, this message translates to:
  /// **'Servers'**
  String get policyGroupMembers;

  /// No description provided for @policyGroupAddServer.
  ///
  /// In en, this message translates to:
  /// **'Add server'**
  String get policyGroupAddServer;

  /// No description provided for @policyGroupEmptyError.
  ///
  /// In en, this message translates to:
  /// **'Add at least one eligible server to the group.'**
  String get policyGroupEmptyError;

  /// No description provided for @policyGroupNeedsSelection.
  ///
  /// In en, this message translates to:
  /// **'Choose an active server for manual selection.'**
  String get policyGroupNeedsSelection;

  /// No description provided for @policyGroupLastMemberWarning.
  ///
  /// In en, this message translates to:
  /// **'A group must keep at least one server. Delete the group instead if you no longer need it.'**
  String get policyGroupLastMemberWarning;

  /// No description provided for @policyGroupLinkedProfiles.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{Not used by any routing profile} =1{Used by 1 routing profile} other{Used by {count} routing profiles}}'**
  String policyGroupLinkedProfiles(int count);

  /// No description provided for @policyGroupMemberCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 server} other{{count} servers}}'**
  String policyGroupMemberCount(int count);

  /// No description provided for @policyGroupBlockedBanner.
  ///
  /// In en, this message translates to:
  /// **'{name} has no available servers. Traffic is blocked.'**
  String policyGroupBlockedBanner(String name);

  /// No description provided for @policyGroupNoneYet.
  ///
  /// In en, this message translates to:
  /// **'No server groups yet. Create one to share manual selection, fallback, or latency switching across profiles.'**
  String get policyGroupNoneYet;

  /// No description provided for @policyPickServer.
  ///
  /// In en, this message translates to:
  /// **'Choose a server'**
  String get policyPickServer;

  /// No description provided for @policyEmptyCatalog.
  ///
  /// In en, this message translates to:
  /// **'No servers in your catalog yet. Add a subscription or server first.'**
  String get policyEmptyCatalog;

  /// No description provided for @policyNoMatchingServers.
  ///
  /// In en, this message translates to:
  /// **'No matching servers.'**
  String get policyNoMatchingServers;

  /// No description provided for @policyServerDisabledChained.
  ///
  /// In en, this message translates to:
  /// **'Unavailable: chained server (dialer proxy, ECH sockopt, or split-HTTP download proxy).'**
  String get policyServerDisabledChained;

  /// No description provided for @policyServerDisabledAmbiguous.
  ///
  /// In en, this message translates to:
  /// **'Unavailable: multi-outbound or balancer profile cannot be targeted directly.'**
  String get policyServerDisabledAmbiguous;

  /// No description provided for @policyServerDisabledHidden.
  ///
  /// In en, this message translates to:
  /// **'Unavailable: hidden server.'**
  String get policyServerDisabledHidden;

  /// No description provided for @policyServerDisabledIneligible.
  ///
  /// In en, this message translates to:
  /// **'Unavailable: unsupported server type for per-rule routing.'**
  String get policyServerDisabledIneligible;

  /// No description provided for @policyServerDisabledIdentityChanged.
  ///
  /// In en, this message translates to:
  /// **'Unavailable: server identity changed and needs confirmation.'**
  String get policyServerDisabledIdentityChanged;

  /// No description provided for @policyServerAlreadyInGroup.
  ///
  /// In en, this message translates to:
  /// **'Already in this group.'**
  String get policyServerAlreadyInGroup;

  /// No description provided for @policyAddCustomRule.
  ///
  /// In en, this message translates to:
  /// **'Add custom rule'**
  String get policyAddCustomRule;

  /// No description provided for @policyEditCustomRule.
  ///
  /// In en, this message translates to:
  /// **'Edit custom rule'**
  String get policyEditCustomRule;

  /// No description provided for @policyCustomRuleTitle.
  ///
  /// In en, this message translates to:
  /// **'Custom rule'**
  String get policyCustomRuleTitle;

  /// No description provided for @policyCustomRuleMatchersHint.
  ///
  /// In en, this message translates to:
  /// **'Domains, geosite:…, IPs, CIDRs, or geoip:…'**
  String get policyCustomRuleMatchersHint;

  /// No description provided for @policyCustomRuleNeedsMatcher.
  ///
  /// In en, this message translates to:
  /// **'Add at least one valid domain, geosite, IP, CIDR, or geoip rule.'**
  String get policyCustomRuleNeedsMatcher;

  /// No description provided for @policyDestination.
  ///
  /// In en, this message translates to:
  /// **'Destination'**
  String get policyDestination;

  /// No description provided for @policyChangeDestination.
  ///
  /// In en, this message translates to:
  /// **'Change destination'**
  String get policyChangeDestination;

  /// No description provided for @policyRedo.
  ///
  /// In en, this message translates to:
  /// **'Redo'**
  String get policyRedo;

  /// No description provided for @policyPendingChanges.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 unsaved change} other{{count} unsaved changes}}'**
  String policyPendingChanges(int count);

  /// No description provided for @policyChangeCustomAdded.
  ///
  /// In en, this message translates to:
  /// **'Custom rule → {target}'**
  String policyChangeCustomAdded(String target);

  /// No description provided for @policyChangeCustomRemoved.
  ///
  /// In en, this message translates to:
  /// **'Custom rule ({target})'**
  String policyChangeCustomRemoved(String target);

  /// No description provided for @policyChangeTargetChanged.
  ///
  /// In en, this message translates to:
  /// **'{rule}: {from} → {to}'**
  String policyChangeTargetChanged(String rule, String from, String to);

  /// No description provided for @policyChangeRuleOrder.
  ///
  /// In en, this message translates to:
  /// **'Rule order changed'**
  String get policyChangeRuleOrder;

  /// No description provided for @policyReasonMissing.
  ///
  /// In en, this message translates to:
  /// **'Server missing'**
  String get policyReasonMissing;

  /// No description provided for @policyReasonIdentityChanged.
  ///
  /// In en, this message translates to:
  /// **'Server identity changed'**
  String get policyReasonIdentityChanged;

  /// No description provided for @policyReasonUnsupportedChain.
  ///
  /// In en, this message translates to:
  /// **'Unsupported chained server'**
  String get policyReasonUnsupportedChain;

  /// No description provided for @policyReasonExcluded.
  ///
  /// In en, this message translates to:
  /// **'Excluded server'**
  String get policyReasonExcluded;

  /// No description provided for @policyTargetMissingServer.
  ///
  /// In en, this message translates to:
  /// **'Missing server'**
  String get policyTargetMissingServer;

  /// No description provided for @policyTargetMissingGroup.
  ///
  /// In en, this message translates to:
  /// **'Missing server group'**
  String get policyTargetMissingGroup;

  /// No description provided for @policyRepairTitle.
  ///
  /// In en, this message translates to:
  /// **'Repair routing targets'**
  String get policyRepairTitle;

  /// No description provided for @policyRepairAction.
  ///
  /// In en, this message translates to:
  /// **'Repair'**
  String get policyRepairAction;

  /// No description provided for @policyRepairSummary.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 target needs attention} other{{count} targets need attention}}'**
  String policyRepairSummary(int count);

  /// No description provided for @policyRepairKeepBlocked.
  ///
  /// In en, this message translates to:
  /// **'Block matching traffic'**
  String get policyRepairKeepBlocked;

  /// No description provided for @policyRepairConfirmCandidate.
  ///
  /// In en, this message translates to:
  /// **'Confirm server change to {name}'**
  String policyRepairConfirmCandidate(String name);

  /// No description provided for @policyRepairNoPending.
  ///
  /// In en, this message translates to:
  /// **'All routing targets are valid.'**
  String get policyRepairNoPending;

  /// No description provided for @policyImpactTitle.
  ///
  /// In en, this message translates to:
  /// **'Affected routing rules'**
  String get policyImpactTitle;

  /// No description provided for @policyImpactSummary.
  ///
  /// In en, this message translates to:
  /// **'This change affects saved routing rules or server groups.'**
  String get policyImpactSummary;

  /// No description provided for @policyImpactAffectedProfiles.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 routing profile affected} other{{count} routing profiles affected}}'**
  String policyImpactAffectedProfiles(int count);

  /// No description provided for @policyImpactAffectedGroups.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 server group affected} other{{count} server groups affected}}'**
  String policyImpactAffectedGroups(int count);

  /// No description provided for @policyImpactGroupContinues.
  ///
  /// In en, this message translates to:
  /// **'{name}: continues with remaining servers'**
  String policyImpactGroupContinues(String name);

  /// No description provided for @policyImpactGroupSelectedLost.
  ///
  /// In en, this message translates to:
  /// **'{name}: active server lost (traffic will be blocked until repaired)'**
  String policyImpactGroupSelectedLost(String name);

  /// No description provided for @policyImpactGroupEmpty.
  ///
  /// In en, this message translates to:
  /// **'{name}: becomes empty (traffic will be blocked until repaired)'**
  String policyImpactGroupEmpty(String name);

  /// No description provided for @policyImpactProfileLine.
  ///
  /// In en, this message translates to:
  /// **'{name} ({count, plural, =1{1 rule} other{{count} rules}})'**
  String policyImpactProfileLine(String name, int count);

  /// No description provided for @policyImpactChooseResolution.
  ///
  /// In en, this message translates to:
  /// **'Choose what should happen to affected rules:'**
  String get policyImpactChooseResolution;

  /// No description provided for @policyImpactResolutionBlock.
  ///
  /// In en, this message translates to:
  /// **'Block matching traffic'**
  String get policyImpactResolutionBlock;

  /// No description provided for @policyImpactResolutionReplace.
  ///
  /// In en, this message translates to:
  /// **'Choose a replacement'**
  String get policyImpactResolutionReplace;

  /// No description provided for @policyImpactReplacementSelected.
  ///
  /// In en, this message translates to:
  /// **'Replacement: {name}'**
  String policyImpactReplacementSelected(String name);

  /// No description provided for @policyExportConsentTitle.
  ///
  /// In en, this message translates to:
  /// **'Export portable routing profile'**
  String get policyExportConsentTitle;

  /// No description provided for @policyExportConsentIntro.
  ///
  /// In en, this message translates to:
  /// **'Public export removes local servers, server groups, labels, and private metadata. The saved profile is not changed.'**
  String get policyExportConsentIntro;

  /// No description provided for @policyExportDowngradeServers.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 fixed server rule will become Block.} other{{count} fixed server rules will become Block.}}'**
  String policyExportDowngradeServers(int count);

  /// No description provided for @policyExportDowngradeGroups.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 server group rule will become Block.} other{{count} server group rules will become Block.}}'**
  String policyExportDowngradeGroups(int count);

  /// No description provided for @policyExportDowngradeUnavailable.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 unavailable rule will become Block.} other{{count} unavailable rules will become Block.}}'**
  String policyExportDowngradeUnavailable(int count);

  /// No description provided for @policyExportDowngradeManaged.
  ///
  /// In en, this message translates to:
  /// **'Includes {count, plural, =1{1 downloaded list rule} other{{count} downloaded list rules}}.'**
  String policyExportDowngradeManaged(int count);

  /// No description provided for @policyExportAcceptLoss.
  ///
  /// In en, this message translates to:
  /// **'I understand that local server and group rules will be exported as Block.'**
  String get policyExportAcceptLoss;

  /// No description provided for @policyExportAcceptSnapshot.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Include a static snapshot of 1 downloaded list in the exported profile.} other{Include a static snapshot of {count} downloaded lists in the exported profile.}}'**
  String policyExportAcceptSnapshot(int count);

  /// No description provided for @policyExportContinue.
  ///
  /// In en, this message translates to:
  /// **'Export'**
  String get policyExportContinue;

  /// No description provided for @policyResetPreviewDetails.
  ///
  /// In en, this message translates to:
  /// **'Resetting {name} discards {custom, plural, =0{no custom rules} =1{1 custom rule} other{{custom} custom rules}} and {managed, plural, =0{no local list bindings} =1{1 local list binding} other{{managed} local list bindings}}.'**
  String policyResetPreviewDetails(String name, int custom, int managed);

  /// No description provided for @policyRawEditNotice.
  ///
  /// In en, this message translates to:
  /// **'Raw JSON edits apply to the portable Happ profile only. Local server and group rules stay separate.'**
  String get policyRawEditNotice;

  /// No description provided for @policyRawEditDiscardTitle.
  ///
  /// In en, this message translates to:
  /// **'Discard local routing rules?'**
  String get policyRawEditDiscardTitle;

  /// No description provided for @policyRawEditDiscardBody.
  ///
  /// In en, this message translates to:
  /// **'These JSON changes conflict with local server or group rules on {name}. Save anyway and discard the local rules?'**
  String policyRawEditDiscardBody(String name);

  /// No description provided for @policyRawEditDiscardAction.
  ///
  /// In en, this message translates to:
  /// **'Discard local rules'**
  String get policyRawEditDiscardAction;

  /// No description provided for @policyReload.
  ///
  /// In en, this message translates to:
  /// **'Reload'**
  String get policyReload;

  /// No description provided for @policyErrorBudgetExceeded.
  ///
  /// In en, this message translates to:
  /// **'Routing policy limit exceeded. Reduce the number of groups, servers, or rules and try again.'**
  String get policyErrorBudgetExceeded;

  /// No description provided for @policyErrorRevisionConflict.
  ///
  /// In en, this message translates to:
  /// **'The routing configuration changed elsewhere. Reload to get the latest version before saving.'**
  String get policyErrorRevisionConflict;

  /// No description provided for @policyErrorDnsConflict.
  ///
  /// In en, this message translates to:
  /// **'Selected server transport is incompatible with the profile\'s UDP-only DNS resolver. Configure a DoH or TCP resolver first.'**
  String get policyErrorDnsConflict;

  /// No description provided for @policyErrorGroupInUse.
  ///
  /// In en, this message translates to:
  /// **'This server group is still used by routing rules. Choose a replacement or block those rules before deleting.'**
  String get policyErrorGroupInUse;

  /// No description provided for @policyErrorExportNotRepresentable.
  ///
  /// In en, this message translates to:
  /// **'This routing profile cannot be exported safely in portable Happ format without changing rule precedence or exposing private data.'**
  String get policyErrorExportNotRepresentable;

  /// No description provided for @policyErrorTargetChained.
  ///
  /// In en, this message translates to:
  /// **'Chained servers cannot be used as per-rule or group targets.'**
  String get policyErrorTargetChained;

  /// No description provided for @policyErrorTargetAmbiguous.
  ///
  /// In en, this message translates to:
  /// **'Ambiguous multi-outbound servers cannot be used as per-rule or group targets.'**
  String get policyErrorTargetAmbiguous;

  /// No description provided for @policyErrorReferenceMissing.
  ///
  /// In en, this message translates to:
  /// **'One or more referenced servers or groups are missing or hidden.'**
  String get policyErrorReferenceMissing;

  /// No description provided for @policyErrorIdentityChanged.
  ///
  /// In en, this message translates to:
  /// **'A referenced server changed identity and must be confirmed or replaced before saving.'**
  String get policyErrorIdentityChanged;

  /// No description provided for @policyErrorMemberUnavailable.
  ///
  /// In en, this message translates to:
  /// **'The selected group member is unavailable.'**
  String get policyErrorMemberUnavailable;

  /// No description provided for @policyErrorStrategyUnsupported.
  ///
  /// In en, this message translates to:
  /// **'This group selection strategy is not supported.'**
  String get policyErrorStrategyUnsupported;

  /// No description provided for @policyErrorGroupCycle.
  ///
  /// In en, this message translates to:
  /// **'Server groups cannot reference each other in a cycle.'**
  String get policyErrorGroupCycle;

  /// No description provided for @policyErrorAssetsMissing.
  ///
  /// In en, this message translates to:
  /// **'Required routing lists or geodata are missing. Refresh them and try again.'**
  String get policyErrorAssetsMissing;

  /// No description provided for @policyErrorRuntimeUnsupported.
  ///
  /// In en, this message translates to:
  /// **'This runtime version does not support the requested routing policy feature.'**
  String get policyErrorRuntimeUnsupported;

  /// No description provided for @policyErrorAutoGroupImportDisabled.
  ///
  /// In en, this message translates to:
  /// **'Importing automatic Clash/Mihomo server groups (fallback or url-test) is disabled in this build.'**
  String get policyErrorAutoGroupImportDisabled;

  /// No description provided for @policyErrorInvalid.
  ///
  /// In en, this message translates to:
  /// **'The routing policy or group settings are invalid. Check your entries and try again.'**
  String get policyErrorInvalid;

  /// No description provided for @policyErrorSessionChanged.
  ///
  /// In en, this message translates to:
  /// **'The active tunnel session changed. Refresh and try again.'**
  String get policyErrorSessionChanged;

  /// No description provided for @connectionPolicyGroupExit.
  ///
  /// In en, this message translates to:
  /// **'{group} → {server}'**
  String connectionPolicyGroupExit(String group, String server);

  /// No description provided for @connectionPolicyGroupBlocked.
  ///
  /// In en, this message translates to:
  /// **'{group} · Blocked'**
  String connectionPolicyGroupBlocked(String group);

  /// No description provided for @connectionPolicyServerBlocked.
  ///
  /// In en, this message translates to:
  /// **'{server} · Blocked'**
  String connectionPolicyServerBlocked(String server);

  /// No description provided for @policyConnectionHistoricalUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Previous route (unavailable)'**
  String get policyConnectionHistoricalUnavailable;

  /// No description provided for @policyLiveSnapshotStale.
  ///
  /// In en, this message translates to:
  /// **'Live server group status may be out of date. Refresh before changing selections.'**
  String get policyLiveSnapshotStale;

  /// No description provided for @policyLiveSnapshotUnknown.
  ///
  /// In en, this message translates to:
  /// **'Live server group status is unavailable or unreadable. Live controls are disabled.'**
  String get policyLiveSnapshotUnknown;

  /// No description provided for @policyLiveUsingPreviousDetail.
  ///
  /// In en, this message translates to:
  /// **'Pending routing changes are not yet active in the running tunnel. Live group switching is paused until applied.'**
  String get policyLiveUsingPreviousDetail;

  /// No description provided for @policyLivePreviewDisabled.
  ///
  /// In en, this message translates to:
  /// **'Previewing another profile. Live server group controls apply only to the assigned profile.'**
  String get policyLivePreviewDisabled;

  /// No description provided for @policyLiveCheckNow.
  ///
  /// In en, this message translates to:
  /// **'Check now'**
  String get policyLiveCheckNow;

  /// No description provided for @policyLiveChecking.
  ///
  /// In en, this message translates to:
  /// **'Checking…'**
  String get policyLiveChecking;

  /// No description provided for @policyLiveStateReady.
  ///
  /// In en, this message translates to:
  /// **'Ready'**
  String get policyLiveStateReady;

  /// No description provided for @policyLiveStateDegraded.
  ///
  /// In en, this message translates to:
  /// **'Degraded'**
  String get policyLiveStateDegraded;

  /// No description provided for @policyLiveStateChecking.
  ///
  /// In en, this message translates to:
  /// **'Checking'**
  String get policyLiveStateChecking;

  /// No description provided for @policyLiveStateBlocked.
  ///
  /// In en, this message translates to:
  /// **'Blocked'**
  String get policyLiveStateBlocked;

  /// No description provided for @policyLiveStateInactive.
  ///
  /// In en, this message translates to:
  /// **'Inactive'**
  String get policyLiveStateInactive;

  /// No description provided for @policyLiveStateUnknown.
  ///
  /// In en, this message translates to:
  /// **'Unknown'**
  String get policyLiveStateUnknown;

  /// No description provided for @policyMemberStateActive.
  ///
  /// In en, this message translates to:
  /// **'Active'**
  String get policyMemberStateActive;

  /// No description provided for @policyMemberStateAvailable.
  ///
  /// In en, this message translates to:
  /// **'Available'**
  String get policyMemberStateAvailable;

  /// No description provided for @policyMemberStateUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Unavailable'**
  String get policyMemberStateUnavailable;

  /// No description provided for @policyLiveLatencyMs.
  ///
  /// In en, this message translates to:
  /// **'{ms} ms'**
  String policyLiveLatencyMs(int ms);

  /// No description provided for @policyRuleOriginBuiltin.
  ///
  /// In en, this message translates to:
  /// **'Built-in'**
  String get policyRuleOriginBuiltin;

  /// No description provided for @policyRuleOriginCustom.
  ///
  /// In en, this message translates to:
  /// **'Custom'**
  String get policyRuleOriginCustom;

  /// No description provided for @policyRuleOriginManaged.
  ///
  /// In en, this message translates to:
  /// **'Managed list'**
  String get policyRuleOriginManaged;

  /// No description provided for @policyOverlapConflict.
  ///
  /// In en, this message translates to:
  /// **'Conflicts with earlier rule ({rule}) using another destination.'**
  String policyOverlapConflict(String rule);

  /// No description provided for @policyOverlapShadowed.
  ///
  /// In en, this message translates to:
  /// **'Partly or fully shadowed by earlier rule ({rule}).'**
  String policyOverlapShadowed(String rule);

  /// No description provided for @policyOverlapDuplicate.
  ///
  /// In en, this message translates to:
  /// **'Duplicate of earlier rule ({rule}) with the same destination.'**
  String policyOverlapDuplicate(String rule);

  /// No description provided for @policyCheckAlsoMatches.
  ///
  /// In en, this message translates to:
  /// **'Also matches later rules: {summary}'**
  String policyCheckAlsoMatches(String summary);

  /// No description provided for @policyCheckPerAppOverlapBypass.
  ///
  /// In en, this message translates to:
  /// **'Apps with their own Per-App target stop at step 2 before site rules run.'**
  String get policyCheckPerAppOverlapBypass;

  /// No description provided for @policyCheckPerAppOverlapProxyOnly.
  ///
  /// In en, this message translates to:
  /// **'Listed apps with their own target stop at step 2; apps set to follow routing rules use this rule.'**
  String get policyCheckPerAppOverlapProxyOnly;

  /// No description provided for @policyCheckSiteErrorKept.
  ///
  /// In en, this message translates to:
  /// **'Site rules could not be read, so only step 2 (Apps) could be evaluated.'**
  String get policyCheckSiteErrorKept;

  /// No description provided for @policyDnsPathFixed.
  ///
  /// In en, this message translates to:
  /// **'DNS: fixed address {address} for {name}.'**
  String policyDnsPathFixed(String name, String address);

  /// No description provided for @policyDnsPathFake.
  ///
  /// In en, this message translates to:
  /// **'DNS: answered locally by FakeDNS.'**
  String get policyDnsPathFake;

  /// No description provided for @policyDnsPathPinned.
  ///
  /// In en, this message translates to:
  /// **'DNS: pinned through {target}.'**
  String policyDnsPathPinned(String target);

  /// No description provided for @policyDnsPathPreliminary.
  ///
  /// In en, this message translates to:
  /// **'DNS: preliminary remote lookup before routing.'**
  String get policyDnsPathPreliminary;

  /// No description provided for @policyDnsPathBlocked.
  ///
  /// In en, this message translates to:
  /// **'DNS: blocked by policy.'**
  String get policyDnsPathBlocked;

  /// No description provided for @policyDnsSystemSuppressed.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 System DNS domain suppressed for protected routing} other{{count} System DNS domains suppressed for protected routing}}'**
  String policyDnsSystemSuppressed(int count);

  /// No description provided for @policyDnsPreliminaryNote.
  ///
  /// In en, this message translates to:
  /// **'Some rules may trigger a preliminary remote DNS lookup.'**
  String get policyDnsPreliminaryNote;

  /// No description provided for @directSourcesUserLabel.
  ///
  /// In en, this message translates to:
  /// **'Your routing & app rules'**
  String get directSourcesUserLabel;

  /// No description provided for @directSourcesProfileOwnLabel.
  ///
  /// In en, this message translates to:
  /// **'Provider profile\'s own Direct routes'**
  String get directSourcesProfileOwnLabel;

  /// No description provided for @directSourcesPossibleLoopbackNote.
  ///
  /// In en, this message translates to:
  /// **'Includes possible indirect paths (such as profile loopback re-entry, unread lists, or alternate group choices).'**
  String get directSourcesPossibleLoopbackNote;

  /// No description provided for @directSourcesStandardTitle.
  ///
  /// In en, this message translates to:
  /// **'Direct traffic is allowed in Standard mode'**
  String get directSourcesStandardTitle;

  /// No description provided for @directSourcesStandardBody.
  ///
  /// In en, this message translates to:
  /// **'Going Direct: {sources}. Standard mode keeps Direct routes working; Strict mode would block them.'**
  String directSourcesStandardBody(String sources);

  /// No description provided for @policyGroupBlockedShort.
  ///
  /// In en, this message translates to:
  /// **'{name} · Traffic is blocked'**
  String policyGroupBlockedShort(String name);

  /// No description provided for @policyLiveActiveLabel.
  ///
  /// In en, this message translates to:
  /// **'Active server: {server}'**
  String policyLiveActiveLabel(String server);

  /// No description provided for @policyLiveSavedChoice.
  ///
  /// In en, this message translates to:
  /// **'Saved choice: {server}'**
  String policyLiveSavedChoice(String server);

  /// No description provided for @policyLiveRefresh.
  ///
  /// In en, this message translates to:
  /// **'Refresh'**
  String get policyLiveRefresh;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'ru'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'ru':
      return AppLocalizationsRu();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
