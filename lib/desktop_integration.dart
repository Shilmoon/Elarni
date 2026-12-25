import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'desktop_automation.dart' show defaultRecoveryDomain;
import 'desktop_catalog.dart';
import 'desktop_proxy.dart';
import 'elarni_palette.dart';
import 'tunnel_channel.dart';
import 'update_check.dart';
import 'strings.dart';

export 'platform_services.dart'
    show desktopPlatformChannel, desktopPlatformChannelName;

/// The tray icon's look for a status [state] the app sends: grouped as Home
/// colors the same states, and `off` for anything else.
String trayIcon(String state) => switch (state) {
  'preparing' ||
  'connecting' ||
  'disconnecting' ||
  'reasserting' ||
  'reconnecting' => 'busy',
  'connected' => 'on',
  'connected, no traffic' ||
  'connected, transfers cut off' ||
  'server not used' => 'warning',
  'failed' || 'invalid' => 'failed',
  _ => 'off',
};

/// Where an update of this install stands. [DesktopIntegration.updateVersion]
/// names the version it refers to.
enum UpdateStage { none, downloading, ready, installing, installed, failed }

// Only desktop preferences, reminder date and opaque catalog IDs live here. Profiles stay in the
// platform's encrypted catalog; desktop controls call the existing tunnel owner.
final class DesktopIntegration extends ChangeNotifier {
  DesktopIntegration({DomainRequest? settingsDomain})
    : _settingsDomain = settingsDomain;

  final DomainRequest? _settingsDomain;

  static const channel = MethodChannel('com.elarni/desktop');

  /// Copies [text] that holds a secret, such as a password, a share link or a
  /// server's configuration. The host marks it, so that clipboard histories
  /// and cloud clipboards leave it out; where it cannot, this is an ordinary
  /// copy.
  static Future<void> copySecret(String text) async {
    try {
      if (await channel.invokeMethod<bool>('copySecret', {'text': text}) ==
          true)
        return;
    } on Object {
      // Copied below, without the mark.
    }
    await Clipboard.setData(ClipboardData(text: text));
  }

  /// Shared update check cadence: daily after a successful read, hourly after a failed read or cut download.
  static const updateCheckInterval = Duration(hours: 24);
  static const updateRetryInterval = Duration(hours: 1);
  static const updateDownloadRetryInterval = Duration(hours: 1);

  /// Localized tray status text for a canonical tunnel state code.
  static String trayStateLabelFor(String state, AppLocalizations strings) =>
      switch (state) {
        'disconnected' => strings.trayStateDisconnected,
        'preparing' => strings.trayStatePreparing,
        'prepared' => strings.trayStatePrepared,
        'connecting' => strings.trayStateConnecting,
        'connected' => strings.trayStateConnected,
        'disconnecting' => strings.trayStateDisconnecting,
        'reasserting' => strings.trayStateReasserting,
        'reconnecting' => strings.trayStateReconnecting,
        'invalid' => strings.trayStateInvalid,
        'failed' => strings.trayStateFailed,
        'connected, no traffic' => strings.trayStateConnectedNoTraffic,
        'connected, transfers cut off' =>
          strings.trayStateConnectedTransfersCutOff,
        'server not used' => strings.trayStateServerNotUsed,
        _ => state,
      };

  /// Localized tray menu action labels sent alongside `setStatus`.
  static Map<String, String> trayLabelsFor(AppLocalizations strings) => {
    'open': strings.trayShowElarni,
    'connect': strings.connect,
    'disconnect': strings.disconnect,
    'quit': strings.trayQuitElarni,
  };

  static AppLocalizations _stringsForLanguage(String languageCode) {
    final locale = Locale(languageCode);
    return AppLocalizations.delegate.isSupported(locale)
        ? lookupAppLocalizations(locale)
        : l10n;
  }
  // The order of the Settings menu.
  static final accents = <String, PaletteAccent>{
    for (final name in ['evergreen', 'blue', 'teal', 'purple', 'orange'])
      name: ElarniPalette.accents[name]!,
  };
  static final languages = [
    'system',
    for (final locale in AppLocalizations.supportedLocales) locale.languageCode,
  ];

  /// The choices Settings > Server tests offers; a stored value outside them
  /// is replaced by the default.
  static const pingProtocols = ['proxy', 'tcp', 'icmp'],
      pingMethods = ['GET', 'HEAD'],
      pingModes = ['default', 'double', 'keepalive'],
      pingTimeouts = [5, 7, 9, 12, 15];
  static const defaultPingURL = 'https://www.gstatic.com/generate_204';

  /// The longest test URL and expected body kept; the host stores 32 KB in all.
  static const maxPingText = 2048;
  ThemeMode theme = ThemeMode.system;
  // 'system' or the language code of one of the app's locales.
  String language = 'system';
  String accent = 'evergreen', sort = 'provider';
  Set<String> pinned = {};

  /// The Home groups the user closed; every other group is open. A
  /// subscription's id, `<id>:<country>` for a country in it and `:<country>`
  /// for a country in the By country list.
  Set<String> closedGroups = {};
  static const maxClosedGroups = 256;
  static final _closedGroup = RegExp(
    r'^(?=.)[A-Za-z0-9_-]{0,128}(:[A-Za-z]{2,5})?$',
  );
  bool expiryReminders = false, _notifying = false, _hinting = false;
  bool favoritesFirst = true;
  int lastExpiryReminderDay = 0;
  bool loginWarningDismissed = false;

  /// The first close that hid the window to the tray said Elarni keeps running.
  bool trayHintShown = false;

  /// macOS: the app said once that Strict blocks what goes Direct.
  bool strictDirectNoticeShown = false;

  /// macOS: whether the menu bar shows Elarni's icon, and whether closing the
  /// window also takes Elarni out of the Dock. The host keeps both, as a
  /// Cmd-drag out of the menu bar removes the icon; null where it has neither.
  ({bool menuBarIcon, bool hideDockWhenClosed})? appPresence;
  // An empty feed keeps the update check off; Not now stores the version it hid.
  String updateFeedURL = '', dismissedUpdate = '';
  // The latency test, as Settings > Server tests last left it.
  String pingProtocol = 'tcp', pingMethod = 'GET', pingMode = 'default';
  int pingTimeout = 7, pingExpectedStatus = 204;
  String pingURL = defaultPingURL, pingExpectedBody = '';
  AvailableUpdate? availableUpdate;

  /// Downloads a newer release by itself, and installs it where nothing has
  /// to be approved.
  bool autoUpdate = true;

  /// Connects once when the app starts after an update that interrupted the VPN.
  bool reconnectAfterUpdate = false;

  /// The per-app routing mode that leaving VPN mode turned off, which the
  /// return to VPN mode turns on again; '' when there is none. The tunnel
  /// settings cannot keep it: per-app routing is valid only in VPN mode.
  String pausedPerAppMode = '';

  /// The waiting version a start last installed, so an installer that dies
  /// cannot make every start exit again.
  String updateAttempted = '';

  /// The core that reads the update feed on every desktop platform.
  TunnelControl? feedControl;

  // Older builds saved feed tags with `+build` (e.g. `0.7.0+1`); canonicalize
  // to the `X.Y.Z` form the core now reports so dismissed releases stay held.
  static String _normalizeDismissedUpdate(String value) {
    final match = RegExp(
      r'^[vV]?(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:\+[^\x00-\x1f\x7f]+)?$',
    ).firstMatch(value);
    if (match == null) return value;
    return '${int.parse(match.group(1)!)}.${int.parse(match.group(2)!)}.${int.parse(match.group(3)!)}';
  }

  /// The core that replaces this install; null where Elarni does not replace
  /// itself (macOS and recording builds), which keeps only the release page link.
  TunnelControl? updateControl;

  /// Ends the app; with [restart], starts it again once this process is gone.
  Future<void> Function({required bool restart})? onQuit;

  /// Asked before an update that ends this process starts, as a quit asks:
  /// false keeps the app, and the release waits for the user.
  Future<bool> Function()? beforeQuit;

  /// Optional UI check for automatic startup installs: false while the window
  /// is busy or connecting, so a silent startup update never cuts a tunnel.
  bool Function()? canAutoInstall;
  UpdateStage updateStage = UpdateStage.none;
  String? updateVersion;

  /// How this install replaces itself; null until the core answered, or when
  /// it cannot (a portable folder).
  ({String kind, bool silent})? updateSupport;
  // The held version that the core reported [availableUpdate] is newer than.
  String? _supersededHeld;
  List<UpdateAsset> _updateAssets = const [];
  // Versions whose download was refused or whose install failed: this run
  // offers only their release page.
  final _refusedUpdates = <String>{};
  Future<void>? _updateStatus;
  Future<bool>? _discardingUpdate;
  int _feedGeneration = 0;
  int _discardEpoch = 0;
  bool _discardPending = false;
  bool _persistedDiscardPending = false;
  bool _downloadingUpdate = false;
  bool _downloadInFlight = false;
  // When the automatic download may run again after one the network cut.
  DateTime? _downloadRetry;

  /// The last check of this feed and version, and whether it read the feed.
  ({DateTime at, bool read})? updateChecked;
  String? _appVersion, _updateCheckedFor;
  bool _checkingUpdate = false;
  bool available = false, saving = false, _closed = false;
  // Completes when the save in progress ends, so the update logic's own saves
  // wait for it instead of failing.
  Completer<void>? _saved;
  // A connect after an update waits until both the preferences loaded and a
  // page took the actions.
  bool _loaded = false, _connectPending = false;

  /// The native host answered, even if its cosmetic preferences were unusable.
  bool hostAvailable = false;
  String? error;
  ({
    String state,
    bool canConnect,
    bool canDisconnect,
    String language,
  })? _status,
      _desiredStatus;
  bool _statusSending = false;
  Timer? _statusRetry;
  int _statusRetrySeconds = 1;
  static String get _statusError => l10n.desktopStatusNotUpdated;
  void Function(String)? _onAction;
  void Function(String)? get onAction => _onAction;
  set onAction(void Function(String)? value) {
    _onAction = value;
    _deliverConnect();
  }

  void _deliverConnect() {
    final action = _onAction;
    if (_closed || !_loaded || !_connectPending || action == null) return;
    _connectPending = false;
    action('connect');
  }

  /// Whether the core can download and install the release the feed names.
  bool get updateInstallable {
    final found = availableUpdate;
    return updateControl != null &&
        updateSupport != null &&
        found != null &&
        _updateAssets.isNotEmpty &&
        updateStage != UpdateStage.failed &&
        !_refusedUpdates.contains(found.version);
  }

  Future<void> load() async {
    channel.setMethodCallHandler((call) async {
      if (_closed) return;
      // The host changed the choices: a Cmd-drag removed the menu bar icon.
      if (call.method == 'appPresence') {
        if (_presence(call.arguments) case final presence?) {
          appPresence = presence;
          notifyListeners();
        }
        return;
      }
      if (call.method != 'action') return;
      // A close hid the window to the tray (Windows, Linux).
      if (call.arguments == 'closedToTray') return _hintTray();
      if (const [
        'connect',
        'disconnect',
        'settings',
      ].contains(call.arguments)) {
        onAction?.call(call.arguments as String);
      }
    });
    var migratedLegacyFeed = false;
    try {
      final raw = await channel.invokeMethod<String>('getPreferences');
      hostAvailable = true;
      if (_closed) return;
      if (raw == null || raw.length > 64 * 1024) throw const FormatException();
      final value = Map<String, Object?>.from(jsonDecode(raw) as Map);
      final nextTheme = ThemeMode.values.byName(
        value['theme'] as String? ?? 'system',
      );
      final nextAccent = value['accent'] as String? ?? 'evergreen';
      final nextLanguage = value['language'] as String? ?? 'system';
      final nextSort = value['sort'] as String? ?? 'provider';
      final nextPins = (value['pinned'] as List? ?? []).cast<String>().toSet();
      final storedFeed =
          value['updateFeedURL'] as String? ??
          (kReleaseMode ? elarniReleasesFeed : '');
      final String nextFeed;
      if (storedFeed.isEmpty || isHttpsURL(storedFeed)) {
        nextFeed = storedFeed;
      } else {
        // Older builds accepted userinfo, >2048 UTF-8 bytes within 2048 code
        // units, and out-of-range explicit ports (e.g. 65536) in updateFeedURL;
        // clear such a legacy feed instead of disabling preferences.
        final uri = Uri.tryParse(storedFeed);
        if (storedFeed.length <= 2048 &&
            uri != null &&
            uri.isScheme('https') &&
            uri.host.isNotEmpty) {
          nextFeed = '';
          migratedLegacyFeed = true;
        } else {
          throw const FormatException();
        }
      }
      final nextDismissed = value['dismissedUpdate'] as String? ?? '';
      final nextAttempted = value['updateAttempted'] as String? ?? '';
      if ((value['version'] ?? 1) != 1 ||
          !accents.containsKey(nextAccent) ||
          !languages.contains(nextLanguage) ||
          !['provider', 'alphabet', 'latency'].contains(nextSort) ||
          nextPins.length > 1024 ||
          nextPins.any(
            (id) => !RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(id),
          ) ||
          nextDismissed.length > 64 ||
          nextAttempted.length > 64)
        throw const FormatException();
      theme = nextTheme;
      accent = nextAccent;
      language = nextLanguage;
      sort = nextSort;
      pinned = nextPins;
      // Unreadable entries are dropped: their groups open again.
      closedGroups = {
        if (value['closedGroups'] case final List stored)
          for (final key in stored.take(maxClosedGroups))
            if (key is String && _closedGroup.hasMatch(key)) key,
      };
      expiryReminders = value['expiryReminders'] == true;
      favoritesFirst = value['favoritesFirst'] != false;
      lastExpiryReminderDay = value['lastExpiryReminderDay'] as int? ?? 0;
      loginWarningDismissed = value['loginWarningDismissed'] == true;
      trayHintShown = value['trayHintShown'] == true;
      strictDirectNoticeShown = value['strictDirectNoticeShown'] == true;
      updateFeedURL = nextFeed;
      dismissedUpdate = _normalizeDismissedUpdate(nextDismissed);
      // Test settings an older or another version left unreadable keep their
      // defaults; they do not make the other preferences unusable.
      T choice<T>(String key, List<T> choices, T fallback) =>
          switch (value[key]) {
            final T stored when choices.contains(stored) => stored,
            _ => fallback,
          };
      String text(String key, String fallback) => switch (value[key]) {
        final String stored when stored.length <= maxPingText => stored,
        _ => fallback,
      };
      // Route legacy saved probe modes (such as "activeProxy" -> "proxy")
      // through shared Rust settingsPlan, keeping desktop's "tcp" fallback.
      final domain = _settingsDomain ?? defaultRecoveryDomain;
      final migratedProtocol = DesktopProxy.migrateProbeMode(
        value['pingProtocol'],
        domain,
        fallback: 'tcp',
      );
      pingProtocol = pingProtocols.contains(migratedProtocol)
          ? migratedProtocol
          : 'tcp';
      pingMethod = choice('pingMethod', pingMethods, 'GET');
      pingMode = choice('pingMode', pingModes, 'default');
      pingTimeout = choice('pingTimeout', pingTimeouts, 7);
      pingExpectedStatus = switch (value['pingExpectedStatus']) {
        final int status when status >= 200 && status <= 299 => status,
        _ => 204,
      };
      pingURL = text('pingURL', defaultPingURL);
      pingExpectedBody = text('pingExpectedBody', '');
      pausedPerAppMode = choice('pausedPerAppMode', const [
        '',
        'bypass',
        'proxyOnly',
      ], '');
      autoUpdate = value['autoUpdate'] != false;
      // Asked for once: the app connects at this start only.
      _connectPending = value['reconnectAfterUpdate'] == true;
      _persistedDiscardPending = value['updateDiscardPending'] == true;
      _discardPending =
          updateControl != null &&
          (_persistedDiscardPending || migratedLegacyFeed);
      if (_discardPending) _discardEpoch++;
      updateAttempted = nextAttempted;
      available = true;
    } on MissingPluginException {
      // Native desktop integration is absent in the headless widget host.
    } on Object {
      hostAvailable = true;
      if (!_closed) error = l10n.appPreferencesNotLoaded;
    }
    try {
      final presence = _presence(
        await channel.invokeMethod<Object?>('getAppPresence'),
      );
      if (!_closed) appPresence = presence;
    } on Object {
      // Windows and Linux keep their tray icon and taskbar entry as they are.
    }
    if (!_closed) notifyListeners();
    if (available && (_connectPending || migratedLegacyFeed)) {
      await _store(
        reconnectAfterUpdate: _connectPending ? false : null,
        updateDiscardPending: migratedLegacyFeed && updateControl != null
            ? true
            : null,
      );
    }
    _loaded = true;
    _deliverConnect();
    if (_discardPending) unawaited(_discardStagedUpdate());
    unawaited(checkForUpdate());
  }

  static ({bool menuBarIcon, bool hideDockWhenClosed})? _presence(
    Object? value,
  ) => switch (value) {
    {
      'menuBarIcon': final bool menuBarIcon,
      'hideDockWhenClosed': final bool hideDockWhenClosed,
    } =>
      (menuBarIcon: menuBarIcon, hideDockWhenClosed: hideDockWhenClosed),
    _ => null,
  };

  /// Asks the host to change [appPresence] and keeps its answer. Never throws:
  /// a refusal keeps the choices and publishes the error beside them.
  Future<void> setAppPresence({
    bool? menuBarIcon,
    bool? hideDockWhenClosed,
  }) async {
    if (_closed || appPresence == null) return;
    try {
      final answer = _presence(
        await channel.invokeMethod<Object?>('setAppPresence', {
          'menuBarIcon': ?menuBarIcon,
          'hideDockWhenClosed': ?hideDockWhenClosed,
        }),
      );
      if (_closed) return;
      if (answer == null) throw const FormatException();
      appPresence = answer;
      error = null;
    } on Object {
      if (_closed) return;
      error = l10n.appPreferencesNotSaved;
    }
    notifyListeners();
  }

  /// Remembers the closed Home groups; waits for a save in progress and never
  /// throws, as a group opens and closes whether or not that is stored.
  Future<void> rememberClosedGroups(Set<String> groups) async {
    while (saving && !_closed) await _saved?.future;
    if (_closed || !available) return;
    try {
      await update(closedGroups: groups.take(maxClosedGroups).toSet());
    } on Object {
      /* update() publishes its error. */
    }
  }

  // Saves for the update logic: they wait for a save in progress and never
  // throw; a failure keeps the error update() published.
  Future<bool> _store({
    bool? reconnectAfterUpdate,
    String? updateAttempted,
    String? pausedPerAppMode,
    bool? trayHintShown,
    bool? strictDirectNoticeShown,
    String? dismissedUpdate,
    bool? updateDiscardPending,
  }) async {
    while (saving && !_closed) await _saved?.future;
    if (_closed || !available) return false;
    try {
      await update(
        reconnectAfterUpdate: reconnectAfterUpdate,
        updateAttempted: updateAttempted,
        pausedPerAppMode: pausedPerAppMode,
        trayHintShown: trayHintShown,
        strictDirectNoticeShown: strictDirectNoticeShown,
        dismissedUpdate: dismissedUpdate,
        updateDiscardPending: updateDiscardPending,
      );
      return true;
    } on Object {
      return false;
    }
  }

  /// Keeps [mode] as [pausedPerAppMode], '' to forget it. Like the update
  /// logic's saves, it waits for a save in progress and never throws.
  Future<bool> rememberPerAppMode(String mode) async =>
      mode == pausedPerAppMode || await _store(pausedPerAppMode: mode);

  /// Remembers that the Strict notice was shown; this run keeps the receipt
  /// even when it cannot be saved.
  Future<bool> rememberStrictDirectNotice() {
    strictDirectNoticeShown = true;
    return _store(strictDirectNoticeShown: true);
  }

  Future<void> update({
    ThemeMode? theme,
    String? accent,
    String? language,
    String? sort,
    Set<String>? pinned,
    Set<String>? closedGroups,
    bool? expiryReminders,
    bool? favoritesFirst,
    int? lastExpiryReminderDay,
    bool? loginWarningDismissed,
    bool? trayHintShown,
    bool? strictDirectNoticeShown,
    String? updateFeedURL,
    String? dismissedUpdate,
    String? pingProtocol,
    String? pingMethod,
    String? pingMode,
    int? pingTimeout,
    String? pingURL,
    int? pingExpectedStatus,
    String? pingExpectedBody,
    bool? autoUpdate,
    bool? reconnectAfterUpdate,
    String? updateAttempted,
    String? pausedPerAppMode,
    bool? updateDiscardPending,
  }) async {
    if (_closed || saving || !available)
      throw StateError('Desktop preferences unavailable');
    if (updateFeedURL != null &&
        updateFeedURL.isNotEmpty &&
        !isHttpsURL(updateFeedURL))
      throw ArgumentError.value(updateFeedURL, 'updateFeedURL');
    if (language != null && !languages.contains(language))
      throw ArgumentError.value(language, 'language');
    saving = true;
    final saved = _saved = Completer<void>();
    notifyListeners();
    try {
      if (expiryReminders == true &&
          !this.expiryReminders &&
          await channel.invokeMethod<bool>('requestNotifications') != true) {
        throw PlatformException(code: 'notifications_denied');
      }
      final nextDismissed =
          dismissedUpdate ??
          (updateFeedURL != null ? '' : this.dismissedUpdate);
      final feedChanged =
          updateFeedURL != null &&
          (updateFeedURL != this.updateFeedURL || updateFeedURL.isEmpty);
      final nextDiscardPending =
          updateDiscardPending ??
          (feedChanged && updateControl != null ? true : _discardPending);
      final next = {
        'version': 1,
        'theme': (theme ?? this.theme).name,
        'accent': accent ?? this.accent,
        'language': language ?? this.language,
        'sort': sort ?? this.sort,
        'pinned': (pinned ?? this.pinned).toList()..sort(),
        'closedGroups': (closedGroups ?? this.closedGroups).toList()..sort(),
        'expiryReminders': expiryReminders ?? this.expiryReminders,
        'favoritesFirst': favoritesFirst ?? this.favoritesFirst,
        'lastExpiryReminderDay':
            lastExpiryReminderDay ?? this.lastExpiryReminderDay,
        'loginWarningDismissed':
            loginWarningDismissed ?? this.loginWarningDismissed,
        'trayHintShown': trayHintShown ?? this.trayHintShown,
        'strictDirectNoticeShown':
            strictDirectNoticeShown ?? this.strictDirectNoticeShown,
        'updateFeedURL': updateFeedURL ?? this.updateFeedURL,
        'dismissedUpdate': nextDismissed,
        'pingProtocol': pingProtocol ?? this.pingProtocol,
        'pingMethod': pingMethod ?? this.pingMethod,
        'pingMode': pingMode ?? this.pingMode,
        'pingTimeout': pingTimeout ?? this.pingTimeout,
        'pingURL': pingURL ?? this.pingURL,
        'pingExpectedStatus': pingExpectedStatus ?? this.pingExpectedStatus,
        'pingExpectedBody': pingExpectedBody ?? this.pingExpectedBody,
        'autoUpdate': autoUpdate ?? this.autoUpdate,
        'reconnectAfterUpdate':
            reconnectAfterUpdate ?? this.reconnectAfterUpdate,
        'updateAttempted': updateAttempted ?? this.updateAttempted,
        'pausedPerAppMode': pausedPerAppMode ?? this.pausedPerAppMode,
        'updateDiscardPending': nextDiscardPending,
      };
      await channel.invokeMethod<void>('setPreferences', {
        'json': jsonEncode(next),
      });
      if (_closed) return;
      _persistedDiscardPending = nextDiscardPending;
      this.theme = theme ?? this.theme;
      this.accent = accent ?? this.accent;
      this.language = language ?? this.language;
      this.sort = sort ?? this.sort;
      this.pinned = pinned ?? this.pinned;
      this.closedGroups = closedGroups ?? this.closedGroups;
      this.expiryReminders = expiryReminders ?? this.expiryReminders;
      this.favoritesFirst = favoritesFirst ?? this.favoritesFirst;
      this.lastExpiryReminderDay =
          lastExpiryReminderDay ?? this.lastExpiryReminderDay;
      this.loginWarningDismissed =
          loginWarningDismissed ?? this.loginWarningDismissed;
      this.trayHintShown = trayHintShown ?? this.trayHintShown;
      this.strictDirectNoticeShown =
          strictDirectNoticeShown ?? this.strictDirectNoticeShown;
      this.dismissedUpdate = nextDismissed;
      this.pingProtocol = pingProtocol ?? this.pingProtocol;
      this.pingMethod = pingMethod ?? this.pingMethod;
      this.pingMode = pingMode ?? this.pingMode;
      this.pingTimeout = pingTimeout ?? this.pingTimeout;
      this.pingURL = pingURL ?? this.pingURL;
      this.pingExpectedStatus = pingExpectedStatus ?? this.pingExpectedStatus;
      this.pingExpectedBody = pingExpectedBody ?? this.pingExpectedBody;
      final enabled = autoUpdate == true && !this.autoUpdate;
      this.autoUpdate = autoUpdate ?? this.autoUpdate;
      this.reconnectAfterUpdate =
          reconnectAfterUpdate ?? this.reconnectAfterUpdate;
      this.updateAttempted = updateAttempted ?? this.updateAttempted;
      this.pausedPerAppMode = pausedPerAppMode ?? this.pausedPerAppMode;
      if (updateFeedURL != null) {
        // Saving the feed, even unchanged, checks it again now.
        this.updateFeedURL = updateFeedURL;
        _updateCheckedFor = null;
        availableUpdate = null;
        _supersededHeld = null;
        _updateAssets = const [];
        updateChecked = null;
        // An installer that already runs finishes on its own.
        if (updateStage != UpdateStage.installing) {
          updateStage = UpdateStage.none;
          updateVersion = null;
        }
        if (feedChanged) {
          _feedGeneration++;
          _refusedUpdates.clear();
          _downloadRetry = null;
          _requestDiscard();
          if (updateStage != UpdateStage.installing) {
            unawaited(_discardStagedUpdate());
          }
        }
        unawaited(checkForUpdate());
      } else if (enabled) {
        _startDownload();
        unawaited(checkForUpdate());
      } else if (dismissedUpdate != null && dismissedUpdate.isNotEmpty) {
        // Not now on a downloaded release the feed already has a newer one of.
        _releaseHeldUpdate();
        _startDownload();
      }
      error = null;
    } on Object {
      if (!_closed) error = l10n.appPreferencesNotSaved;
      rethrow;
    } finally {
      saving = false;
      saved.complete();
      if (!_closed) notifyListeners();
    }
  }

  /// The running version; the update check waits until the host reports it.
  set appVersion(String? value) {
    if (value == _appVersion) return;
    _appVersion = value;
    unawaited(checkForUpdate());
  }

  int _requestDiscard() {
    if (updateControl == null) return _discardEpoch;
    _discardPending = true;
    return ++_discardEpoch;
  }

  Future<void> _persistDiscardPending(int epoch) async {
    if (updateControl == null) return;
    while (saving && !_closed) await _saved?.future;
    if (_closed ||
        !available ||
        _persistedDiscardPending ||
        !_discardPending ||
        epoch != _discardEpoch) {
      return;
    }
    await _store(updateDiscardPending: true);
  }

  Future<void> _clearPersistedDiscard(int epoch) async {
    while (saving && !_closed) await _saved?.future;
    if (_closed ||
        !available ||
        !_persistedDiscardPending ||
        _discardPending ||
        epoch != _discardEpoch ||
        _downloadInFlight ||
        updateStage == UpdateStage.installing) {
      return;
    }
    await _store(updateDiscardPending: false);
  }

  // Serializes update cache cleanup so a concurrent status read or download
  // cannot race ahead of or resurrect a discarded package. Returns true once
  // the cache is confirmed empty (or this install has no update cache).
  Future<bool> _discardStagedUpdate() {
    final control = updateControl;
    if (control == null) return Future<bool>.value(true);
    final prior = _discardingUpdate;
    late final Future<bool> task;
    task = () async {
      if (prior != null) {
        try {
          await prior;
        } on Object {
          // A prior discard failure does not prevent the next cleanup.
        }
      }
      if (_closed) return false;
      final epoch = _discardEpoch;
      final hadDownload = _downloadInFlight;
      final wasInstalling = updateStage == UpdateStage.installing;
      var cleared = false;
      try {
        await control.discardUpdate();
        cleared = true;
      } on Object {
        // Keep discard pending (including on update_unsupported, where a
        // temporarily missing installer helper prevented Go from reaching
        // update.Discard) so the next launch retries once installer support
        // returns.
      }
      if (_closed) return false;
      if (cleared &&
          epoch == _discardEpoch &&
          !hadDownload &&
          !_downloadInFlight &&
          !wasInstalling &&
          updateStage != UpdateStage.installing) {
        _discardPending = false;
        await _clearPersistedDiscard(epoch);
        return true;
      }
      return false;
    }().whenComplete(() {
      if (identical(_discardingUpdate, task)) _discardingUpdate = null;
    });
    return _discardingUpdate = task;
  }

  /// Reads the feed once a day, or hourly while it cannot be read. A newer
  /// release raises a notice the user can dismiss; where the core replaces
  /// this install, it also downloads the release unless [autoUpdate] is off.
  Future<void> checkForUpdate({DateTime? now}) async {
    final feed = updateFeedURL, version = _appVersion, at = now ?? DateTime.now();
    final generation = _feedGeneration;
    final last = updateChecked;
    final reader = feedControl ?? updateControl;
    var startedStatus = false;
    if (!_closed &&
        available &&
        feed.isNotEmpty &&
        version != null &&
        updateControl != null &&
        _updateStatus == null) {
      startedStatus = true;
      _updateStatus = _readUpdateStatus();
    }
    // A download the network cut starts again once its hour has passed.
    _startDownload();
    if (_closed ||
        !available ||
        _checkingUpdate ||
        feed.isEmpty ||
        version == null ||
        reader == null ||
        _updateCheckedFor == '$feed\n$version' &&
            last != null &&
            at.difference(last.at) <
                (last.read ? updateCheckInterval : updateRetryInterval))
      return;
    _checkingUpdate = true;
    AvailableUpdate? found;
    String? supersededHeld;
    var assets = const <UpdateAsset>[];
    var read = false;
    try {
      while (_discardingUpdate != null) {
        await _discardingUpdate;
      }
      // Wait for updateStatus first so its staged version is sent as held and
      // decides which notice the release raises.
      await _updateStatus;
      if (_closed || feed != updateFeedURL || generation != _feedGeneration)
        return;
      if (!startedStatus &&
          _discardPending &&
          !_downloadingUpdate &&
          updateStage != UpdateStage.installing) {
        await _discardStagedUpdate();
      }
      if (_closed || feed != updateFeedURL || generation != _feedGeneration)
        return;
      final held = updateVersion;
      final reply = await reader
          .checkUpdate(feed, held: held)
          .timeout(const Duration(seconds: 40));
      final parsed = readUpdateReply(reply);
      read = parsed != null;
      if (parsed != null && parsed.newer) {
        found = (version: parsed.version, url: parsed.url);
        assets = parsed.assets;
        if (held != null && parsed.newerThanHeld) supersededHeld = held;
      }
    } on Object {
      // An unreachable or unreadable feed only means no notice.
    } finally {
      _checkingUpdate = false;
    }
    // A feed saved while this check ran is checked on its own.
    if (_closed || feed != updateFeedURL || generation != _feedGeneration) {
      if (!_closed && updateFeedURL.isNotEmpty) unawaited(checkForUpdate());
      return;
    }
    _updateCheckedFor = '$feed\n$version';
    updateChecked = (at: at, read: read);
    availableUpdate = found;
    _supersededHeld = supersededHeld;
    _updateAssets = assets;
    if (read && found == null && updateStage != UpdateStage.installed) {
      final defer = _downloadInFlight || updateStage == UpdateStage.installing;
      final hadStaged =
          updateStage == UpdateStage.ready || updateStage == UpdateStage.failed;
      if (updateStage != UpdateStage.installing) {
        updateStage = UpdateStage.none;
        updateVersion = null;
      }
      if (_downloadInFlight) _feedGeneration++;
      final epoch = _requestDiscard();
      notifyListeners();
      if (defer || hadStaged) await _persistDiscardPending(epoch);
      if (!defer &&
          !_closed &&
          !await _discardStagedUpdate() &&
          !_closed &&
          _discardPending &&
          epoch == _discardEpoch) {
        await _persistDiscardPending(epoch);
      }
      return;
    }
    // A failed install holds back its own version, not another one.
    if (updateStage == UpdateStage.failed &&
        found != null &&
        found.version != updateVersion) {
      updateStage = UpdateStage.none;
      updateVersion = null;
    }
    _releaseHeldUpdate();
    notifyListeners();
    _startDownload();
  }

  // Not now on a downloaded release holds back that version, not a newer one
  // the feed names, which then downloads in its place; an older one leaves it.
  // Asked after each feed read, when a download ends and when Not now is
  // pressed: the feed can name the newer one while the put-off one downloads.
  void _releaseHeldUpdate() {
    final held = updateVersion;
    if (updateStage == UpdateStage.ready &&
        held != null &&
        held == dismissedUpdate &&
        availableUpdate != null &&
        _supersededHeld == held) {
      updateStage = UpdateStage.none;
      updateVersion = null;
    }
  }

  // Asked once per run: what this install is, and what an earlier run left.
  Future<void> _readUpdateStatus() async {
    while (_discardingUpdate != null) {
      await _discardingUpdate;
    }
    if (_closed) return;
    if (_discardPending) {
      await _discardStagedUpdate();
      while (_discardingUpdate != null) {
        await _discardingUpdate;
      }
      if (_closed) return;
    }
    final generation = _feedGeneration;
    final Map<String, Object?> status;
    try {
      status = await updateControl!.updateStatus();
    } on Object {
      return;
    }
    final kind = status['kind'], ready = status['ready'];
    final failed = status['failed'];
    if (_closed || kind is! String || kind.isEmpty) {
      return;
    }
    final support = updateSupport = (
      kind: kind,
      silent: status['silent'] == true,
    );
    // A feed change, clear, or unresolved pending discard means whatever is on
    // disk is stale; do not resurrect its package or failed marker.
    if (generation != _feedGeneration ||
        updateFeedURL.isEmpty ||
        _discardPending) {
      notifyListeners();
      return;
    }
    if (failed is String && failed.isNotEmpty) {
      updateStage = UpdateStage.failed;
      updateVersion = failed;
      _refusedUpdates.add(failed);
    } else if (ready is String && ready.isNotEmpty) {
      updateStage = UpdateStage.ready;
      updateVersion = ready;
    }
    notifyListeners();
    // Not now holds the version back from installing by itself.
    if (updateStage != UpdateStage.ready ||
        !autoUpdate ||
        updateVersion == dismissedUpdate)
      return;
    if (support.kind == 'msi' &&
        support.silent &&
        updateAttempted != updateVersion) {
      unawaited(_installAtStart(updateVersion!));
    } else if (support.kind == 'appimage') {
      unawaited(_install(reconnect: false, user: false));
    }
  }

  // Whether a non-user silent startup install may end this process: the tunnel
  // must be idle (disconnected or prepared) with no connect or reconnect queued.
  Future<bool> _canInstallAtStart() async {
    final control = updateControl;
    if (_closed ||
        control == null ||
        reconnectAfterUpdate ||
        _connectPending ||
        canAutoInstall?.call() == false)
      return false;
    try {
      final state = await control.state();
      if (_closed ||
          reconnectAfterUpdate ||
          _connectPending ||
          canAutoInstall?.call() == false)
        return false;
      return state == 'disconnected' || state == 'prepared';
    } on Object {
      return false;
    }
  }

  Future<void> _installAtStart(String version) async {
    if (!await _canInstallAtStart()) return;
    await _install(reconnect: false, user: false, markAttempted: version);
  }

  // Starts the automatic download when everything allows it. A version put
  // off with Not now is not fetched: its notice, and so its Update, is hidden.
  void _startDownload() {
    final found = availableUpdate;
    if (_closed ||
        found == null ||
        !autoUpdate ||
        found.version == dismissedUpdate ||
        updateStage != UpdateStage.none ||
        _downloadingUpdate ||
        _discardPending ||
        (_downloadRetry?.isAfter(DateTime.now()) ?? false) ||
        !updateInstallable)
      return;
    unawaited(() async {
      // Replacing an AppImage only swaps a file, so it needs no prompt.
      if (await _download(found) &&
          updateSupport?.kind == 'appimage' &&
          autoUpdate)
        await _install(reconnect: false, user: false);
    }());
  }

  Future<bool> _download(AvailableUpdate found) async {
    final control = updateControl, assets = _updateAssets;
    if (_closed || control == null || _downloadingUpdate) return false;
    final generation = _feedGeneration;
    _downloadingUpdate = true;
    updateStage = UpdateStage.downloading;
    updateVersion = found.version;
    notifyListeners();
    var downloaded = false;
    var discardAfter = false;
    try {
      while (_discardingUpdate != null) {
        await _discardingUpdate;
      }
      if (!_closed && _discardPending) {
        await _discardStagedUpdate();
      }
      if (_closed ||
          _discardPending ||
          generation != _feedGeneration ||
          updateStage != UpdateStage.downloading) {
        if (!_closed && updateStage == UpdateStage.downloading) {
          updateStage = UpdateStage.none;
          updateVersion = null;
        }
        return false;
      }
      final Map<String, Object?> reply;
      _downloadInFlight = true;
      try {
        reply = await control.downloadUpdate(assets);
      } finally {
        _downloadInFlight = false;
      }
      if (_closed) return false;
      final refused = reply['refused'];
      if (generation != _feedGeneration || _discardPending) {
        // The feed changed or reported no newer release while downloading;
        // discard whatever is on disk once this download settles.
        discardAfter = true;
        return false;
      }
      if (refused is String && refused.isNotEmpty) {
        // The core refused the release, and would again: the release page
        // stays, and this run does not try the version again.
        _refusedUpdates.add(found.version);
        if (updateStage == UpdateStage.downloading) {
          updateStage = UpdateStage.none;
          updateVersion = null;
        }
        return false;
      }
      // A feed saved meanwhile reset the stage; its own check decides.
      if (updateStage != UpdateStage.downloading) return false;
      final version = reply['version'];
      updateStage = UpdateStage.ready;
      updateVersion = version is String && version.isNotEmpty
          ? version
          : found.version;
      // Put off during the download, with a newer release seen meanwhile:
      // that one downloads next (below).
      _releaseHeldUpdate();
      downloaded = updateStage == UpdateStage.ready;
    } on Object {
      if (_closed) return false;
      if (generation != _feedGeneration || _discardPending) {
        discardAfter = true;
      } else {
        // A download the network cut, or sleep cancelled, is tried again in an hour.
        _downloadRetry = DateTime.now().add(updateDownloadRetryInterval);
        if (updateStage == UpdateStage.downloading) {
          updateStage = UpdateStage.none;
          updateVersion = null;
        }
      }
    } finally {
      if (!_closed && discardAfter) {
        if (updateStage == UpdateStage.downloading) {
          updateStage = UpdateStage.none;
          updateVersion = null;
        }
        await _discardStagedUpdate();
      }
      _downloadingUpdate = false;
      if (!_closed) {
        notifyListeners();
        if (!downloaded) _startDownload();
      }
    }
    return downloaded;
  }

  /// Clears a previous "Not now" dismissal, waiting for any save in progress.
  Future<void> clearDismissedUpdate() async {
    if (dismissedUpdate.isNotEmpty) await _store(dismissedUpdate: '');
  }

  /// Installs the release, downloading it first when the automatic download
  /// is off. [reconnect]: the VPN is on now and connects again after the update.
  Future<void> installUpdate({required bool reconnect}) async {
    await clearDismissedUpdate();
    await _install(reconnect: reconnect, user: true);
  }

  Future<void> _install({
    required bool reconnect,
    required bool user,
    String? markAttempted,
  }) async {
    final control = updateControl, found = availableUpdate;
    if (_closed || control == null) return;
    if (updateStage == UpdateStage.none &&
        (found == null || !updateInstallable || !await _download(found)))
      return;
    // Not now during the download keeps the release from installing by itself.
    if (_closed ||
        updateStage != UpdateStage.ready ||
        !user && updateVersion == dismissedUpdate)
      return;
    final silentStart = !user && updateSupport?.kind != 'appimage';
    if (silentStart && !await _canInstallAtStart()) return;
    // Asked after the download, so nothing is edited between the answer and
    // the install. Only the automatic AppImage swap keeps this process.
    if ((user || updateSupport?.kind != 'appimage') && !await _quitAllowed()) {
      if (!_closed) notifyListeners();
      return;
    }
    if (_closed || updateStage != UpdateStage.ready) return;
    var reserved = false;
    Future<void> releaseReservation() async {
      if (!reserved) return;
      reserved = false;
      try {
        await control.releaseIdleUpdate();
      } on Object {
        // Best-effort cleanup if the backend is already closing.
      }
    }

    if (silentStart) {
      if (!await _canInstallAtStart()) return;
      try {
        reserved = await control.reserveIdleUpdate();
      } on Object {
        return;
      }
      if (!reserved) return;
      if (_closed ||
          updateStage != UpdateStage.ready ||
          reconnectAfterUpdate ||
          _connectPending ||
          canAutoInstall?.call() == false) {
        await releaseReservation();
        return;
      }
    }
    if (markAttempted != null) {
      // Saved only after acquiring the silent-install reservation, so a
      // concurrent Connect cannot race ahead and leave updateAttempted burned.
      if (!await _store(updateAttempted: markAttempted)) {
        await releaseReservation();
        return;
      }
      if (_closed || updateStage != UpdateStage.ready) {
        await releaseReservation();
        return;
      }
    }
    final generation = _feedGeneration;
    Future<void> discardInvalidated() async {
      await releaseReservation();
      updateStage = UpdateStage.none;
      updateVersion = null;
      await _discardStagedUpdate();
      if (_closed) return;
      notifyListeners();
      if (reconnectAfterUpdate) await _store(reconnectAfterUpdate: false);
      if (!_closed) _startDownload();
    }

    updateStage = UpdateStage.installing;
    notifyListeners();
    // The Windows helper ends this app, so only the next start sees that the install did not go
    // through. That start must not end the app once more to try it again.
    final attempted = user && updateSupport?.kind == 'msi'
        ? updateVersion
        : null;
    if (reconnect || attempted != null)
      await _store(
        reconnectAfterUpdate: reconnect ? true : null,
        updateAttempted: attempted,
      );
    if (_closed) {
      await releaseReservation();
      return;
    }
    if (_discardPending || generation != _feedGeneration) {
      return discardInvalidated();
    }
    Map<String, Object?>? reply;
    Object? failure;
    try {
      reply = await control.installUpdate(relaunch: true);
    } on Object catch (error) {
      failure = error;
    }
    if (_closed) {
      if (reply?['exit'] != true) await releaseReservation();
      return;
    }
    if (reply?['exit'] == true) {
      // A helper installs once this process is gone and starts the new build.
      // Keep the reservation held until quit disposes the proxy so no late
      // Connect can start before exit.
      await onQuit?.call(restart: false);
      return;
    }
    await releaseReservation();
    if (reply?['restart'] == true) {
      updateStage = UpdateStage.installed;
      if (_discardPending) await _discardStagedUpdate();
      if (_closed) return;
      notifyListeners();
      // An automatic swap keeps the running build until the user restarts.
      if (user) await onQuit?.call(restart: true);
      return;
    }
    if (_discardPending || generation != _feedGeneration) {
      return discardInvalidated();
    }
    // Nothing is wrong with the release: Install stays.
    final retry =
        failure is PlatformException &&
        const {'elevation_denied', 'update_busy'}.contains(failure.code);
    updateStage = retry ? UpdateStage.ready : UpdateStage.failed;
    if (!retry && updateVersion != null) _refusedUpdates.add(updateVersion!);
    notifyListeners();
    if (reconnectAfterUpdate) await _store(reconnectAfterUpdate: false);
  }

  /// Starts the installed build; [reconnect]: the VPN is on now.
  Future<void> restartForUpdate({required bool reconnect}) async {
    if (_closed || updateStage != UpdateStage.installed) return;
    await clearDismissedUpdate();
    if (!await _quitAllowed() ||
        _closed ||
        updateStage != UpdateStage.installed)
      return;
    if (reconnect) await _store(reconnectAfterUpdate: true);
    await onQuit?.call(restart: true);
  }

  // A step that fails lets the update go on, as it lets a quit.
  Future<bool> _quitAllowed() async {
    try {
      return await beforeQuit?.call() ?? true;
    } on Object {
      return true;
    }
  }

  Future<void> remindExpiring(
    SubscriptionSnapshot snapshot, {
    DateTime? now,
  }) async {
    if (_closed || !available || !expiryReminders || saving || _notifying)
      return;
    final seconds = (now ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000;
    final day = seconds ~/ Duration.secondsPerDay;
    if (lastExpiryReminderDay >= day) return;
    final count = snapshot.subscriptions.where((group) {
      final expiry = group.metadata['expire'];
      return !group.isLocal &&
          expiry is int &&
          expiry > seconds &&
          expiry <= seconds + 3 * Duration.secondsPerDay;
    }).length;
    if (count == 0) return;
    _notifying = true;
    try {
      final strings = l10n;
      await channel.invokeMethod<void>('showExpiryReminder', {
        'count': count,
        'title': strings.expiryReminderTitle,
        'body': strings.expiryReminderBody(count),
      });
      if (_closed) return;
      // Keep the in-session receipt even if persisting preferences fails.
      lastExpiryReminderDay = day;
      await update(lastExpiryReminderDay: day);
    } on Object {
      if (!_closed) {
        error = l10n.remindersUnavailable;
        notifyListeners();
      }
    } finally {
      _notifying = false;
    }
  }

  // Says once that closing the window left Elarni running in the tray, and
  // that the tray's Quit stops it.
  Future<void> _hintTray() async {
    if (_closed || !available || trayHintShown || _hinting) return;
    _hinting = true;
    try {
      await channel.invokeMethod<void>('showTrayHint');
      if (_closed) return;
      // Keep the in-session receipt even if persisting preferences fails.
      trayHintShown = true;
      await _store(trayHintShown: true);
    } on Object {
      // A hint that could not be shown is tried again at the next close.
    } finally {
      _hinting = false;
    }
  }

  void status(
    String state, {
    required bool canConnect,
    required bool canDisconnect,
  }) {
    // The tray shows the connection even when the preferences are unreadable.
    if (_closed || !hostAvailable) return;
    final next = (
      state: state,
      canConnect: canConnect,
      canDisconnect: canDisconnect,
      // The tray, dialogs and notifications speak the language the app resolved.
      language: appLocale.languageCode,
    );
    if (_desiredStatus != next) {
      _desiredStatus = next;
      _statusRetry?.cancel();
      _statusRetry = null;
      _statusRetrySeconds = 1;
    }
    unawaited(_sendStatus());
  }

  Future<void> _sendStatus() async {
    if (_closed ||
        _statusSending ||
        _statusRetry != null ||
        _desiredStatus == null ||
        _desiredStatus == _status)
      return;
    final value = _desiredStatus!;
    _statusSending = true;
    var changed = false;
    try {
      final strings = _stringsForLanguage(value.language);
      await channel.invokeMethod<void>('setStatus', {
        'state': value.state,
        'icon': trayIcon(value.state),
        'canConnect': value.canConnect,
        'canDisconnect': value.canDisconnect,
        'language': value.language,
        'stateLabel': trayStateLabelFor(value.state, strings),
        'labels': trayLabelsFor(strings),
      });
      if (_closed) return;
      _status = value;
      _statusRetrySeconds = 1;
      if (error == _statusError) {
        error = null;
        changed = true;
      }
    } on Object {
      if (_closed) return;
      _status = null;
      if (_desiredStatus == value) {
        changed = error != _statusError;
        error = _statusError;
        _statusRetry = Timer(Duration(seconds: _statusRetrySeconds), () {
          _statusRetry = null;
          unawaited(_sendStatus());
        });
        _statusRetrySeconds = (_statusRetrySeconds * 2).clamp(1, 30);
      }
    } finally {
      _statusSending = false;
      if (!_closed) {
        if (_desiredStatus != value) unawaited(_sendStatus());
        if (changed) notifyListeners();
      }
    }
  }

  @override
  void dispose() {
    _closed = true;
    _statusRetry?.cancel();
    onAction = null;
    channel.setMethodCallHandler(null);
    super.dispose();
  }
}
