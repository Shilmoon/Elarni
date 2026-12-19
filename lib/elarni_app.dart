import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';

import 'tunnel_channel.dart';
import 'routing_editor.dart';
import 'desktop_integration.dart';
import 'per_app_routing.dart';
import 'routing_explain.dart'
    show
        DirectCertainty,
        DirectSource,
        DirectSourceId,
        ExplainServerMeta,
        GeoFilePaths,
        RoutingExplainClient,
        RoutingPresetsData,
        hasPossibleDirectSource;
import 'routing_overview.dart'
    show ProfileAction, RoutingOverview, customDnsSummary;
import 'policy_group_editor.dart';
import 'routing_policy.dart';
import 'routing_rule_text.dart'
    show policyErrorMessage, systemDnsUnavailableText;
import 'update_check.dart' show isHttpsURL;
import 'logs_view.dart';
import 'elarni_widgets.dart';
import 'new_server_dialog.dart';
import 'server_locations.dart';
import 'connection_support.dart';
import 'connection_recovery.dart';
import 'strings.dart';

part 'elarni_app_controller.dart';
part 'elarni_app_editors.dart';
part 'elarni_app_pages.dart';

/// How long a flipped route checkbox waits before it saves, so several
/// flipped in a row make one save.
const settingsAutoApplyDelay = Duration(seconds: 1);

/// A byte count as Android words it: 1024-based, with one decimal from
/// kilobytes up.
String byteSize(num bytes) {
  const kilobyte = 1024.0,
      megabyte = kilobyte * 1024,
      gigabyte = megabyte * 1024;
  if (bytes >= gigabyte)
    return l10n.gigabytesValue((bytes / gigabyte).toStringAsFixed(1));
  if (bytes >= megabyte)
    return l10n.megabytesValue((bytes / megabyte).toStringAsFixed(1));
  if (bytes >= kilobyte)
    return l10n.kilobytesValue((bytes / kilobyte).toStringAsFixed(1));
  return l10n.bytesValue('${bytes.round()}');
}

String _connectionStateLabel(Object? state) => switch (state) {
  null => l10n.unavailable,
  'disconnected' => l10n.stateDisconnected,
  'prepared' => l10n.stateReadyToConnect,
  'preparing' => l10n.statePreparing,
  'connecting' => l10n.stateConnecting,
  'connected' => l10n.stateConnected,
  'disconnecting' => l10n.stateDisconnecting,
  'reasserting' || 'reconnecting' => l10n.stateReconnecting,
  'invalid' ||
  'failed' ||
  'protectedFailure' ||
  'quarantinedFailClosed' => l10n.stateConnectionFailed,
  final other => '$other',
};

String _geofileStatusLabel(String status) => switch (status) {
  'ready' => l10n.routingDataReady,
  'pending' => l10n.routingDataPending,
  'failed' => l10n.routingDataFailed,
  final other => other,
};

String _reductionStatusLabel(String status) => switch (status) {
  'ready' || 'reduced' => l10n.reductionReady,
  'disabled' => l10n.off,
  'pending' => l10n.routingDataPending,
  'fullFileFallback' => l10n.reductionFullFileFallback,
  final other => other,
};

String _geofileBytes(Object? value) => switch (value) {
  final num count => byteSize(count),
  final String text when num.tryParse(text) != null => byteSize(num.parse(text)),
  null => l10n.unknown,
  final other => '$other',
};

String _geofileTimestamp(Object? value) {
  if (value is num && value.isFinite && value > 0) return _HomePages._dayAndTime(value.toDouble());
  if (value is String) {
    final parsed = DateTime.tryParse(value);
    if (parsed != null) return _HomePages._dayAndTime(parsed.millisecondsSinceEpoch / 1000);
    if (value.isNotEmpty) return value;
  }
  return l10n.unknown;
}

bool _noticesRegistered = false;

/// Adds the third-party notices desktop packages ship beside the app to
/// Flutter's license page, once.
void registerShippedNotices() {
  if (_noticesRegistered) return;
  _noticesRegistered = true;
  LicenseRegistry.addLicense(() async* {
    yield LicenseEntryWithLineBreaks(const [
      'Elarni',
    ], await rootBundle.loadString('THIRD_PARTY_NOTICES'));
  });
}

bool _sameJson(Object? a, Object? b) {
  try {
    return canonicalJsonEncode(a) == canonicalJsonEncode(b);
  } on Object {
    return false;
  }
}

// Editors retain their controllers until the reverse transition has removed
// the dialog; Navigator's push future completes before that animation ends.
Future<T?> _showEditorDialog<T>({
  required BuildContext context,
  required WidgetBuilder builder,
}) async {
  // Esc and outside clicks would silently discard the draft.
  final route = DialogRoute<T>(
    context: context,
    builder: builder,
    barrierDismissible: false,
  );
  final result = await Navigator.of(context, rootNavigator: true).push(route);
  await route.completed;
  return result;
}

// Cancel cannot hide a save that is still being applied.
class _EditorCancelButton extends StatelessWidget {
  const _EditorCancelButton({required this.saving});

  final ValueListenable<bool> saving;

  @override
  Widget build(BuildContext context) => ValueListenableBuilder<bool>(
    valueListenable: saving,
    builder: (context, value, _) => TextButton(
      onPressed: value ? null : () => Navigator.pop(context),
      child: Text(l10n.cancel),
    ),
  );
}

class _ConnectionRevealClipper extends CustomClipper<Rect> {
  const _ConnectionRevealClipper(this.progress);

  final double progress;

  @override
  Rect getClip(Size size) {
    final center = size.center(Offset.zero);
    return Rect.fromCircle(center: center, radius: center.distance * progress);
  }

  @override
  bool shouldReclip(_ConnectionRevealClipper oldClipper) =>
      oldClipper.progress != progress;
}

/// What a quit asks the window before anything is released: the per-app page
/// saves its unsaved edits first, as leaving it does, and edits it cannot
/// save cancel the quit, with the page open and the reason in the editor.
final class QuitGate {
  QuitGate({Future<void> Function()? onConfirming})
    : _onConfirming = onConfirming;

  Future<bool> Function()? _ask;
  final Future<void> Function()? _onConfirming;

  /// True while waiting for the user to answer a quit-time confirmation
  /// dialog (such as discarding unsaved routing edits), which must not time
  /// out into quitting.
  bool confirming = false;

  /// True while `_beforeQuit` is deciding whether the quit may proceed
  /// (waiting for in-flight saves or busy work before showing a confirmation
  /// dialog), so a slow save cannot time out into quitting without asking.
  bool deciding = false;

  /// Marks that a quit-time confirmation dialog is about to open and presents
  /// a hidden tray window so the user can actually see and answer it.
  Future<void> beginConfirming() async {
    confirming = true;
    try {
      await _onConfirming?.call();
    } on Object {
      // A window that cannot be shown still keeps the dialog free of timeout.
    }
  }

  /// Whether the quit may go on; true while no page answers.
  Future<bool> allows() async => await _ask?.call() ?? true;
}

class ElarniApp extends StatefulWidget {
  const ElarniApp({
    super.key,
    this.tunnelControl,
    this.windows = false,
    this.linux = false,
    this.onDispose,
    this.onQuit,
    this.quitGate,
    this.navigatorKey,
    this.clock,
  });

  final TunnelControl? tunnelControl;
  final bool windows, linux;
  bool get desktopCore => windows || linux;
  String get platformName => linux
      ? 'Linux'
      : windows
      ? 'Windows'
      : 'macOS';
  final Future<void> Function()? onDispose;

  /// Ends the app for an update; with restart, starts it again after it exited.
  final Future<void> Function({required bool restart})? onQuit;

  /// Answered by the app's page while it is built, the window shown or
  /// hidden in the tray; a quit, and an update that ends the app, ask it
  /// first.
  final QuitGate? quitGate;
  final GlobalKey<NavigatorState>? navigatorKey;

  /// Times the traffic rates on Home; tests pass their own.
  final DateTime Function()? clock;

  @override
  State<ElarniApp> createState() => _ElarniAppState();
}

class _ElarniAppState extends State<ElarniApp> {
  final desktop = DesktopIntegration();
  late final TunnelControl control =
      widget.tunnelControl ?? NativeTunnelControl();
  @override
  void initState() {
    super.initState();
    // Every desktop platform reads the update feed through the core; Windows
    // and Linux also replace themselves, except recording builds.
    desktop
      ..onQuit = widget.onQuit
      ..beforeQuit = widget.quitGate?.allows
      ..feedControl = control
      ..updateControl = widget.desktopCore && !recordingBuild ? control : null
      ..addListener(_desktopChanged);
    unawaited(desktop.load());
  }

  void _desktopChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    desktop.dispose();
    super.dispose();
  }

  ThemeData _theme(Brightness brightness) => elarniTheme(
    brightness: brightness,
    accent: DesktopIntegration.accents[desktop.accent]!,
    windows: widget.windows,
    linux: widget.linux,
  );

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      navigatorKey: widget.navigatorKey,
      title: 'Elarni',
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      locale: desktop.language == 'system' ? null : Locale(desktop.language),
      localeListResolutionCallback: resolveAppLocale,
      debugShowCheckedModeBanner: false,
      theme: _theme(Brightness.light),
      darkTheme: _theme(Brightness.dark),
      themeMode: desktop.theme,
      home: ElarniHome(
        tunnelControl: control,
        windows: widget.windows,
        linux: widget.linux,
        onDispose: widget.onDispose,
        quitGate: widget.quitGate,
        desktop: desktop,
        clock: widget.clock,
      ),
    );
  }
}

/// Names the places [sources] go Direct from, in their order.
String directSourceNames(List<DirectSource> sources) => [
  for (final source in sources)
    switch ((
      switch (source.id) {
        DirectSourceId.rules => l10n.directSourceRules,
        DirectSourceId.defaultRoute => l10n.directSourceDefaultRoute,
        DirectSourceId.dns => 'DNS',
        DirectSourceId.perApp => l10n.directSourcePerApp,
        DirectSourceId.profileOwn => l10n.directSourceProfileOwn,
      },
      source.certainty,
    )) {
      (final name, DirectCertainty.possible) => l10n.directSourcePossibly(name),
      (final name, DirectCertainty.certain) => name,
    },
].join(', ');

/// Words a [TunnelSettings.routeEnforcementError] code.
String routeEnforcementText(String code) => switch (code) {
  'includeAllNetworks' => l10n.routeEnforcementWithIncludeAll,
  'blockWithoutVPN' => l10n.routeEnforcementWithBlock,
  _ => l10n.routeEnforcementDefaultRoutes,
};

/// How long a server test stays current; the list marks an older one stale.
const probeFreshness = Duration(minutes: 5);

/// Whether [result] is current for a server whose configuration is
/// [revision], as the list's stale mark counts it.
bool probeFresh(PingResult result, String? revision, DateTime now) {
  final age = now.millisecondsSinceEpoch / 1000 - result.timestamp;
  return age >= 0 &&
      age < probeFreshness.inSeconds &&
      revision == result.configurationRevision;
}

/// A server test that failed without a result: when it ended, and whether it
/// failed to reach the server.
typedef PingFailure = ({DateTime at, bool unreachable});

/// What a macOS `directSources` answer depends on: the saved settings, the
/// selected server with its subscription, and the routing profiles.
typedef _DirectInputs = (TunnelSettings, SubscriptionSnapshot, RoutingSnapshot);

/// The profile a Routing editor view shows: as it opened, the tab it opened
/// on, the page and Routing view it goes back to, and whether it has changes.
typedef _RoutingEditing = ({
  // Null for New profile's draft, which nothing is stored for until Save.
  String? id,
  String name,
  String json,
  RoutingPolicy? policy,
  int section,
  DesktopPage from,
  int? back,
  RoutingEditorDraft draft,
  // Settings > DNS's Custom DNS rather than a profile.
  bool customDns,
});

/// The record a failed server test leaves at [at], or null when the test
/// never ran (busy or cancelled). It is unreachable unless the test was
/// refused before reaching the server, or [cutShort] by the bulk test's bound
/// before the user's timeout.
PingFailure? pingFailureFor(
  Object error,
  DateTime at, {
  bool cutShort = false,
}) {
  final code = error is PlatformException ? error.code : null;
  if (const {
    'busy',
    'cancelled',
    'operation_cancelled',
    'probe_cancelled',
    'probe_network_changed',
    'probe_scheduler_closed',
    'policy_session_changed',
  }.contains(code))
    return null;
  final notRun =
      error is FormatException ||
      code != null &&
          (const {
                'not_connected',
                'unsupported_ping_method',
                'disconnect_to_test',
                'unavailableProbePath',
                'icmp_restore_failed',
                'stale_probe',
                'native_unavailable',
                'listener_unavailable',
                'per_app_target_missing',
                'per_app_target_chained',
                'missing_geodata',
                'missing_credentials',
                'unsupported_profile',
                'unsupported_operation',
                'no_selected_subscription',
              }.contains(code) ||
              // Settings and catalog checks, and macOS's checks of the active tunnel.
              code.startsWith('invalid_') ||
              code.startsWith('storage_') ||
              code.startsWith('automation_') ||
              code.startsWith('probe_') ||
              code.startsWith('policy_'));
  return (at: at, unreachable: !notRun && !cutShort);
}

/// Whether Select unreachable ticks a server: its latest test is still
/// current and failed to reach the server. A [result] wins over a [failure],
/// as in the server's row.
bool pingUnreachable({
  required PingResult? result,
  required PingFailure? failure,
  required String? revision,
  required DateTime now,
}) {
  if (result != null) {
    return (result.status != 'success' || result.latencyMs < 0) &&
        probeFresh(result, revision, now);
  }
  if (failure == null || !failure.unreachable) return false;
  final age = now.difference(failure.at);
  return !age.isNegative && age < probeFreshness;
}

class ElarniHome extends StatefulWidget {
  const ElarniHome({
    required this.tunnelControl,
    required this.desktop,
    this.windows = false,
    this.linux = false,
    this.onDispose,
    this.quitGate,
    this.clock,
    super.key,
  });

  final TunnelControl tunnelControl;
  final DesktopIntegration desktop;
  final bool windows, linux;
  bool get desktopCore => windows || linux;
  String get platformName => linux
      ? 'Linux'
      : windows
      ? 'Windows'
      : 'macOS';
  final Future<void> Function()? onDispose;

  /// See [ElarniApp.quitGate].
  final QuitGate? quitGate;

  /// Times the traffic rates; [DateTime.now] when null.
  final DateTime Function()? clock;

  @override
  State<ElarniHome> createState() => _ElarniHomeState();
}

class _ElarniHomeState extends State<ElarniHome> {
  late RoutingExplainClient _explainClient = RoutingExplainClient(
    widget.tunnelControl,
  );
  final _editorSaving = ValueNotifier<bool>(false);
  final TextEditingController _nodeSearch = TextEditingController();
  final TextEditingController _settingsSearch = TextEditingController();
  final TextEditingController _pingURL = TextEditingController(
    text: DesktopIntegration.defaultPingURL,
  );
  final TextEditingController _pingExpectedStatus = TextEditingController(
    text: '204',
  );
  final TextEditingController _pingExpectedBody = TextEditingController();
  SubscriptionSnapshot _subscriptions = const SubscriptionSnapshot(
    subscriptions: <SubscriptionGroup>[],
  );
  RoutingSnapshot _routing = const RoutingSnapshot(
    profiles: <RoutingProfile>[],
    assignments: <String, String>{},
  );
  List<PolicyGroup>? _policyGroupsOverride;
  int? _policyRevisionOverride;
  Map<String, Object?> _policyRepair = const <String, Object?>{};
  LivePolicyGroupsSnapshot _livePolicyGroups =
      const LivePolicyGroupsSnapshot.inactive();
  int _livePolicyEpoch = 0;
  int _livePolicyRequestSeq = 0;
  int _livePolicyAppliedSeq = 0;
  String? _livePolicyLastSession;
  int? _livePolicyLastSequence;
  final PolicyRevisionLabelStore _policyRevisionLabels =
      PolicyRevisionLabelStore();
  bool _policyUnsupported = false;
  AppLifecycleState? _lastLifecycleState;
  bool _refreshedOnReveal = false;
  bool _subscriptionsLoaded = false;
  TunnelSettings _settings = const TunnelSettings();
  // Saving sends the whole object, so defaults shown before a load must not.
  bool _settingsLoaded = false;
  // macOS under Strict: where the selected server's traffic goes Direct (null
  // when not known), what was last asked, and what the answer is for.
  List<DirectSource>? _directSources;
  _DirectInputs? _directSourcesAsked, _directSourcesFor;
  int _directSourcesRun = 0;
  bool _strictNoticeOpen = false;
  bool _importing = false;
  PerAppRoutingDraft? _perAppDraft;
  // The settings and paused mode [_perAppSettings] was built from, and it.
  (TunnelSettings, String, TunnelSettings)? _perAppShown;
  Map<String, Object?> _metrics = const <String, Object?>{};
  bool _metricsLoading = false;
  Map<String, Object?> _systemInfo = const <String, Object?>{};
  String? _systemError;
  bool _systemBusy = false;
  String? _routeTable;
  String? _routesError;
  bool _routesBusy = false;
  final Map<String, PingResult> _pingResults = <String, PingResult>{};
  // Failed tests without a result; only some of them speak about the server.
  final Map<String, PingFailure> _pingUnavailable = <String, PingFailure>{};
  final Set<String> _pingSkipped = <String>{};
  final Set<String> _pingPending = <String>{};
  // A test's start holds its SNI and server address for 500 ms, across test
  // batches too; a batch waiting on a hold is woken when it ends.
  final Map<String, Timer> _probeStartHolds = <String, Timer>{};
  final Set<void Function()> _probeHoldWaiters = <void Function()>{};
  // When each server was last tested, so a failed one is not retried by every group open.
  final Map<String, double> _pingTriedAt = <String, double>{};
  // Servers of groups opened during a test; tested when it ends.
  final Set<String> _pingQueued = <String>{};
  // Check exit replies, and the servers being checked.
  final Map<String, PingResult> _exitResults = <String, PingResult>{};
  final Set<String> _exitPending = <String>{}, _exitFailed = <String>{};
  // The subscription whose servers are being selected, and that selection.
  String? _selectingSubscription;
  final Set<String> _selectedServers = <String>{};

  /// The failure code of each subscription whose last refresh in this session failed.
  final Map<String, String> _failedRefreshes = <String, String>{};
  bool _refreshingAll = false;
  bool _pinging = false;
  // A cancelled test whose calls have not returned yet. Until they do, no
  // other test starts: probes on top of them would pass the per-SNI limit and
  // queue behind them on the Linux probe service.
  bool _pingCancelled = false;
  int _pingRun = 0;
  String _pingProtocol = 'tcp';
  String _pingMethod = 'GET';
  String _pingMode = 'default';
  int _pingTimeout = 7;
  // The test settings come from the desktop preferences once they load, and
  // go back to them after each change.
  bool _pingRestored = false, _pingUnsaved = false;
  Timer? _pingSaveTimer;
  Timer? _monitorTimer;
  // The last traffic counters read while connected, and the rates in bytes
  // per second the two latest reads gave.
  ({num down, num up, DateTime at})? _trafficSample;
  // Only the rate line listens, so a new rate does not rebuild Home.
  final _trafficRate = ValueNotifier<({double down, double up})?>(null);
  AppLifecycleListener? _lifecycle;
  bool _wasWindowShown = true;
  // A quit asks what leaving the page asks; kept to unregister only this one.
  late final Future<bool> Function() _askQuit = _beforeQuit;
  Timer? _localStateTimer;
  // Network route checkboxes flipped and not saved yet, each null when not
  // flipped or when it is as saved; the save bar saves them together, onto
  // the settings as saved by then.
  ({bool? enforceRoutes, bool? includeAllNetworks, bool? hideVPNIcon})?
  _routeChecks;
  // An in-flight save of [_routeChecks], so quit can wait for its outcome.
  Future<bool>? _routeChecksSave;
  // An in-flight save from the Included/Excluded routes editor dialog.
  Future<bool>? _routeListSave;
  // Why the last route checkbox or list could not be saved as it is.
  String? _routesNotice;
  // Bumped when a tab change is refused, so the tab bar shows the open tab again.
  TunnelState _state = TunnelState.disconnected;
  TunnelState? _lastKnownState;
  bool _connectFailed = false;
  bool _stateAvailable = false;
  bool _statePolling = false;
  bool _stateRefreshQueued = false;
  int _stateRevision = 0;
  int _healthRun = 0;
  String _health = 'unknown';
  String? _healthNodeId;
  DateTime? _healthAt;
  // Whether the connected server passes traffic: ok, noTraffic, stalled (small
  // probes pass, longer transfers are cut off), exhausted or null.
  String? _liveness;
  DateTime? _noTrafficAt;
  // The saved local proxy login, shown in Settings on request.
  Map<String, String> _inboundLogin = const {};
  bool _showInboundPassword = false, _loginNoticeHidden = false;
  Map<String, Object?> _automation = {};
  // The local port failure the window last said, after its own operation or
  // from recovery's status. Each is said once, until a connection comes up or
  // is stopped: every start clears the port from the status, so its absence
  // does not end the streak.
  ({Object? port, Object? reason})? _listenerSaid;
  final List<ConnectionIssue> _recentIssues = [];
  String? _message;
  // The last backend notice since the latest Connect began, which that
  // Connect shows again once it is up instead of clearing it.
  String? _connectNotice;

  /// A button for the message it was made with; a later message hides it.
  ({String message, String label, VoidCallback onPressed})? _messageAction;
  // The desktop core's catalog cannot be read again: Backup offers Reset.
  bool _storageResettable = false;
  Future<String?>? _storageCheck;
  bool _working = false;
  bool get _busy => _working;
  set _busy(bool value) {
    _working = value;
    if (value) {
      _stateRevision++;
      _healthRun++;
      _health = 'unknown';
      _healthAt = null;
      // User operations supersede background tests and their late replies.
      _pingRun++;
      _pingPending.clear();
    }
  }

  bool get _pingControlsDisabled => _busy || _pinging || _pingCancelled;
  bool get _profileEditsDisabled => _busy;
  String _search = '';
  // Each subscription's servers as shown, for the frame being built: several
  // parts of a page ask for the same list.
  final _displayNodesMemo = <String, List<SubscriptionNode>>{};
  final Map<String, String> _subscriptionSearches = {};
  // Loaded when a subscription's details open; the HTTP host is part of the ID.
  final Map<String, Future<String>> _deviceIDs = {};
  String _nodeFilter = 'all';
  // The country Home's server list is narrowed to, for this session: a
  // country code, 'other' for servers without one, or null for all.
  String? _locationFilter;
  String? _healthRevision;
  DesktopPage _page = DesktopPage.home;
  // The Home groups closed, once one was opened or closed in this run;
  // until then those the preferences remember.
  Set<String>? _closedGroupsNow;

  /// The subscription the Subscriptions page shows, once one was chosen.
  String? _shownSubscription;
  bool _subscriptionFavorites = false;
  // The subscription whose details panel is open, by ID.
  String? _detailsPanel;
  final _subscriptionsScroll = ScrollController();
  final _routingScroll = ScrollController();
  final _subscriptionFooter = GlobalKey();
  SettingsCategory _settingsCategory = SettingsCategory.general;
  // The Routing page's view: null for the path a connection takes, with the
  // profiles, else 1 per-app routing, 2 the network routes, 3 a profile's
  // editor ([_routingEditing]).
  int? _routingTab;
  bool _perAppSubView = false;
  // The profile the editor view shows, and the view it goes back to.
  _RoutingEditing? _routingEditing;
  // Invalidates pending async editor openings when another open or navigation supersedes them.
  int _routingOpenEpoch = 0;
  // The profile the Routing page shows, picked to look at; null shows the
  // one the chosen server's subscription runs.
  String? _viewedRoutingProfile;
  // A connect asked for before the first load finished runs once it has.
  bool _firstLoaded = false, _connectAfterLoad = false;
  bool get _canConnect =>
      !_busy &&
      _stateAvailable &&
      _subscriptions.selectedNodeId != null &&
      (_state == TunnelState.prepared ||
          _state == TunnelState.disconnected ||
          _state == TunnelState.failed);
  bool get _canDisconnect =>
      !(_busy &&
          !const {
            TunnelState.connecting,
            TunnelState.reconnecting,
            TunnelState.reasserting,
          }.contains(_state)) &&
      (!_stateAvailable || _state != TunnelState.disconnected);

  @override
  void initState() {
    super.initState();
    widget.quitGate?._ask = _askQuit;
    widget.desktop.canAutoInstall = () =>
        mounted &&
        !_busy &&
        !_connectAfterLoad &&
        (_state == TunnelState.disconnected || _state == TunnelState.prepared);
    widget.desktop.onAction = (action) {
      if (action == 'settings' && mounted) {
        unawaited(_navigate(DesktopPage.settings));
      }
      // Before the first load nothing says whether Connect is possible: the
      // start after an update asks this early, and so may the tray.
      if (action == 'connect' && !_firstLoaded) _connectAfterLoad = true;
      if (action == 'connect' && _canConnect) unawaited(_connect());
      if (action == 'disconnect' && _canDisconnect) unawaited(_disconnect());
    };
    widget.desktop.addListener(_restorePingSettings);
    _adoptPingSettings();
    _wasWindowShown = _windowShown;
    _lastLifecycleState = WidgetsBinding.instance.lifecycleState;
    // The rates are read only while the window is shown; returning from hidden
    // or regaining foreground focus refreshes state, recovery, servers, and
    // live policy groups without reconnecting.
    _lifecycle = AppLifecycleListener(
      onStateChange: (state) {
        if (!mounted) return;
        final shown = _windowShown;
        final revealed = shown && !_wasWindowShown;
        final regainedFocus =
            !revealed &&
            !_refreshedOnReveal &&
            state == AppLifecycleState.resumed &&
            _lastLifecycleState == AppLifecycleState.inactive;
        _wasWindowShown = shown;
        _lastLifecycleState = state;
        if (!shown) {
          _refreshedOnReveal = false;
        } else if (revealed) {
          _refreshedOnReveal = true;
        } else if (state == AppLifecycleState.resumed) {
          _refreshedOnReveal = false;
        }
        _followMonitoring();
        if (revealed) {
          unawaited(_refreshState(queue: true));
          unawaited(_refreshAutomation());
          unawaited(_refreshSubscriptions());
          unawaited(_refreshPolicyState());
          unawaited(_refreshLivePolicyGroups());
        } else if (regainedFocus) {
          unawaited(_refreshPolicyState());
          unawaited(_refreshLivePolicyGroups());
        }
      },
    );
    widget.tunnelControl.setImportListener((error) {
      if (!mounted) return;
      if (error != null)
        setState(() {
          _message = _connectNotice = listenerNotice(error);
        });
      _load();
    });
    widget.tunnelControl.setStateListener(() {
      if (mounted) {
        unawaited(_refreshState(queue: true));
        if (_state == TunnelState.connected) {
          unawaited(_refreshLivePolicyGroups());
        }
      }
    });
    _load(pingOnLoad: true);
    // A hidden window reads a calm connection every 10 s; a visible calmly
    // disconnected macOS window polls every 5 s as a fallback. The backend
    // pushes status changes as they happen.
    _localStateTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      // A Strict notice that could not be shown is offered again.
      if (mounted) _offerStrictNotice();
      if (mounted && !_busy && timer.tick % 60 == 0) {
        unawaited(widget.desktop.remindExpiring(_subscriptions));
      }
      final statePeriod = _hiddenCalm
          ? 10
          : _disconnectedCalm
          ? 5
          : 1;
      if (mounted &&
          !_busy &&
          timer.tick % statePeriod == 0 &&
          // Unreadable cosmetic preferences must not stop connection status.
          (widget.desktop.hostAvailable ||
              widget.desktopCore && _state == TunnelState.connected))
        _refreshState(onlyWhenIdle: true);
      if (mounted && !_busy && timer.tick % (_hiddenCalm ? 60 : 5) == 0) {
        unawaited(_refreshAutomation());
        if (_state == TunnelState.connected && !_hiddenCalm) {
          unawaited(_refreshLivePolicyGroups());
        }
        // Windows and Linux report each catalog change, so they poll only
        // until a snapshot loads.
        if (!widget.desktopCore || !_subscriptionsLoaded)
          unawaited(_refreshSubscriptions());
        if (!_settingsLoaded) unawaited(_refreshSettings());
        unawaited(widget.desktop.checkForUpdate());
      }
    });
  }

  @override
  void didUpdateWidget(ElarniHome oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.tunnelControl != oldWidget.tunnelControl) {
      _explainClient = RoutingExplainClient(widget.tunnelControl);
    }
  }

  @override
  void dispose() {
    if (widget.quitGate case final gate? when identical(gate._ask, _askQuit))
      gate._ask = null;
    widget.desktop.canAutoInstall = null;
    widget.desktop.onAction = null;
    widget.desktop.removeListener(_restorePingSettings);
    for (final hold in _probeStartHolds.values) {
      hold.cancel();
    }
    _lifecycle?.dispose();
    _trafficRate.dispose();
    _pingSaveTimer?.cancel();
    _editorSaving.dispose();
    _nodeSearch.dispose();
    _settingsSearch.dispose();
    _subscriptionsScroll.dispose();
    _routingScroll.dispose();
    widget.tunnelControl.setImportListener(null);
    widget.tunnelControl.setStateListener(null);
    _pingURL.dispose();
    _pingExpectedStatus.dispose();
    _pingExpectedBody.dispose();
    _monitorTimer?.cancel();
    _localStateTimer?.cancel();
    final dispose = widget.onDispose;
    if (dispose != null) unawaited(dispose().catchError((Object _) {}));
    super.dispose();
  }

  // Rows and the latency sort look nodes up repeatedly; index each snapshot once.
  SubscriptionSnapshot? _indexedSubscriptions;
  Map<String, SubscriptionNode> _nodesById = const {};

  // The open Troubleshoot dialog is its own route; it rebuilds with this state.
  StateSetter? _troubleshootRefresh;

  // setState is protected; the extensions in the part files update through this.
  void _set(VoidCallback update) {
    if (!mounted) return;
    setState(update);
    _troubleshootRefresh?.call(() {});
    _sendTrayStatus();
    _followDirectSources();
  }

  // The tray's label and its Connect and Disconnect items follow each change,
  // not only a drawn frame: a window started hidden in the tray draws none.
  // The desktop sends a status only when it differs from the last one.
  void _sendTrayStatus() {
    if (!mounted) return;
    widget.desktop.status(
      _groupExhausted
          ? 'failed'
          : _noTraffic
          ? 'connected, no traffic'
          : _stalled
          ? 'connected, transfers cut off'
          : _state.name,
      canConnect: _canConnect,
      canDisconnect: _canDisconnect,
    );
  }

  // An instance method, so removeListener finds the listener addListener got.
  void _restorePingSettings() {
    if (mounted && _adoptPingSettings()) setState(() {});
    // The desktop drops a status sent before its preferences loaded.
    _sendTrayStatus();
  }

  /// Takes the stored test settings once the desktop preferences load; a
  /// change made before then is saved over them instead.
  bool _adoptPingSettings() {
    final desktop = widget.desktop;
    if (_pingRestored || !desktop.available) return false;
    _pingRestored = true;
    if (_pingUnsaved) {
      _savePingSettings();
      return false;
    }
    _pingProtocol = desktop.pingProtocol;
    _pingMethod = desktop.pingMethod;
    _pingMode = desktop.pingMode;
    _pingTimeout = desktop.pingTimeout;
    _pingURL.text = desktop.pingURL;
    _pingExpectedStatus.text = '${desktop.pingExpectedStatus}';
    _pingExpectedBody.text = desktop.pingExpectedBody;
    return true;
  }

  /// Saves the test settings a second after the last change, so typing a
  /// URL writes the preferences once.
  void _savePingSettings() {
    _pingUnsaved = true;
    _pingSaveTimer?.cancel();
    _pingSaveTimer = Timer(
      settingsAutoApplyDelay,
      () => unawaited(_writePingSettings()),
    );
  }

  Future<void> _writePingSettings() async {
    final desktop = widget.desktop;
    // Before the preferences load, loading them saves this change.
    if (!mounted || !_pingUnsaved || !desktop.available) return;
    if (desktop.saving) {
      _savePingSettings();
      return;
    }
    _pingUnsaved = false;
    String? text(String value) =>
        value.length <= DesktopIntegration.maxPingText ? value : null;
    try {
      await desktop.update(
        pingProtocol: _pingProtocol,
        pingMethod: _pingMethod,
        pingMode: _pingMode,
        pingTimeout: _pingTimeout,
        pingURL: text(_pingURL.text.trim()),
        pingExpectedStatus: _expectedStatus,
        pingExpectedBody: text(_pingExpectedBody.text),
      );
    } on Object {
      // The desktop integration reports preferences it could not save; the
      // settings stay in effect for this session.
    }
  }

  @override
  Widget build(BuildContext context) {
    _displayNodesMemo.clear();
    // The resolver skips its callback when the language returns to the system
    // one, so [appLocale] follows the Localizations scope, rebuilding with it.
    appLocale = Localizations.localeOf(context);
    linuxStorageText = widget.linux;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      _sendTrayStatus();
      // Every change of the connection state rebuilds; the counter reads follow it.
      _followMonitoring();
    });
    final counters = Map<String, Object?>.from(
      _metrics['counters'] as Map? ?? const <String, Object?>{},
    );
    String megabytes(Object? value) =>
        (((value as num?)?.toDouble() ?? 0) / (1024 * 1024)).toStringAsFixed(1);
    final xrayMetrics = {'xrayTun', 'xrayProxy'}.contains(_metrics['backend']);
    final memoryLimit = _settings.memoryLimitMB == 0
        ? l10n.memoryLimitAutomatic
        : l10n.megabytesValue(megabytes(counters['memoryLimitBytes']));
    final extensionMemory = l10n.extensionMemory(
      megabytes(_metrics['extensionMemoryBytes']),
    );
    final memorySummary = xrayMetrics
        ? '${l10n.xrayHeap(megabytes(counters['heapAllocBytes']), memoryLimit)}${widget.desktopCore ? ' ${l10n.softLimit}' : ' · $extensionMemory'}'
        : extensionMemory;
    final sessions = l10n.sessionsSummary(
      counters['activeTcpSessions'] ?? 0,
      counters['activeUdpSessions'] ?? 0,
    );
    final activitySummary = xrayMetrics
        ? '${l10n.trafficSummary(counters['uplinkBytes'] ?? 0, counters['downlinkBytes'] ?? 0)} · $sessions'
        : '${l10n.packetsSummary(counters['packetsIn'] ?? 0, counters['packetsOut'] ?? 0)} · $sessions';
    Widget toggle(
      String title,
      bool value,
      TunnelSettings Function(bool) update, {
      String? help,
      Future<void> Function(TunnelSettings)? save,
    }) => ElarniSwitchTile(
      title: help == null ? Text(title) : ElarniHelpLabel(title, help: help),
      value: value,
      onChanged: _busy
          ? null
          : (enabled) => (save ?? _saveSettings)(update(enabled)),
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
        onChanged: _busy
            ? null
            : (choice) {
                if (choice != null) _saveSettings(update(choice));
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
    final perAppSettings = _perAppSettings;
    if (_page == DesktopPage.routing) {
      _perAppDraft ??= PerAppRoutingDraft(perAppSettings);
    }
    _perAppDraft?.rebase(perAppSettings);
    final routes = _withRouteChecks(_settings);
    final routesInactive =
        widget.desktopCore && _settingsLoaded && !_settings.xrayTunEnabled;
    final routesEditable = !_busy && _settingsLoaded && !routesInactive;
    const routeRowPadding = EdgeInsets.symmetric(horizontal: 4);
    // A switch flipped and not saved says so, as per-app rows do.
    Widget? unsavedTag(bool? flipped) =>
        flipped == null ? null : PerAppTag(l10n.perAppNotSavedTag);
    Widget routeToggle(
      String title,
      bool value,
      TunnelSettings Function(TunnelSettings, bool) update, {
      String? help,
      bool? flipped,
    }) => ElarniSwitchTile(
      contentPadding: routeRowPadding,
      title: help == null ? Text(title) : ElarniHelpLabel(title, help: help),
      tag: unsavedTag(flipped),
      value: value,
      onChanged: routesEditable
          ? (value) => _flipRoute((settings) => update(settings, value))
          : null,
    );
    final perAppServers = [
      for (final group in _subscriptions.subscriptions)
        for (final node in group.nodes)
          if (node.isVPN) (node.id, node.name, group.name, node.protocol),
    ];
    Widget perAppRouting({
      required Widget Function(Widget editor, Widget? saveBar) pinnedLayout,
      required EdgeInsetsGeometry pinnedBarPadding,
    }) => PerAppRoutingEditor(
      settings: perAppSettings,
      windows: widget.windows,
      linux: widget.linux,
      servers: perAppServers,
      policyRevisionLabels: _policyRevisionLabels,
      enabled: !_busy,
      settingsLoaded: _settingsLoaded,
      connected: _state == TunnelState.connected,
      pinnedLayout: pinnedLayout,
      pinnedBarPadding: pinnedBarPadding,
      draft: _perAppDraft,
      checkRules: widget.tunnelControl.checkProcessRules,
      readConnections: widget.tunnelControl.readConnections,
      onCancel: () => setState(() {}),
      onSave: (_) async {
        final shown = _perAppSettings;
        final edited = _perAppDraft!.applyTo(shown);
        // Outside VPN mode it is saved paused, as leaving VPN mode saves it,
        // and VPN mode starts with the mode chosen here.
        final paused = !shown.xrayTunEnabled;
        final settings = paused ? edited.copyWith(perAppMode: 'off') : edited;
        final routeError = settings.routeEnforcementError;
        if (routeError != null) {
          _perAppDraft?.returnToSelected?.call();
          throw FormatException(routeEnforcementText(routeError));
        }
        // The editor, which keeps the draft, says why, and only it: a known
        // cause as the window would word it, else that trying again may help.
        ConnectionIssue? issue;
        if (!await _saveSettings(settings, refused: (value) => issue = value)) {
          if (issue case final known? when known.code != 'operation_failed') {
            throw FormatException(l10n.perAppNotSaved(known.description));
          }
          throw StateError('Settings were not saved');
        }
        // Unremembered, the chosen mode would be lost on entering VPN mode:
        // the save did not complete, and the draft stays.
        if (paused &&
            !await widget.desktop.rememberPerAppMode(
              edited.perAppMode == 'off' ? '' : edited.perAppMode,
            )) {
          throw StateError('The per-app mode was not remembered');
        }
        if (mounted) setState(() => _perAppDraft!.reset(_perAppSettings));
      },
      onShowNetworkRoutes: () => unawaited(_openRoutingTab(2)),
      onSubView: (open) {
        if (_perAppSubView != open) {
          setState(() => _perAppSubView = open);
          if (_routingScroll.hasClients) _routingScroll.jumpTo(0);
        }
      },
    );
    // The rules are those of the chosen server's subscription.
    final routedGroup = _selectedNode == null ? null : _selectedSubscription;
    final assignedProfile = routedGroup == null
        ? null
        : _routing.profiles
              .where(
                (profile) => profile.id == _routing.assignments[routedGroup.id],
              )
              .firstOrNull;
    // The subscriptions each profile is assigned to.
    final usedBy = <String, List<String>>{};
    for (final group in _subscriptions.subscriptions) {
      if (_routing.assignments[group.id] case final id?) {
        (usedBy[id] ??= []).add(group.name);
      }
    }
    final viewedProfile = _routing.profiles
        .where((profile) => profile.id == _viewedRoutingProfile)
        .firstOrNull;
    final shownProfile = viewedProfile ?? assignedProfile;
    final policyExplainServers = [
      for (final group in _subscriptions.subscriptions)
        for (final node in group.nodes)
          ExplainServerMeta(
            subscriptionId: group.id,
            nodeId: node.id,
            label: node.name,
            sourceLabel: group.name,
            carriesUdp: node.protocol != 'HTTP',
          ),
    ];
    Widget routingOverview() => RoutingOverview(
      key: const Key('routing-overview'),
      notice: _strictDirectWarning(),
      explain: _explainClient,
      files: shownProfile == null
          ? GeoFilePaths.none
          : GeoFilePaths.fromProfile(shownProfile),
      viewedId: viewedProfile?.id,
      onView: (id) => _set(() => _viewedRoutingProfile = id),
      usedBy: usedBy,
      serverCarriesUdp: _selectedNode?.protocol != 'HTTP',
      serverRouting: _selectedNode?.serverRouting ?? false,
      settings: _withRouteChecks(perAppSettings),
      desktopCore: widget.desktopCore,
      linux: widget.linux,
      systemDnsNotice: systemDnsUnavailableText(
        _automation['systemDnsUnavailable'],
      ),
      profiles: _routing.profiles,
      assignedId: routedGroup == null
          ? null
          : _routing.assignments[routedGroup.id],
      subscriptionName: routedGroup?.name,
      servers: perAppServers,
      enabled: !_busy,
      connected: _state == TunnelState.connected,
      policyGroups: _effectivePolicyGroups,
      policyServers: policyExplainServers,
      policyRevision: _effectivePolicyRevision,
      livePolicyGroups: _livePolicyGroups,
      runningSnapshotDiverged: _policyRepair['runningSnapshotDiverged'] == true,
      directSources: _directSources,
      strictKillSwitch: _settings.killSwitchLevel == KillSwitchLevel.strict,
      onSwitchToStandard: () => _saveKillSwitchLevel(KillSwitchLevel.standard),
      onSelectPolicyMember: _policyControl == null || _policyUnsupported
          ? null
          : _selectPolicyMemberLive,
      onCheckPolicyGroup: _policyControl == null || _policyUnsupported
          ? null
          : _checkPolicyGroupLive,
      onRefreshLiveGroups: _policyControl == null || _policyUnsupported
          ? null
          : _refreshLivePolicyGroups,
      onEditNetworkRoutes: () => unawaited(_openRoutingTab(2)),
      onEditApps: () => unawaited(_openRoutingTab(1)),
      subscriptions: {
        for (final group in _subscriptions.subscriptions) group.id: group.name,
      },
      onProfileAction: (profile, action) => unawaited(switch (action) {
        ProfileAction.share => _shareRouting(profile),
        ProfileAction.export => _exportRoutingFile(profile),
        ProfileAction.reset => _resetRoutingWithPreview(profile),
        _ => _profileAction(profile, action),
      }),
      onEditProfile: (profile, {section = 0}) =>
          unawaited(_editStructuredRouting(profile, initialSection: section)),
      onNewProfile: ({edit = false}) =>
          unawaited(_nameNewRoutingProfile(edit: edit)),
      onCustomDns: () => unawaited(_editCustomDns()),
      onAssign: (id) {
        if (routedGroup case final group?) {
          final off = _routing.profiles.any(
            (profile) => profile.id == id && !profile.enabled,
          );
          unawaited(() async {
            final ok = await _runRouting(
              () => widget.tunnelControl.assignRoutingProfile(
                group.id,
                id,
                enable: off,
              ),
            );
            // Follow the subscription again once the chosen profile runs.
            if (ok && mounted && _routing.assignments[group.id] == id) {
              _set(() => _viewedRoutingProfile = null);
            }
          }());
        }
      },
    );
    Widget networkRoutes() {
      final warnTone = statusToneColors(context, StatusTone.warning);
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: DefaultTextStyle.merge(
              style: elarniTitleStyle(context),
              child: ElarniHelpLabel(
                l10n.networkRoutes,
                // Windows and Linux use the routes in one connection mode only.
                help: widget.desktopCore
                    ? '${l10n.networkRoutesHelp} '
                          '${l10n.networkRoutesInMode(l10n.systemWideVpn)}'
                    : l10n.networkRoutesHelp,
              ),
            ),
          ),
          if (routesInactive) ...[
            const SizedBox(height: 12),
            Container(
              key: const Key('network-routes-needs-vpn-mode'),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: warnTone.$2,
                borderRadius: BorderRadius.circular(10),
              ),
              child: Text(
                l10n.networkRoutesInMode(l10n.systemWideVpn),
                style: TextStyle(color: warnTone.$1, fontSize: 13),
              ),
            ),
          ],
          const SizedBox(height: 8),
          Opacity(
            opacity: routesInactive ? 0.55 : 1,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                for (final included in [true, false])
                  ElarniSelectTile(
                    contentPadding: routeRowPadding,
                    title: Text(
                      included ? l10n.includedRoutes : l10n.excludedRoutes,
                    ),
                    subtitle: Text(switch (included
                        ? routes.includedRoutes
                        : routes.excludedRoutes) {
                      [] => l10n.none,
                      final list => list.join(', '),
                    }),
                    onTap: routesEditable
                        ? () => unawaited(_editRoutes(included: included))
                        : null,
                    trailing: OutlinedButton(
                      onPressed: routesEditable
                          ? () => unawaited(_editRoutes(included: included))
                          : null,
                      child: Text(l10n.edit),
                    ),
                  ),
                const Divider(height: 24),
                routeToggle(
                  l10n.enforceTunnelRoutes,
                  routes.enforceRoutes,
                  (routes, value) => routes.copyWith(enforceRoutes: value),
                  help: widget.desktopCore
                      ? l10n.enforceRoutesDesktopHelp
                      : l10n.enforceRoutesMacHelp,
                  flipped: _routeChecks?.enforceRoutes,
                ),
                if (widget.desktopCore)
                  routeToggle(
                    l10n.includeAllNetworks,
                    routes.includeAllNetworks,
                    (routes, value) =>
                        routes.copyWith(includeAllNetworks: value),
                    help: l10n.includeAllNetworksHelp,
                    flipped: _routeChecks?.includeAllNetworks,
                  ),
                if (!widget.linux)
                  ElarniSwitchTile(
                    contentPadding: routeRowPadding,
                    title: ElarniHelpLabel(
                      l10n.compatibilityRouteExclusions,
                      help: l10n.compatibilityRouteExclusionsHelp,
                    ),
                    tag: unsavedTag(_routeChecks?.hideVPNIcon),
                    value: routes.hideVPNIcon,
                    onChanged: routesEditable ? _toggleHideVPNIcon : null,
                  ),
              ],
            ),
          ),
          if (_routesNotice case final notice?)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: Semantics(
                liveRegion: true,
                child: Text(notice, key: const Key('network-routes-notice')),
              ),
            ),
        ],
      );
    }
    // "Launch app at login" shows it on, and "Start hidden in the tray" (the menu
    // bar on macOS) can change, alike.
    final loginOn = const [
      'enabled',
      'requiresApproval',
    ].contains(_systemInfo['launchAtLoginStatus']);
    // Windows always has its VPN service; Linux only with systemd.
    final vpnServiceShown =
        widget.windows ||
        widget.linux && _systemInfo['vpnServiceSupported'] == true;
    // Built for the open category only: together they are most of this page.
    final settingsSections = <SettingsCategory, List<Widget> Function()>{
      SettingsCategory.general: () => [
        ElarniSelectTile(
          title: Text(l10n.language),
          trailing: ElarniSelect<String>(
            key: const Key('language'),
            value: widget.desktop.language,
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
            onChanged: !widget.desktop.available || widget.desktop.saving
                ? null
                : (value) {
                    if (value != null) _saveDesktop(language: value);
                  },
          ),
        ),
        section(l10n.settingsConnection),
        action(
          label: l10n.edit,
          title: Text(l10n.connectionRecovery),
          subtitle: Text(
            _selectedNode == null
                ? l10n.recoverySelectServerFirst
                : _automation['enabled'] != true
                ? l10n.recoveryOffSummary
                : _automation['policy'] == 'fixed'
                ? l10n.recoveryFixedSummary
                : l10n.recoveryBackupsSummary,
          ),
          onPressed: _busy || _selectedNode == null ? null : _configureRecovery,
        ),
        // Windows and Linux always reconnect until Stop, as On Demand did.
        if (!widget.desktopCore)
          toggle(
            l10n.onDemand,
            _settings.onDemandEnabled,
            (value) => _settings.copyWith(onDemandEnabled: value),
            help: l10n.onDemandMacHelp,
          ),
        toggle(
          l10n.connectOnUntrustedWifi,
          _settings.connectOnUntrustedWiFi,
          (value) => _settings.copyWith(connectOnUntrustedWiFi: value),
          help: widget.desktopCore
              ? l10n.untrustedWifiDesktopHelp
              : l10n.untrustedWifiMacHelp,
        ),
        action(
          label: l10n.edit,
          title: Text(l10n.trustedWifiNetworks),
          subtitle: Text(
            _settings.trustedWiFiNetworks.isEmpty
                ? l10n.noTrustedWifi
                : _settings.trustedWiFiNetworks.join(', '),
          ),
          onPressed: _busy ? null : _editTrustedWiFi,
        ),
        if (_settings.connectOnUntrustedWiFi) ...[
          if (_automation['wifi'] == 'locationDenied')
            ListTile(subtitle: Text(l10n.windowsWifiLocationHelp)),
          if (_automation['wifi'] == 'nameUnreadable')
            ListTile(subtitle: Text(l10n.linuxWifiNameHelp)),
        ],
        ElarniSwitchTile(
          title: Text(l10n.launchAtLogin),
          subtitle: Text(switch (_systemInfo['launchAtLoginStatus']) {
            'enabled' => l10n.loginRegistered,
            'requiresApproval' => l10n.loginApprovalRequired,
            'notRegistered' => l10n.loginNotRegistered,
            'notFound' => l10n.loginServiceNotFound,
            _ => l10n.loginStateUnavailable,
          }),
          value: loginOn,
          onChanged: _systemBusy
              ? null
              : (value) => _refreshSystemInfo(launchAtLogin: value),
        ),
        // The login entry carries the choice on Windows and Linux; macOS keeps it
        // beside its login item, which tells the app it started it.
        ElarniSwitchTile(
          title: Text(
            widget.desktopCore
                ? l10n.startHiddenInTray
                : l10n.startHiddenInMenuBar,
          ),
          value: _systemInfo['launchHidden'] == true,
          onChanged: _systemBusy || !loginOn
              ? null
              : (value) => _refreshSystemInfo(
                  launchAtLogin: true,
                  launchHidden: value,
                ),
        ),
        if (_systemError != null) errorNotice(_systemError!),
        // macOS: the host keeps both, as a Cmd-drag out of the menu bar
        // removes the icon.
        if (widget.desktop.appPresence case final presence?) ...[
          ElarniSwitchTile(
            title: ElarniHelpLabel(
              l10n.showMenuBarIcon,
              help: l10n.showMenuBarIconHelp,
            ),
            value: presence.menuBarIcon,
            onChanged: (value) =>
                widget.desktop.setAppPresence(menuBarIcon: value),
          ),
          ElarniSwitchTile(
            title: ElarniHelpLabel(
              l10n.hideDockWhenClosed,
              help: l10n.hideDockWhenClosedHelp,
            ),
            value: presence.hideDockWhenClosed,
            onChanged: (value) =>
                widget.desktop.setAppPresence(hideDockWhenClosed: value),
          ),
        ],
        toggle(
          l10n.disconnectOnSleep,
          _settings.disconnectOnSleep,
          (value) => _settings.copyWith(disconnectOnSleep: value),
          help: widget.desktopCore
              ? l10n.disconnectsWhenSleeps(widget.platformName)
              : l10n.macDisconnectsWhenSleeping,
        ),
        section(l10n.subscriptions),
        numberSetting(
          l10n.subscriptionAutoUpdateHours,
          _settings.subscriptionAutoUpdateHours,
          const [1, 2, 4, 6, 12, 24, 48, 168],
          (value) => _settings.copyWith(subscriptionAutoUpdateHours: value),
          help: l10n.subscriptionAutoUpdateHelp,
        ),
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.subscriptionExpiryReminders,
            help: l10n.subscriptionExpiryRemindersHelp,
          ),
          value: widget.desktop.expiryReminders,
          onChanged: !widget.desktop.available || widget.desktop.saving
              ? null
              : (value) => _saveDesktop(expiryReminders: value),
        ),
        if (widget.desktop.available)
          ElarniSelectTile(
            title: Text(l10n.serverOrder),
            trailing: ElarniSelect<String>(
              value: widget.desktop.sort,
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
              onChanged: widget.desktop.saving
                  ? null
                  : (value) {
                      if (value != null) _saveDesktop(sort: value);
                    },
            ),
          ),
        if (widget.desktop.available)
          ElarniSwitchTile(
            title: Text(l10n.favoritesFirst),
            value: widget.desktop.favoritesFirst,
            onChanged: widget.desktop.saving
                ? null
                : (value) => _saveDesktop(favoritesFirst: value),
          ),
        if (widget.desktop.available) ...[
          section(l10n.updates),
          action(
            title: ElarniHelpLabel(l10n.updateFeed, help: l10n.updateFeedHelp),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  widget.desktop.updateFeedURL.isEmpty
                      ? l10n.off
                      : widget.desktop.updateFeedURL,
                ),
                if (widget.desktop.updateFeedURL.isNotEmpty &&
                    widget.desktop.updateChecked != null &&
                    widget.desktop.availableUpdate == null)
                  Text(
                    widget.desktop.updateChecked!.read
                        ? l10n.upToDate
                        : l10n.feedUnreadable,
                  ),
              ],
            ),
            label: l10n.edit,
            onPressed: widget.desktop.saving ? null : _editUpdateFeed,
          ),
          ?_settingsUpdateTile(context),
          // Only where the core can replace this install.
          if (widget.desktop.updateSupport != null)
            ElarniSwitchTile(
              title: ElarniHelpLabel(
                l10n.autoUpdate,
                help: l10n.autoUpdateHelp,
              ),
              subtitle: widget.desktop.updateFeedURL.isEmpty
                  ? Text(l10n.autoUpdateNeedsFeed)
                  : null,
              value:
                  widget.desktop.updateFeedURL.isNotEmpty &&
                  widget.desktop.autoUpdate,
              onChanged:
                  widget.desktop.saving || widget.desktop.updateFeedURL.isEmpty
                  ? null
                  : (value) => _saveDesktop(autoUpdate: value),
            ),
        ],
        if (widget.desktop.error != null) errorNotice(widget.desktop.error!),
      ],
      SettingsCategory.appearance: () => [
        ElarniSelectTile(
          title: Text(l10n.theme),
          trailing: ElarniSelect<ThemeMode>(
            value: widget.desktop.theme,
            items: [
              DropdownMenuItem(
                value: ThemeMode.system,
                child: Text(l10n.followSystem),
              ),
              DropdownMenuItem(value: ThemeMode.light, child: Text(l10n.light)),
              DropdownMenuItem(value: ThemeMode.dark, child: Text(l10n.dark)),
            ],
            onChanged: !widget.desktop.available || widget.desktop.saving
                ? null
                : (value) {
                    if (value != null) _saveDesktop(theme: value);
                  },
          ),
        ),
        ElarniSelectTile(
          title: Text(l10n.accentColor),
          trailing: ElarniSelect<String>(
            value: widget.desktop.accent,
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
            onChanged: !widget.desktop.available || widget.desktop.saving
                ? null
                : (value) {
                    if (value != null) _saveDesktop(accent: value);
                  },
          ),
        ),
        if (widget.desktop.error != null) errorNotice(widget.desktop.error!),
      ],
      SettingsCategory.connection: () => [
        section('VPN'),
        if (widget.desktopCore)
          ElarniSelectTile(
            title: ElarniHelpLabel(
              l10n.connectionMode,
              help: vpnServiceShown
                  ? l10n.connectionModeServiceHelp
                  : l10n.connectionModeHelp,
            ),
            trailing: ElarniSelect<String>(
              value: _settings.xrayTunEnabled
                  ? 'tun'
                  : _settings.systemProxyEnabled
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
              onChanged: _busy
                  ? null
                  : (value) {
                      if (value == null) return;
                      _saveVpnMode(
                        _settings.copyWith(
                          xrayTunEnabled: value == 'tun',
                          systemProxyEnabled: value == 'systemProxy',
                        ),
                      );
                    },
            ),
          )
        else
          toggle(
            'Xray TUN',
            _settings.xrayTunEnabled,
            (value) => _settings.copyWith(xrayTunEnabled: value),
            save: _saveVpnMode,
          ),
        if (vpnServiceShown) ...[
          ElarniSwitchTile(
            title: ElarniHelpLabel(
              l10n.connectWithoutAdminApproval,
              help: widget.linux
                  ? l10n.connectWithoutAdminApprovalLinuxHelp
                  : l10n.connectWithoutAdminApprovalHelp,
            ),
            value: _systemInfo['vpnService'] == true,
            onChanged: _systemBusy
                ? null
                : (value) => _refreshSystemInfo(vpnService: value),
          ),
          if (_systemError != null) errorNotice(_systemError!),
        ],
        if (widget.desktopCore)
          ElarniSwitchTile(
            title: ElarniHelpLabel(
              l10n.killSwitch,
              help: l10n.killSwitchDesktopHelp,
            ),
            value: _settings.blockWithoutVPN,
            onChanged:
                _busy ||
                    !_settings.xrayTunEnabled &&
                        !_settings.systemProxy &&
                        !_settings.blockWithoutVPN
                ? null
                : (value) {
                    final next = _settings.copyWith(blockWithoutVPN: value);
                    if (next.routeEnforcementError case final error?) {
                      _set(() => _message = routeEnforcementText(error));
                    } else {
                      _saveSettings(next);
                    }
                  },
          )
        else ...[
          // macOS has no guard of its own: Strict is Include all networks.
          ElarniSelectTile(
            title: ElarniHelpLabel(
              l10n.killSwitch,
              help: switch (_settings.killSwitchLevel) {
                KillSwitchLevel.off => l10n.killSwitchOffHelp,
                KillSwitchLevel.standard => l10n.killSwitchStandardHelp,
                KillSwitchLevel.strict => l10n.killSwitchMacHelp,
              },
            ),
            subtitle: Text(switch (_settings.killSwitchLevel) {
              KillSwitchLevel.off => l10n.killSwitchOffLine,
              KillSwitchLevel.standard => l10n.killSwitchStandardLine,
              KillSwitchLevel.strict => l10n.killSwitchStrictLine,
            }),
            trailing: SegmentSwitch<KillSwitchLevel>(
              keyPrefix: 'kill-switch-level',
              segments: [
                (value: KillSwitchLevel.off, label: l10n.killSwitchOff),
                (
                  value: KillSwitchLevel.standard,
                  label: l10n.killSwitchStandard,
                ),
                (value: KillSwitchLevel.strict, label: l10n.killSwitchStrict),
              ],
              selected: _settings.killSwitchLevel,
              disabled: _busy ? KillSwitchLevel.values.toSet() : const {},
              onSelected: _saveKillSwitchLevel,
            ),
          ),
          // Lined up with the row's label and its control.
          if (_strictDirectWarning() case final warning?)
            Padding(
              padding: const EdgeInsetsDirectional.fromSTEB(16, 6, 24, 6),
              child: warning,
            ),
        ],
        section(l10n.serverAddressing),
        ElarniSelectTile(
          title: ElarniHelpLabel(
            l10n.defaultIpType,
            help: l10n.defaultIpTypeHelp,
          ),
          trailing: ElarniSelect<String>(
            value: _settings.profilePreferredIP,
            items: <DropdownMenuItem<String>>[
              DropdownMenuItem(value: 'inherit', child: Text(l10n.useProfile)),
              DropdownMenuItem(value: 'ipv4', child: Text('IPv4')),
              DropdownMenuItem(value: 'ipv6', child: Text('IPv6')),
              DropdownMenuItem(value: 'automatic', child: Text(l10n.automatic)),
            ],
            onChanged: _busy
                ? null
                : (value) {
                    if (value != null) {
                      _saveSettings(
                        _settings.copyWith(
                          profilePreferredIP: value,
                          preferredIP: value == 'inherit'
                              ? _settings.preferredIP
                              : value,
                        ),
                      );
                    }
                  },
          ),
        ),
        // As on Android: servers from share links have no profile value to use.
        if (_settings.profilePreferredIP == 'inherit')
          ElarniSelectTile(
            title: Text(l10n.shareLinkServers),
            trailing: ElarniSelect<String>(
              value: _settings.preferredIP,
              items: <DropdownMenuItem<String>>[
                const DropdownMenuItem(value: 'ipv4', child: Text('IPv4')),
                const DropdownMenuItem(value: 'ipv6', child: Text('IPv6')),
                DropdownMenuItem(
                  value: 'automatic',
                  child: Text(l10n.automatic),
                ),
              ],
              onChanged: _busy
                  ? null
                  : (value) {
                      if (value != null)
                        _saveSettings(_settings.copyWith(preferredIP: value));
                    },
            ),
          ),
        if (_selectedNode case final node?)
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
                DropdownMenuItem(
                  value: 'automatic',
                  child: Text(l10n.automatic),
                ),
                DropdownMenuItem(value: 'ipv4', child: Text('IPv4')),
                DropdownMenuItem(value: 'ipv6', child: Text('IPv6')),
              ],
              onChanged: _busy
                  ? null
                  : (value) {
                      if (value != null)
                        _setNodeIPPreference(
                          node.id,
                          value == 'default' ? null : value,
                        );
                    },
            ),
          ),
        section(l10n.localProxy),
        if (_settings.systemProxy)
          ListTile(subtitle: Text(l10n.systemProxyListeners)),
        ElarniSwitchTile(
          title: Text(l10n.httpInbound),
          value: _settings.listeners.httpInboundEnabled,
          onChanged: _busy || _settings.systemProxy
              ? null
              : (value) => _saveSettings(
                  _settings.copyWith(httpInboundEnabled: value),
                ),
        ),
        action(
          label: l10n.edit,
          title: ElarniHelpLabel(
            l10n.socksAndHttpPorts,
            help: l10n.listenersHelp,
          ),
          subtitle: Text(
            l10n
                .listenersSummary(
                  _settings.listeners.allowLAN
                      ? l10n.listenLan
                      : l10n.listenLoopback,
                  _settings.socksPort,
                  _settings.listeners.httpInboundEnabled
                      ? '${_settings.httpPort}'
                      : l10n.httpOff,
                )
                .replaceFirst(RegExp(r'\.\.$'), '.'),
          ),
          onPressed: _busy ? null : _editListenerPorts,
        ),
        ElarniSelectTile(
          title: ElarniHelpLabel(l10n.proxyLogin, help: l10n.proxyLoginHelp),
          subtitle: Text(switch (_inboundLogin) {
            {'username': final username, 'password': final password} =>
              '$username · ${_showInboundPassword ? password : '••••••••••••'}',
            _ => l10n.notConfigured,
          }),
          onTap: _busy ? null : _editInboundCredentials,
          trailing: Wrap(
            spacing: 4,
            children: [
              if (_inboundLogin['username'] case final username?)
                TextButton(
                  key: const Key('proxy-copy-username'),
                  onPressed: () =>
                      Clipboard.setData(ClipboardData(text: username)),
                  child: Text(l10n.copyUsername),
                ),
              if (_inboundLogin['password'] case final password?) ...[
                TextButton(
                  onPressed: () =>
                      _set(() => _showInboundPassword = !_showInboundPassword),
                  child: Text(_showInboundPassword ? l10n.hide : l10n.show),
                ),
                Tooltip(
                  message: l10n.copyPassword,
                  child: TextButton(
                    key: const Key('proxy-copy-password'),
                    onPressed: () =>
                        Clipboard.setData(ClipboardData(text: password)),
                    child: Text(l10n.copy),
                  ),
                ),
              ],
              OutlinedButton(
                onPressed: _busy ? null : _editInboundCredentials,
                child: Text(_inboundLogin.isEmpty ? l10n.set : l10n.edit),
              ),
            ],
          ),
        ),
        if (widget.desktopCore)
          ElarniSwitchTile(
            title: ElarniHelpLabel(
              l10n.allowAppsWithoutLoginToggle,
              help: l10n.allowAppsWithoutLoginHelp,
            ),
            value: !_settings.listeners.inboundAuthEnabled,
            onChanged: _busy || _settings.systemProxy
                ? null
                : (allow) => allow ? _allowAppsWithoutLogin() : _requireLogin(),
          )
        else
          ElarniSwitchTile(
            title: ElarniHelpLabel(
              l10n.requireProxyAuth,
              help: l10n.requireProxyAuthHelp,
            ),
            value: _settings.inboundAuthEnabled,
            onChanged: _busy || !_settings.inboundCredentialsConfigured
                ? null
                : (value) => _saveSettings(
                    _settings.copyWith(
                      inboundAuthEnabled: value,
                      allowLAN: value && _settings.allowLAN,
                    ),
                  ),
          ),
        ElarniSwitchTile(
          title: ElarniHelpLabel(l10n.allowLan, help: l10n.allowLanHelp),
          value: _settings.listeners.allowLAN,
          onChanged:
              _busy || !_settings.inboundAuthEnabled || _settings.systemProxy
              ? null
              : (value) => _saveSettings(_settings.copyWith(allowLAN: value)),
        ),
      ],
      SettingsCategory.dns: () => [
        ElarniSelectTile(
          title: ElarniHelpLabel(l10n.dnsSettings, help: l10n.dnsSettingsHelp),
          trailing: ElarniSelect<String>(
            value: _settings.profileDNSMode,
            items: [
              DropdownMenuItem(
                value: 'inherit',
                child: Text(l10n.providerProfile),
              ),
              DropdownMenuItem(
                value: 'routing',
                child: Text(l10n.routingProfile),
              ),
              DropdownMenuItem(value: 'default', child: Text('1.1.1.1')),
              DropdownMenuItem(value: 'custom', child: Text(l10n.customDns)),
            ],
            onChanged: _busy
                ? null
                : (value) {
                    // Custom DNS not set yet opens its editor, whose Save
                    // chooses it; a saved one is chosen again as it was.
                    if (value == 'custom' && _settings.customDNS == null) {
                      unawaited(_editCustomDns());
                    } else if (value != null) {
                      _saveSettings(
                        _settings.copyWith(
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
          child: action(
            title: ElarniHelpLabel(l10n.customDns, help: l10n.customDnsHelp),
            subtitle: Text(
              switch (_settings.customDNS) {
                final fields? => customDnsSummary(fields),
                null => l10n.customDnsNotSet,
              },
            ),
            label: _settings.customDNS == null ? l10n.setUp : l10n.edit,
            onPressed: _busy ? null : () => unawaited(_editCustomDns()),
          ),
        ),
        if (_settings.profileDNSMode == 'routing') ...[
          section(l10n.routingProfiles),
          for (final profile in _routing.profiles.where(
            (profile) => profile.enabled,
          ))
            action(
              title: Text(profile.name),
              label: l10n.editDns,
              onPressed: _busy
                  ? null
                  : () => _editStructuredRouting(profile, initialSection: 1),
            ),
          if (!_routing.profiles.any((profile) => profile.enabled))
            action(
              title: Text(l10n.noEnabledRoutingProfiles),
              label: l10n.newRoutingProfile,
              // A new profile opens on its DNS, which it has before it is used.
              onPressed: _busy
                  ? null
                  : () => _editStructuredRouting(null, initialSection: 1),
            ),
        ],
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.resolveServerBeforeConnecting,
            help: l10n.resolveServerHelp,
          ),
          value: _settings.resolveServer,
          onChanged: _busy
              ? null
              : (value) =>
                    _saveSettings(_settings.copyWith(resolveServer: value)),
        ),
      ],
      SettingsCategory.advanced: () => [
        section(l10n.transport),
        ElarniSwitchTile(
          title: ElarniHelpLabel(
            l10n.enableFragmentation,
            help: l10n.fragmentationHelp,
          ),
          value: _settings.fragmentationEnabled,
          onChanged: _busy
              ? null
              : (value) => _saveSettings(
                  _settings.copyWith(fragmentationEnabled: value),
                ),
        ),
        Opacity(
          opacity: _settings.fragmentationEnabled ? 1 : 0.45,
          child: action(
            label: l10n.edit,
            title: Text(l10n.fragmentationOptions),
            subtitle: Text(
              l10n.fragmentationSummary(
                _settings.fragmentPackets,
                _settings.fragmentLength,
                _settings.fragmentInterval,
              ),
            ),
            onPressed: _busy || !_settings.fragmentationEnabled
                ? null
                : _editFragmentation,
          ),
        ),
        toggle(
          l10n.enableDefaultVlessMux,
          _settings.muxEnabled,
          (value) => _settings.copyWith(muxEnabled: value),
          help: l10n.defaultMuxHelp,
        ),
        ElarniSelectTile(
          title: ElarniHelpLabel(
            l10n.tlsFingerprint,
            help: l10n.tlsFingerprintHelp,
          ),
          trailing: ElarniSelect<String>(
            key: ValueKey('setting:${l10n.tlsFingerprint}'),
            value: _settings.tlsFingerprint,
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
            onChanged: _busy
                ? null
                : (value) {
                    if (value != null)
                      _saveSettings(_settings.copyWith(tlsFingerprint: value));
                  },
          ),
        ),
        section(l10n.resources),
        numberSetting(
          l10n.xrayMemoryLimit,
          _settings.memoryLimitMB,
          (<int>{
            0,
            if (widget.desktopCore) ...[40, 45, 50],
            64,
            128,
            256,
            512,
            1024,
            4096,
            _settings.memoryLimitMB,
          }.toList()..sort()),
          (value) => _settings.copyWith(memoryLimitMB: value),
        ),
        numberSetting(
          l10n.connectionIdleTimeout,
          _settings.idleTimeoutSeconds,
          const <int>[30, 60, 120, 300, 600, 1800, 3600],
          (value) => _settings.copyWith(idleTimeoutSeconds: value),
        ),
        numberSetting(
          l10n.tcpMaxConnections,
          _settings.tcpMaxConnections,
          const <int>[64, 128, 256, 512, 1024, 2048, 4096],
          (value) => _settings.copyWith(tcpMaxConnections: value),
        ),
        numberSetting(
          l10n.udpMaxConnections,
          _settings.udpMaxConnections,
          const <int>[32, 64, 128, 256, 512, 1024, 2048, 4096],
          (value) => _settings.copyWith(udpMaxConnections: value),
        ),
        toggle(
          l10n.enableSniffing,
          _settings.sniffingEnabled,
          (value) => _settings.copyWith(sniffingEnabled: value),
        ),
        section(l10n.monitoring),
        toggle(
          l10n.showMonitoringOnMain,
          _settings.monitoringEnabled,
          (value) => _settings.copyWith(monitoringEnabled: value),
        ),
        if (recordingBuild) ...[
          section(l10n.diagnosticsSection),
          toggle(
            l10n.recordConnectionDiagnostics,
            _settings.recordDiagnostics,
            (value) => _settings.copyWith(recordDiagnostics: value),
            help: l10n.recordConnectionDiagnosticsHelp,
          ),
          action(
            label: l10n.markAction,
            title: ElarniHelpLabel(
              l10n.markProblemNow,
              help: l10n.markProblemNowHelp,
            ),
            onPressed: _settings.recordDiagnostics ? _markRecording : null,
          ),
          action(
            label: l10n.export,
            title: Text(l10n.saveRecordingAsZip),
            onPressed: _busy ? null : _exportRecording,
          ),
        ],
      ],
      SettingsCategory.backup: () => [
        section(l10n.backups),
        if (_storageResettable)
          action(
            label: l10n.reset,
            title: Text(l10n.resetElarni),
            subtitle: Text(l10n.resetElarniHelp),
            onPressed: _busy ? null : _resetStorage,
          ),
        action(
          label: l10n.export,
          title: Text(l10n.createEncryptedBackup),
          onPressed: _busy ? null : () => _catalogBackup(restore: false),
        ),
        action(
          label: l10n.restore,
          title: ElarniHelpLabel(
            l10n.restoreBackup,
            help: l10n.restoreBackupHelp,
          ),
          subtitle:
              !{
                TunnelState.disconnected,
                TunnelState.prepared,
                TunnelState.failed,
              }.contains(_state)
              ? Text(l10n.restoreBackupHelp)
              : null,
          onPressed:
              _busy ||
                  !{
                    TunnelState.disconnected,
                    TunnelState.prepared,
                    TunnelState.failed,
                  }.contains(_state)
              ? null
              : () => _catalogBackup(restore: true),
        ),
        section(l10n.connectionRepair),
        action(
          label: l10n.reviewRepair,
          title: Text(l10n.repairVpnSetup),
          onPressed: _busy ? null : _repairTunnel,
        ),
      ],
      SettingsCategory.system: () => [
        for (final entry in {
          'os': l10n.operatingSystem,
          'architecture': l10n.appArchitecture,
          'processorCount': l10n.cpuCount,
          'activeProcessorCount': l10n.activeCpus,
        }.entries)
          ListTile(
            title: Text(entry.value),
            subtitle: Text('${_systemInfo[entry.key] ?? l10n.unavailable}'),
          ),
        ListTile(
          title: Text(l10n.physicalMemory),
          subtitle: Text(switch (_systemInfo['physicalMemoryBytes']) {
            final int bytes => l10n.gigabytesValue(
              (bytes / (1 << 30)).toStringAsFixed(1),
            ),
            _ => l10n.unavailable,
          }),
        ),
        // A platform that reports no version gets no placeholder.
        if ([
              if (_systemInfo['appVersion'] case final String version)
                'Elarni $version',
              if (_systemInfo['coreVersion'] case final String version)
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
          onTap: _openLicenses,
        ),
        if (_systemError != null) errorNotice(_systemError!),
        Padding(
          padding: const EdgeInsets.all(16),
          child: Wrap(
            spacing: 10,
            runSpacing: 10,
            children: [
              OutlinedButton(
                onPressed: _systemBusy ? null : _refreshSystemInfo,
                child: Text(
                  _systemBusy ? l10n.refreshingEllipsis : l10n.refresh,
                ),
              ),
              OutlinedButton(
                onPressed: _busy ? null : _troubleshoot,
                child: Text(l10n.troubleshootConnection),
              ),
              OutlinedButton(
                onPressed: _busy ? null : _exportDiagnostics,
                child: Text(l10n.exportDiagnostics),
              ),
              OutlinedButton(onPressed: _openLogs, child: Text(l10n.logs)),
            ],
          ),
        ),
      ],
      SettingsCategory.routes: () => [
        if (_routesError != null) errorNotice(_routesError!),
        if (_routeTable == null && _routesError == null)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
            child: Text(
              _routesBusy ? l10n.refreshingEllipsis : l10n.routeTableHelp,
              style: TextStyle(
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
            ),
          ),
        if (_routeTable != null)
          SizedBox(
            height: 320,
            child: SingleChildScrollView(
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Text(
                    _routeTable!,
                    style: elarniMonoStyle,
                  ),
                ),
              ),
            ),
          ),
        Padding(
          padding: const EdgeInsets.all(16),
          child: Align(
            alignment: AlignmentDirectional.centerStart,
            child: OutlinedButton(
              onPressed: _routesBusy ? null : _refreshRouteTable,
              child: Text(_routesBusy ? l10n.refreshingEllipsis : l10n.refresh),
            ),
          ),
        ),
      ],
      SettingsCategory.ping: () => [
        ElarniSelectTile(
          title: Text(l10n.testType),
          trailing: ElarniSelect<String>(
            value: _pingProtocol,
            items: <DropdownMenuItem<String>>[
              DropdownMenuItem(
                value: 'proxy',
                child: Text(l10n.testThroughProxy),
              ),
              DropdownMenuItem(value: 'tcp', child: Text(l10n.directTcp)),
              DropdownMenuItem(value: 'icmp', child: Text(l10n.directIcmp)),
            ],
            onChanged: _pingControlsDisabled
                ? null
                : (value) {
                    setState(() => _pingProtocol = value!);
                    _savePingSettings();
                  },
          ),
        ),
        if (_pingProtocol == 'proxy') ...[
          ElarniSelectTile(
            title: Text(l10n.httpMethod),
            trailing: ElarniSelect<String>(
              value: _pingMethod,
              items: <DropdownMenuItem<String>>[
                DropdownMenuItem(value: 'GET', child: Text(l10n.proxyGet)),
                DropdownMenuItem(value: 'HEAD', child: Text(l10n.proxyHead)),
              ],
              onChanged: _pingControlsDisabled || _pingProtocol != 'proxy'
                  ? null
                  : (value) {
                      setState(() => _pingMethod = value!);
                      _savePingSettings();
                    },
            ),
          ),
          ElarniSelectTile(
            title: Text(l10n.testMode),
            trailing: ElarniSelect<String>(
              value: _pingMode,
              items: <DropdownMenuItem<String>>[
                DropdownMenuItem(
                  value: 'default',
                  child: Text(l10n.testModeDefault),
                ),
                DropdownMenuItem(
                  value: 'double',
                  child: Text(l10n.testModeDouble),
                ),
                DropdownMenuItem(
                  value: 'keepalive',
                  child: Text('Keep-alive'),
                ),
              ],
              onChanged: _pingControlsDisabled || _pingProtocol != 'proxy'
                  ? null
                  : (value) {
                      setState(() => _pingMode = value!);
                      _savePingSettings();
                    },
            ),
          ),
        ],
        ElarniSelectTile(
          title: Text(l10n.timeout),
          trailing: ElarniSelect<int>(
            value: _pingTimeout,
            items: DesktopIntegration.pingTimeouts
                .map(
                  (value) => DropdownMenuItem<int>(
                    value: value,
                    child: Text(l10n.secondsTimeout(value)),
                  ),
                )
                .toList(growable: false),
            onChanged: _pingControlsDisabled
                ? null
                : (value) {
                    setState(() => _pingTimeout = value!);
                    _savePingSettings();
                  },
          ),
        ),
        if (_pingProtocol == 'proxy') ...[
          section(l10n.httpRequest),
          ElarniField(
            label: l10n.testUrl,
            child: TextField(
              key: const Key('ping-url'),
              controller: _pingURL,
              enabled: !_pingControlsDisabled,
              onChanged: (_) => _savePingSettings(),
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
              controller: _pingExpectedStatus,
              enabled: !_pingControlsDisabled,
              onChanged: (_) => _savePingSettings(),
              keyboardType: TextInputType.number,
            ),
          ),
          const SizedBox(height: 16),
          ElarniField(
            label: l10n.expectedResponseBody,
            child: TextField(
              controller: _pingExpectedBody,
              enabled: !_pingControlsDisabled,
              onChanged: (_) => _savePingSettings(),
              decoration: InputDecoration(helperText: l10n.expectedBodyHelp),
            ),
          ),
          const SizedBox(height: 8),
        ],
        action(
          title: Text(l10n.serverList),
          subtitle: Text(l10n.runTestsThere),
          label: l10n.open,
          onPressed: () => setState(() {
            _routingOpenEpoch++;
            _page = DesktopPage.home;
          }),
        ),
        if (widget.desktop.error != null) errorNotice(widget.desktop.error!),
      ],
    };
    // As the shell and the settings, a narrow window keeps its width for content.
    Widget pageList(
      String key,
      String? title,
      List<Widget> children, {
      required bool narrowPage,
      Widget? action,
      String? caption,
      ScrollController? controller,
      // Pinned under the list across the pane, on screen at any scroll offset.
      Widget? bottom,
    }) => Material(
      color: Theme.of(context).colorScheme.surfaceContainerLow,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Expanded(
            child: Align(
              alignment: Alignment.topCenter,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: elarniPageMaxWidth),
                child: ListView(
                  key: ValueKey(key),
                  controller: controller,
                  padding: EdgeInsets.all(narrowPage ? 16 : 24),
                  children: [
                    if (title != null)
                      Row(
                        // The action sits by the title, not by the caption under it.
                        crossAxisAlignment: caption == null
                            ? CrossAxisAlignment.center
                            : CrossAxisAlignment.start,
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(title, style: elarniTitleStyle(context)),
                                if (caption != null)
                                  Padding(
                                    padding: const EdgeInsets.only(top: 2),
                                    child: Text(
                                      caption,
                                      style: TextStyle(
                                        fontSize: 13,
                                        color: Theme.of(
                                          context,
                                        ).colorScheme.onSurfaceVariant,
                                      ),
                                    ),
                                  ),
                              ],
                            ),
                          ),
                          ?action,
                        ],
                      ),
                    if (title != null)
                      SizedBox(height: caption == null ? 20 : 16),
                    for (final child in children)
                      if (child is Card)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: child,
                        )
                      else
                        child,
                  ],
                ),
              ),
            ),
          ),
          ?bottom,
        ],
      ),
    );
    // The per-app view pins its save bar under the list, and Network routes
    // one for its flipped switches; the other Routing views have none.
    Widget routingPage(
      bool narrowPage,
      Widget Function(Widget? perApp, Widget? saveBar) page,
    ) {
      // Lined up with the editor: the list's padding and the pane's.
      final barPadding = EdgeInsets.symmetric(
        horizontal: narrowPage ? 16 : 44,
        vertical: 10,
      );
      return switch (_routingTab) {
        1 => perAppRouting(pinnedLayout: page, pinnedBarPadding: barPadding),
        2 when _routeChecks != null => page(
          null,
          PerAppSaveBar(
            summary: _routeChecksSummary(),
            cost: _state == TunnelState.connected
                ? l10n.perAppSaveRestarts
                : null,
            enabled: !_busy,
            pinned: true,
            padding: barPadding,
            onDiscard: () => _set(() => _routeChecks = null),
            onSave: _saveRouteChecks,
          ),
        ),
        _ => page(null, null),
      };
    }

    return ElarniShell(
      page: _page,
      onNavigate: (page) => unawaited(_navigate(page)),
      importBusy: _busy,
      importing: _importing,
      onImport: _importProfiles,
      child: FocusTraversalGroup(
        policy: OrderedTraversalPolicy(),
        child: Stack(
          children: [
            Positioned.fill(
              child: LayoutBuilder(
                builder: (context, constraints) {
                  final narrowPage = constraints.maxWidth < 700;
                  return switch (_page) {
                    DesktopPage.settings => ElarniSettings(
                      category: _settingsCategory,
                      help: _settingsCategory == SettingsCategory.routes
                          ? l10n.routeTableHelp
                          : null,
                      onSelect: _selectSettingsCategory,
                      search: _settingsSearch,
                      onSearch: (_) => setState(() {}),
                      // A search builds every category; a category's own name
                      // finds all of its rows.
                      results: switch (_settingsSearch.text
                          .trim()
                          .toLowerCase()) {
                        '' => null,
                        final query => [
                          for (final category in SettingsCategory.values)
                            if (category.label.toLowerCase().contains(query)
                                    ? settingsSections[category]!()
                                    : settingSearchResults(
                                        settingsSections[category]!(),
                                        query,
                                      )
                                case final rows when rows.isNotEmpty)
                              (category, rows),
                        ],
                      },
                      children: settingsSections[_settingsCategory]!(),
                    ),
                    // An editor scrolls its own sections under its tabs.
                    DesktopPage.routing
                        when _routingTab == 3 && _routingEditing != null =>
                      Material(
                        color: Theme.of(
                          context,
                        ).colorScheme.surfaceContainerLow,
                        child: Align(
                          alignment: Alignment.topCenter,
                          child: ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 1040),
                            child: Padding(
                              padding: EdgeInsets.fromLTRB(
                                narrowPage ? 16 : 24,
                                narrowPage ? 16 : 24,
                                narrowPage ? 16 : 24,
                                0,
                              ),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  Align(
                                    alignment: AlignmentDirectional.centerStart,
                                    child: TextButton.icon(
                                      key: const Key('routing-back'),
                                      onPressed: () =>
                                          unawaited(_leaveRoutingEditor()),
                                      icon: const Icon(
                                        CupertinoIcons.chevron_left,
                                        size: 16,
                                      ),
                                      label: Text(
                                        _routingEditing!.from ==
                                                DesktopPage.settings
                                            ? l10n.backToSettings
                                            : l10n.backToRouting,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(height: 4),
                                  Expanded(
                                    child: _routingEditor(_routingEditing!),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ),
                      ),
                    DesktopPage.routing => routingPage(
                      narrowPage,
                      (perApp, saveBar) => pageList(
                        'routing-list',
                        _routingTab == null ? l10n.routing : null,
                        [
                          if (_routingTab == null)
                            Padding(
                              padding: EdgeInsets.fromLTRB(
                                narrowPage ? 0 : 20,
                                4,
                                narrowPage ? 0 : 20,
                                0,
                              ),
                              child: routingOverview(),
                            )
                          else if (!(_routingTab == 1 && _perAppSubView))
                            Align(
                              alignment: AlignmentDirectional.centerStart,
                              child: Padding(
                                padding: EdgeInsetsDirectional.only(
                                  start: narrowPage ? 0 : 12,
                                ),
                                child: TextButton.icon(
                                  key: const Key('routing-back'),
                                  onPressed: () =>
                                      unawaited(_openRoutingTab(null)),
                                  icon: const Icon(
                                    CupertinoIcons.chevron_left,
                                    size: 16,
                                  ),
                                  label: Text(l10n.backToRouting),
                                ),
                              ),
                            ),
                          if (_routingTab == 2)
                            Padding(
                              padding: EdgeInsets.fromLTRB(
                                narrowPage ? 0 : 20,
                                8,
                                narrowPage ? 0 : 20,
                                0,
                              ),
                              child: networkRoutes(),
                            )
                          else if (_routingTab == 1)
                            Padding(
                              // The back link above comes and goes; the key
                              // keeps the editor's state across that.
                              key: const ValueKey('per-app-editor-pane'),
                              padding: EdgeInsets.fromLTRB(
                                narrowPage ? 0 : 20,
                                _perAppSubView ? 0 : 8,
                                narrowPage ? 0 : 20,
                                0,
                              ),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  // Defaults shown before a load name no mode.
                                  if (!_perAppSubView &&
                                      _settingsLoaded &&
                                      !_settings.xrayTunEnabled) ...[
                                    Builder(
                                      builder: (context) {
                                        final warnTone = statusToneColors(
                                          context,
                                          StatusTone.warning,
                                        );
                                        return Container(
                                          width: double.infinity,
                                          padding: const EdgeInsets.symmetric(
                                            horizontal: 12,
                                            vertical: 10,
                                          ),
                                          decoration: BoxDecoration(
                                            color: warnTone.$2,
                                            borderRadius: BorderRadius.circular(
                                              10,
                                            ),
                                          ),
                                          child: Text(
                                            // macOS has no connection mode, only the
                                            // Xray TUN switch.
                                            widget.desktopCore
                                                ? l10n.perAppNeedsVpnMode(
                                                    l10n.systemWideVpn,
                                                  )
                                                : l10n.perAppNeedsXrayTun,
                                            key: const Key(
                                              'per-app-needs-vpn-mode',
                                            ),
                                            style: TextStyle(
                                              color: warnTone.$1,
                                              fontSize: 13,
                                            ),
                                          ),
                                        );
                                      },
                                    ),
                                    const SizedBox(height: 16),
                                  ],
                                  ?perApp,
                                ],
                              ),
                            ),
                        ],
                        narrowPage: narrowPage,
                        controller: _routingScroll,
                        // The path lists the profiles, as Subscriptions does.
                        caption:
                            _routingTab == null && _routing.profiles.isNotEmpty
                            ? l10n.routingProfilesCount(
                                _routing.profiles.length,
                                _routing.profiles
                                    .where((profile) => profile.enabled)
                                    .length,
                              )
                            : null,
                        action: _routingTab == null
                            ? IconButton(
                                tooltip: l10n.refreshProfiles,
                                onPressed: _busy ? null : _refreshRouting,
                                icon: const Icon(
                                  CupertinoIcons.arrow_clockwise,
                                ),
                              )
                            : null,
                        bottom: saveBar,
                      ),
                    ),
                    DesktopPage.subscriptions => pageList(
                      'subscriptions-list',
                      l10n.subscriptions,
                      [
                        if (_subscriptions.subscriptions.isEmpty) ...[
                          const SizedBox(height: 12),
                          Text(l10n.noSubscriptionsYet),
                          const SizedBox(height: 8),
                          Text(l10n.addSubscriptionToStart),
                          const SizedBox(height: 12),
                          Align(
                            alignment: AlignmentDirectional.centerStart,
                            child: OutlinedButton.icon(
                              key: const Key('subscriptions-enter-url'),
                              onPressed: _busy
                                  ? null
                                  : () => _importProfiles('url'),
                              icon: const Icon(CupertinoIcons.link, size: 18),
                              label: Text(l10n.enterSubscriptionUrl),
                            ),
                          ),
                          const SizedBox(height: 8),
                          Align(
                            alignment: AlignmentDirectional.centerStart,
                            child: OutlinedButton.icon(
                              key: const Key('subscriptions-new-server'),
                              onPressed: _busy
                                  ? null
                                  : () => _importProfiles('server'),
                              icon: const Icon(CupertinoIcons.add, size: 18),
                              label: Text(l10n.newServer),
                            ),
                          ),
                        ],
                        // Built only here: the table parses every server name.
                        if (_shownGroup case final group?)
                          ..._subscriptionPage(group, narrow: narrowPage),
                      ],
                      narrowPage: narrowPage,
                      controller: _subscriptionsScroll,
                      caption: _subscriptions.subscriptions.isEmpty
                          ? null
                          : '${l10n.subscriptionCount(_subscriptions.subscriptions.length)}'
                                ' · ${l10n.serverCount(_subscriptions.subscriptions.fold(0, (count, group) => count + group.nodes.length))}',
                      action:
                          _subscriptions.subscriptions.any(
                            (group) => !group.isLocal,
                          )
                          ? IconButton(
                              key: const Key('refresh-all-subscriptions'),
                              tooltip: l10n.refreshAllSubscriptions,
                              onPressed: _busy || _refreshingAll
                                  ? null
                                  : _refreshAllSubscriptions,
                              icon: const Icon(CupertinoIcons.arrow_clockwise),
                            )
                          : null,
                    ),
                    DesktopPage.home => _homeContent(
                      memorySummary,
                      activitySummary,
                    ),
                  };
                },
              ),
            ),
            if (_detailsPanelGroup case final group?)
              Positioned.fill(child: _subscriptionDetailsOverlay(group)),
            if (_message != null)
              Positioned(
                top: 8,
                left: 16,
                right: 16,
                child: Align(
                  alignment: Alignment.topCenter,
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 420),
                    child: Material(
                      color: Theme.of(context).colorScheme.surfaceContainerLow,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(10),
                        side: BorderSide(
                          color: Theme.of(context).colorScheme.outlineVariant,
                        ),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.fromLTRB(16, 8, 4, 8),
                        child: LayoutBuilder(
                          builder: (context, constraints) {
                            final action = _messageAction?.message == _message ? _messageAction : null;
                            var stackAction = false;
                            if (action != null) {
                              final painter = TextPainter(
                                text: TextSpan(text: action.label, style: Theme.of(context).textTheme.labelLarge),
                                maxLines: 1,
                                textDirection: Directionality.of(context),
                                textScaler: MediaQuery.textScalerOf(context),
                              )..layout();
                              stackAction = painter.width + 24 > constraints.maxWidth * 0.25;
                              painter.dispose();
                            }
                            final message = Semantics(liveRegion: true, child: Text(_message!));
                            final actionButton = action == null
                                ? null
                                : TextButton(onPressed: action.onPressed, child: Text(action.label));
                            final dismiss = IconButton(
                              tooltip: l10n.dismissMessage,
                              icon: const Icon(CupertinoIcons.xmark, size: 18),
                              // A dismissed notice is not shown again by the Connect it arrived in.
                              onPressed: () => setState(() => _message = _connectNotice = null),
                            );
                            if (stackAction && actionButton != null) {
                              return Column(
                                mainAxisSize: MainAxisSize.min,
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  Row(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Expanded(child: Padding(padding: const EdgeInsets.only(top: 6), child: message)),
                                      dismiss,
                                    ],
                                  ),
                                  Align(
                                    alignment: AlignmentDirectional.centerEnd,
                                    child: Padding(padding: const EdgeInsets.only(right: 8), child: actionButton),
                                  ),
                                ],
                              );
                            }
                            return Row(
                              children: [Expanded(child: message), if (actionButton != null) actionButton, dismiss],
                            );
                          },
                        ),
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
