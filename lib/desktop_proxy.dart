import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart' show sha256;
import 'awake_timeout.dart';
import 'bounded_process.dart';
import 'platform_services.dart';
import 'domain_ffi.dart';
import 'routing_explain.dart' show RoutePlanData, decodeRoutePlan, routePlanPayload;
import 'tunnel_channel.dart';
import 'wifi_network.dart';
import 'desktop_catalog.dart';
import 'desktop_automation.dart';
import 'desktop_sharing.dart';
import 'desktop_system_info.dart';
import 'desktop_version.dart';
import 'import_question.dart';
import 'routing_policy.dart';
import 'update_check.dart' show isHttpsURL;
import 'connection_diagnostics.dart';
import 'system_proxy.dart';
import 'other_vpn.dart';
import 'headless_transport.dart' show windowsPowerShell;

part 'desktop_proxy_commands.dart';
part 'desktop_proxy_probes.dart';
part 'desktop_proxy_ping_pool.dart';
part 'desktop_proxy_catalog.dart';
part 'desktop_proxy_runtime.dart';
part 'desktop_proxy_automation.dart';
part 'desktop_proxy_tools.dart';

final class DesktopProxy {
  static const defaultHelperExitGrace = Duration(seconds: 10);

  // The server the last passed check spoke for, and the config revision of
  // it that check went through.
  ({String node, Object? revision, double at, int epoch})? _verifiedHealth;
  DesktopProxy({
    required this.corePath,
    required this.domainPath,
    this.unattended = false,
    String? appVersion,
    Future<Process> Function(String)? startProcess,
    DesktopRequest? catalogIO,
    DesktopRequest? platformIO,
    DesktopRequest? domainIO,
    DomainRequest? domainSync,
    Future<String> Function(Future<String> Function(Uint8List))? cameraScan,
    void Function()? cancelCamera,
    Future<bool> Function(String prompt)? confirmLink,
    Future<bool> Function(ImportQuestion question)? confirmImport,
    Duration? replyTimeout,
    Duration? helperExitGrace,
    Duration? managedListTimeout,
    int? automationProbeSeconds,
    int? automationRetrySeconds,
    List<CatalogMap>? livenessTargets,
    Duration? livenessInterval,
    List<CatalogMap>? transferTargets,
    Duration? transferDelay,
    Duration? transferRecheck,
    Duration? transferInterval,
    Duration? transferIdle,
    DateTime Function()? clock,
    Duration? refreshInterval,
    Future<WiFiReading> Function()? wifiNetwork,
    Duration? wifiInterval,
    SystemProxySession? systemProxy,
    bool? coreFailover,
    bool? spareCore,
    bool? linux,
    Future<ProcessResult> Function(String executable, List<String> arguments)?
    runRouteCommand,
    Future<({Future<void> connected, void Function() cancel})> Function(InternetAddress, int)? tcpDial,
    Duration? policyRepairBackoff,
    Future<List<InternetAddress>> Function(String host)? hostLookup,
    bool? policyGroupsEnabled,
    PolicyReleaseCheckpoint? releaseCheckpoint,
  }) : _startProcess =
           startProcess ??
           ((path) => Process.start(path, const [], runInShell: false)),
       _catalogIO = catalogIO,
       _platformIO = platformIO,
       _domainIO = domainIO,
       _domainSync = domainSync,
       _cameraScan = cameraScan,
       _cancelCamera = cancelCamera,
       _confirmLink = confirmLink,
       _confirmImport = confirmImport,
       // Tests shorten these waits; the defaults bound real helpers and networks.
       _replyTimeout = replyTimeout ?? const Duration(seconds: 20),
       _helperExitGrace = helperExitGrace ?? defaultHelperExitGrace,
       _managedListTimeout = managedListTimeout ?? const Duration(seconds: 10),
       _automationProbeSeconds = automationProbeSeconds ?? 5,
       _automationRetrySeconds = automationRetrySeconds,
       _livenessTargets = livenessTargets ?? DesktopProxy.defaultHealthTargets,
       _livenessSeconds =
           (livenessInterval ?? const Duration(minutes: 1)).inMilliseconds /
           1000,
       // None unless named: the app and the daemon pass
       // defaultTransferTargets, and a test reaches no public host.
       _transferTargets = transferTargets ?? const [],
       _transferDelay =
           (transferDelay ?? const Duration(seconds: 5)).inMilliseconds / 1000,
       _transferRecheck =
           (transferRecheck ?? const Duration(seconds: 10)).inMilliseconds /
           1000,
       _transferSeconds =
           (transferInterval ?? const Duration(minutes: 15)).inMilliseconds /
           1000,
       _transferIdleMs = transferIdle?.inMilliseconds,
       _appVersion = appVersion ?? desktopAppVersion,
       // Tests also move the refresh schedule's clock and check it more often.
       _refreshClock = clock ?? DateTime.now,
       _refreshInterval = refreshInterval ?? const Duration(seconds: 30),
       _wifiNetwork = wifiNetwork ?? readWiFiNetwork,
       _wifiInterval = wifiInterval ?? const Duration(seconds: 5),
       _systemProxy = systemProxy,
       _coreFailover = coreFailover ?? (Platform.isLinux || Platform.isWindows),
       // A test that starts fake cores counts them; it asks for the spare one.
       _spareCore = spareCore ?? (startProcess == null && Platform.isWindows),
       _linux = linux ?? Platform.isLinux,
       _runRouteCommand = runRouteCommand,
       _tcpDial = tcpDial ?? ((a, p) => Socket.startConnect(a, p).then((t) => (connected: t.socket.then((s) => s.destroy()), cancel: t.cancel))),
       _policyRepairBaseBackoff =
           policyRepairBackoff ?? const Duration(seconds: 30),
       _lookupHostFn = hostLookup ?? InternetAddress.lookup,
       _releaseCheckpoint =
           releaseCheckpoint ??
           (policyGroupsEnabled == true
               ? PolicyReleaseCheckpoint.groups
               : hostPolicyReleaseCheckpoint),
       _policyGroupImportReleaseCap =
           (releaseCheckpoint ?? hostPolicyReleaseCheckpoint)
               .policyGroupImportReleaseCap;
  final String corePath, domainPath;
  final String? _appVersion;
  final PolicyReleaseCheckpoint _releaseCheckpoint;
  final int _policyGroupImportReleaseCap;
  // Links come from web pages and other apps. Imports and stops wait for the
  // user; without a window to ask, they are declined. The prompt is connect
  // or disconnect; the window words it and the question about an import.
  final Future<bool> Function(String prompt)? _confirmLink;
  final Future<bool> Function(ImportQuestion question)? _confirmImport;
  // A service keeps retrying and may use explicitly allowed backups from any
  // source. Interactive desktop recovery retains its existing bounded policy.
  final bool unattended;

  Future<CatalogMap> request(
    String method, [
    CatalogMap arguments = const {},
  ]) => _handleRequest(method, arguments);

  Future<CatalogMap> requestAutomatic(
    String method, [
    CatalogMap arguments = const {},
  ]) => _handleRequest(method, arguments, automatic: true);
  final Future<Process> Function(String) _startProcess;
  final Future<({Future<void> connected, void Function() cancel})> Function(InternetAddress, int) _tcpDial;
  final Duration _policyRepairBaseBackoff;
  // The system resolver, for a name looked up outside a running VPN.
  final Future<List<InternetAddress>> Function(String host) _lookupHostFn;
  final DesktopRequest? _catalogIO, _platformIO, _domainIO;
  final DomainRequest? _domainSync;
  final Future<String> Function(Future<String> Function(Uint8List))?
  _cameraScan;
  final void Function()? _cancelCamera;
  final Duration _replyTimeout, _helperExitGrace, _refreshInterval;
  // How long Connect waits, in total, for routing lists never downloaded.
  final Duration _managedListTimeout;
  final Future<WiFiReading> Function() _wifiNetwork;
  final Duration _wifiInterval;
  // Null where System proxy mode does not apply: tests and the headless daemon.
  final SystemProxySession? _systemProxy;
  // Whether the core is given the allowed backups and moves new connections
  // to one by itself, without a restart (Vendor/libXray/xray/failover.go).
  // On Linux and Windows, which run this class; tests choose.
  final bool _coreFailover, _spareCore, _linux;
  final Future<ProcessResult> Function(
    String executable,
    List<String> arguments,
  )?
  _runRouteCommand;
  // The server each outbound of the running tunnel's failover is, and the
  // core's last status of it: null until its first, and with no failover.
  Map<String, String> _coreNodes = const {};
  CatalogMap? _coreStatus;
  // Why System DNS cannot ask the network on the running tunnel, as its
  // Windows VPN worker last said: null while it can, and with no tunnel.
  String? _systemDnsUnavailable;
  // The servers that tunnel was started with: the one selected then and the
  // backups behind it. The selection follows the core to a backup, and the
  // tunnel is still the one of the server it started with.
  ({String server, List<String> backups})? _coreLayout;
  // The revision of each of those servers' configs the core runs. A refresh
  // may give a backup another one, which the tunnel does not take.
  Map<String, Object?> _coreRevisions = const {};
  Map<String, Set<String>> _coreProbeLanes = const {};
  // What the running core was started with, the session its helper compares
  // a reload with, whether it runs a provider's reserve group (its selector
  // then owns the choice among the group, docs/PROVIDERS.md), and the core's
  // last ask to look up its missing servers' names again: the one being
  // answered, and a newer one that waits for it.
  _Prepared? _coreReady;
  CatalogMap? _coreSession;
  // The running core was switched to (_switchTunnel): its tunnel is live
  // while a change that failed after it tries the next server.
  bool _coreSwitched = false;
  bool _coreGroup = false;
  Object? _coreResolve;
  CatalogMap? _restoreAsked;
  bool _restoring = false;
  // How often a provider group's core moved to another member: what was seen
  // through the tunnel before a move is not of the member it runs on.
  int _coreMoves = 0;
  final _lastActiveMove = <String, int>{};
  bool _followingCore = false;
  bool _proxyReleased = false;
  Future<void>? _proxyRelease;
  int _pendingConnects = 0;
  bool _updateReserved = false;
  Timer? _wifiTimer;
  // The network last acted on: its name, or for a name that cannot be read,
  // a NUL and the addresses it was read on; null before the first reading.
  ({String? name})? _wifi;
  String? _wifiStatus, _wifiPath;
  int _wifiSkips = 0;
  bool _wifiBusy = false;
  final int _automationProbeSeconds;
  // Replaces DesktopAutomation.recheckSeconds, the wait after a failed check.
  final int? _automationRetrySeconds;
  static const defaultHealthTargets = <CatalogMap>[
    {
      'id': 'gstatic',
      'url': 'https://www.gstatic.com/generate_204',
      'expectedStatus': 204,
      'expectedBody': '',
    },
    {
      'id': 'cloudflare',
      'url': 'https://cp.cloudflare.com/generate_204',
      'expectedStatus': 204,
      'expectedBody': '',
    },
  ];
  // Connected means only that the local core answers. Liveness says whether the
  // server passes traffic: 'ok', 'noTraffic', or null before the first check.
  final List<CatalogMap> _livenessTargets;
  final double _livenessSeconds;
  String? _liveness;
  double? _livenessAt;
  int? _livenessUplink;
  int _livenessFailures = 0;
  // The selected server and revision that last passed traffic; null when that
  // pass could not tell the server from another (_trafficIdentity).
  String? _trafficServer;
  bool _livenessBusy = false;
  // Some hosting networks' paths freeze each connection after about 16 KB, so a
  // small probe passes while pages hang. The transfer check fetches one of
  // these bodies (at least 128 KB, sent uncompressed) over one connection and
  // passes at 96 KB received. The app and the daemon pass them; a proxy built
  // without them checks no transfers.
  static const defaultTransferTargets = <CatalogMap>[
    {
      'id': 'googleapis',
      'url': 'https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.js',
    },
    {
      'id': 'cdnjs',
      'url': 'https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.js',
    },
  ];
  final List<CatalogMap> _transferTargets;
  final double _transferDelay, _transferRecheck, _transferSeconds;
  // The core's 4 s idle limit unless a test shortens it.
  final int? _transferIdleMs;
  // When the running server's next transfer check is due (null: none), the
  // uplink counter at the last one, and its stalls in a row: two make the
  // connection 'stalled'.
  double? _transferAt;
  int? _transferUplink;
  int _transferStalls = 0;
  bool _transferBusy = false, _transferNow = false;
  // Completed by a user's action to end the check _transferTick runs (see
  // _interruptTransferCheck); null while none runs.
  Completer<void>? _transferInterrupt;
  // One restart per stall episode: the server (and revision) recovery
  // restarted for a confirmed stall. A frozen network still carries small
  // exchanges, and restarting in a loop would cut those too, so it is not
  // restarted for one again until a transfer check passes, another server
  // runs or the network path changes. Moving to another server is not held.
  String? _stallRestart;
  // The path generation the running core last reported (SocketPathChanged
  // calls in it), and that core. _pathEpoch counts the changes: a liveness,
  // transfer or health result measured on an older one counts for nothing.
  Process? _pathCore;
  int? _pathGeneration;
  int _pathEpoch = 0;
  // A refresh can select a new server yet retain the old tunnel when an
  // app's target disappeared. No check on that tunnel can test the new one.
  bool get _selectionOutsideCore =>
      _state == 'connected' && !_coreRevisions.containsKey(_catalog?.selected);

  // What the connection reports: 'noTraffic' first, then a confirmed stall.
  // A pass that could not tell the server from another leaves it unchecked. A
  // provider group's core that found no member working has none, whatever the
  // small checks through it say.
  String? get _reportedLiveness => _selectionOutsideCore
      ? null
      : _coreGroupExhausted
      ? 'noTraffic'
      : _liveness != 'noTraffic' && _transferStalls >= 2
      ? 'stalled'
      : _liveness == 'ok' &&
            (_catalog == null ||
                _catalog!.selected == null ||
                _trafficServer == null ||
                _trafficServer != _trafficIdentity(_catalog!))
      ? null
      : _liveness;
  double _pathReadAt = -1000;
  final DateTime Function() _refreshClock;
  static final _platform = desktopPlatformChannel(linux: Platform.isLinux);
  late final TunnelControl control = NativeTunnelControl(
    invoke: _handleRequest,
    importListener: (listener) => _listener = listener,
    stateListener: (listener) => _stateListener = listener,
    waitingListener: (listener) => _waitingListener = listener,
  );
  ElarniDomainFfi? _domain;
  DesktopCatalog? _catalog;
  PolicyCapabilities? _policyCapabilities;
  bool _runningSnapshotDiverged = false;
  int? _runningPolicyRevision;
  String? _coreSessionId;
  String? _coreNeutralOutboundTag;
  String? _corePrimaryOutboundTag;
  CatalogMap? _policyGroupsSnapshot;
  CatalogMap? _runningPolicyManifest;
  Map<String, _PolicyGroupSlotInfo> _runningPolicySlotMap = const {};
  final PolicyRevisionLabelStore _policyRevisionLabels =
      PolicyRevisionLabelStore();
  _PolicyRepairState? _policyRepair;
  int _policyRepairToken = 0;
  bool _policyRepairBusy = false;
  final List<_PendingControlReply> _proxyPendingReplies = [];
  Process? _proxyReplyProcess;
  final List<_PendingControlReply> _vpnPendingReplies = [];
  // The last write to each process (_writeLine).
  final _writes = Expando<Future<void>>();
  int _controlReplySeq = 0;
  final List<String> _timedOutControlIds = [];
  final List<_ControlEntry> _controlQueue = [];
  bool _controlBusy = false;

  PolicyCapabilities _intersectedPolicyCapabilities() {
    final queried = _policyCapabilities;
    if (queried == null) return PolicyCapabilities.unsupported;
    final intersected = intersectReleasePolicyCapabilities(
      checkpoint: _releaseCheckpoint,
      helper: queried,
    );
    return PolicyCapabilities(
      manifest: intersected.manifest,
      selection: _releaseCheckpoint.policyGroupsEnabled ? intersected.selection : 0,
      reload: intersected.reload,
      dns: intersected.dns,
      clashGroupImport: min(
        intersected.clashGroupImport,
        _policyGroupImportReleaseCap,
      ),
    );
  }

  int _trustedPolicyGroupImportVersion() =>
      _intersectedPolicyCapabilities().clashGroupImport;

  Future<PolicyCapabilities> _queryPolicyCapabilities() async {
    _policyCapabilities ??= await RoutingPolicyBridge.queryPolicyCapabilities(
      _native,
    );
    return _intersectedPolicyCapabilities();
  }
  // A digest of what each server compiles to, by what it compiles from: the
  // route and settings it shares with other servers, then its own config. A
  // catalog edit compiles only the servers whose inputs it changed.
  final _compiledMemo = <String, Map<String, _Compiled>>{};
  var _semanticsPass = 0;
  // Whether every server of [_catalog] is known to compile (_semantics), and
  // the stamp that says so in the store. Another app, core, library, setting,
  // rule or server gives another stamp.
  bool _allCompiled = false;
  String? _compiledStamp;
  List<Object?>? _compiler;

  Future<List<Object?>?> _compilerIdentity() async {
    if (_appVersion == null) return null;
    final files = [
      for (final path in [corePath, domainPath]) await FileStat.stat(path),
    ];
    if (files.any((file) => file.type == FileSystemEntityType.notFound))
      return null;
    return [
      _appVersion,
      for (final file in files) ...[
        file.size,
        file.modified.microsecondsSinceEpoch,
      ],
    ];
  }

  final _probeTargets =
      <
        String,
        ({
          Object revision,
          Future<({CatalogMap endpoint, Future<Map?> mapping})> target,
        })
      >{};
  final _refreshBackoff = <String, ({DateTime until, int failures})>{};
  // The refresh that is due and downloads now; it holds nothing (_refreshDue).
  _Download? _download;
  // Whether a pass over what is due runs, which also waits between two items.
  static const _refreshPause = Duration(milliseconds: 250);
  bool _refreshPass = false;
  // The sweep of unused geofiles that runs, and whether one is still owed:
  // none may start while a download puts files there no profile names yet.
  Future<void>? _sweeping;
  bool _sweepOwed = false;
  // How often a tunnel began to start, came up, failed or stopped: a download
  // that broke across such a change says nothing about its provider.
  int _tunnelChanges = 0;
  // Subscriptions whose scheduled refresh met a risky answer since their last
  // update; each is announced once.
  final _reviewNoticed = <String>{};
  Future<void>? _initializing, _stopping;
  // With the Kill switch setting the core keeps its kill switch after a
  // tunnel that ended by itself and, when asked, between a restart's two
  // tunnels. _guardKept: one is in place, so no lookup is answered.
  // _guardHeld: a restart's stop kept it, and a plain stop lifts it.
  // _guardAwaitsUser: and only the user's answer does, no lookup.
  // _guardStale: this connect left a crashed helper's in place.
  // _inFlightReaped: a helper that hung or refused its stop was ended, so its
  // kill switch may be left. Until the next tunnel, Disconnect or quitting
  // looks for it.
  // _bootBlocked: Block internet until connected holds since the computer
  // started, and no tunnel has lifted it yet.
  var _guardKept = false,
      _bootBlocked = false,
      _guardHeld = false,
      _guardAwaitsUser = false,
      _guardStale = false,
      _inFlightReaped = false;
  // The addresses each server name last resolved to, for starts under a kept
  // kill switch.
  final _hostAddresses = <String, List<InternetAddress>>{};
  // When each of those answers came, by _refreshClock.
  final _hostAnswered = <String, DateTime>{};
  // Where the OS proxy was last sent, and the listener port the current start
  // could not use, with why: every Connect, start and Disconnect clears it, so
  // a later failure for another reason is not taken for this one.
  int? _proxyPort;
  ({int port, String reason})? _listenerFailure;
  // The failure the log last has a line for, and that line's seq. Retries
  // that fail the same way add none until Disconnect or a start that gets
  // past the ports.
  ({int port, String reason, int seq})? _listenerLogged;
  Future<CatalogMap>? _disconnecting;
  Future<CatalogMap>? _manualDisconnecting;
  // Completed while a quit asks: no change waits for the app's own work then.
  var _quitAsked = Completer<void>();
  Future<Process>? _process, _lease;
  // A core that waits for the first connect (_keepSpare).
  Future<Process>? _spare;
  StreamIterator<List<int>>? _leaseOutput;
  Future<int>? _leaseExit;
  Future<void> _storageQueue = Future<void>.value();
  Future<Process>? _vpnSession;
  // Runs as the reply of a switch that took place is read, before the new
  // core's first status that may follow it in the same read.
  void Function(CatalogMap data)? _vpnSwitched;
  Process? _vpnReplyProcess;
  final Set<Process> _workers = {};
  // By the revision of the geofiles their tests read.
  final Map<String, _PingPool> _pingPools = {};
  // The servers whose bulk test lost its process: their next one runs alone.
  final Set<String> _lostTests = {};
  int _pingSeq = 0;
  int _lonePings = 0;
  final List<Completer<void>> _lonePingQueue = [];
  // Each running test of the user, and the server it tests: one that is
  // cancelled leaves at once. What ends its work stands under its number.
  final Map<int, Object?> _manualTests = {};
  final Map<void Function(), int?> _manualProbeCancels = {};
  Completer<void>? _operation;
  Completer<void>? _manualProbesDone;
  int _manualProbes = 0;
  int _manualProbeSeq = 0;
  int _interruptingProbes = 0;
  late final _systemInfo = DesktopSystemInfo(
    native: _native,
    platformRequest: _platformRequest,
    elapsedMilliseconds: () => _clock.elapsedMilliseconds,
  );
  Timer? _timer, _initRetry;
  // Why the last load failed, until one succeeds: its error code, and the
  // revision of a stored catalog that decrypted but was not one ('' else).
  // storageStatus reports them; resetStorage sets that catalog aside.
  String? _initFailure;
  String _rejectedRevision = '';
  void Function(String?)? _listener;
  void Function()? _stateListener;
  void Function(bool)? _waitingListener;
  int _waitingChanges = 0;
  bool _disposed = false, _storageLost = false, _initialized = false;
  int _generation = 0;
  Process? _metricsProcess;
  CatalogMap _latestMetrics = {};
  DateTime? _metricsAt, _connectedAt;
  // Each core numbers its own lines; these keep one sequence across cores.
  final List<CatalogMap> _logs = [];
  int _logSeq = 0;
  // The running core's recent connections by key, in the order of their last
  // change; a new core (epoch) starts over. Cleared when the tunnel stops.
  int _connectionsEpoch = 0;
  final Map<int, CatalogMap> _connections = {};
  late DesktopAutomation _automation = DesktopAutomation(
    {},
    domain: _recoveryDomain,
  );
  final Stopwatch _clock = Stopwatch()..start();
  Timer? _automationTimer;
  Duration? _lastAutomationDelay;
  int _automationTicks = 0;
  bool _automationBusy = false;
  /// Delay chosen by the adaptive automation scheduler, or null when unscheduled.
  Duration? get nextAutomationDelay => _lastAutomationDelay;
  /// Number of automation timer firings since initialization.
  int get automationTicks => _automationTicks;
  /// Running core config JSON and its bound policy manifest digest, if any.
  ({String config, String? manifestDigest})? get runningCoreSnapshot =>
      _coreReady == null
      ? null
      : (
          config: _coreReady!.config,
          manifestDigest:
              _coreReady!.policyManifest?['configDigest'] as String?,
        );
  final CatalogMap _candidateFailures = {};
  int _lastAutomaticProbe = -1000;
  // Automatic probes and failover attempts, by SNI and server address.
  final _probeSpacing = ProbeSpacing();
  double get _now => _clock.elapsedMilliseconds / 1000;
  CatalogMap get _automationConfig => catalogMap(
    _catalog?.data['automation'] ??
        {
          'schemaVersion': 1,
          'enabled': false,
          'policy': 'fixed',
          'subscriptionID': '',
          'nodeIDs': [],
          'targets': [],
        },
  );
  String _currentState = 'disconnected', _revision = '';
  String? _lastReportedLiveness;
  String get _state => _currentState;
  set _state(String value) {
    if (_currentState == value) return;
    _currentState = value;
    if (value != 'disconnected' && value != 'prepared') _tunnelChanges++;
    _lastReportedLiveness = value == 'connected' ? _reportedLiveness : null;
    if (value == 'disconnected' || value == 'prepared') _otherVPNs.rest();
    if (!_disposed) {
      _stateListener?.call();
      _scheduleAutomation();
    }
  }

  void _checkLivenessChanged() {
    final current = _state == 'connected' ? _reportedLiveness : null;
    if (current == _lastReportedLiveness) return;
    _lastReportedLiveness = current;
    if (!_disposed) _stateListener?.call();
  }
  // The login of the VPN's listeners when the user set none; only probes use it.
  CatalogMap? _vpnLogin;
  // The address each server endpoint of the last prepared tunnel resolved to.
  Map<String, String> _tunnelAddresses = {};
  // The names that tunnel's servers were looked up by, with their addresses.
  // Saved with a connection under the Kill switch setting: the start after
  // this app is killed, or quits for an update, can look nothing up.
  Map<String, List<String>> _tunnelNames = {};
  // [explicitImport]: the warning came from the user's add or import, which
  // its approval finishes (D-6); a missing last success does not say so.
  final Map<
    String,
    ({
      String id,
      String format,
      List<String> chain,
      DateTime expires,
      bool explicitImport,
    })
  >
  _challenges = {};
  Future<void> _links = Future<void>.value();
  int _linkStopGeneration = 0;

  ConnectionAction? _classifyLinkAction(String value) {
    if (value.length > 4 * 1024 * 1024 ||
        utf8.encode(value).length > 4 * 1024 * 1024) {
      return null;
    }
    return ConnectionAction.decode(
      _domainRequest('classifyLinkAction', {'link': value}),
    );
  }

  Future<void> handleLinks(List<String> values) {
    // A stop link must reach the command owner while a connect link is pending.
    var classified = false;
    ConnectionAction? action;
    if (values.length == 1) {
      try {
        action = _classifyLinkAction(values.single);
        classified = true;
      } on Object {
        action = null;
      }
    }
    final generation = _linkStopGeneration;
    if (action == ConnectionAction.disconnect ||
        action == ConnectionAction.toggle && _automation.intent) {
      return _handleLinks(values, generation, classified, action);
    }
    return _links = _links.then(
      (_) => _handleLinks(values, generation, classified, action),
    );
  }

  Future<void> _handleLinks(
    List<String> values,
    int generation, [
    bool preclassified = false,
    ConnectionAction? preclassifiedAction,
  ]) async {
    String? failure;
    for (final value in values.take(16)) {
      final scheme = Uri.tryParse(value)?.scheme.toLowerCase();
      if (!{
        'elarni',
        'happ',
        'incy',
        'vless',
        'vmess',
        'trojan',
        'ss',
        'socks',
        'socks5',
        'hy2',
        'hysteria2',
        'tuic',
        'sq',
        'shadowquic',
        'vpn',
        'wireguard',
      }.contains(scheme))
        continue;
      if (_disposed) return;
      try {
        if (utf8.encode(value).length > 4 * 1024 * 1024)
          throw desktopError('import_too_large');
        final action = preclassified
            ? preclassifiedAction
            : _classifyLinkAction(value);
        if (action != null) {
          if (action == ConnectionAction.status) continue;
          final stop =
              action == ConnectionAction.disconnect ||
              action == ConnectionAction.toggle && _automation.intent;
          if (!stop &&
              {
                'connected',
                'connecting',
                'reconnecting',
                'reasserting',
              }.contains(_state))
            continue;
          if (await _confirmLink?.call(stop ? 'disconnect' : 'connect') != true)
            continue;
          if (_disposed) return;
          if (!stop) {
            _interruptTransferCheck();
            await _operation?.future;
            if (_disposed || generation != _linkStopGeneration) continue;
            if ({
              'connected',
              'connecting',
              'reconnecting',
              'reasserting',
            }.contains(_state))
              continue;
          }
          await _invoke(stop ? 'disconnect' : 'connect', {});
          continue;
        }
        final confirm = _confirmImport;
        // A link that adds nothing is refused here, before any question.
        if (confirm == null || !await confirm(await _importQuestion(value)))
          continue;
        if (_disposed) return;
        _interruptTransferCheck();
        if (_operation case final operation?) {
          _changeWaits(true);
          try {
            await operation.future;
          } finally {
            _changeWaits(false);
          }
        }
        if (_disposed) return;
        await _invoke(
          DesktopCatalog.isRoutingLink(value)
              ? 'importRouting'
              : 'importClientProfiles',
          {'content': value},
        );
      } on Object catch (error) {
        // The listener carries codes; the window words them (listenerNotice).
        failure ??=
            error is PlatformException &&
                error.code == 'no_selected_subscription'
            ? error.code
            : 'links_failed';
      }
    }
    if (!_disposed) _listener?.call(failure);
  }

  /// What [link] adds and from where, read without the network. The core
  /// reads the servers of a link that is no subscription or routing profile.
  Future<ImportQuestion> _importQuestion(String link) async {
    var reply = _domainRequest('importQuestion', {'text': link});
    if (reply['kind'] == 'link') {
      if (_policyGroupImportReleaseCap > 0) await _queryPolicyCapabilities();
      final imported = await _native('importClientProfiles', {
        'text': link,
        'policyGroupImportVersion': _trustedPolicyGroupImportVersion(),
      });
      reply = _domainRequest('importQuestion', {
        'text': link,
        'profiles': imported['profiles'],
        'directives': imported['directives'],
      });
    }
    return ImportQuestion.decode(reply);
  }

  Future<void> _takeLinks() async {
    try {
      final result = await _platformRequest('takeLinks', {});
      await handleLinks((result['links'] as List? ?? []).cast<String>());
    } on Object {
      if (!_disposed) _listener?.call('link_failed');
    }
  }

  /// The names of the networks of other VPNs that are up on this machine, for
  /// the system proxy's list of what stays direct.
  Future<List<String>> otherVPNNames() async => [
    ...((await _storage('otherVPNNames', {}))['names'] as List? ?? const [])
        .whereType<String>(),
  ];

  // The core lists the other VPNs that are up; a launch of it a minute is
  // little beside a connection, and a VPN started later is named within one.
  late final _otherVPNs = OtherVPNWatch(
    () async => otherVPNsFrom(await _storage('otherVPNs', {})),
    every: 60,
  );

  // On Windows the lease core answers storage requests, one at a time.
  Future<CatalogMap> _storage(String method, CatalogMap payload) {
    if (_catalogIO != null) return _catalogIO(method, payload);
    final reply = _storageQueue.then((_) async {
      // A lease that ended after loading (a missed reply ends it) is taken
      // again once its core exited and released the lock.
      if (_lease == null && _catalog != null && !_disposed) {
        await _leaseExit?.timeout(
          const Duration(seconds: 3),
          onTimeout: () => -1,
        );
        await _native('acquireCatalog', {});
      }
      return _native(method, payload);
    });
    _storageQueue = reply.then<void>((_) {}, onError: (Object _) {});
    return reply;
  }

  Future<void> _initialize() => _initializing ??=
      () async {
        // A run that ended without restoring the OS proxy left it pointing at
        // a closed listener, which breaks every app that follows it. A second
        // instance is refused first: the setting and its backup belong to the
        // running one.
        var recovered = false;
        Future<void> recoverProxy() async {
          if (recovered) return;
          recovered = true;
          if (await _systemProxy?.recover() case final code?)
            _listener?.call(code);
        }

        _rejectedRevision = '';
        final CatalogMap stored;
        try {
          if (_catalogIO == null) {
            // A retry after a failed load keeps the lease it already holds.
            if (_lease == null) await _native('acquireCatalog', {});
            // The lease excludes a second instance, and the load below can
            // wait on a keyring prompt.
            await recoverProxy();
          }
          stored = await _storage('loadCatalog', {});
        } on Object catch (error) {
          if (error is! PlatformException || error.code != 'storage_busy')
            await recoverProxy();
          rethrow;
        }
        await recoverProxy();
        _revision = stored['revision'] as String? ?? '';
        final document = stored['catalog'];
        _compiler ??= await _compilerIdentity();
        if (document != null) {
          final Object? pending;
          try {
            if (_policyGroupImportReleaseCap > 0 && _policyCapabilities == null) {
              await _queryPolicyCapabilities();
            }
            final envelope = catalogMap(document);
            if (envelope['version'] != 1 || envelope['committed'] is! Map)
              throw const FormatException();
            pending = envelope['pending'];
            _compiledStamp = switch (envelope['compiled']) {
              final String stamp => stamp,
              _ => null,
            };
            final portableDefaults = DesktopProxy.portableDefaults(
              _settingsPlanDomain,
            );
            _catalog = DesktopCatalog(
              catalogMap(envelope['committed']),
              _native,
              _domainRequest,
              clock: _refreshClock,
              portableDefaults: portableDefaults,
              policyGroupImportVersion: _trustedPolicyGroupImportVersion(),
              releaseCheckpoint: _releaseCheckpoint,
            )..validate();
          } on PlatformException {
            rethrow;
          } on Object {
            // Not a catalog, whatever it is: it stays on disk untouched.
            _rejectedRevision = _revision;
            throw desktopError('storage_corrupt');
          }
          final migrated = _catalog!.migrateSessionLimits();
          // The lifetime lease excludes another instance still publishing a change.
          if (migrated || pending != null)
            await _save({'version': 1, 'committed': _catalog!.data});
        } else {
          final portableDefaults = DesktopProxy.portableDefaults(
            _settingsPlanDomain,
          );
          if (_policyGroupImportReleaseCap > 0 && _policyCapabilities == null) {
            await _queryPolicyCapabilities();
          }
          _catalog = DesktopCatalog(
            DesktopCatalog.empty(portableDefaults: portableDefaults),
            _native,
            _domainRequest,
            clock: _refreshClock,
            portableDefaults: portableDefaults,
            policyGroupImportVersion: _trustedPolicyGroupImportVersion(),
            releaseCheckpoint: _releaseCheckpoint,
          );
          await _save({'version': 1, 'committed': _catalog!.data});
        }
        // A catalog from before the core named geofile originals gets them,
        // so the Routing page reads the lists without a new download.
        if (await _retireAssets() case final root?
            when _catalog!.backfillOriginals(root, Platform.pathSeparator))
          await _save({'version': 1, 'committed': _catalog!.data});
        _automation = DesktopAutomation(
          switch (_catalog!.data['automationEpisode']) {
            final Map episode => catalogMap(episode),
            _ => {},
          },
          domain: _recoveryDomain,
        );
        _automation.intent = _catalog!.data['connectionIntent'] == true;
        try {
          DesktopAutomation.validate(_automationConfig, _catalog!);
          if (!_automation.intent || _catalog!.selected == null) {
            _automation.status = 'intentRequired';
          } else if (unattended && _automation.intent) {
            _automation.rearm(_now);
          }
        } on Object {
          _automation.intent = false;
          _automation.status = 'unreadableConfiguration';
        }
        // Before links, refreshes or recovery resolve names.
        if (Platform.isWindows || Platform.isLinux) await _settleLeftGuard();
        _initFailure = null;
        _rejectedRevision = '';
        if (!_disposed) {
          if ((Platform.isWindows || Platform.isLinux) && _platformIO == null) {
            _platform.setMethodCallHandler((call) async {
              if (call.method == 'linksAvailable') unawaited(_takeLinks());
              if (call.method == 'sleepChanged')
                unawaited(handleSleep(call.arguments == true));
            });
            scheduleMicrotask(() => unawaited(_takeLinks()));
          }
          // A block kept from an earlier run is reported as one a lost tunnel
          // left, with its Reconnect and Lift block, until the reconnect.
          _state = _guardKept
              ? 'failed'
              : _catalog!.selected == null
              ? 'disconnected'
              : 'prepared';
          _timer = Timer.periodic(
            _refreshInterval,
            (_) => unawaited(_refreshDue()),
          );
          _initialized = true;
          if (_spareCore) _keepSpare();
          _scheduleAutomation();
          _wifiTimer = Timer.periodic(
            _wifiInterval,
            (_) => unawaited(_wifiTick()),
          );
        }
      }().onError<Object>((error, stack) {
        _failInitialization(error);
        Error.throwWithStackTrace(error, stack);
      });

  // A locked keyring or busy store at login must not need an app restart, but
  // the UI's 1 Hz polling must not respawn the core or re-prompt every second.
  void _failInitialization(Object error) {
    _initFailure = error is PlatformException ? error.code : 'operation_failed';
    _initRetry = Timer(const Duration(seconds: 10), () => _initializing = null);
  }

  // Only a catalog that cannot be read again is reset, never a busy store or
  // a locked keyring that a retry or an unlock may still open.
  bool get _resettable => !_storageLost && _initFailure == 'storage_corrupt';

  CatalogMap _storageStatus() {
    final code = _storageLost ? 'storage_unavailable' : _initFailure;
    return {'code': code, 'resettable': _resettable};
  }

  // Sets the unreadable catalog aside in its folder, never deleting it, and
  // loads again, which starts an empty catalog. The reset stands in for the
  // load until that load ends, so neither a retry nor another command reads
  // the store between the two.
  Future<CatalogMap> _resetStorage() async {
    // A load in flight decides whether the store is still unreadable.
    await _initializing?.then<void>((_) {}, onError: (Object _) {});
    if (_disposed) throw desktopError('cancelled');
    if (!_resettable) throw desktopError('busy');
    _initRetry?.cancel();
    final rejected = _rejectedRevision;
    final reset = () async {
      final CatalogMap aside;
      try {
        // The lease of the failed load, or a new one if its core exited.
        if (_catalogIO == null && _lease == null)
          await _native('acquireCatalog', {});
        aside = await _storage('setAsideCatalog', {'revision': rejected});
      } on Object catch (error) {
        _failInitialization(error);
        rethrow;
      }
      _initializing = null;
      await _initialize();
      return <String, Object?>{
        'setAside': aside['setAside'] == true,
        'name': aside['name'] is String ? aside['name'] : null,
        'state': _state,
      };
    }();
    _initializing = reset;
    return reset;
  }

  /// Removes asset revisions no route uses; the asset folder, or null when
  /// the core did not answer.
  Future<String?> _retireAssets() async {
    if (!(Platform.isWindows || Platform.isLinux) ||
        _storageLost ||
        _disposed ||
        _catalog == null ||
        _download?.files == true)
      return null;
    _sweepOwed = false;
    try {
      final sweep = _native('retireRoutingAssets', {
        'keep': _catalog!.routes
            .map((route) => route['assetRevision'])
            .whereType<String>()
            .toSet()
            .toList(),
      });
      _sweeping = sweep.then((_) {}, onError: (Object _) {});
      final result = await sweep;
      return switch (result['root']) {
        final String root when root.isNotEmpty => root,
        _ => null,
      };
    } on Object {
      /* Retry reclamation at the next publication or relaunch. */
      return null;
    }
  }

  // [stamp]: of the servers in [document], when it is not that of the catalog
  // in use. [unsettled]: the save failed, and the store does not say whether it
  // holds [document].
  Future<void> _save(
    CatalogMap document, {
    String? stamp,
    void Function()? unsettled,
  }) async {
    if (_storageLost) throw desktopError('storage_unavailable');
    if (stamp ?? _compiledStamp case final compiled?)
      document = {...document, 'compiled': compiled};
    try {
      final saved = await _storage('saveCatalog', {
        'revision': _revision,
        'catalog': document,
      });
      _revision = saved['revision']! as String;
    } on Object {
      // Resolve a lost acknowledgement after atomic replacement by reading the
      // authoritative store, before attempting any compensating publication.
      final CatalogMap actual;
      try {
        actual = await _storage('loadCatalog', {});
      } on Object {
        unsettled?.call();
        rethrow;
      }
      if (jsonEncode(actual['catalog']) != jsonEncode(document)) rethrow;
      _revision = actual['revision']! as String;
    }
  }

  // Each server with what it compiles from besides its own config: the route
  // and settings it shares with other servers. A server that is not compiled
  // has neither; `error` is a per-app server that is gone, which fails the
  // connect, not every catalog change. [checking]: the inputs that tell
  // whether the compiler refuses a server (N-7): hidden servers too, and
  // where a per-app server is gone or the policy cannot be resolved, the
  // context without it, which still refuses a server's own config.
  static Iterable<_CompileInput> _compileInputs(
    DesktopCatalog catalog, {
    bool checking = false,
  }) sync* {
    final settings = catalog.settings, assignments = catalog.assignments;
    final routes = {for (final route in catalog.routes) route['id']: route};
    final contexts = <String, ({CatalogMap? context, String? error})>{};
    for (final source in catalog.sources) {
      final routeID = assignments[source['id']];
      late final routing = routeID == null
          ? null
          : routes[routeID] ?? (throw desktopError('invalid_routing'));
      late final assetRevision = routing?['enabled'] == true
          ? routing!['assetRevision']
          : null;
      late final depKey =
          routing?['enabled'] == true && routing?['policy'] is Map
          ? computeCompiledDependencyKey(
              route: routing,
              policyGroups: catalog.policyGroups,
              sources: catalog.sources,
            )
          : '';
      for (final node in [
        ...catalogList(source['nodes']),
        if (checking) ...catalogList(source['hiddenNodes'] ?? const []),
      ]) {
        final preference = node['ipPreference'] as String?;
        final shared = node['format'] != 'xrayProfile'
            ? (context: null, error: null)
            : contexts['$routeID $preference'] ??= () {
                try {
                  final context = _compileContext(
                    catalog,
                    routing,
                    settings,
                    nodeIpPreference: preference,
                  );
                  final chained = DesktopCatalog.chainedPerAppTargets(
                    catalogList(
                      catalogMap(context['runtime'])['perAppTargets'],
                    ),
                    domain: catalog.domain,
                  );
                  if (chained.isNotEmpty) {
                    throw desktopError(
                      'per_app_target_chained',
                      missing: chained,
                    );
                  }
                  return (context: context, error: null);
                } on PlatformException catch (error) {
                  final isPerApp =
                      error.code == 'per_app_target_missing' ||
                      error.code == 'per_app_target_chained';
                  final isPolicy = policyErrorCodes.contains(error.code);
                  if (!isPerApp && !isPolicy) rethrow;
                  if (checking) {
                    return (
                      context: _compileContext(
                        catalog,
                        isPolicy ? null : routing,
                        settings.copyWith(perAppMode: 'off'),
                        nodeIpPreference: preference,
                      ),
                      error: null,
                    );
                  }
                  return (context: null, error: error.code);
                }
              }();
        yield (
          node: node,
          assetRevision: assetRevision,
          context: shared.context,
          error: shared.error,
          dependencyKey: depKey,
        );
      }
    }
  }

  // Compiles and config preparation carry the routing model and can stall
  // frames, so they run on worker isolates with their own native handle.
  // Static entry points keep each sent closure free of DesktopProxy state.
  static Future<CatalogMap> _domainOff(
    String path,
    String operation,
    CatalogMap payload,
  ) => Isolate.run(
    () => _withDomain(path, (request) => request(operation, payload)),
  );

  // The servers among [nodeIds] with a digest of what each compiles to. The
  // first one that is refused, in the catalog's order, fails them all.
  static Future<Map<String, String>> _digestsOff(
    String path,
    CompileSource source,
    Set<String> nodeIds,
  ) => Isolate.run(
    () => _withDomain(
      path,
      (request) => {
        for (final MapEntry(:key, :value) in _compileAll(
          request,
          _compileInputs(_workerCatalog(source, request)),
          nodeIds,
        ).entries)
          key: value is String ? value : throw value,
      },
    ),
  );

  // The servers among [nodeIds] that the compiler refuses, each with its code,
  // hidden ones and those whose per-app server is gone included (see
  // _compileInputs).
  static Future<Map<String, String>> _refusedOff(
    String path,
    CompileSource source,
    Set<String> nodeIds,
  ) => Isolate.run(
    () => _withDomain(path, (request) {
      final refused = <String, String>{};
      for (final MapEntry(:key, :value) in _compileAll(
        request,
        _compileInputs(_workerCatalog(source, request), checking: true),
        nodeIds,
      ).entries) {
        if (value is! PlatformException) continue;
        if (!compilerRefused(value)) throw value;
        refused[key] = value.code;
      }
      return refused;
    }),
  );

  // How many servers one request compiles.
  static const _compileBatch = 256;

  // What the compiler makes of each server of [inputs] among [nodeIds], in
  // their order: a digest of its config, or the PlatformException that refuses
  // it. Servers with one context are compiled together.
  static Map<String, Object> _compileAll(
    DomainRequest request,
    Iterable<_CompileInput> inputs,
    Set<String> nodeIds,
  ) {
    final results = <String, Object>{};
    final groups = Map<CatalogMap, List<CatalogMap>>.identity();
    for (final (:node, assetRevision: _, :context, error: _, dependencyKey: _)
        in inputs) {
      final id = node['id']! as String;
      if (context == null || !nodeIds.contains(id)) continue;
      results[id] = ''; // Its place in the order.
      (groups[context] ??= []).add(node);
    }
    for (final MapEntry(key: context, value: nodes) in groups.entries) {
      for (var at = 0; at < nodes.length; at += _compileBatch) {
        final batch = nodes.skip(at).take(_compileBatch).toList();
        for (final (index, result)
            in _compileTogether(request, context, batch).indexed) {
          results[batch[index]['id']! as String] = result;
        }
      }
    }
    return results;
  }

  static List<Object> _compileTogether(
    DomainRequest request,
    CatalogMap context,
    List<CatalogMap> nodes,
  ) {
    // The rules of a policy name servers, so nothing is shared.
    if (context['policyVersion'] == null) {
      try {
        final reply = request('compileDigests', {
          'shared': context,
          'profiles': [for (final node in nodes) node['config']],
        });
        return [
          for (final server in catalogList(reply['servers']))
            server['digest'] ??
                _named(
                  request,
                  context,
                  _domainError(
                    'compileProfile',
                    ElarniDomainFfi.failure(
                      server['status']! as int,
                      catalogMap(server['error'] ?? const {}),
                    ),
                  ),
                ),
        ];
      } on PlatformException {
        // One server can fail the whole request, such as one nested too deep
        // to read: the others are compiled without it.
        if (nodes.length > 1) {
          final half = nodes.length ~/ 2;
          return [
            ..._compileTogether(request, context, nodes.sublist(0, half)),
            ..._compileTogether(request, context, nodes.sublist(half)),
          ];
        }
      }
    }
    return [
      for (final node in nodes)
        () {
          try {
            // Display names are left out, as in a server's identity, so a
            // provider renaming a server does not make it another one.
            final config = DesktopCatalog.identity(
              jsonDecode(_compileIn(request, context, node)),
            );
            return sha256.convert(utf8.encode(config)).toString();
          } on PlatformException catch (error) {
            return error;
          }
        }(),
    ];
  }

  // The config of a tunnel whose core may move to [backups] by itself, and
  // under "failover" what the compiler made of them (corePlan reads it), plus
  // any compiled PolicyManifest and host-private policy slot map.
  static Future<CatalogMap> _compileTunnelOff(
    String path,
    CompileSource source,
    String nodeId,
    List<String> backups,
    bool probe,
  ) => Isolate.run(
    () => _withDomain(path, (request) {
      final catalog = _workerCatalog(source, request);
      return _compileWith(
        request,
        catalog,
        catalog.node(nodeId),
        backups: backups,
        probe: probe,
      );
    }),
  );

  // What profileEndpoints says of the config [nodeId] compiles to. One worker
  // does both: a config can hold a route of megabytes, which nobody else reads.
  static Future<CatalogMap> _compiledEndpointsOff(
    String path,
    CompileSource source,
    String nodeId,
  ) => Isolate.run(
    () => _withDomain(path, (request) {
      final catalog = _workerCatalog(source, request);
      final compiled = _compileWith(request, catalog, catalog.node(nodeId));
      return request(
        'profileEndpoints',
        _endpointsOf(
          compiled['configUtf8']! as String,
          compiled['policyManifest'],
        ),
      );
    }),
  );

  static CatalogMap _endpointsOf(String config, Object? policyManifest) =>
      policyManifest is Map
      ? {'configUtf8': config, 'policyManifest': policyManifest}
      : {'config': jsonDecode(config)};

  static DesktopCatalog _workerCatalog(
    CompileSource source,
    DomainRequest request,
  ) => DesktopCatalog(
    source.data,
    (_, _) => throw StateError('Compile workers make no platform calls.'),
    request,
    portableDefaults:
        source.portableDefaults ?? DesktopProxy.portableDefaults(request),
    policyGroupImportVersion: source.policyGroupImportVersion,
    releaseCheckpoint: source.releaseCheckpoint,
  );

  static T _withDomain<T>(String path, T Function(DomainRequest) work) {
    final ElarniDomainFfi domain;
    try {
      domain = ElarniDomainFfi.openLibrary(path);
    } on Object {
      throw desktopError('native_unavailable');
    }
    try {
      return work(
        (operation, payload) => _requestWith(domain, operation, payload),
      );
    } finally {
      domain.dispose();
    }
  }

  static CatalogMap _requestWith(
    ElarniDomainFfi domain,
    String operation,
    CatalogMap payload,
  ) {
    try {
      return domain.request({
        'schemaVersion': 1,
        'operation': operation,
        'payload': payload,
      });
    } on Object catch (error) {
      throw _domainError(operation, error);
    }
  }

  static PlatformException _domainError(String operation, Object error) =>
      desktopError(
        error is PerAppTargetChained
            ? 'per_app_target_chained'
            : domainFailureCode(operation, error),
      );

  static TunnelSettings _nodeSettings(
    DesktopCatalog catalog,
    CatalogMap node,
  ) => _preferring(catalog.settings, node['ipPreference'] as String?);

  static TunnelSettings _preferring(
    TunnelSettings settings,
    String? preference,
  ) => preference == null
      ? settings
      : settings.copyWith(
          preferredIP: preference,
          profilePreferredIP: preference,
        );

  // The compiler's whole reply. [backups] stand behind the server, each as
  // the tunnel its own start would compile (DesktopAutomation.coreCandidates);
  // only a tunnel's config has them.
  static CatalogMap _compileWith(
    DomainRequest request,
    DesktopCatalog catalog,
    CatalogMap node, {
    List<String> backups = const [],
    bool probe = false,
  }) {
    final source = catalog.sources.firstWhere(
      (source) =>
          catalogList(source['nodes']).any((item) => item['id'] == node['id']),
    );
    final routeID = catalog.assignments[source['id']];
    final route = routeID == null ? null : catalog.route(routeID as String);
    final built = _compileContextWithSlots(
      catalog,
      route,
      catalog.settings,
      nodeIpPreference: node['ipPreference'] as String?,
      backups: backups,
      probe: probe,
    );
    // Whose choice it is when the tunnel sends everything Direct: a tunnel
    // is asked for `serverUse`. The routing profile is the user's when they
    // assigned it, and it is not the provider's or they edited it: a refresh
    // rewrites the provider's own.
    final choices = {
      'routing':
          route != null &&
          source['manualRouting'] == true &&
          (route['providerSubscriptionId'] == null || route['edited'] == true),
      'groups': node['groupOverrides'] ?? const <String, Object?>{},
    };
    return {
      ..._compileReply(request, {...built.context, 'choices': choices}, node),
      if (built.plan case final plan?) 'policyGroupSlots': plan['groupIds'],
    };
  }

  static String _compileIn(
    DomainRequest request,
    CatalogMap context,
    CatalogMap node,
  ) => _compileReply(request, context, node)['configUtf8']! as String;

  // The compiler turns on the counters the tunnel reads.
  static CatalogMap _compileReply(
    DomainRequest request,
    CatalogMap context,
    CatalogMap node,
  ) {
    try {
      final reply = request('compileProfile', {
        ...context,
        'profile': node['config'],
      });
      if (context['policyVersion'] != null) {
        assertPolicyVersion(reply);
      }
      return reply;
    } on PlatformException catch (error) {
      if (error.code != 'per_app_target_chained') rethrow;
      throw _named(request, context, error);
    }
  }

  // The compiler refuses a chained per-app server without naming its rules, so
  // they are named here.
  static PlatformException _named(
    DomainRequest request,
    CatalogMap context,
    PlatformException refusal,
  ) => refusal.code != 'per_app_target_chained'
      ? refusal
      : desktopError(
          'per_app_target_chained',
          missing: DesktopCatalog.chainedPerAppTargets(
            catalogList(catalogMap(context['runtime'])['perAppTargets']),
            domain: request,
          ),
        );

  // Pure-Dart tests that pass a placeholder [domainPath] without [domainSync]
  // ask recoveryDomainOverride, which is always null in production.
  DomainRequest get _settingsPlanDomain =>
      _domainSync == null &&
          recoveryDomainOverride != null &&
          !File(domainPath).existsSync()
      ? recoveryDomainOverride!
      : _domainRequest;

  /// Calls `settingsPlan` through [domain] and enforces `schemaVersion == 1`.
  static CatalogMap settingsPlanRequest(
    DomainRequest domain,
    CatalogMap payload,
  ) {
    final reply = domain('settingsPlan', payload);
    final version = reply['schemaVersion'];
    if (version is! int || version != 1) {
      throw desktopError('native_unavailable');
    }
    return reply;
  }

  /// Portable settings defaults from Rust `settingsPlan(op: "defaults")`.
  static CatalogMap portableDefaults(DomainRequest domain) =>
      settingsPlanRequest(domain, const {'op': 'defaults'});

  /// Migrates legacy saved probe modes (such as `activeProxy` -> `proxy`) via
  /// Rust `settingsPlan`, returning [fallback] for absent or invalid values.
  static String migrateProbeMode(
    Object? raw,
    DomainRequest domain, {
    String fallback = 'tcp',
  }) {
    if (raw is! String) return fallback;
    final reply = settingsPlanRequest(domain, {
      'op': 'validate',
      'platform':
          (Platform.isMacOS
              ? 'macos'
              : Platform.isLinux
              ? 'linux'
              : 'windows'),
      'settings': {'probeMode': raw},
      'hasCredentials': false,
      'initialLoad': true,
    });
    if (reply['ok'] != true) return fallback;
    final mode = catalogMap(reply['normalized'])['probeMode'];
    return mode is String ? mode : fallback;
  }

  /// Exposes [_compileWith] for contract tests covering policy compilation.
  static CatalogMap compileProfileForTest(
    DomainRequest request,
    DesktopCatalog catalog,
    CatalogMap node, {
    List<String> backups = const [],
  }) => _compileWith(request, catalog, node, backups: backups);

  // Everything a compile takes besides the server's own config.
  static CatalogMap _compileContext(
    DesktopCatalog catalog,
    CatalogMap? routing,
    TunnelSettings nodeSettings, {
    String? nodeIpPreference,
  }) => _compileContextWithSlots(
    catalog,
    routing,
    nodeSettings,
    nodeIpPreference: nodeIpPreference,
  ).context;

  // With the plan of its policies (RoutingPolicyBridge.policyPlan), if it or
  // one of its [backups] has any.
  static ({CatalogMap context, CatalogMap? plan}) _compileContextWithSlots(
    DesktopCatalog catalog,
    CatalogMap? routing,
    TunnelSettings nodeSettings, {
    String? nodeIpPreference,
    List<String> backups = const [],
    bool probe = false,
  }) {
    final settings = nodeSettings.listeners;
    final plan = settingsPlanRequest(catalog.domain, {
      'op': 'runtime',
      'platform': Platform.isLinux ? 'linux' : 'windows',
      'settings': settings.portableMap(),
      if (nodeIpPreference != null) 'nodeIpPreference': nodeIpPreference,
    });
    final own = routing?['enabled'] == true ? routing : null;
    final planned = [
      own,
      for (final route in DesktopAutomation.backupPolicies(catalog, backups))
        if (route['id'] != own?['id']) route,
    ];
    final policies = planned.length == 1 && own?['policy'] is! Map
        ? null
        : RoutingPolicyBridge.policyPlan(
            catalog.domain,
            planned,
            catalog.policyGroups,
          );
    final routesV2 = <Object?, Object?>{};
    for (final (index, route) in catalogList(policies?['routes']).indexed) {
      if (planned[index]?['policy'] is Map &&
          (route['missingManagedSources']! as List).isNotEmpty) {
        throw desktopError('policy_assets_missing');
      }
      routesV2[planned[index]?['id']] = route['routesV2'];
    }
    return (
      context: {
        if (policies != null ||
            catalog.policyGroupImportVersion > policyGroupImportDisabled) ...{
          'policyVersion': routingPolicyVersion,
          'policyGroupImportVersion': catalog.policyGroupImportVersion,
        },
        if (policies != null)
          'routesV2': routesV2[own?['id']]
        else if (own?['routeModel'] case final model?)
          'routes': model,
        'socksPort': settings.socksPort,
        'packetBackend': settings.xrayTunEnabled
            ? 'xrayTun'
            : 'nativeTun2Proxy',
        'tunMtu': 1500,
        if (plan['profilePreferredIp'] case final String preferredIp)
          'preferredIp': preferredIp,
        'runtime': {
          ...catalogMap(plan['compilerRuntime']),
          if (settings.inboundAuthEnabled)
            'inboundAuth': catalog.data['inboundCredentials'],
          if (probe) 'probe': true,
          'perAppMode': settings.perAppMode,
          'perAppProcesses': settings.perAppProcesses,
          'perAppTargets': catalog.perAppTargets(settings),
          if (policies != null)
            'policyRouting': _policyRouting(catalog, policies),
          if (backups.isNotEmpty)
            'failoverCandidates': DesktopAutomation.coreCandidates(
              catalog,
              backups,
              own: own,
              routesV2: routesV2,
            ),
        },
      },
      plan: policies,
    );
  }

  // The servers and groups of [plan] as the compiler takes them.
  static CatalogMap _policyRouting(DesktopCatalog catalog, CatalogMap plan) {
    final nodes = {
      for (final source in catalog.sources)
        for (final node in catalogList(source['nodes']))
          (source['id'], node['id']): node,
    };
    return {
      'version': routingPolicyVersion,
      'revision': catalog.revision,
      'budgetClass': 'desktop',
      'servers': [
        for (final (slot, server) in catalogList(plan['servers']).indexed)
          if (nodes[(server['subscriptionId'], server['nodeId'])]
              case final node?)
            {
              'slot': slot,
              'server': node['config'],
              if (node['ipPreference'] case final String preference
                  when preference != 'inherit')
                'preferredIp': preference,
            }
          else
            throw desktopError('policy_reference_missing'),
      ],
      'groups': plan['groups'],
    };
  }

  static CatalogMap _runtimeAssets(DesktopCatalog catalog, {String? nodeId}) {
    nodeId ??= catalog.selected;
    if (nodeId == null) return {};
    final source = catalog.sources.firstWhere(
      (source) =>
          catalogList(source['nodes']).any((node) => node['id'] == nodeId),
    );
    final id = catalog.assignments[source['id']];
    if (id == null) return {};
    final route = catalog.route(id as String);
    return route['enabled'] == true && route['assetRevision'] != null
        ? {'assetRevision': route['assetRevision']}
        : {};
  }

  bool _stale(int generation, [int? manualProbe]) =>
      _disposed || generation != _generation || manualProbe != null && !_manualTests.containsKey(manualProbe);
  void _checkGeneration(int generation, [int? manualProbe]) {
    if (_stale(generation, manualProbe)) throw desktopError('cancelled');
  }
  void _killWorkers() {
    for (final worker in _workers.toList()) worker.kill();
    for (final cancel in _manualProbeCancels.keys.toList()) cancel();
  }

  Future<void> handleSleep(bool sleeping) async {
    _automation.sleepChanged(sleeping, _now);
    if (sleeping) {
      _cancelCamera?.call();
      // Cancel probes even when the connection is allowed to remain up.
      _generation++;
      _policyRepairToken++;
      _killWorkers();
      if (_catalog?.settings.disconnectOnSleep == true) {
        final existing = _disconnecting;
        if (existing != null) {
          await existing.catchError((Object _) => <String, Object?>{});
        } else {
          Future<CatalogMap>? task;
          task = () async {
            await _disconnect();
            return <String, Object?>{'state': _state};
          }().whenComplete(() {
            if (_disconnecting == task) _disconnecting = null;
          });
          _disconnecting = task;
          await task;
        }
      } else {
        // Keep F3 repair alive for the retained session across sleep (including
        // missed-wake fallback) while invalidating pre-sleep in-flight lookups.
        final repair = _policyRepair;
        if (repair != null &&
            _state == 'connected' &&
            _coreSessionId == repair.sessionId) {
          repair.generation = _generation;
        }
      }
      if (_automation.sleeping) _automation.status = 'sleeping';
    } else {
      // System wake: invalidate any pre-sleep F3 repair lookups, rearm the
      // retained session to the post-wake generation, and retry now.
      _policyRepairToken++;
      final repair = _policyRepair;
      if (repair != null &&
          _state == 'connected' &&
          _coreSessionId == repair.sessionId) {
        repair.generation = _generation;
        repair.failures = 0;
        repair.nextRetryAt = _now;
      }
    }
    _scheduleAutomation();
  }

  static const _minAutomationDelay = Duration(seconds: 1);
  static const _maxAutomationDelay = Duration(seconds: 30);

  void _scheduleAutomation() {
    _automationTimer?.cancel();
    _automationTimer = null;
    _lastAutomationDelay = null;
    if (_disposed || !_initialized || _catalog == null) return;
    final delay = _nextAutomationDelay();
    _lastAutomationDelay = delay;
    _automationTimer = Timer(delay, _runAutomationTick);
  }

  void _runAutomationTick() {
    if (_disposed) return;
    _automationTimer = null;
    _automationTicks++;
    unawaited(_policyRepairTick());
    if (!_selectionOutsideCore) {
      unawaited(_automationTick());
      unawaited(_livenessTick());
      unawaited(_transferTick());
    } else if (_coreFollowPending) {
      unawaited(_followCore());
    }
    unawaited(_syncSystemProxy());
    unawaited(_otherVPNTick());
    _scheduleAutomation();
  }

  bool get _coreFollowPending {
    final active = _coreNodes[_coreStatus?['active']];
    return _state == 'connected' &&
        active != null &&
        active != _catalog?.selected &&
        !_followingCore &&
        !_coreGroup;
  }

  Duration _nextAutomationDelay() {
    final now = _now, catalog = _catalog;
    if (catalog == null || _storageLost) return _maxAutomationDelay;
    double? earliest;
    void consider(double? at) {
      if (at != null && (earliest == null || at < earliest!)) earliest = at;
    }

    if (_coreFollowPending) consider(now);
    final checkable = !_selectionOutsideCore;
    if (checkable && !_automationBusy && _automation.intent && catalog.selected != null) {
      if (_automation.sleeping) {
        // stillSleeping counts 60 ticks as a 1-minute missed-wake fallback.
        consider(now);
      } else {
        final enabled = _automationConfig['enabled'] == true;
        final dead =
            _coreGroupExhausted ||
            _state == 'connected' &&
                !_coreSelecting &&
                _livenessFailures >= 2 &&
                _trafficServer == _ProxyAutomation._serverRevision(catalog);
        if (!enabled && _state == 'connected' && !dead) {
          if (_liveness == 'ok' && _automation.recovering) consider(now);
        } else {
          consider(!_automation.online ? now : _pathReadAt + 5);
          if (_automation.online) {
            if (_automation.exhausted && unattended)
              consider(_automation.unattendedRearmAt ?? now);
            if ((_state != 'connected' || dead) && _automation.retryAt == null)
              consider(now);
            consider(_automation.retryAt);
            if (_automation.retryAt == null) consider(_automation.healthAt);
          }
        }
      }
    }
    if (checkable && _state == 'connected' && !_livenessBusy)
      consider(_livenessAt == null ? now : _livenessAt! + _livenessSeconds);
    if (checkable &&
        _state == 'connected' &&
        !_coreSelecting &&
        !_transferBusy &&
        _transferTargets.isNotEmpty &&
        _transferAt != null)
      consider(_transferNow ? now : _transferAt);
    if ((Platform.isWindows || Platform.isLinux) &&
        _state == 'connected' &&
        catalog.settings.xrayTunEnabled)
      consider(_otherVPNs.nextCheck ?? now);
    if (_systemProxy?.nextSyncDelay(_wantedSystemProxyPort()) case final delay?)
      consider(now + delay.inMilliseconds / 1000);
    if (_state == 'connected' && !_policyRepairBusy) {
      if (_policyRepair case final repair?
          when repair.unresolvedPaths.isNotEmpty) {
        consider(repair.nextRetryAt);
      }
    }
    if (earliest == null) return _maxAutomationDelay;
    final minDelayMs = min(
      _minAutomationDelay.inMilliseconds,
      max(10, _policyRepairBaseBackoff.inMilliseconds),
    );
    final remainingMs = ((earliest! - now) * 1000).ceil();
    final targetMs = remainingMs > 0 ? remainingMs + 15 : remainingMs;
    return Duration(
      milliseconds: targetMs.clamp(
        minDelayMs,
        _maxAutomationDelay.inMilliseconds,
      ),
    );
  }

  /// Whether a quit now asks the window: a change that waits for the app's own
  /// work, or comes meanwhile, is refused as busy, so that the quit does not
  /// wait for that work.
  void quitAsks(bool asking) {
    if (asking == _quitAsked.isCompleted) return;
    if (asking) {
      _quitAsked.complete();
    } else {
      _quitAsked = Completer<void>();
    }
  }

  /// Puts the user's proxy setting back. A quit waits for [dispose] only so
  /// long, and the OS proxy must not outlive its listener.
  Future<void> releaseSystemProxy() {
    _proxyReleased = true;
    return _proxyRelease ??= _syncSystemProxy(force: true, bypassDisposed: true);
  }

  // The OS proxy follows a running System proxy session, restarts included:
  // a server switch, a settings change or failover keeps it on the listener,
  // so apps that follow it never go direct in between. A first start points
  // it only once its listener is up. Any other state gives the user's own
  // setting back. No elevated helper runs in this mode, so its kill switch is
  // the setting itself: it stays on the listener, closed or not, while the
  // session is down against the user's wish. Apps that follow the setting
  // then get no connection instead of a direct one, until a reconnect, a
  // disconnect or a quit.
  Future<void> _syncSystemProxy({
    bool force = false,
    bool bypassDisposed = false,
  }) async {
    // Once dispose has begun, releaseSystemProxy already owns proxy restoration;
    // avoid chaining _disconnect or unwinding connect ops behind a hung queue.
    if (_disposed && !bypassDisposed || _systemProxy == null) return;
    final code = await _systemProxy.sync(_proxyPort = _wantedSystemProxyPort(), force: force);
    _scheduleAutomation();
    if (code != null) _listener?.call(code);
  }

  int? _wantedSystemProxyPort() {
    final settings = _catalog?.settings;
    final wanted =
        !_disposed &&
        !_proxyReleased &&
        settings != null &&
        settings.systemProxy &&
        switch (_state) {
          'connected' || 'reconnecting' || 'reasserting' => true,
          // Set only by a session that was up: a restart keeps the setting.
          // The catalog is the running one until the restart succeeds, so the
          // port is the one Elarni's listener had.
          'connecting' => _proxyPort != null,
          // Never a port another program holds: the setting would hand it
          // this user's traffic.
          'failed' => settings.blockWithoutVPN && _listenerFailure == null,
          _ => false,
        };
    return wanted ? settings.httpPort : null;
  }

  // Another VPN that cannot work beside this connection is named to the user:
  // any with the kill switch on, and one that also takes all traffic. Only
  // VPN mode has an adapter and a block of its own to collide with.
  Future<void> _otherVPNTick() async {
    final settings = _catalog?.settings;
    if (_disposed ||
        settings == null ||
        !(Platform.isWindows || Platform.isLinux))
      return;
    if (_state != 'connected' || !settings.xrayTunEnabled) {
      // A connection that restarts by itself is still the same one to its
      // user, so only one that ended is checked afresh.
      if (_state == 'disconnected' ||
          _state == 'prepared' ||
          !settings.xrayTunEnabled)
        _otherVPNs.rest();
      return;
    }
    final code = await _otherVPNs.check(
      _now,
      killSwitch: settings.blockWithoutVPN,
    );
    _scheduleAutomation();
    if (code != null && !_disposed && _state == 'connected')
      _listener?.call(code);
  }

  CatalogMap _recoveryDomain(String operation, CatalogMap payload) {
    if (_domainSync case final fn?) {
      final reply = fn(operation, payload);
      if (reply.isNotEmpty || recoveryDomainOverride == null) return reply;
    }
    if (recoveryDomainOverride case final override?) {
      return override(operation, payload);
    }
    return _domainRequest(operation, payload);
  }

  /// Ends the connection and the helpers. With the kill switch on, the
  /// helper lifts its block first; [keepBlock] (a quit for an update)
  /// leaves it in place until the new build connects.
  Future<void> dispose({bool keepBlock = false}) async {
    if (_disposed) return;
    // Commands are refused from here on; only this stop still reaches the helper.
    _disposed = true;
    _timer?.cancel();
    _initRetry?.cancel();
    _automationTimer?.cancel();
    _lastAutomationDelay = null;
    _wifiTimer?.cancel();
    _listener = null;
    _stateListener = null;
    if (_waitingChanges > 0) _waitingListener?.call(false);
    _waitingListener = null;
    // Start proxy restoration if quitDesktop did not already start one, without
    // letting a hung OS proxy subprocess starve VPN/helper teardown.
    final proxyRelease = _proxyReleased ? null : releaseSystemProxy();
    try {
      await _disconnect(release: !keepBlock, syncProxy: false);
      try {
        await _initializing;
      } on Object {
        /* Preserve unreadable storage. */
      }
      await _reap(_spare);
      await _reap(_lease);
      await _reap(_vpnSession);
      _vpnSession = null;
      _lease = null;
      _catalog = null;
      _challenges.clear();
      _domain?.dispose();
      _domain = null;
    } finally {
      if (proxyRelease != null) {
        try {
          await proxyRelease.timeout(_helperExitGrace);
        } on Object {
          // A hung OS proxy tool must not keep dispose from finishing after
          // VPN cleanup has already completed.
        }
      }
    }
  }
}

/// Whether compiling a server failed for the server or its routing policy, not
/// for what the app asked.
bool compilerRefused(PlatformException error) =>
    error.code == 'unsupported_profile' ||
    policyErrorCodes.contains(error.code);

/// The code a failed shared-code [operation] surfaces as. A feed whose every
/// server the compiler refused fails like one refused server; any other failed
/// merge is a request this app built wrong (duplicate IDs, say), which must not
/// read as the provider's answer and wait its interval (review #18).
String domainFailureCode(String operation, Object error) {
  if (error case ElarniDomainFailure(
    :final code?,
  ) when policyErrorCodes.contains(code) || code == 'invalid_backup') {
    return code;
  }
  return switch (operation) {
    'routingPolicyImpact' ||
    'reconcileRoutingPolicy' ||
    'routingPolicyBudget' ||
    'policyLiveStatus' ||
    'exportRoutingProfile' => 'policy_invalid',
    'sanitizeCatalogBackupV2' || 'validateCatalogBackupV2' => 'invalid_backup',
    'compileProfile' => 'unsupported_profile',
    'subscriptionMerge' =>
      error is ElarniDomainFailure && error.refusedInput
          ? 'unsupported_profile'
          : 'invalid_profile',
    'subscriptionSchedule' => 'invalid_profile',
    'recoveryDecision' || 'recoveryLifecycle' => 'invalid_automation',
    'perAppTargetEligibility' => 'invalid_configuration',
    'sharingEligibility' => 'invalid_profile',
    'routingOverview' || 'routingCheck' =>
      error is ElarniDomainFailure && error.parseError
          ? 'invalid_routing'
          : 'native_unavailable',
    'routingEntries' =>
      error is ElarniDomainFailure && error.parseError
          ? 'not_a_list_rule'
          : 'native_unavailable',
    'routingLists' || 'routingDescribe' || 'routePlan' || 'dnsDraft' || 'dnsCompose' || 'routingPresets' => 'native_unavailable',
    'routingDraft' =>
      error is ElarniDomainFailure && error.responseTooLarge
          ? 'response_too_large'
          : 'native_unavailable',
    'perAppRouting' => 'invalid_settings',
    'settingsPlan' => 'invalid_settings',
    _ => 'invalid_routing',
  };
}

// A server and what it compiles from (DesktopProxy._compileInputs).
typedef _CompileInput = ({
  CatalogMap node,
  Object? assetRevision,
  CatalogMap? context,
  String? error,
  String dependencyKey,
});

// Host-private mapping for one installed policy group: maps catalog logical
// group/member IDs to slot numbers without exposing raw Xray tags or balancers.
typedef _PolicyGroupSlotInfo = ({
  CatalogMap installed,
  String groupId,
  int slot,
  String strategy,
  Map<String, int> memberSlots,
  Map<int, String> memberBySlot,
  Map<int, String> memberNodes,
});

typedef _CompiledTunnel = ({
  String raw,
  Object? failover,
  CatalogMap? policyManifest,
  Map<String, _PolicyGroupSlotInfo> policySlotMap,
  String? serverUse,
});

typedef _PolicyRepairSeed = ({
  String rawConfig,
  CatalogMap rawManifest,
  Object? failoverCompiled,
  Map<String, String> resolvedEndpoints,
  Set<String> unresolvedPaths,
  Set<String> staticUnavailable,
  Set<String> nonPolicyUnavailable,
  bool preserveFailover,
  bool whole,
  Map<String, CatalogMap> endpointMeta,
  Map<String, Map> endpointMappings,
  Map<String, _PolicyGroupSlotInfo> slotMap,
  String preparedDigest,
});

final class _PolicyRepairState {
  _PolicyRepairState({
    required this.sessionId,
    required this.revision,
    required this.pathEpoch,
    required this.generation,
    required this.server,
    required this.backups,
    required this.seed,
    required this.rawManifest,
    required this.resolvedEndpoints,
    required this.unresolvedPaths,
    required this.preparedDigest,
    required this.nextRetryAt,
  });

  final String sessionId;
  int revision;
  int pathEpoch;
  int generation;
  final String server;
  final List<String> backups;
  // What the start prepared. The values below that the seed has too are this
  // state's own: a repair changes them.
  final _PolicyRepairSeed seed;
  final CatalogMap rawManifest;
  final Map<String, String> resolvedEndpoints;
  final Set<String> unresolvedPaths;
  String preparedDigest;
  double nextRetryAt;
  int failures = 0;

  // The wait doubles with each failure, up to five minutes.
  void backOff(double now, Duration base) {
    final seconds = base.inMilliseconds / 1000;
    failures++;
    nextRetryAt =
        now + min(max(seconds, 300.0), seconds * (1 << min(failures, 4)));
  }
}

/// A refresh the app began itself, whose downloads hold nothing. It keeps what
/// the core answered, and the change that applies it asks here instead: one
/// that asks for anything else, since the address, the options, the approvals
/// or the rules changed meanwhile, is not this download's.
final class _Download {
  _Download(this.kind, this.id, this.mark, this.generation, this.tunnel);

  /// What it refreshes: 'source', 'managed' (a profile's lists) or 'geo'.
  final String kind, id;

  /// What the refresh before it left (_refreshMark), and the controller's
  /// generation and tunnel it began in.
  final String? mark;
  final int generation, tunnel;

  /// Completed by what ends this one: the user's own refresh, or [tunnelUp].
  final replaced = Completer<void>();
  final _replies = <String, ({CatalogMap? data, PlatformException? error})>{};

  /// It puts geofiles in the folder that no profile names yet.
  bool files = false;

  /// A list or a geofile is on its way, through [proxy], the running tunnel's.
  bool routed = false;
  String? proxy;

  /// A tunnel came up with [current] for its own: what is still to come would
  /// go around it, so this ends, and is made again through it.
  void tunnelUp(String current) {
    if (routed && proxy != current && !replaced.isCompleted) replaced.complete();
  }

  String get key => '$kind:$id';
  bool get failed => _replies.values.any((reply) => reply.error != null);

  // The way a request goes does not matter to who applies its answer.
  static String _request(String method, CatalogMap payload) => jsonEncode([
    method,
    {...payload}..remove('proxy'),
  ]);

  void keep(
    String method,
    CatalogMap payload, {
    CatalogMap? data,
    PlatformException? error,
  }) => _replies[_request(method, payload)] = (data: data, error: error);

  bool answers(String method, CatalogMap payload) =>
      _replies.containsKey(_request(method, payload));

  Future<CatalogMap> reply(String method, CatalogMap payload) async {
    // The window has its turn here, as it had while the network answered.
    await Future<void>.delayed(Duration.zero);
    final reply = _replies[_request(method, payload)];
    if (reply == null) throw desktopError('cancelled');
    return reply.data ?? (throw reply.error!);
  }
}

final class _PendingControlReply {
  _PendingControlReply(this.completer, {this.id, this.succeeded});
  final String? id;

  // Runs as a reply that succeeded is read, before what may follow it.
  final void Function(CatalogMap data)? succeeded;
  final Completer<CatalogMap> completer;
  bool timedOut = false;
}

final class _ControlEntry {
  _ControlEntry(this.run, {required this.priority});
  final Future<void> Function() run;
  final bool priority;
}

// A config ready for a core: of [server], with [backups] behind it, and for a
// tunnel whose core changes servers by itself what it is asked to do so by
// (DesktopAutomation.corePlan), plus compiled policy runtime metadata.
typedef _Prepared = ({
  String config,
  String server,
  List<String> backups,
  ({CatalogMap spec, Map<String, String> nodes})? failover,
  CatalogMap? policyManifest,
  CatalogMap? policyFallback,
  CatalogMap? policyLatency,
  Map<String, _PolicyGroupSlotInfo> policySlotMap,
  String? primaryTag,
  String? neutralTag,
  _PolicyRepairSeed? repairSeed,
  // The compiler's `serverUse`: 'unused' when no traffic reaches a server,
  // 'chosen' when the user chose that, null otherwise.
  String? serverUse,
});

final class _Compiled {
  _Compiled(this.digest, this.pass);
  final String digest;
  // The last pass over a catalog that used this entry; unused ones are dropped.
  int pass;
}

/// What a server's health record is bound to.
final class _Semantics {
  _Semantics(
    this.config,
    this.key,
    this.shared,
    this.assetRevision, {
    this.dependencyKey = '',
  });
  final Object? config, assetRevision;
  // The compile inputs as text: the server's config, the rest, and its
  // policy compiled dependency digest.
  final String key, shared, dependencyKey;
  // A digest of the compiled config, the error that kept it from compiling,
  // or null for a server that is not compiled.
  String? compiled;

  // The inputs all servers of a kind share, as the memo keeps them.
  String get memo => dependencyKey.isEmpty ? shared : '$shared\n$dependencyKey';
  bool reads(_Semantics? other) =>
      other != null &&
      other.key == key &&
      other.shared == shared &&
      other.dependencyKey == dependencyKey &&
      // An error in place of the shared inputs.
      (shared.isNotEmpty || other.compiled == compiled);
}
