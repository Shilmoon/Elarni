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
import 'update_check.dart' show isHttpsURL;
import 'connection_diagnostics.dart';
import 'system_proxy.dart';
import 'other_vpn.dart';
import 'headless_transport.dart' show windowsPowerShell;

part 'desktop_proxy_commands.dart';
part 'desktop_proxy_probes.dart';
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
    Future<Process> Function(String)? startProcess,
    DesktopRequest? catalogIO,
    DesktopRequest? platformIO,
    DesktopRequest? domainIO,
    DomainRequest? domainSync,
    Future<String> Function(Future<String> Function(Uint8List))? cameraScan,
    void Function()? cancelCamera,
    Future<bool> Function(String prompt)? confirmLink,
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
    bool? linux,
    Future<ProcessResult> Function(String executable, List<String> arguments)?
    runRouteCommand,
    Future<({Future<void> connected, void Function() cancel})> Function(InternetAddress, int)? tcpDial,
    Future<List<InternetAddress>> Function(String host)? hostLookup,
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
       // Tests also move the refresh schedule's clock and check it more often.
       _refreshClock = clock ?? DateTime.now,
       _refreshInterval = refreshInterval ?? const Duration(seconds: 30),
       _wifiNetwork = wifiNetwork ?? readWiFiNetwork,
       _wifiInterval = wifiInterval ?? const Duration(seconds: 5),
       _systemProxy = systemProxy,
       _coreFailover = coreFailover ?? (Platform.isLinux || Platform.isWindows),
       _linux = linux ?? Platform.isLinux,
       _runRouteCommand = runRouteCommand,
       _tcpDial = tcpDial ?? ((a, p) => Socket.startConnect(a, p).then((t) => (connected: t.socket.then((s) => s.destroy()), cancel: t.cancel))),
       _hostLookupIO = hostLookup ?? InternetAddress.lookup;
  final String corePath, domainPath;
  // Links come from web pages and other apps. Imports and stops wait for the
  // user; without a window to ask, they are declined. The prompt is
  // disconnect, importRouting or importClient; the window words it.
  final Future<bool> Function(String prompt)? _confirmLink;
  // A service keeps retrying and may use explicitly allowed backups from any
  // source. Interactive desktop recovery retains its existing bounded policy.
  final bool unattended;

  Future<CatalogMap> request(
    String method, [
    CatalogMap arguments = const {},
  ]) => _invoke(method, arguments);
  final Future<Process> Function(String) _startProcess;
  final Future<({Future<void> connected, void Function() cancel})> Function(InternetAddress, int) _tcpDial;
  // The system resolver, for a name looked up outside a running VPN.
  final Future<List<InternetAddress>> Function(String host) _hostLookupIO;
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
  final bool _coreFailover, _linux;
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
    invoke: _invoke,
    importListener: (listener) => _listener = listener,
    stateListener: (listener) => _stateListener = listener,
  );
  ElarniDomainFfi? _domain;
  DesktopCatalog? _catalog;
  // A digest of what each server compiles to, by what it compiles from: the
  // route and settings it shares with other servers, then its own config. A
  // catalog edit compiles only the servers whose inputs it changed.
  final _compiledMemo = <String, Map<String, _Compiled>>{};
  var _semanticsPass = 0;
  final _probeTargets =
      <
        String,
        ({
          Object revision,
          Future<({CatalogMap endpoint, Future<Map?> mapping})> target,
        })
      >{};
  final _refreshBackoff = <String, ({DateTime until, int failures})>{};
  // Subscriptions whose scheduled refresh met a risky answer since their last
  // update; each is announced once.
  final _reviewNoticed = <String>{};
  Future<void>? _initializing, _stopping;
  // With the Kill switch setting the core keeps its kill switch after a
  // tunnel that ended by itself and, when asked, between a restart's two
  // tunnels. _guardKept: one is in place, so no lookup is answered.
  // _guardHeld: a restart's stop kept it, and a plain stop lifts it.
  // _guardStale: this connect left a crashed helper's in place.
  // _inFlightReaped: this disconnect reaped a hung in-flight blocking session.
  var _guardKept = false,
      _guardHeld = false,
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
  Future<Process>? _process, _lease;
  StreamIterator<List<int>>? _leaseOutput;
  Future<int>? _leaseExit;
  Future<void> _storageQueue = Future<void>.value();
  Future<Process>? _vpnSession;
  Completer<CatalogMap>? _vpnReply;
  // Runs as the reply of a switch that took place is read, before the new
  // core's first status that may follow it in the same read.
  void Function()? _vpnSwitched;
  Process? _vpnReplyProcess;
  final Set<Process> _workers = {};
  final Set<void Function()> _manualProbeCancels = {};
  Completer<void>? _operation;
  Completer<void>? _manualProbesDone;
  int _manualProbes = 0;
  int _manualProbeGeneration = 0;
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
        final routing = DesktopCatalog.isRoutingLink(value);
        if (await _confirmLink?.call(
              routing ? 'importRouting' : 'importClient',
            ) !=
            true)
          continue;
        if (_disposed) return;
        _interruptTransferCheck();
        await _operation?.future;
        if (_disposed) return;
        await _invoke(routing ? 'importRouting' : 'importClientProfiles', {
          'content': value,
        });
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
        if (document != null) {
          final Object? pending;
          try {
            final envelope = catalogMap(document);
            if (envelope['version'] != 1 || envelope['committed'] is! Map)
              throw const FormatException();
            pending = envelope['pending'];
            final portableDefaults = DesktopProxy.portableDefaults(
              _settingsPlanDomain,
            );
            _catalog = DesktopCatalog(
              catalogMap(envelope['committed']),
              _native,
              _domainRequest,
              clock: _refreshClock,
              portableDefaults: portableDefaults,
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
          _catalog = DesktopCatalog(
            DesktopCatalog.empty(portableDefaults: portableDefaults),
            _native,
            _domainRequest,
            clock: _refreshClock,
            portableDefaults: portableDefaults,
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
        _catalog == null)
      return null;
    try {
      final result = await _native('retireRoutingAssets', {
        'keep': _catalog!.routes
            .map((route) => route['assetRevision'])
            .whereType<String>()
            .toSet()
            .toList(),
      });
      return switch (result['root']) {
        final String root when root.isNotEmpty => root,
        _ => null,
      };
    } on Object {
      /* Retry reclamation at the next publication or relaunch. */
      return null;
    }
  }

  Future<void> _save(CatalogMap document) async {
    if (_storageLost) throw desktopError('storage_unavailable');
    try {
      final saved = await _storage('saveCatalog', {
        'revision': _revision,
        'catalog': document,
      });
      _revision = saved['revision']! as String;
    } on Object {
      // Resolve a lost acknowledgement after atomic replacement by reading the
      // authoritative store, before attempting any compensating publication.
      final actual = await _storage('loadCatalog', {});
      if (jsonEncode(actual['catalog']) != jsonEncode(document)) rethrow;
      _revision = actual['revision']! as String;
    }
  }

  // Each server with what it compiles from besides its own config: the route
  // and settings it shares with other servers. A server that is not compiled
  // has neither; `error` is a per-app server that is gone, which fails the
  // connect, not every catalog change. [checking]: the inputs that tell
  // whether the compiler refuses a server (N-7): hidden servers too, and
  // where a per-app server is gone, the context without per-app routing,
  // which still refuses a server's own config.
  static Iterable<
    ({
      CatalogMap node,
      Object? assetRevision,
      CatalogMap? context,
      String? error,
    })
  >
  _compileInputs(DesktopCatalog catalog, {bool checking = false}) sync* {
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
                  if (error.code != 'per_app_target_missing' &&
                      error.code != 'per_app_target_chained')
                    rethrow;
                  if (checking) {
                    return (
                      context: _compileContext(
                        catalog,
                        routing,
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

  // Display names are left out, as in a server's identity, so a provider
  // renaming a server does not make it another one.
  static Future<Map<String, String>> _digestsOff(
    String path,
    CatalogMap data,
    Set<String> nodeIds, {
    CatalogMap? portableDefaults,
  }) => Isolate.run(
    () => _withDomain(
      path,
      (request) => {
        for (final input in _compileInputs(
          _workerCatalog(data, request, portableDefaults: portableDefaults),
        ))
          if (nodeIds.contains(input.node['id']))
            input.node['id']! as String: sha256
                .convert(
                  utf8.encode(
                    DesktopCatalog.identity(
                      jsonDecode(
                        _compileIn(request, input.context!, input.node),
                      ),
                    ),
                  ),
                )
                .toString(),
      },
    ),
  );

  // The servers among [nodeIds] that the compiler refuses, hidden ones and
  // those whose per-app server is gone included (see _compileInputs).
  static Future<Set<String>> _refusedOff(
    String path,
    CatalogMap data,
    Set<String> nodeIds, {
    CatalogMap? portableDefaults,
  }) => Isolate.run(
    () => _withDomain(path, (request) {
      final refused = <String>{};
      for (final input in _compileInputs(
        _workerCatalog(data, request, portableDefaults: portableDefaults),
        checking: true,
      )) {
        if (input.context == null || !nodeIds.contains(input.node['id']))
          continue;
        try {
          _compileIn(request, input.context!, input.node);
        } on PlatformException catch (error) {
          if (error.code != 'unsupported_profile') rethrow;
          refused.add(input.node['id']! as String);
        }
      }
      return refused;
    }),
  );

  static String compileWithWorker(
    CatalogMap data,
    DomainRequest request,
    String nodeId, {
    CatalogMap? portableDefaults,
  }) {
    final catalog = _workerCatalog(
      data,
      request,
      portableDefaults: portableDefaults,
    );
    return _compileWith(request, catalog, catalog.node(nodeId))['configUtf8']!
        as String;
  }

  static Future<String> _compileOff(
    String path,
    CatalogMap data,
    String nodeId, {
    CatalogMap? portableDefaults,
  }) => Isolate.run(
    () => _withDomain(
      path,
      (request) => compileWithWorker(
        data,
        request,
        nodeId,
        portableDefaults: portableDefaults,
      ),
    ),
  );

  // The config of a tunnel whose core may move to [backups] by itself, and
  // under "failover" what the compiler made of them (corePlan reads it).
  static Future<CatalogMap> _compileTunnelOff(
    String path,
    CatalogMap data,
    String nodeId,
    List<String> backups, {
    CatalogMap? portableDefaults,
  }) => Isolate.run(
    () => _withDomain(path, (request) {
      final catalog = _workerCatalog(
        data,
        request,
        portableDefaults: portableDefaults,
      );
      final reply = _compileWith(
        request,
        catalog,
        catalog.node(nodeId),
        backups: backups,
      );
      return {'configUtf8': reply['configUtf8'], 'failover': reply['failover']};
    }),
  );

  static DesktopCatalog _workerCatalog(
    CatalogMap data,
    DomainRequest request, {
    CatalogMap? portableDefaults,
  }) => DesktopCatalog(
    data,
    (_, _) => throw StateError('Compile workers make no platform calls.'),
    request,
    portableDefaults: portableDefaults ?? DesktopProxy.portableDefaults(request),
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
    } on PerAppTargetChained {
      throw desktopError('per_app_target_chained');
    } on Object catch (error) {
      throw desktopError(domainFailureCode(operation, error));
    }
  }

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
  }) {
    final source = catalog.sources.firstWhere(
      (source) =>
          catalogList(source['nodes']).any((item) => item['id'] == node['id']),
    );
    final routeID = catalog.assignments[source['id']];
    return _compileReply(
      request,
      _compileContext(
        catalog,
        routeID == null ? null : catalog.route(routeID as String),
        catalog.settings,
        nodeIpPreference: node['ipPreference'] as String?,
        failoverCandidates: DesktopAutomation.coreCandidates(catalog, backups),
      ),
      node,
    );
  }

  static String _compileIn(
    DomainRequest request,
    CatalogMap context,
    CatalogMap node,
  ) => _compileReply(request, context, node)['configUtf8']! as String;

  // The compiler turns on the counters the tunnel reads. It refuses a chained
  // per-app server without naming its rules, so they are named here.
  static CatalogMap _compileReply(
    DomainRequest request,
    CatalogMap context,
    CatalogMap node,
  ) {
    try {
      return request('compileProfile', {...context, 'profile': node['config']});
    } on PlatformException catch (error) {
      if (error.code != 'per_app_target_chained') rethrow;
      throw desktopError(
        'per_app_target_chained',
        missing: DesktopCatalog.chainedPerAppTargets(
          catalogList(catalogMap(context['runtime'])['perAppTargets']),
          domain: request,
        ),
      );
    }
  }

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
    String? platform,
    String fallback = 'tcp',
  }) {
    if (raw is! String) return fallback;
    final reply = settingsPlanRequest(domain, {
      'op': 'validate',
      'platform':
          platform ??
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

  // Everything a compile takes besides the server's own config.
  static CatalogMap _compileContext(
    DesktopCatalog catalog,
    CatalogMap? routing,
    TunnelSettings nodeSettings, {
    String? nodeIpPreference,
    String? platform,
    List<CatalogMap> failoverCandidates = const [],
  }) {
    final settings = nodeSettings.listeners;
    final plan = settingsPlanRequest(catalog.domain, {
      'op': 'runtime',
      'platform': platform ?? (Platform.isLinux ? 'linux' : 'windows'),
      'settings': settings.portableMap(),
      if (nodeIpPreference != null) 'nodeIpPreference': nodeIpPreference,
    });
    return {
      'routes': routing?['enabled'] == true ? routing!['routeModel'] : null,
      'socksPort': settings.socksPort,
      'packetBackend': settings.xrayTunEnabled ? 'xrayTun' : 'nativeTun2Proxy',
      'tunMtu': 1500,
      if (plan['profilePreferredIp'] case final String preferredIp)
        'preferredIp': preferredIp,
      'runtime': {
        ...catalogMap(plan['compilerRuntime']),
        if (settings.inboundAuthEnabled)
          'inboundAuth': catalog.data['inboundCredentials'],
        'perAppMode': settings.perAppMode,
        'perAppProcesses': settings.perAppProcesses,
        'perAppTargets': catalog.perAppTargets(settings),
        if (failoverCandidates.isNotEmpty)
          'failoverCandidates': failoverCandidates,
      },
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
      _disposed || generation != _generation || manualProbe != null && manualProbe != _manualProbeGeneration;
  void _checkGeneration(int generation, [int? manualProbe]) {
    if (_stale(generation, manualProbe)) throw desktopError('cancelled');
  }
  void _killWorkers() {
    for (final worker in _workers.toList()) worker.kill();
    for (final cancel in _manualProbeCancels.toList()) cancel();
  }

  Future<void> handleSleep(bool sleeping) async {
    _automation.sleepChanged(sleeping, _now);
    if (sleeping) {
      _cancelCamera?.call();
      // Cancel probes even when the connection is allowed to remain up.
      _generation++;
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
      }
      if (_automation.sleeping) _automation.status = 'sleeping';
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
    if (earliest == null) return _maxAutomationDelay;
    final remainingMs = ((earliest! - now) * 1000).ceil();
    final targetMs = remainingMs > 0 ? remainingMs + 15 : remainingMs;
    return Duration(
      milliseconds: targetMs.clamp(
        _minAutomationDelay.inMilliseconds,
        _maxAutomationDelay.inMilliseconds,
      ),
    );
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

/// The code a failed shared-code [operation] surfaces as. A feed whose every
/// server the compiler refused fails like one refused server; any other failed
/// merge is a request this app built wrong (duplicate IDs, say), which must not
/// read as the provider's answer and wait its interval (review #18).
String domainFailureCode(String operation, Object error) => switch (operation) {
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

// A config ready for a core: of [server], with [backups] behind it, and for a
// tunnel whose core changes servers by itself what it is asked to do so by
// (DesktopAutomation.corePlan).
typedef _Prepared = ({
  String config,
  String server,
  List<String> backups,
  ({CatalogMap spec, Map<String, String> nodes})? failover,
});

final class _Compiled {
  _Compiled(this.digest, this.pass);
  final String digest;
  // The last pass over a catalog that used this entry; unused ones are dropped.
  int pass;
}

/// What a server's health record is bound to.
final class _Semantics {
  _Semantics(this.config, this.key, this.shared, this.assetRevision);
  final Object? config, assetRevision;
  // The compile inputs as text: the server's config, and the rest.
  final String key, shared;
  // A digest of the compiled config, the error that kept it from compiling,
  // or null for a server that is not compiled.
  String? compiled;
}
