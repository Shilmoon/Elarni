part of 'desktop_proxy.dart';

extension _ProxyRuntime on DesktopProxy {
  // [listsMissing]: the routing profile still lacks a list Connect could not
  // download, which the window hears once the connection is up. [automatic]:
  // recovery's connect, not the user's.
  Future<CatalogMap> _connect({
    bool listsMissing = false,
    bool automatic = false,
  }) async {
    if (_updateReserved ||
        _operation != null ||
        !{'disconnected', 'prepared', 'failed'}.contains(_state))
      throw desktopError('busy');
    final done = _operation = Completer<void>();
    var generation = _generation;
    // Before any check can fail: an earlier port failure must not stand for
    // this attempt's, which would drop the Block without VPN system proxy.
    _listenerFailure = null;
    try {
      generation = await _interruptManualProbes();
      _checkGeneration(generation);
      await _stopProcess(hold: true);
      _checkGeneration(generation);
      if (Platform.isWindows || Platform.isLinux) {
        final settings = _catalog!.settings;
        // A crashed helper's kill switch lets the next helper through (on
        // Linux the next supervisor takes it over), so with the Kill switch
        // setting it stays until the new tunnel replaces it.
        if (settings.xrayTunEnabled &&
            settings.blockWithoutVPN &&
            await _staleGuard()) {
          _guardKept = _guardStale = true;
        } else {
          await _clearStaleGuard();
        }
        _checkGeneration(generation);
      }
      final candidate = _catalog!.copy();
      await _start(candidate, generation, automatic: automatic);
      _recordConnection(candidate);
      // Only bookkeeping: a storage hiccup must not stop a working connection.
      String? unsaved;
      try {
        await _save({'version': 1, 'committed': candidate.data});
      } on Object catch (error) {
        // A code the window has no text for is still a failed save.
        unsaved =
            error is PlatformException &&
                supportIssueCode(error.code) != 'operation_failed'
            ? error.code
            : 'storage_unavailable';
      }
      _checkGeneration(generation);
      if (unsaved == null) _catalog = candidate;
      _listener?.call(unsaved);
      if (listsMissing) _listener?.call('managed_list_missing');
      await _syncSystemProxy();
      return {'state': _state};
    } on Object catch (error) {
      await _stopProcess(hold: true);
      // A newer generation (sleep, probe interruption) can cancel this connect
      // after it set connecting or connected; the runtime is stopped either way.
      if (generation == _generation ||
          {'connecting', 'connected'}.contains(_state))
        _state = 'failed';
      // System proxy mode's kill switch holds from the failure on, not from
      // the next tick.
      await _syncSystemProxy();
      _checkGeneration(generation);
      if (error is PlatformException) rethrow;
      throw desktopError('connection_failed');
    } finally {
      _guardStale = false;
      _operation = null;
      done.complete();
      _scheduleAutomation();
    }
  }

  // Another process can empty the geofile cache under the catalog, and a
  // backup restore or failed initial download leaves a route with URLs but no
  // prepared revision yet. Prepare the selected route's files before starting,
  // and retry once if the cache lost a recorded revision.
  Future<CatalogMap> _connectPreparingLostAssets({
    bool automatic = false,
  }) async {
    // Only a Connect with a list or geofiles to download waits for them:
    // without either, Connect keeps its turn in the hand-off from a refresh
    // that held the controller.
    final listsMissing =
        _catalog != null &&
        _missingLists(_catalog!) != null &&
        await _downloadMissingLists();
    if (_catalog != null && _missingGeofiles(_catalog!) != null) {
      try {
        await _prepareMissingGeofiles();
      } on PlatformException catch (error) {
        if (const {'assets_missing', 'missing_geodata'}.contains(error.code)) {
          _listenerFailure = null;
          _state = 'failed';
          await _syncSystemProxy();
        }
        rethrow;
      }
    }
    try {
      return await _connect(listsMissing: listsMissing, automatic: automatic);
    } on PlatformException catch (error) {
      if (error.code != 'assets_missing') rethrow;
    }
    final lost = DesktopProxy._runtimeAssets(_catalog!)['assetRevision'];
    if (lost == null) throw desktopError('assets_missing');
    final stops = _linkStopGeneration;
    while (_operation != null) await _operation!.future;
    try {
      await _mutate((candidate) async {
        for (final route in candidate.routes.where(
          (route) => route['assetRevision'] == lost,
        ))
          await _refreshGeofiles(candidate, route['id']! as String);
        return {};
      });
    } on PlatformException catch (error) {
      if (error.code == 'cancelled') rethrow;
      // The routing profile's own refresh reports the download error.
      throw desktopError('assets_missing');
    }
    // A Stop while the old revision was being retired still wins.
    if (stops != _linkStopGeneration) throw desktopError('cancelled');
    return _connect(listsMissing: listsMissing, automatic: automatic);
  }

  // The selected server's enabled routing profile, or null.
  static CatalogMap? _selectedEnabledRoute(DesktopCatalog catalog) {
    final nodeId = catalog.selected;
    if (nodeId == null) return null;
    final source = catalog.sources
        .where(
          (source) =>
              catalogList(source['nodes']).any((node) => node['id'] == nodeId),
        )
        .firstOrNull;
    final id = source == null ? null : catalog.assignments[source['id']];
    if (id == null) return null;
    final route = catalog.route(id as String);
    return route['enabled'] == true ? route : null;
  }

  // The selected enabled routing profile's ID when it configures geofile URLs
  // without a prepared revision yet (for example after restoring a backup).
  static String? _missingGeofiles(DesktopCatalog catalog) {
    final route = _selectedEnabledRoute(catalog);
    if (route == null || route['assetRevision'] != null) return null;
    final profile = catalogMap(route['profile']);
    final hasGeo = ['Geoipurl', 'Geositeurl'].any(
      (key) => profile[key] is String && (profile[key]! as String).isNotEmpty,
    );
    return hasGeo ? route['id']! as String : null;
  }

  // Connect prepares the selected route's geofiles when it configures geofile
  // URLs without a prepared revision, so Xray never starts with geodata rules
  // and no assets (which would surface as a generic connection_failed).
  Future<void> _prepareMissingGeofiles() async {
    if (_catalog == null ||
        !{'disconnected', 'prepared', 'failed'}.contains(_state))
      return;
    final stops = _linkStopGeneration;
    while (_operation != null) await _operation!.future;
    if (_disposed || stops != _linkStopGeneration) {
      throw desktopError('cancelled');
    }
    if (_catalog == null || _missingGeofiles(_catalog!) == null) return;
    PlatformException? failure;
    await _mutate((candidate) async {
      final routeId = _missingGeofiles(candidate);
      if (routeId == null) return {};
      try {
        await _refreshGeofiles(candidate, routeId);
      } on PlatformException catch (error) {
        if (error.code == 'cancelled') rethrow;
        candidate.geofilesFailed(routeId, error);
        failure = error;
      }
      return {};
    }, refreshAssets: false);
    if (_disposed || stops != _linkStopGeneration) {
      throw desktopError('cancelled');
    }
    if (failure != null) {
      if (failure!.code == 'missing_geodata') throw failure!;
      // The routing profile records the download error; Connect reports missing
      // geofiles rather than starting Xray without them.
      throw desktopError('assets_missing');
    }
  }

  // The selected server's routing profile, when it is on, and its managed
  // lists that were never downloaded. Their rules are not in the
  // configuration until they are.
  static ({String route, List<String> sources})? _missingLists(
    DesktopCatalog catalog,
  ) {
    final route = _selectedEnabledRoute(catalog);
    if (route == null) return null;
    final id = route['id']! as String;
    final lists = catalogMap(route['lists'] ?? {});
    final approvalRequired = DesktopCatalog.managedApprovalRequired(route);
    final missing = [
      for (final item in catalogList(
        catalogMap(route['profile'])['ManagedSources'],
      ))
        if (!lists.containsKey(item['id']) &&
            !approvalRequired.contains(item['url']))
          item['id']! as String,
    ];
    return missing.isEmpty ? null : (route: id, sources: missing);
  }

  // Connect first downloads the lists [_missingLists] names, for at most
  // [_managedListTimeout] in total. One still missing fails no connection:
  // its route is due at once, so the scheduled refresh downloads it over the
  // connection. Returns whether one is still missing.
  Future<bool> _downloadMissingLists() async {
    if (_catalog == null ||
        !{'disconnected', 'prepared', 'failed'}.contains(_state))
      return false;
    final missing = _missingLists(_catalog!);
    if (missing == null) return false;
    final deadline = awakeNow() + _managedListTimeout;
    Future<CatalogMap> fetch(String method, CatalogMap payload) async {
      final left = deadline - awakeNow();
      if (left <= Duration.zero) throw desktopError('fetch_failed');
      try {
        return await _native(method, payload, timeout: left);
      } on PlatformException catch (error) {
        // _native reports its own timeout as a failed operation.
        if (error.code != 'operation_failed' || awakeNow() < deadline) rethrow;
        throw desktopError('fetch_failed');
      }
    }

    final stops = _linkStopGeneration;
    try {
      await _mutate((candidate) async {
        final all = catalogList(
          catalogMap(
            candidate.route(missing.route)['profile'],
          )['ManagedSources'],
        );
        // A refresh of the whole route also schedules the next one; a single
        // list's success leaves the route's schedule as it was.
        if (missing.sources.length == all.length) {
          await candidate.refreshManaged(missing.route, fetch: fetch);
        } else {
          for (final source in missing.sources)
            await candidate.refreshManaged(
              missing.route,
              sourceId: source,
              fetch: fetch,
            );
        }
        if (_missingLists(candidate) != null &&
            DesktopCatalog.managedApprovalRequired(
              candidate.route(missing.route),
            ).isEmpty)
          candidate.putRoute({
            ...candidate.route(missing.route),
            'nextManagedRefreshAt': candidate.now,
          });
        return {};
      });
    } on PlatformException catch (error) {
      if (error.code == 'cancelled') rethrow;
      // Connect goes on without the list; a failed download shows on the
      // routing profile.
    }
    // A Stop while the lists downloaded wins over this Connect.
    if (stops != _linkStopGeneration) throw desktopError('cancelled');
    return _catalog != null && _missingLists(_catalog!) != null;
  }

  // A helper killed during this boot leaves its fail-closed DNS guard (on Linux,
  // a redirect to its dead resolver), which blocks every lookup, route
  // planning's included, until a helper removes it.
  Future<bool> _staleGuard() async =>
      (await _storage('staleVPNGuard', {}))['stale'] == true;

  // At start a guard is one an earlier run left: a crashed helper's, or the
  // kill switch of an app that was killed or quit for an update. With the
  // Kill switch setting and a connection to return to it stays, as after a
  // lost tunnel, until the reconnect's tunnel replaces it: cleared here, it
  // let traffic out until that tunnel was up. Disconnect and Repair VPN setup
  // lift it. Any other is cleared; a declined repair is asked again, and
  // reported, by the next Connect.
  Future<void> _settleLeftGuard() async {
    try {
      final catalog = _catalog!, settings = catalog.settings;
      if (!_automation.intent ||
          catalog.selected == null ||
          !settings.xrayTunEnabled ||
          !settings.blockWithoutVPN) {
        await _clearStaleGuard();
      } else if (await _staleGuard()) {
        _guardKept = true;
        // The names the lost connection's servers resolved to.
        if (catalog.data['connectionAddresses'] case final Map saved)
          for (final MapEntry(:key, :value) in saved.entries) {
            final addresses = [
              if (value is List)
                for (final address in value)
                  if (InternetAddress.tryParse('$address') case final parsed?)
                    parsed,
            ];
            if (key is String && addresses.isNotEmpty)
              _hostAddresses[key] = addresses;
          }
      }
    } on Object {
      // The app opens either way.
    }
  }

  // A connection that is up: the server's success, and under the Kill switch
  // setting what [_settleLeftGuard] needs to return to it.
  // [proven] is false for a server the running core moved to whose config is
  // no longer the one that core has. A provider group's start proves only the
  // member its core said it runs on, which may not be the selected entry.
  void _recordConnection(DesktopCatalog candidate, {bool proven = true}) {
    final selected = candidate.selected!;
    final status = _coreStatus;
    final runs = !_coreGroup
        ? selected
        : status == null || status['exhausted'] == true
        ? null
        : _coreNodes[status['active']];
    if (proven && runs == selected) candidate.recordSuccess(selected);
    final settings = candidate.settings;
    if (settings.xrayTunEnabled &&
        settings.blockWithoutVPN &&
        _tunnelNames.isNotEmpty) {
      candidate.data['connectionAddresses'] = _tunnelNames;
    } else {
      candidate.data.remove('connectionAddresses');
    }
  }

  Future<void> _clearStaleGuard({
    Duration timeout = const Duration(seconds: 90),
    DateTime? deadline,
    bool allowDisposed = false,
  }) async {
    if (!await _staleGuard()) return;
    final limit = deadline == null
        ? timeout
        : _remainingBudget(deadline, timeout);
    if (deadline != null && limit <= Duration.zero) return;
    try {
      await _native(
        'clearVPNGuard',
        {if (allowDisposed) 'nonInteractive': true},
        timeout: limit,
        allowDisposed: allowDisposed,
      );
      _guardKept = _guardHeld = false;
    } on PlatformException catch (error) {
      if (error.code == 'cancelled') rethrow;
      // The cause tells a declined prompt from one nobody answered.
      final stale = desktopError('vpn_guard_stale');
      throw PlatformException(
        code: stale.code,
        message: stale.message,
        details: error.code,
      );
    }
  }

  // A core whose server stopped passing traffic starts again on the same
  // server. The catalog is unchanged, so nothing is saved.
  Future<void> _restart() async {
    if (_operation != null || _state != 'connected') throw desktopError('busy');
    final done = _operation = Completer<void>();
    var generation = _generation;
    try {
      generation = await _interruptManualProbes();
      _checkGeneration(generation);
      if (_state != 'connected') throw desktopError('busy');
      _state = 'reconnecting';
      await _stopProcess(hold: true);
      _checkGeneration(generation);
      await _start(_catalog!, generation, automatic: true);
    } on Object catch (error) {
      await _stopProcess(hold: true);
      if (generation == _generation ||
          {'reconnecting', 'connecting', 'connected'}.contains(_state))
        _state = 'failed';
      _checkGeneration(generation);
      if (error is PlatformException) rethrow;
      throw desktopError('connection_failed');
    } finally {
      _operation = null;
      done.complete();
      _scheduleAutomation();
    }
  }

  Future<void> _start(
    DesktopCatalog catalog,
    int generation, {
    _Prepared? prepared,
    bool automatic = false,
  }) async {
    _listenerFailure = null;
    if (catalog.selected == null) throw desktopError('invalid_profile');
    if (_missingGeofiles(catalog) != null) throw desktopError('assets_missing');
    _state = 'connecting';
    _coreStatus = null;
    _systemDnsUnavailable = null;
    _coreRuns(catalog, null);
    final ready =
        prepared ?? await _prepareTunnel(catalog, automatic: automatic);
    _checkGeneration(generation);
    final listeners = catalog.settings.listeners;
    // The core reports a taken port like any start failure, which would blame
    // the server and send failover through every backup.
    for (final port in [
      listeners.socksPort,
      if (listeners.httpInboundEnabled) listeners.httpPort,
    ]) {
      try {
        await (await ServerSocket.bind(
          listeners.allowLAN
              ? InternetAddress.anyIPv4
              : InternetAddress.loopbackIPv4,
          port,
        )).close();
      } on SocketException catch (error) {
        // Linux EACCES only means a low port, which the elevated VPN core may
        // bind. The local proxy core runs as this user and would fail the same way.
        final code = error.osError?.errorCode;
        if (code != 13 || !catalog.settings.xrayTunEnabled) {
          final failure = _listenerFailure = (
            port: port,
            reason: listenerFailureReason(code),
          );
          // No core ran, so this line is the log's only trace of the failure.
          // Retries that fail the same way add none while their line is still
          // in the log; a level that allowed no line then leaves it unwritten.
          final logged = _listenerLogged;
          final written =
              logged != null &&
              logged.port == port &&
              logged.reason == failure.reason &&
              _logs.isNotEmpty &&
              (_logs.first['seq']! as int) <= logged.seq;
          if (!written && catalog.settings.logLevel != 'none') {
            _appendLogs({
              'entries': [
                {
                  'time': DateTime.now().millisecondsSinceEpoch,
                  'level': 'error',
                  'text':
                      'Local proxy port $port cannot be used: '
                      '${failure.reason} (OS error ${code ?? 'none'}).',
                },
              ],
            });
            _listenerLogged = (
              port: port,
              reason: failure.reason,
              seq: _logSeq,
            );
          }
          throw desktopError('listener_unavailable', listener: failure);
        }
      }
    }
    _listenerLogged = null;
    final tunnel = catalog.settings.xrayTunEnabled;
    // The core's first status can come with its reply.
    _coreRuns(catalog, ready);
    try {
      await _startCore(catalog, ready);
      // The new tunnel's kill switch replaced any kept one.
      if (tunnel) _guardKept = _guardHeld = false;
    } on Object catch (error) {
      _coreRuns(catalog, null);
      // A start that fails after touching the machine's guard leaves the kill
      // switch its request asks for, as a lost tunnel does. Failures returned
      // before any guard can be installed (another user holds the guard,
      // declined elevation, bad config/assets, driver failure) must not falsely
      // mark a guard kept. _guardHeld stays: a plain stop lifts only what a
      // restart kept.
      if (tunnel &&
          catalog.settings.blockWithoutVPN &&
          !_failedBeforeGuard(error)) {
        _guardKept = true;
      }
      rethrow;
    }
    _checkGeneration(generation);
    await _coreUp(catalog, generation);
  }

  // A core that answers on its listeners is connected, and its checks begin
  // anew.
  Future<void> _coreUp(DesktopCatalog catalog, int generation) async {
    final listeners = catalog.settings.listeners;
    for (final port in [
      listeners.socksPort,
      if (listeners.httpInboundEnabled) listeners.httpPort,
    ]) {
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        port,
        timeout: const Duration(seconds: 2),
      );
      socket.destroy();
      _checkGeneration(generation);
    }
    if (_process == null) throw desktopError('connection_failed');
    _state = 'connected';
    _connectedAt = DateTime.now();
    _liveness = _livenessAt = null;
    _livenessFailures = 0;
    // Each tunnel gets its first transfer check a few seconds after it is up.
    _transferAt = _now + _transferDelay;
    _transferUplink = null;
    _transferStalls = 0;
    _transferNow = false;
    if (_stallRestart != _ProxyAutomation._serverRevision(catalog))
      _stallRestart = null;
    _checkLivenessChanged();
    _scheduleAutomation();
  }

  // What the app keeps of the servers a core changes between by itself:
  // [ready] is what a core was started with, or took as the one it runs, from
  // [catalog]; null when none runs.
  void _coreRuns(DesktopCatalog catalog, _Prepared? ready) {
    final failover = ready?.failover;
    _coreReady = ready;
    // A reload keeps the session the tunnel was started in.
    if (ready == null) {
      _coreSession = null;
      _coreSwitched = false;
    }
    // Whose choice the running core's moves are: a provider group's stay
    // its selector's for as long as it runs, whatever a later catalog says.
    _coreGroup =
        failover != null &&
        (failover.spec['reserve'] != null ||
            DesktopAutomation.providerGroup(catalog) != null);
    // A rules-only reload retains the live selector and its DNS request.
    if (ready == null) {
      _coreResolve = _restoreAsked = null;
      _lastActiveMove.clear();
    }
    _coreNodes = failover?.nodes ?? const {};
    _coreLayout = failover == null
        ? null
        : (server: ready!.server, backups: ready.backups);
    // A refresh may retain the running tunnel after a per-app target disappears.
    _coreProbeLanes = {
      if (_coreGroup)
        for (final id in _coreNodes.values) id: catalog.probeLanes(catalog.node(id)),
    };
    _coreRevisions = ready == null
        ? const {}
        : {
            ready.server:
                catalog.node(ready.server)['configurationRevision'] ??
                ready.server,
            for (final id in _coreNodes.values)
              id: catalog.node(id)['configurationRevision'] ?? id,
          };
  }

  // A provider group's start waits in the core for a server that qualifies,
  // the ordinary ones first and then the reserve (xray failoverVerdictBudget,
  // 75 s): its reply may come that much later.
  Future<void> _startCore(DesktopCatalog catalog, _Prepared ready) {
    final payload = _corePayload(
      catalog,
      ready.config,
      failover: ready.failover?.spec,
    );
    _coreSession = payload;
    return _native(
      catalog.settings.xrayTunEnabled ? 'runVPN' : 'runXrayFromJson',
      payload,
      timeout: ready.failover?.spec['reserve'] == null
          ? null
          : const Duration(seconds: 150),
    );
  }

  // What a core is started with. [failover] names the servers it changes
  // between by itself; a tunnel takes a reload only with the one it has, and
  // with the geofiles it holds ([running]).
  CatalogMap _corePayload(
    DesktopCatalog catalog,
    String config, {
    CatalogMap? failover,
    bool running = false,
  }) => {
    'configJSON': config,
    'failover': ?failover,
    'memoryLimitMB': catalog.settings.memoryLimitMB,
    'logLevel': catalog.settings.logLevel,
    'streamMetrics': true,
    'recordDiagnostics': catalog.settings.recordDiagnostics,
    if (catalog.settings.xrayTunEnabled) ...{
      'tcpMaxConnections': catalog.settings.tcpMaxConnections,
      'udpMaxConnections': catalog.settings.udpMaxConnections,
      'routePolicy': {
        'includedRoutes': catalog.settings.includedRoutes,
        'excludedRoutes': catalog.settings.excludedRoutes,
        'includeAllNetworks': catalog.settings.includeAllNetworks,
        'blockWithoutVPN': catalog.settings.blockWithoutVPN,
        'enforceRoutes': catalog.settings.enforceRoutes,
        'hideVPNIcon': catalog.settings.hideVPNIcon,
        'answerInbound': catalog.settings.answerInbound,
      },
    },
    ...running ? _heldAssets(catalog) : DesktopProxy._runtimeAssets(catalog),
  };

  // Whether the running tunnel took the candidate's configuration as it is.
  // The helper takes one that differs from the running one only in routing
  // rules and the outbounds they name; it refuses any other and changes
  // nothing, and the caller restarts the tunnel as for any other change.
  Future<bool> _reloadTunnel(
    DesktopCatalog before,
    DesktopCatalog candidate,
    int generation,
  ) async {
    final launch = _process;
    CatalogMap perAppLess(TunnelSettings settings) => _runtimeSettings(settings)
      ..remove('perAppMode')
      ..remove('perAppProcesses')
      ..remove('perAppTargets');
    if (_state != 'connected' ||
        launch == null ||
        launch != _vpnSession ||
        _vpnReply != null ||
        _stopping != null ||
        !before.settings.xrayTunEnabled ||
        !candidate.settings.xrayTunEnabled ||
        candidate.selected == null ||
        candidate.selected != before.selected ||
        jsonEncode(_corePayload(candidate, '', running: true)) !=
            jsonEncode(_corePayload(before, '', running: true)) ||
        // Of the settings only per-app routing compiles to rules alone; any
        // other would be prepared here and then again for its restart.
        jsonEncode(perAppLess(candidate.settings)) !=
            jsonEncode(perAppLess(before.settings)) ||
        // And only a change of it: a routing profile's rules are meant for
        // the connections that are open too, which a restart moves.
        jsonEncode(_runtimeSettings(candidate.settings)) ==
            jsonEncode(_runtimeSettings(before.settings)))
      return false;
    try {
      final ready = await _prepareTunnel(candidate, reload: true, automatic: true);
      _checkGeneration(generation);
      if (_process != launch || _state != 'connected') return false;
      await _native(
        'reloadVPN',
        _corePayload(
          candidate,
          ready.config,
          failover: ready.failover?.spec,
          running: true,
        ),
      );
      // The same outbounds, which the candidate may know by other servers
      // and revisions.
      _coreRuns(candidate, ready);
      return true;
    } on Object {
      _checkGeneration(generation);
      return false;
    }
  }

  // Whether [to]'s server now runs in the running tunnel, whose helper starts
  // its core over the device it holds (switchVPN): no app traffic leaves past
  // the tunnel meanwhile. False, with the old server running on, when the
  // tunnel or its helper cannot take it; the caller then stops and starts as
  // for any other change. A switch that ended the tunnel throws, as a failed
  // start does, after [changed]. [running]: the catalog the tunnel runs.
  // [first]: the change's first attempt, a change of server when [running]
  // selected another; later ones and the way back must differ from the
  // server the tunnel runs and the one its core moved to.
  // [automationEpoch]: an automatic change that a newer epoch cancels.
  Future<bool> _switchTunnel(
    DesktopCatalog running,
    DesktopCatalog to,
    int generation, {
    bool first = false,
    int? automationEpoch,
    void Function()? changed,
  }) async {
    final launch = _process, ready = _coreReady, session = _coreSession;
    CatalogMap bare(CatalogMap payload) =>
        {...payload}..remove('configJSON')..remove('failover');
    bool defaultPools(String config) {
      final pools = catalogMap(jsonDecode(config))['fakeDns'];
      return (pools is Map ? [pools] : pools as List? ?? const []).every(
        (pool) =>
            pool is Map &&
            const {'198.18.0.0/15', 'fc00::/18'}.contains(pool['ipPool']),
      );
    }

    bool live() =>
        launch != null &&
        _process == launch &&
        launch == _vpnSession &&
        _coreReady == ready &&
        _vpnReply == null &&
        _stopping == null &&
        (_state == 'connected' || _state == 'connecting' && _coreSwitched);
    if (!live() ||
        ready == null ||
        session == null ||
        to.selected == null ||
        !running.settings.xrayTunEnabled ||
        to.settings.blockWithoutVPN ||
        (first
            ? running.selected == to.selected
            : to.selected == ready.server ||
                  to.selected == _coreNodes[_coreStatus?['active']]) ||
        jsonEncode(_runtimeSettings(to.settings)) !=
            jsonEncode(_runtimeSettings(running.settings)) ||
        jsonEncode(bare(_corePayload(to, ''))) != jsonEncode(bare(session)) ||
        !defaultPools(ready.config))
      return false;
    void Function()? publish;
    final _Prepared next;
    try {
      next = await _prepareTunnel(
        to,
        stageAddresses: (apply) => publish = apply,
        live: true,
      );
      final validation = await _native('validateConfig', {
        'configJSON': next.config,
        ...DesktopProxy._runtimeAssets(to),
      });
      if (validation['valid'] != true ||
          next.failover?.spec['reserve'] != null ||
          !defaultPools(next.config))
        return false;
    } on Object {
      _checkGeneration(generation);
      return false;
    }
    _checkGeneration(generation);
    if (automationEpoch != null)
      _checkAutomation(automationEpoch, failover: false);
    if (!live()) return false;
    final payload = _corePayload(to, next.config, failover: next.failover?.spec);
    final previous = _state;
    _state = 'connecting';
    _vpnSwitched = () {
      // As at a start, before the new core's first status: nothing of the
      // old core's selector is left.
      _coreRuns(to, null);
      _coreRuns(to, next);
      _coreSession = payload;
      _coreSwitched = true;
      _coreStatus = null;
      _latestMetrics = {};
      _metricsAt = null;
      _connections.clear();
    };
    try {
      await _native('switchVPN', payload);
    } on PlatformException catch (error) {
      if (error.code == 'vpn_reload_restart' && _process == launch) {
        _state = previous;
        return false;
      }
      // Ended, as a failed start.
      changed?.call();
      if (_process == launch) {
        _process = null;
        _metricsProcess = null;
      }
      _coreRuns(to, null);
      rethrow;
    } finally {
      _vpnSwitched = null;
    }
    changed?.call();
    _checkGeneration(generation);
    publish?.call();
    await _coreUp(to, generation);
    return true;
  }

  Future<CatalogMap> _native(
    String method,
    CatalogMap payload, {
    Duration? timeout,
    bool allowDisposed = false,
    int? manualProbe,
    // Kills the worker when it completes, as a cancelled manual probe's is.
    Future<void>? interrupt,
  }) async {
    final generation = _generation;
    final session = {
      'runVPN',
      'stopVPN',
      'reloadVPN',
      'switchVPN',
    }.contains(method);
    final request = jsonEncode({
      'apiVersion': 1,
      'method': method,
      'payload': {...payload, if (method == 'runVPN') 'reuseSession': true},
    });
    // UTF-8 takes at most three bytes for a UTF-16 unit, so only a request
    // that could be too large is encoded to be measured.
    const limit = 16 * 1024 * 1024;
    if (request.length * 3 > limit && utf8.encode(request).length > limit)
      throw desktopError('request_too_large');
    final runtime = {'runXrayFromJson', 'runVPN'}.contains(method),
        lease = method == 'acquireCatalog',
        storage = {
          'loadCatalog',
          'saveCatalog',
          'setAsideCatalog',
          'staleVPNGuard',
          'otherVPNNames',
          'otherVPNs',
        }.contains(method);
    final cancellable = !runtime && !session && !lease && !storage;
    // Each Windows core launch costs about 0.5 s, and a connect saves twice.
    // Linux keeps one-shot storage cores for its Secret Service sessions.
    final leased = storage && Platform.isWindows && _lease != null;
    final reused = session && _vpnSession != null || leased;
    final launch = leased
        ? _lease!
        : reused
        ? _vpnSession!
        : _startProcess(corePath);
    if (session) _vpnSession = launch;
    if (runtime) _process = launch;
    if (lease) _lease = launch;
    final Process process;
    try {
      process = await launch;
    } on Object {
      if (runtime) _process = null;
      if (lease) _lease = null;
      if (_vpnSession == launch) _vpnSession = null;
      throw desktopError('native_unavailable');
    }
    if (lease) {
      _leaseOutput = StreamIterator(process.stdout);
      _leaseExit = process.exitCode;
    }
    if (!reused)
      unawaited(process.stderr.drain<void>().catchError((Object _) {}));
    void cancelProbe() => process.kill();
    if (cancellable) _workers.add(process);
    if (manualProbe != null) _manualProbeCancels.add(cancelProbe);
    var running = true;
    unawaited(
      interrupt?.then((_) {
        if (running) cancelProbe();
      }),
    );
    var retained = leased;
    if (!reused)
      unawaited(
        process.exitCode.then((_) {
          if (_vpnSession == launch) _vpnSession = null;
          if (runtime && _process == launch) {
            _process = null;
            // _stopProcess reaps on purpose; its caller reports the outcome.
            if (_state == 'connected' && _stopping == null)
              _reportUnexpectedStop(session: session);
          }
          // The next storage request takes the lease again; the connection
          // stays up meanwhile.
          if (lease) _detachLease(launch);
        }),
      );
    try {
      if (cancellable && !allowDisposed && _stale(generation, manualProbe)) {
        process.kill();
        throw desktopError('cancelled');
      }
      if (runtime) {
        _metricsProcess = process;
        _latestMetrics = {};
        _metricsAt = null;
        _connections.clear();
        // Each tunnel's first path report is its baseline, even when a
        // reused session process carries it.
        _pathCore = null;
        _pathGeneration = null;
        _systemDnsUnavailable = null;
      }
      if (session) {
        // A session whose output ended answers nothing more; its exit clears it.
        if (reused && _vpnReplyProcess != process)
          throw desktopError('native_unavailable');
        _vpnReplyProcess = process;
      }
      // Awake time: a connect that straddles a sleep must not run out at resume.
      final response = awakeTimeout(
        lease || leased
            ? _readLine(_leaseOutput!)
            : reused
            ? (_vpnReply = Completer<CatalogMap>()).future
            : runtime
            ? _readRuntimeResponse(process, session: session)
            : _readResponse(process),
        timeout ??
            (method == 'fetchSubscription' ||
                    method == 'subscriptionAccountInfo'
                ? const Duration(seconds: 35)
                : method == 'prepareRoutingAssets'
                ? const Duration(seconds: 370)
                : method == 'runVPN' || method == 'switchVPN'
                ? const Duration(seconds: 120)
                // Longer than the helper waits for its tunnel to load the
                // configuration, so the helper's answer is the one that counts.
                : method == 'reloadVPN'
                ? const Duration(seconds: 50)
                : _replyTimeout),
      );
      // A lease that missed a reply can no longer pair replies with requests,
      // so it ends; the next storage request takes a new one.
      if (leased)
        unawaited(
          response.then<void>(
            (_) {},
            onError: (Object _) {
              process.kill();
              _detachLease(launch);
            },
          ),
        );
      final write = Future<void>(() async {
        process.stdin.writeln(request);
        await process.stdin.flush();
      });
      final values = await Future.wait<Object?>([
        response,
        write,
      ], eagerError: true);
      final reply = catalogMap(values.first);
      if (reply['success'] != true) {
        final failure = desktopFailureCode(
          reply['error'],
          runtime: runtime,
          method: method,
        );
        // The helper answered, so its elevated owner lives on for the next
        // command; if it exits instead, its exit clears the session. No tunnel
        // is running after a failed start, so clear _process so cleanup does
        // not send a spurious stopVPN {hold: true} and falsely mark a guard.
        if (session) retained = true;
        if (runtime && _process == launch) _process = null;
        throw PlatformException(
          code: failure,
          message: desktopError(
            failure,
            missing: (reply['data'] as Map?)?['missing'],
          ).message,
          details: method == 'ping' ? reply['data'] : null,
        );
      }
      if (runtime || session || lease || leased) {
        retained = true;
      } else if (await process.exitCode.timeout(const Duration(seconds: 3)) !=
          0) {
        throw desktopError('operation_failed');
      }
      return catalogMap(reply['data'] ?? {});
    } on Object catch (error) {
      // A worker ended by Stop or probe preemption must stop its caller's loop.
      if (cancellable && !allowDisposed && _stale(generation, manualProbe))
        throw desktopError('cancelled');
      if (error is PlatformException) rethrow;
      throw desktopError('operation_failed');
    } finally {
      _workers.remove(process);
      if (manualProbe != null) _manualProbeCancels.remove(cancelProbe);
      running = false;
      if (!retained) {
        if (timeout != null && !runtime && !lease) process.kill();
        await _reap(launch);
        if (_process == launch) _process = null;
        if (_lease == launch) _lease = null;
        if (_vpnSession == launch) _vpnSession = null;
      }
    }
  }

  void _detachLease(Future<Process> launch) {
    if (_lease != launch) return;
    _lease = null;
    _leaseOutput = null;
  }

  Future<CatalogMap> _readResponse(Process process) async {
    final output = StreamIterator(process.stdout);
    try {
      return await _readLine(output);
    } finally {
      await output.cancel();
    }
  }

  // The core sends nothing after a reply until the next request.
  Future<CatalogMap> _readLine(StreamIterator<List<int>> output) async {
    final bytes = BytesBuilder(copy: false);
    while (await output.moveNext()) {
      final chunk = output.current;
      if (bytes.length + chunk.length > 16 * 1024 * 1024 + 1)
        throw desktopError('operation_failed');
      final end = chunk.indexOf(10);
      bytes.add(end < 0 ? chunk : chunk.sublist(0, end));
      if (end >= 0)
        return catalogMap(jsonDecode(utf8.decode(bytes.takeBytes())));
    }
    throw desktopError('operation_failed');
  }

  Future<CatalogMap> _readRuntimeResponse(
    Process process, {
    bool session = false,
  }) {
    final ready = Completer<CatalogMap>();
    if (session) _vpnReply = ready;
    final bytes = BytesBuilder(copy: false);
    void failed() {
      if (!ready.isCompleted)
        ready.completeError(desktopError('operation_failed'));
      if (session &&
          _vpnReplyProcess == process &&
          _vpnReply != null &&
          !_vpnReply!.isCompleted) {
        _vpnReply!.completeError(desktopError('operation_failed'));
        _vpnReply = null;
      }
      if (session && _vpnReplyProcess == process) _vpnReplyProcess = null;
      process.kill();
    }

    process.stdout.listen(
      (chunk) {
        try {
          var offset = 0;
          while (offset < chunk.length) {
            final end = chunk.indexOf(10, offset);
            final stop = end < 0 ? chunk.length : end;
            if (bytes.length + stop - offset > 16 * 1024 * 1024)
              throw const FormatException();
            bytes.add(chunk.sublist(offset, stop));
            offset = end < 0 ? chunk.length : end + 1;
            if (end < 0) continue;
            final value = catalogMap(
              jsonDecode(utf8.decode(bytes.takeBytes())),
            );
            final event = value['event'];
            if (event != 'metrics' &&
                event != 'logs' &&
                event != 'connections' &&
                event != 'failover' &&
                event != 'path' &&
                event != 'systemDNS' &&
                event != 'stopped' &&
                session) {
              final pending = _vpnReply;
              if (_vpnReplyProcess != process ||
                  pending == null ||
                  pending.isCompleted)
                throw const FormatException();
              _vpnReply = null;
              if (value['success'] == true) _vpnSwitched?.call();
              _vpnSwitched = null;
              pending.complete(value);
            } else if (!ready.isCompleted && !session) {
              ready.complete(value);
            } else if (event == 'stopped' && session) {
              // The tunnel ended by itself. Its elevated owner waits for the
              // next connect, which then needs no new consent.
              if (_vpnReplyProcess == process &&
                  _process != null &&
                  _process == _vpnSession) {
                _process = null;
                _metricsProcess = null;
                if (_state == 'connected' && _stopping == null)
                  _reportUnexpectedStop(session: true);
              }
            } else if (event == 'logs' && value['data'] is Map) {
              _appendLogs(catalogMap(value['data']));
            } else if (event == 'connections' && value['data'] is Map) {
              if (_metricsProcess == process)
                _appendConnections(catalogMap(value['data']));
            } else if (event == 'failover' && value['data'] is Map) {
              if (_metricsProcess == process)
                _coreChanged(catalogMap(value['data']));
            } else if (event == 'path' && value['data'] is Map) {
              final generation = catalogMap(value['data'])['generation'];
              if (generation is! int) throw const FormatException();
              if (_metricsProcess == process)
                _corePathReported(process, generation);
            } else if (event == 'systemDNS' && value['data'] is Map) {
              final unavailable = catalogMap(value['data'])['unavailable'];
              if (unavailable is! String) throw const FormatException();
              if (_metricsProcess == process)
                _systemDnsUnavailable = unavailable.isEmpty
                    ? null
                    : unavailable;
            } else {
              if (event != 'metrics' || value['data'] is! Map)
                throw const FormatException();
              if (_metricsProcess == process) {
                _latestMetrics = catalogMap(value['data']);
                _metricsAt = DateTime.now();
              }
            }
          }
        } on Object {
          failed();
        }
      },
      onError: (Object _) => failed(),
      onDone: () {
        failed();
      },
      cancelOnError: true,
    );
    return ready.future;
  }

  // The core reports its path generation when it starts and each time it
  // found its network path changed (the tunnel's helper, in VPN mode). A
  // change makes what was measured before it stale: liveness failures and
  // transfer stalls start over, and a check that was in flight is dropped
  // when it ends. A suspicion is checked again on the new path at once.
  void _corePathReported(Process process, int generation) {
    final known = _pathCore == process ? _pathGeneration : null;
    _pathCore = process;
    _pathGeneration = generation;
    if (known == null || known == generation) return;
    _pathEpoch++;
    _restoreAsked = null;
    final suspected = _livenessFailures > 0 || _transferStalls > 0;
    final stalled = _transferStalls > 0;
    _livenessFailures = 0;
    _transferStalls = 0;
    _stallRestart = null;
    if (suspected && _state == 'connected') {
      _livenessAt = null;
      if (stalled) _transferNow = true;
    }
    _automation.corePathChanged(_now);
    _checkLivenessChanged();
    _scheduleAutomation();
  }

  void _reportUnexpectedStop({required bool session}) {
    _state = 'failed';
    if (session && _catalog?.settings.blockWithoutVPN == true)
      _guardKept = true;
    unawaited(_syncSystemProxy());
    // Settings edits reconnect, so the catalog matches the running session.
    final settings = _catalog?.settings;
    _listener?.call(
      !session
          // The OS proxy stays on the closed listener.
          ? settings != null && settings.systemProxy && settings.blockWithoutVPN
                ? 'connection_stopped_proxy_blocked'
                : 'connection_stopped'
          : _catalog?.settings.blockWithoutVPN == true
          ? 'connection_stopped_blocked'
          // A killed helper can leave its DNS guard; Repair VPN setup clears it.
          : 'connection_stopped_repair',
    );
  }

  Future<void> _reap(
    Future<Process>? launch, {
    Duration? grace,
    Duration? killWait,
  }) async {
    if (launch == null) return;
    final Process process;
    try {
      process = await launch;
    } on Object {
      return;
    }
    unawaited(process.stdin.close().catchError((Object _) {}));
    try {
      // The VPN broker waits for its elevated child and owned network cleanup.
      await process.exitCode.timeout(grace ?? _helperExitGrace);
    } on TimeoutException {
      process.kill();
      final waitAfterKill = killWait ?? const Duration(seconds: 3);
      if (waitAfterKill <= Duration.zero) return;
      try {
        await process.exitCode.timeout(waitAfterKill);
      } on TimeoutException {
        // Shutdown and later stops must still complete.
      }
    }
  }

  static Duration _remainingBudget(DateTime? deadline, Duration fallback) {
    if (deadline == null) return fallback;
    final left = deadline.difference(DateTime.now());
    if (left <= Duration.zero) return Duration.zero;
    return left < fallback ? left : fallback;
  }

  static bool _failedBeforeGuard(Object error) {
    if (error is! PlatformException) return false;
    final code = error.code;
    return const {
          'vpn_guard_busy',
          'elevation_denied',
          'elevation_failed',
          'native_unavailable',
          'cancelled',
          'invalid_configuration',
          'unsupported_profile',
          'request_too_large',
          'assets_missing',
          'assets_unavailable',
          'invalid_assets',
          'invalid_geodata',
          'missing_geodata',
          'vpn_firewall_unavailable',
        }.contains(code) ||
        wintunFailure(code);
  }

  Duration _inFlightReleaseWait() =>
      Duration(milliseconds: max(1, _helperExitGrace.inMilliseconds ~/ 4));

  // Waits briefly for an in-flight runVPN/reloadVPN reply so explicit release
  // can send stopVPN {release: true} over the live elevated session instead of
  // reaping via stdin EOF (which keeps Block without VPN armed).
  Future<({bool timedOut, Duration elapsed})> _awaitInFlightVPNReply({
    DateTime? deadline,
  }) async {
    final inFlight = _vpnReply;
    if (inFlight == null) return (timedOut: false, elapsed: Duration.zero);
    final limit = _remainingBudget(deadline, _inFlightReleaseWait());
    if (limit <= Duration.zero) return (timedOut: true, elapsed: Duration.zero);
    final clock = Stopwatch()..start();
    try {
      await inFlight.future.timeout(limit);
      return (timedOut: false, elapsed: clock.elapsed);
    } on TimeoutException {
      return (timedOut: true, elapsed: clock.elapsed);
    } on Object {
      // An error reply or broken pipe already completed the in-flight call.
      return (timedOut: false, elapsed: clock.elapsed);
    }
  }

  // hold: another start follows. With the Kill switch setting the core then
  // keeps its kill switch between the two tunnels, so nothing leaves outside
  // while a server switch, a settings change or failover restarts the tunnel.
  // The plain stop of a disconnect lifts it.
  // release: the user wants no VPN (Disconnect, quitting). The stop then also
  // lifts the kill switch a lost tunnel kept, which other plain stops (failure
  // cleanup) leave, and it reaches the helper while the app closes: a helper
  // whose input just closes takes it for a lost tunnel and keeps the switch.
  Future<void> _stopProcess({
    bool hold = false,
    bool release = false,
    DateTime? deadline,
  }) => _stopping ??= () async {
    final launch = _process;
    final blockingSession =
        launch != null &&
        launch == _vpnSession &&
        _catalog?.settings.xrayTunEnabled == true &&
        _catalog?.settings.blockWithoutVPN == true;
    var inFlightTimedOut = false;
    var inFlightElapsed = Duration.zero;
    if (release &&
        !hold &&
        blockingSession &&
        _vpnReply != null &&
        !_storageLost) {
      final result = await _awaitInFlightVPNReply(deadline: deadline);
      inFlightTimedOut = result.timedOut;
      inFlightElapsed = result.elapsed;
    }
    if (launch != null &&
        launch == _vpnSession &&
        _vpnReply == null &&
        (!_disposed || release) &&
        !_storageLost) {
      try {
        final stopped = await _native(
          'stopVPN',
          {if (hold) 'hold': true else if (release) 'release': true},
          // Quitting waits for it no longer than its shared release deadline.
          timeout: _disposed
              ? _remainingBudget(deadline, _helperExitGrace)
              : null,
        );
        _guardKept = _guardHeld =
            hold &&
            _catalog?.settings.xrayTunEnabled == true &&
            _catalog?.settings.blockWithoutVPN == true;
        // The helper keeps retrying the release; until it works, names may not resolve.
        if (stopped['warning'] == 'vpn_dns_release_failed')
          _listener?.call('vpn_dns_release_failed');
      } on Object {
        // The helper's routes and guards end with its broker. A failed stop
        // must not leave Stop, intent and reconnect stuck behind it.
        await _reap(
          launch,
          grace: _disposed
              ? _remainingBudget(
                  deadline,
                  Duration(
                    milliseconds: max(1, _helperExitGrace.inMilliseconds ~/ 4),
                  ),
                )
              : null,
          killWait: _disposed
              ? _remainingBudget(deadline, const Duration(seconds: 1))
              : null,
        );
        if (_vpnSession == launch) _vpnSession = null;
        if (release && blockingSession) _guardKept = true;
      }
    } else {
      Duration? reapGrace;
      if (_disposed) {
        reapGrace = _remainingBudget(
          deadline,
          inFlightTimedOut
              ? Duration(
                  milliseconds: max(1, _helperExitGrace.inMilliseconds ~/ 4),
                )
              : _helperExitGrace,
        );
      } else if (inFlightElapsed > Duration.zero) {
        reapGrace = Duration(
          milliseconds: max(
            1,
            _helperExitGrace.inMilliseconds - inFlightElapsed.inMilliseconds,
          ),
        );
      }
      await _reap(
        launch,
        grace: reapGrace,
        killWait: _disposed
            ? _remainingBudget(deadline, const Duration(seconds: 1))
            : null,
      );
      if (_vpnSession == launch) _vpnSession = null;
      if (release && blockingSession) {
        _guardKept = true;
        if (inFlightTimedOut) _inFlightReaped = true;
      }
      if (!hold) await _liftHeldGuard(release: release, deadline: deadline);
    }
    if (_process == launch) _process = null;
    _metricsProcess = null;
    _coreStatus = null;
    _systemDnsUnavailable = null;
    _connections.clear();
  }().whenComplete(() => _stopping = null);

  // Lifts the kill switch a restart's stop kept, when no tunnel follows it: a
  // disconnect during the restart, or a server name nothing can resolve. A
  // release also lifts the one a lost tunnel kept; without a helper to take
  // it, that one stays kept for _disconnect to clear.
  Future<void> _liftHeldGuard({bool release = false, DateTime? deadline}) async {
    if (!_guardHeld && !(release && _guardKept)) return;
    if (release &&
        _vpnSession != null &&
        _vpnReply != null &&
        !_storageLost) {
      await _awaitInFlightVPNReply(deadline: deadline);
    }
    final session = _vpnSession;
    final reachable =
        session != null &&
        _vpnReply == null &&
        (!_disposed || release) &&
        !_storageLost;
    if (!release || reachable) _guardKept = _guardHeld = false;
    if (!reachable) return;
    try {
      await _native(
        'stopVPN',
        {if (release) 'release': true},
        timeout: _disposed
            ? _remainingBudget(deadline, _helperExitGrace)
            : null,
      );
    } on Object {
      await _reap(
        session,
        grace: _disposed
            ? _remainingBudget(
                deadline,
                Duration(
                  milliseconds: max(1, _helperExitGrace.inMilliseconds ~/ 4),
                ),
              )
            : null,
        killWait: _disposed
            ? _remainingBudget(deadline, const Duration(seconds: 1))
            : null,
      );
      if (_vpnSession == session) _vpnSession = null;
      // The helper went with the kill switch in place.
      if (release) _guardKept = true;
    }
  }

  // release: the user's Disconnect or quitting (see _stopProcess). Other
  // stops, such as a sleep's, are plain.
  Future<void> _disconnect({
    bool release = false,
    bool syncProxy = true,
  }) async {
    _cancelCamera?.call();
    _linkStopGeneration++;
    _generation++;
    _state = 'disconnecting';
    _inFlightReaped = false;
    final deadline = _disposed ? DateTime.now().add(_helperExitGrace) : null;
    // A connect clears this mark when it ends, which may be before the stops do.
    final stale = _guardStale;
    _killWorkers();
    await _stopProcess(release: release, deadline: deadline);
    await _operation?.future;
    await _manualProbesDone?.future;
    // A launch can cross the first cancellation.
    await _stopProcess(release: release, deadline: deadline);
    // No helper took the stop: one that crashed or was reaped leaves its kill
    // switch until a helper clears it. Disconnect still ends when that fails,
    // and the notice points at Repair VPN setup. Quitting asks for no consent
    // unless this stop had to reap a hung in-flight blocking session, in which
    // case a fallback clear runs within the shared quit release deadline.
    if (release &&
        (!_disposed || _inFlightReaped) &&
        !_storageLost &&
        _vpnSession == null &&
        (_guardKept || stale)) {
      try {
        await _clearStaleGuard(
          timeout: _disposed ? _helperExitGrace : const Duration(seconds: 90),
          deadline: deadline,
          allowDisposed: _disposed,
        );
        _guardKept = _guardHeld = false;
      } on Object catch (error) {
        if (!_disposed &&
            (error is! PlatformException || error.code != 'cancelled'))
          _listener?.call('vpn_guard_stale');
      }
    }
    // After the operation it waited for, which may have failed on a port.
    _listenerFailure = _listenerLogged = null;
    _state = 'disconnected';
    if (syncProxy) await _syncSystemProxy(force: true);
  }
}

/// Why a local proxy port could not be bound, from the bind's OS error. Windows
/// answers WSAEACCES for a port in a range it reserved (Hyper-V, WSL and Docker
/// reserve them) and for one another program holds for itself; 'reserved'
/// covers both. Every system refuses a port another program listens on.
String listenerFailureReason(int? errorCode) => switch (errorCode) {
  10013 => 'reserved',
  10048 || 98 || 48 => 'taken',
  _ => 'unavailable',
};

/// The code a core's failed reply to [method] surfaces as: the app words these
/// codes itself; any other is the generic failure of a connection or of
/// another operation.
String desktopFailureCode(
  Object? code, {
  required bool runtime,
  String? method,
}) {
  // A provider without a 3x-ui account page answers `?format=info` with its
  // feed: the details then show no account status (D-4, review #17).
  if (method == 'subscriptionAccountInfo' && code == 'invalid_feed')
    return 'invalid_feed';
  // A switch the running tunnel refused: it runs on, and the app restarts it.
  if (method == 'switchVPN') {
    if (code == 'vpn_reload_restart') return 'vpn_reload_restart';
    runtime = true;
  }
  const safe = {
    'invalid_assets',
    'invalid_geodata',
    'input_too_large',
    'missing_geodata',
    'assets_missing',
    'assets_unavailable',
    'approval_required',
    'invalid_target',
    'storage_busy',
    'storage_corrupt',
    'storage_unavailable',
    'storage_conflict',
    'invalid_catalog',
    'invalid_configuration',
    'unsupported_profile',
    'unencrypted_server',
    'connection_failed',
    'elevation_denied',
    'elevation_failed',
    'vpn_firewall_unavailable',
    'vpn_guard_busy',
    'invalid_url',
    'encrypted_feed',
    'fetch_failed',
    'dns_failed',
    'provider_unreachable',
    'provider_error',
    'rate_limited',
    'subscription_denied',
    'subscription_unavailable',
    'hwid_limit',
    'hwid_required',
    'invalid_qr_image',
    'invalid_request',
    'invalid_backup',
    'invalid_backup_password',
    'recording_empty',
    'recording_failed',
    'update_unsigned',
    'update_signature_invalid',
    'update_invalid',
    'update_package_missing',
    'update_not_newer',
    'update_checksum_mismatch',
    'update_unsupported',
    'update_unavailable',
    'update_failed',
  };
  if (code is String && (safe.contains(code) || wintunFailure(code)))
    return code;
  return runtime ? 'connection_failed' : 'operation_failed';
}
