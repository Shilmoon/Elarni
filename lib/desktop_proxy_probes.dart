part of 'desktop_proxy.dart';

extension _ProxyProbes on DesktopProxy {
  // Ports handed to probe cores that are still running; parallel picks repeat
  // one. Two probes on one port fail: with SO_REUSEPORT (Linux, macOS) each gets
  // some of the other's connections and its SOCKS login fails, and on Windows
  // the second core cannot listen.
  static final _probePorts = <int>{};

  Future<CatalogMap> _pingICMP(CatalogMap args, int generation) async {
    final catalog = _catalog!;
    // Never stop the tunnel or lift a kept Kill Switch guard for an ICMP probe.
    if (catalog.settings.blockWithoutVPN &&
        ((_state == 'connected' && catalog.settings.xrayTunEnabled) ||
            _guardKept))
      throw desktopError('disconnect_to_test');
    if (_state != 'connected' || !catalog.settings.xrayTunEnabled)
      return _ping(args, generation);
    _state = 'disconnecting';
    try {
      await _stopProcess();
      _checkGeneration(generation);
      _state = 'prepared';
    } on Object {
      // Sleep cancels without disconnecting; the runtime is down either way.
      _state = 'failed';
      _checkGeneration(generation);
      rethrow;
    }
    try {
      return await _ping(args, generation);
    } on Object {
      _checkGeneration(generation);
      throw desktopError('icmp_failed_restored');
    } finally {
      // A user's Stop, sleep or disposal cancels restoration as well as probing.
      if (!_disposed && !_storageLost && generation == _generation) {
        try {
          await _start(catalog, generation);
        } on Object {
          await _stopProcess();
          _state = 'failed';
          _checkGeneration(generation);
          throw desktopError('icmp_restore_failed');
        }
      }
      // This probe stopped and restarted the connection.
      _listener?.call(null);
    }
  }

  Future<CatalogMap> _ping(
    CatalogMap args,
    int generation, {
    DesktopCatalog? usingCatalog,
    bool automatic = false,
    // A round's end (in [_now] seconds): a probe that no longer fits by
    // then is not sent and fails with "deadline".
    double? deadline,
    int? manualProbe,
    Stopwatch? probeClock,
  }) async {
    final catalog = usingCatalog ?? _catalog!;
    final protocol = args['protocol']! as String;
    final running = _coreGroup && _state == 'connected'
        ? _coreNodes[_coreStatus?['active']] ?? catalog.selected
        : catalog.selected;
    final id = protocol == 'activeProxy' ? running : args['nodeId'];
    if (id is! String) throw desktopError('invalid_profile');
    final active =
        _state == 'connected' &&
        id == running &&
        {'proxy', 'activeProxy'}.contains(protocol);
    final retained = active && _coreGroup ? _coreRevisions[id] : null;
    if (retained == null && catalog.node(id)['format'] != 'xrayProfile') {
      throw desktopError('invalid_profile');
    }
    final timeout = args['timeout']! as int;
    // A transfer check (N9-01) instead of a latency probe: its answer is a
    // verdict, whatever the bytes did.
    final transfer = args['transfer'] == true;
    // A sampled probe's warm-up and each sample keep the timeout; double mode
    // without samples adds its 500 ms inter-dial gap. Direct TCP/ICMP stay at
    // strict [timeout].
    final limit = !transfer && protocol != 'tcp' && protocol != 'icmp'
        ? DesktopAutomation.probeLimit(
            timeout,
            args['samples'] as int? ?? 0,
            mode: args['mode'] as String? ?? 'default',
          )
        : Duration(seconds: timeout);
    final moves = _coreMoves;
    bool obsolete() => moves != _coreMoves &&
        (active || (_lastActiveMove[id] ?? 0) > moves);
    void fits() {
      if (deadline != null && _now + limit.inMilliseconds / 1000 > deadline)
        throw desktopError('deadline');
    }

    if (automatic) {
      // TSPU freezes an SNI after more than 3 handshakes under ~50 ms apart.
      // A near server's probe can end sooner, so starts 50 ms apart keep any
      // 50 ms window to two even when one dial takes up to 50 ms longer than
      // the next (40 ms let two handshakes 46 ms apart through on loaded CI).
      // Starts toward one SNI or server, the selected one's checks included,
      // are 500 ms apart.
      final lanes = retained != null
          ? _coreProbeLanes[id] ?? const <String>{}
          : catalog.probeLanes(catalog.node(id));
      for (;;) {
        _checkGeneration(generation);
        final now = _clock.elapsedMilliseconds;
        final nextStart = max(
          _lastAutomaticProbe + 50,
          _probeSpacing.earliestStart(lanes, now),
        );
        if (nextStart <= now) {
          fits();
          _lastAutomaticProbe = now;
          _probeSpacing.started(lanes, now);
          break;
        }
        await Future<void>.delayed(Duration(milliseconds: nextStart - now));
      }
    }
    final clock = probeClock ?? (Stopwatch()..start());
    Duration timeLeft() {
      _checkGeneration(generation, manualProbe);
      final remaining = limit - clock.elapsed;
      if (remaining <= Duration.zero) throw desktopError('ping_failed');
      return remaining;
    }
    if (!automatic) timeLeft();

    // Xray's userspace ICMP echo does not measure the remote endpoint.
    if (protocol == 'icmp' &&
        _state == 'connected' &&
        catalog.settings.xrayTunEnabled)
      throw desktopError('unavailableProbePath');
    final needsPermit = protocol != 'icmp';
    Future<void> Function()? releasePermit;
    if (needsPermit) {
      releasePermit = await _acquireExternalProbePermit(
        catalog,
        id,
        automatic: automatic,
        generation: generation,
        manualProbe: manualProbe,
        deadline: deadline,
        timeout: limit,
      );
      // Queue waiting time is excluded from the probe's network timeout.
      if (probeClock == null) {
        clock
          ..reset()
          ..start();
      }
    }
    int? reserved;
    try {
      int latency;
      Object? exit, verdict, transferBytes;
      List<int>? delays;
      if (protocol == 'tcp' || protocol == 'icmp') {
        final (:endpoint, :mapping) = await _probeTarget(
          catalog,
          id,
          manualProbe: manualProbe,
        );
        if (protocol == 'tcp' && endpoint['supportsTcpProbe'] != true) {
          throw PlatformException(
            code: 'unsupported_ping_method',
            message:
                "Direct TCP is not supported by this endpoint's transport. Use Proxy testing.",
          );
        }
        final addresses = await _endpointAddresses(
          endpoint,
          DesktopProxy._nodeSettings(catalog, catalog.node(id)),
          mapping: await mapping,
          manualProbe: manualProbe,
        );
        _checkGeneration(generation, manualProbe);
        if (protocol == 'tcp') {
          // Only a running VPN captures this app's own connections. Elsewhere
          // a core per probe (about 33 MiB while it waits) measures the same.
          if ((Platform.isWindows || Platform.isLinux) &&
              catalog.settings.xrayTunEnabled &&
              !{'disconnected', 'prepared'}.contains(_state)) {
            final result = await _native('pingEndpoint', {
              'address': addresses.first.address,
              'port': endpoint['port'],
              'timeout': timeout,
            }, timeout: timeLeft(), manualProbe: manualProbe);
            latency = result['delay']! as int;
          } else {
            latency = await _directTcpConnect(
              addresses.first, endpoint['port']! as int, timeLeft(), generation, manualProbe,
            );
          }
        } else {
          latency = await _icmp(
            addresses.first,
            timeout,
            generation,
            manualProbe,
          );
        }
      } else {
        final payload = <String, Object?>{
          for (final key
              in transfer
                  ? ['url', 'timeout', 'method', 'transferIdleMs']
                  : [
                      'url',
                      'timeout',
                      'method',
                      'mode',
                      'expectedStatus',
                      'expectedBody',
                    ])
            key: args[key],
          if (args['trace'] == true) 'trace': true,
          if (args['samples'] case final int samples) 'samples': samples,
          if (transfer) 'transfer': true,
        };
        // Only-listed mode sends the probe process direct, so it uses the proxy listener.
        if (active &&
            catalog.settings.xrayTunEnabled &&
            catalog.settings.perAppMode != 'proxyOnly') {
          payload['packetPath'] = true;
        } else if (active) {
          payload['proxy'] = _listenerProxy(catalog);
          payload['configJSON'] = jsonEncode({
            'inbounds': [],
            'outbounds': [
              {'protocol': 'freedom'},
            ],
          });
        } else {
          int port;
          do {
            final socket = await ServerSocket.bind(
              InternetAddress.loopbackIPv4,
              0,
            );
            port = socket.port;
            await socket.close();
          } while (!_probePorts.add(port));
          reserved = port;
          // Other local apps, including ones the VPN excludes, must not
          // borrow this listener while the probe runs.
          final username = desktopID(), password = desktopID();
          // A bulk test runs this for every server: the probe reads the
          // catalog's server in place instead of copying the catalog. Policy
          // markers are stripped so the standalone probe core tests the target
          // server directly and passes ValidateClientFileAccess.
          final probe = catalog.only(
            id,
            {
              'selectedNodeId': id,
              'inboundCredentials': {
                'username': username,
                'password': password,
              },
              'settings': catalog.settings
                  .copyWith(
                    xrayTunEnabled: false,
                    systemProxyEnabled: false,
                    perAppMode: 'off',
                    socksPort: port,
                    httpInboundEnabled: false,
                    allowLAN: false,
                    inboundAuthEnabled: true,
                    // The VPN blocks DNS outside the tunnel, so the probe core
                    // dials the address the app resolved through it.
                    resolveServer:
                        catalog.settings.resolveServer ||
                        _state == 'connected' &&
                            catalog.settings.xrayTunEnabled,
                  )
                  .toMap(),
            },
            includePolicyDependencies: false,
          );
          payload.addAll(DesktopProxy._runtimeAssets(probe));
          payload['configJSON'] = await _prepareConfig(
            probe,
            probe.node(id),
            manualProbe: manualProbe,
          );
          payload['proxy'] = 'socks5://$username:$password@127.0.0.1:$port';
        }
        _checkGeneration(generation, manualProbe);
        // Pacing, the port and the config took their time.
        fits();
        // Automatic probes keep their whole timeout for the core, which ends
        // them itself; the margin only bounds a hung core. Manual ping
        // subprocesses start Go's ProbeLimit at dispatch, so give them the
        // full limit plus a short flush grace.
        final response = await _native(
          'ping',
          payload,
          timeout: automatic
              ? limit + const Duration(seconds: 5)
              : limit + const Duration(milliseconds: 250),
          manualProbe: manualProbe,
        );
        latency = response['delay']! as int;
        if (latency < 0) throw desktopError('ping_failed');
        exit = response['exit'];
        verdict = response['verdict'];
        transferBytes = response['transferBytes'];
        final rawDelays = response['delays'];
        if (rawDelays is List) {
          delays = rawDelays.whereType<num>().map((v) => v.toInt()).toList();
        }
        if (transfer && verdict is! String) throw desktopError('ping_failed');
      }
      _checkGeneration(generation, manualProbe);
      // Through a tunnel whose core moved meanwhile: of no one member.
      if (obsolete()) {
        throw desktopError('cancelled');
      }
      return {
        'nodeId': id,
        'configurationRevision':
            retained ?? catalog.node(id)['configurationRevision'] ?? id,
        'protocol': protocol,
        'status': 'success',
        'latencyMs': latency,
        'timestamp': DateTime.now().millisecondsSinceEpoch / 1000,
        'exit': ?exit,
        'verdict': ?verdict,
        'transferBytes': ?transferBytes,
        if (delays != null && delays.isNotEmpty) 'delays': delays,
      };
    } on Object catch (error) {
      if (error is PlatformException &&
          ({'unsupported_ping_method', 'deadline', 'cancelled'}.contains(
                error.code,
              ) ||
              _isProbeSchedulerNonFailureError(error))) {
        _checkGeneration(generation, manualProbe);
        final schedCode = _probeSchedulerNonFailureCode(error);
        if (schedCode != null && schedCode != error.code) {
          throw PlatformException(
            code: schedCode,
            message: desktopError(schedCode).message,
            details: error.details,
          );
        }
        rethrow;
      }
      _checkGeneration(generation, manualProbe);
      if (obsolete()) throw desktopError('cancelled');
      const code = 'ping_failed';
      throw PlatformException(
        code: code,
        message: desktopError(code).message,
        details: error is PlatformException ? error.details : null,
      );
    } finally {
      if (reserved != null) _probePorts.remove(reserved);
      if (releasePermit != null) await releasePermit();
    }
  }

  static const int _maxDesktopSessionProbes = 8;
  static const int _maxPerKeyExternalProbes = 2;

  static const Set<String> _probeSchedulerNonFailureCodes = {
    'probe_queue_timeout',
    'probe_rate_limited',
    'probe_cancelled',
    'probe_network_changed',
    'probe_scheduler_closed',
    'probe_busy',
    'probe_budget_exhausted',
    'policy_session_changed',
    'policy_invalid',
  };

  static bool _isProbeSchedulerNonFailure(String code) =>
      _probeSchedulerNonFailureCodes.contains(code);

  static String? _probeSchedulerNonFailureCode(PlatformException error) {
    if (_isProbeSchedulerNonFailure(error.code)) return error.code;
    final details = error.details;
    if (details is Map) {
      final detailCode = details['code'];
      if (detailCode is String && _isProbeSchedulerNonFailure(detailCode)) {
        return detailCode;
      }
      final diag = details['diagnostics'];
      if (diag is Map) {
        final diagCode = diag['code'];
        if (diagCode is String && _isProbeSchedulerNonFailure(diagCode)) {
          return diagCode;
        }
      }
    }
    return null;
  }

  static bool _isProbeSchedulerNonFailureError(PlatformException error) =>
      _probeSchedulerNonFailureCode(error) != null;

  List<String> _normalizedExternalProbeKeys(
    DesktopCatalog catalog,
    String nodeId,
  ) {
    final raw = catalog.probeLanes(catalog.node(nodeId));
    final out = <String>[];
    final seen = <String>{};
    for (final item in raw) {
      final key = item.trim().toLowerCase();
      if (key.isEmpty ||
          utf8.encode(key).length > 253 ||
          key.contains('://') ||
          RegExp(r'[\s\x00-\x1f\x7f]').hasMatch(key)) {
        continue;
      }
      if (seen.add(key)) {
        out.add(key);
        if (out.length >= 16) break;
      }
    }
    return out;
  }

  CatalogMap? _externalProbeTarget(
    DesktopCatalog catalog,
    String nodeId,
    List<String> keys,
  ) {
    for (final info in _runningPolicySlotMap.values) {
      for (final entry in info.memberNodes.entries) {
        if (entry.value == nodeId) {
          return {'group': info.slot, 'member': entry.key};
        }
      }
    }
    if (nodeId == catalog.selected && _corePrimaryOutboundTag != null) {
      return {'outboundTag': _corePrimaryOutboundTag};
    }
    if (_coreNeutralOutboundTag != null && keys.isNotEmpty) {
      return {'outboundTag': _coreNeutralOutboundTag};
    }
    if (_corePrimaryOutboundTag != null) {
      return {'outboundTag': _corePrimaryOutboundTag};
    }
    return null;
  }

  // Coordinates external DesktopProxy probe concurrency both locally (max 8
  // session / max 2 per overlapping host or SNI key) and across processes
  // through the running core's reserveProbeStart / releaseProbeStart IPC.
  // Queue waiting time is excluded from the probe's network timeout, and
  // scheduler errors never count as server failure evidence.
  Future<Future<void> Function()> _acquireExternalProbePermit(
    DesktopCatalog catalog,
    String nodeId, {
    required bool automatic,
    required int generation,
    int? manualProbe,
    double? deadline,
    required Duration timeout,
  }) async {
    final keys = _normalizedExternalProbeKeys(catalog, nodeId);
    final queueLimit = Duration(
      milliseconds: (timeout.inMilliseconds * 2).clamp(500, 30000),
    );
    final queueDeadline = DateTime.now().add(queueLimit);
    bool canAcquireLocal() {
      if (_externalProbeActive >= _maxDesktopSessionProbes) return false;
      for (final k in keys) {
        if ((_externalProbeKeyCounts[k] ?? 0) >= _maxPerKeyExternalProbes) {
          return false;
        }
      }
      return true;
    }

    while (!canAcquireLocal()) {
      _checkGeneration(generation, manualProbe);
      if (deadline != null && _now >= deadline) {
        throw desktopError('deadline');
      }
      final left = queueDeadline.difference(DateTime.now());
      if (left <= Duration.zero) {
        throw desktopError('probe_queue_timeout');
      }
      final waiter = Completer<void>();
      _externalProbeWaiters.add(waiter);
      void cancelWait() {
        if (!waiter.isCompleted) waiter.complete();
      }
      if (manualProbe != null) _manualProbeCancels.add(cancelWait);
      try {
        await waiter.future.timeout(
          left < const Duration(milliseconds: 250)
              ? left
              : const Duration(milliseconds: 250),
        );
      } on TimeoutException {
        _externalProbeWaiters.remove(waiter);
      } finally {
        if (manualProbe != null) _manualProbeCancels.remove(cancelWait);
      }
    }
    _checkGeneration(generation, manualProbe);
    _externalProbeActive++;
    for (final k in keys) {
      _externalProbeKeyCounts[k] = (_externalProbeKeyCounts[k] ?? 0) + 1;
    }
    void releaseLocal() {
      if (_externalProbeActive > 0) _externalProbeActive--;
      for (final k in keys) {
        final next = (_externalProbeKeyCounts[k] ?? 1) - 1;
        if (next <= 0) {
          _externalProbeKeyCounts.remove(k);
        } else {
          _externalProbeKeyCounts[k] = next;
        }
      }
      final waiters = _externalProbeWaiters.toList();
      _externalProbeWaiters.clear();
      for (final w in waiters) {
        if (!w.isCompleted) w.complete();
      }
    }

    String? coreSession;
    String? permitId;
    try {
      final session = _coreSessionId;
      if (_state == 'connected' && session != null) {
        final target = _externalProbeTarget(catalog, nodeId, keys);
        if (target == null) {
          throw desktopError('probe_scheduler_closed');
        }
        final ttlMs = (timeout.inMilliseconds + 10000).clamp(5000, 120000);
        final priority = automatic ? 'background' : 'normal';
        final useExtraKeys =
            target['group'] == null &&
            target['outboundTag'] != _corePrimaryOutboundTag &&
            keys.isNotEmpty;
        var networkRetries = 0;
        for (;;) {
          _checkGeneration(generation, manualProbe);
          if (deadline != null && _now >= deadline) {
            throw desktopError('deadline');
          }
          if (_state != 'connected' || _coreSessionId != session) {
            throw desktopError('probe_scheduler_closed');
          }
          final leftMs = queueDeadline.difference(DateTime.now()).inMilliseconds;
          if (leftMs <= 0) throw desktopError('probe_queue_timeout');
          // Keep each reserveProbeStart slice short so releaseProbeStart and
          // session control commands never deadlock behind a queued waiter.
          final sliceMs = min(100, leftMs);
          try {
            final res = await _reserveProbeStartLive({
              'session': session,
              'networkGeneration': _coreNetworkGeneration,
              'target': target,
              if (useExtraKeys) 'keys': keys,
              'priority': priority,
              'ttlMs': ttlMs,
              'maxQueueWaitMs': sliceMs,
            });
            final id = res['permitId'];
            if (id is! String || id.isEmpty) {
              throw desktopError('probe_scheduler_closed');
            }
            coreSession = session;
            permitId = id;
            break;
          } on PlatformException catch (error) {
            if (error.code == 'probe_queue_timeout' ||
                error.code == 'probe_rate_limited') {
              if (DateTime.now().isAfter(queueDeadline)) {
                rethrow;
              }
              await Future<void>.delayed(const Duration(milliseconds: 50));
              continue;
            }
            if (error.code == 'probe_network_changed') {
              // Refresh against latest network generation once if still connected.
              if (networkRetries++ == 0 &&
                  _state == 'connected' &&
                  _coreSessionId == session) {
                continue;
              }
              rethrow;
            }
            rethrow;
          }
        }
      }
    } on Object {
      releaseLocal();
      rethrow;
    }

    var released = false;
    return () async {
      if (released) return;
      released = true;
      try {
        if (coreSession != null && permitId != null) {
          await _releaseProbeStartLive(coreSession, permitId);
        }
      } finally {
        releaseLocal();
      }
    };
  }

  Future<int> _directTcpConnect(InternetAddress address, int port, Duration timeout, int generation, int? manualProbe) async {
    final watch = Stopwatch()..start();
    final (:connected, :cancel) = await _tcpDial(address, port);
    final done = connected.then((_) => watch.elapsedMilliseconds);
    unawaited(done.then<void>((_) {}, onError: (Object _) {}));
    if (_stale(generation, manualProbe)) { cancel(); throw desktopError('cancelled'); }
    final aborted = Completer<int>();
    void abort() { cancel(); if (!aborted.isCompleted) aborted.completeError(desktopError('cancelled')); }
    _manualProbeCancels.add(abort);
    try { return await Future.any<int>([done, aborted.future]).timeout(timeout, onTimeout: () { cancel(); throw desktopError('ping_failed'); }); }
    finally { _manualProbeCancels.remove(abort); }
  }

  Future<int> _icmp(
    InternetAddress address,
    int timeout,
    int generation, [
    int? manualProbe,
  ]) async {
    if (Platform.isLinux) {
      final result = await _native(
        'pingICMP',
        {'address': address.address, 'timeout': timeout},
        timeout: Duration(seconds: timeout + 5),
        manualProbe: manualProbe,
      );
      _checkGeneration(generation, manualProbe);
      return result['milliseconds']! as int;
    }
    if (!Platform.isWindows) throw desktopError('unsupported_operation');
    // Only a parsed numeric IP and bounded integer enter this fixed script.
    final script =
        r"$ErrorActionPreference='Stop'; $p=New-Object System.Net.NetworkInformation.Ping; try { $r=$p.Send('" +
        address.address +
        "', ${timeout * 1000}); if (\$r.Status -ne 'Success') {exit 1}; \$r.RoundtripTime } finally {\$p.Dispose()}";
    final encoded = ByteData(script.length * 2);
    for (var i = 0; i < script.length; i++) {
      encoded.setUint16(i * 2, script.codeUnitAt(i), Endian.little);
    }
    final process = await Process.start(windowsPowerShell, [
      '-NoProfile',
      '-NonInteractive',
      '-EncodedCommand',
      base64Encode(encoded.buffer.asUint8List()),
    ]);
    void cancelProbe() => process.kill();
    _workers.add(process);
    if (manualProbe != null) _manualProbeCancels.add(cancelProbe);
    try {
      _checkGeneration(generation, manualProbe);
      final output = process.stdout.transform(utf8.decoder).join();
      unawaited(process.stderr.drain<void>());
      final code = await process.exitCode.timeout(
        Duration(seconds: timeout + 5),
      );
      _checkGeneration(generation, manualProbe);
      if (code != 0) throw desktopError('ping_failed');
      return int.parse((await output).trim());
    } finally {
      _workers.remove(process);
      if (manualProbe != null) _manualProbeCancels.remove(cancelProbe);
      process.kill();
    }
  }

  // What a direct probe dials: the server's first physical endpoint, and the
  // profile's own address for its host. Both follow from the compiled config,
  // which the configuration revision stands for, so a probe compiles the
  // server once, not on each run.
  Future<({CatalogMap endpoint, Future<Map?> mapping})> _probeTarget(
    DesktopCatalog catalog,
    String id, {
    int? manualProbe,
  }) {
    final node = catalog.node(id);
    final revision = node['configurationRevision'] ?? id;
    final known = _probeTargets[id];
    if (known != null && known.revision == revision) return known.target;
    void forget(Object _) {
      if (_probeTargets[id]?.revision == revision) _probeTargets.remove(id);
    }

    final target = () async {
      final compiled = await _compileFull(catalog, node);
      final config = compiled.raw;
      final endpoint = catalogList(
        (await _domainOffCall('profileEndpoints', {
          if (compiled.policyManifest != null) ...{
            'configUtf8': config,
            'policyManifest': compiled.policyManifest,
          } else
            'config': jsonDecode(config),
        }))['endpoints'],
      ).where((e) => e['physical'] == true).firstOrNull;
      if (endpoint == null) throw desktopError('invalid_profile');
      final mapping = _hostMappings(
        config,
        [endpoint],
        assets: DesktopProxy._runtimeAssets(catalog, nodeId: id),
        manualProbe: manualProbe,
      ).then((mappings) => mappings[endpoint['host']] as Map?);
      // Whoever awaits it gets the failure; the next probe tries again.
      mapping.then((_) {}, onError: forget);
      return (endpoint: endpoint, mapping: mapping);
    }();
    target.then((_) {}, onError: forget);
    // Servers that were deleted since leave their entries behind.
    if (_probeTargets.length >= 2048) _probeTargets.clear();
    _probeTargets[id] = (revision: revision, target: target);
    return target;
  }

  // An [optional] endpoint is a backup's: the tunnel starts without it.
  // [names]: where the names looked up are kept, else _hostAddresses.
  Future<List<InternetAddress>> _endpointAddresses(
    CatalogMap endpoint,
    TunnelSettings settings, {
    Map? mapping,
    bool optional = false,
    int? manualProbe,
    Map<String, List<InternetAddress>>? names,
  }) async {
    if (mapping?['blocked'] == true) throw desktopError('connection_failed');
    final host = mapping?['alias'] as String? ?? endpoint['host']! as String;
    final hints =
        (mapping?['addresses'] as List? ?? endpoint['addresses'] as List? ?? [])
            .cast<String>();
    final literal = InternetAddress.tryParse(host);
    var addresses = hints.isNotEmpty
        ? hints.map(InternetAddress.new).toList()
        : literal != null
        ? [literal]
        : await _hostLookup(
            host,
            optional: optional,
            manualProbe: manualProbe,
            names: names,
          );
    final preferred = settings.profilePreferredIP == 'inherit'
        ? settings.preferredIP
        : settings.profilePreferredIP;
    if (preferred != 'automatic') {
      addresses = addresses
          .where(
            (address) =>
                address.type ==
                (preferred == 'ipv6'
                    ? InternetAddressType.IPv6
                    : InternetAddressType.IPv4),
          )
          .toList();
    } else {
      final ipv4 = addresses
          .where((a) => a.type == InternetAddressType.IPv4)
          .toList();
      final ipv6 = addresses
          .where((a) => a.type == InternetAddressType.IPv6)
          .toList();
      addresses = switch ((endpoint['domainStrategy'] as String? ?? '')
          .toLowerCase()) {
        'forceipv4' => ipv4,
        'forceipv6' => ipv6,
        'useipv4' => ipv4.isEmpty ? addresses : ipv4,
        'useipv6' => ipv6.isEmpty ? addresses : ipv6,
        'useipv4v6' || 'forceipv4v6' => [...ipv4, ...ipv6],
        'useipv6v4' || 'forceipv6v4' => [...ipv6, ...ipv4],
        _ => addresses,
      };
    }
    if (addresses.isEmpty) throw desktopError('connection_failed');
    return addresses;
  }

  Future<List<InternetAddress>> _hostLookup(
    String host, {
    bool optional = false,
    int? manualProbe,
    Map<String, List<InternetAddress>>? names,
  }) async {
    if (_guardKept) {
      // A kept kill switch answers no lookup. A restart looked the name up
      // through its old tunnel first (_rememberAddresses).
      final known = _hostAddresses[host];
      if (known != null) return known;
      // The kill switch is not lifted for a backup's name.
      if (optional) throw desktopError('connection_failed');
      // A name that never resolved, behind a dead tunnel: this start goes
      // without the kill switch, as every restart did, or the user could not
      // switch away from a dead server.
      await _liftHeldGuard();
      if (_guardStale) {
        _guardStale = false;
        await _clearStaleGuard();
      }
    }
    // The VPN answers this app's lookups, with Fake DNS addresses that lead
    // nowhere outside it; the core asks a real resolver instead.
    final useCustomLookup = !identical(_lookupHostFn, InternetAddress.lookup);
    final found =
        !useCustomLookup &&
            _state == 'connected' &&
            _catalog?.settings.xrayTunEnabled == true
        ? [
            for (final address
                in (await _native('lookupHost', {'host': host}, manualProbe: manualProbe))['addresses']!
                    as List)
              InternetAddress(address as String),
          ]
        : await _lookupHostFn(host).timeout(const Duration(seconds: 5));
    if (found.isNotEmpty) {
      // Servers that were deleted since leave their entries behind.
      if (names == null && _hostAddresses.length >= 2048) _hostAddresses.clear();
      (names ?? _hostAddresses)[host] = found;
    }
    return found;
  }

  // Before a restart that keeps the kill switch between its tunnels: looks up
  // the next server's names through the running tunnel, which still answers.
  // What fails here fails again, and is reported, when the config is prepared.
  Future<void> _rememberAddresses(DesktopCatalog catalog) async {
    try {
      final node = catalog.node(catalog.selected!);
      // With the backups and policy targets the next tunnel's core may dial.
      final compiled = await _compileTunnel(
        catalog,
        node,
        _coreBackups(catalog),
      );
      final config = catalogMap(jsonDecode(compiled.raw));
      final endpoints = catalogList(
        (await _domainOffCall('profileEndpoints', {
          if (compiled.policyManifest != null) ...{
            'configUtf8': compiled.raw,
            'policyManifest': compiled.policyManifest,
            if (compiled.failover != null) 'failover': compiled.failover,
          } else
            'config': config,
        }))['endpoints'],
      ).where((e) => e['physical'] == true).toList();
      final (:mappings, :failed) = await _endpointMappings(
        config,
        endpoints,
        assets: DesktopProxy._runtimeAssets(catalog),
        optional: (_) => true,
      );
      final fixedNodeByTag = _ProxyCatalog._policyFixedNodeByTag(
        catalog,
        node,
        config,
      );
      final slotByNumber = {
        for (final info in compiled.policySlotMap.values) info.slot: info,
      };
      String? ownerForEndpoint(CatalogMap endpoint) {
        if (endpoint['memberSlots'] case final List members
            when members.isNotEmpty) {
          for (final item in members) {
            if (item is Map) {
              final gSlot = (item['group'] as num?)?.toInt();
              final mSlot = (item['member'] as num?)?.toInt();
              final found = gSlot == null || mSlot == null
                  ? null
                  : slotByNumber[gSlot]?.memberNodes[mSlot];
              if (found != null) return found;
            }
          }
        }
        final tag = endpoint['outboundTag'] as String?;
        return tag == null ? null : fixedNodeByTag[tag];
      }

      await Future.wait([
        for (final endpoint in endpoints)
          if (!failed.contains(endpoint['addressPath']))
            _endpointAddresses(
              endpoint,
              _ProxyCatalog._resolveEndpointSettings(
                catalog,
                node,
                endpoint,
                ownerForEndpoint(endpoint),
              ),
              mapping: mappings[endpoint['addressPath']],
              optional: true,
            ).then<void>((_) {}, onError: (Object _) {}),
        // A dead tunnel answers nothing; the restart must not wait for it.
      ]).timeout(const Duration(seconds: 3));
    } on Object {
      // Left to the restart's own preparation.
    }
  }

  // The tag of the outbound an endpoint of a config with [outbounds] is of.
  static Object? _endpointOutbound(List outbounds, CatalogMap endpoint) {
    final index = int.tryParse(
      (endpoint['addressPath']! as String).split('/').elementAtOrNull(2) ?? '',
    );
    return index != null &&
            index >= 0 &&
            index < outbounds.length &&
            outbounds[index] is Map
        ? (outbounds[index] as Map)['tag']
        : null;
  }

  // What the hosts of the DNS each of a tunnel's [endpoints] is found under
  // say of its name, by the endpoint's address path. A server that stands in
  // under a rule set (the "elarniRuleSets" of [config]) is found as its own
  // tunnel finds it: by that rule set's DNS, whose hosts may give its name
  // another address than the tunnel's own give the same name. A section whose
  // endpoints are all [optional] (backups) is isolated: a matcher error (such
  // as a missing geosite list) marks only those endpoints failed rather than
  // aborting the primary's startup.
  Future<({Map<String, Map> mappings, Set<String> failed})> _endpointMappings(
    CatalogMap config,
    List<CatalogMap> endpoints, {
    CatalogMap assets = const {},
    bool Function(CatalogMap endpoint)? optional,
    int? manualProbe,
  }) async {
    final outbounds = config['outbounds'] as List? ?? const [];
    final sets = switch (config['elarniRuleSets']) {
      {'sets': final List sets} => sets,
      _ => const [],
    };
    // The endpoints under each DNS section.
    final sections = <String, List<CatalogMap>>{};
    for (final endpoint in endpoints) {
      final tag = _endpointOutbound(outbounds, endpoint);
      var dns = config['dns'];
      for (final set in sets) {
        if (set case {
          'members': final List members,
        } when tag != null && members.contains(tag))
          dns = set['dns'];
      }
      (sections[jsonEncode({'dns': dns})] ??= []).add(endpoint);
    }
    final found = <String, Map>{};
    final failed = <String>{};
    await Future.wait([
      for (final MapEntry(key: section, value: its) in sections.entries)
        () async {
          final allOptional = optional != null && its.every(optional);
          try {
            final mappings = await _hostMappings(
              section,
              its,
              assets: assets,
              manualProbe: manualProbe,
            );
            for (final endpoint in its) {
              if (mappings[endpoint['host']] case final Map mapping)
                found[endpoint['addressPath']! as String] = mapping;
            }
          } on Object {
            if (!allOptional ||
                (manualProbe != null && _manualProbeGeneration != manualProbe))
              rethrow;
            for (final endpoint in its) {
              failed.add(endpoint['addressPath']! as String);
            }
          }
        }(),
    ]);
    return (mappings: found, failed: failed);
  }

  Future<CatalogMap> _hostMappings(
    String config,
    List<CatalogMap> endpoints, {
    CatalogMap assets = const {},
    int? manualProbe,
  }) {
    final hosts = endpoints
        .map((e) => e['host']! as String)
        .where((host) => InternetAddress.tryParse(host) == null)
        .toSet()
        .toList();
    return hosts.isEmpty || !_mayMapHosts(config)
        ? Future.value({})
        : _native('profileHostMappings', {
            'configJSON': config,
            'hosts': hosts,
            ...assets,
          }, manualProbe: manualProbe);
  }

  // Skips a core launch only where the core would return no mappings: null or
  // empty dns.hosts. Go matches keys case-insensitively, folding some non-ASCII.
  static bool _mayMapHosts(String config) {
    bool named(Object? key, String name) {
      final text = key.toString();
      return text.toLowerCase() == name || text.codeUnits.any((c) => c > 127);
    }

    bool empty(Object? value) => value == null || value is Map && value.isEmpty;
    final Object? root;
    try {
      root = jsonDecode(config);
    } on FormatException {
      return true;
    }
    if (root is! Map) return true;
    for (final MapEntry(:key, :value) in root.entries) {
      if (!named(key, 'dns') || value == null) continue;
      if (value is! Map ||
          value.entries.any((e) => named(e.key, 'hosts') && !empty(e.value)))
        return true;
    }
    return false;
  }

  // Callers validate this revision after awaiting cleanup so a newer Stop wins.
  Future<int> _interruptManualProbes() async {
    final generation = _generation;
    if (_manualProbes == 0) return generation;
    _interruptingProbes++;
    _manualProbeGeneration++;
    try {
      for (final cancel in _manualProbeCancels.toList()) cancel();
      await _manualProbesDone?.future;
      return generation;
    } finally {
      _interruptingProbes--;
    }
  }
}
