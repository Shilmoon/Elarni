part of 'desktop_proxy.dart';

extension _ProxyProbes on DesktopProxy {
  // Ports handed to probe cores that are still running; parallel picks repeat
  // one. Two probes on one port fail: with SO_REUSEPORT (Linux, macOS) each gets
  // some of the other's connections and its SOCKS login fails, and on Windows
  // the second core cannot listen.
  static final _probePorts = <int>{};

  Future<CatalogMap> _pingICMP(CatalogMap args, int generation) async {
    final catalog = _catalog!;
    // A server no direct probe measures is refused before the tunnel stops,
    // or Disconnect is asked, for one. Nor does a probe whose target cannot
    // be read now stop it: after a refresh the running tunnel kept, which
    // took a server it routes an app through, no server compiles.
    Object? unreadable;
    InternetAddress? icmpAddress;
    if (_state == 'connected' && catalog.settings.xrayTunEnabled ||
        _guardKept) {
      try {
        final id = args['nodeId']! as String;
        final (:endpoint, :mapping) = await _probeTarget(catalog, id);
        _directProbeAllowed(endpoint, 'icmp');
        // Resolve once on the current path. A blocked host or a family
        // mismatch must leave the working tunnel alone.
        if (!catalog.settings.blockWithoutVPN) {
          final addresses = await _endpointAddresses(
            endpoint,
            DesktopProxy._nodeSettings(catalog, catalog.node(id)),
            mapping: await mapping,
          );
          icmpAddress = addresses.first;
        }
      } on Object catch (error) {
        if (error is PlatformException &&
            error.code == 'unsupported_ping_method')
          rethrow;
        unreadable = error;
      }
      _checkGeneration(generation);
    }
    // Never stop the tunnel or lift a kept Kill Switch guard for an ICMP probe.
    if (catalog.settings.blockWithoutVPN &&
        ((_state == 'connected' && catalog.settings.xrayTunEnabled) ||
            _guardKept))
      throw desktopError('disconnect_to_test');
    if (unreadable != null)
      throw PlatformException(
        code: 'ping_failed',
        message: desktopError('ping_failed').message,
        details: unreadable is PlatformException ? unreadable.details : null,
      );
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
      return await _ping(args, generation, icmpAddress: icmpAddress);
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
    // Ends the probe when it completes (see _transferCheck).
    Completer<void>? interrupt,
    InternetAddress? icmpAddress,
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
    final selection = _catalog?.selected;
    final runtime = _connectedAt;
    final switches = _coreStatus?['switches'] ?? 0;
    final moves = _coreMoves;
    bool obsolete() => moves != _coreMoves &&
        (active || (_lastActiveMove[id] ?? 0) > moves);
    // Success and failure belong to the same running member. The selector
    // can move before the operation holding the catalog lets it catch up, and
    // a check through a tunnel whose core moved meanwhile is of no one member.
    void checkSession() {
      _checkGeneration(generation, manualProbe);
      if (obsolete()) throw desktopError('cancelled');
      if (active &&
          (!_coreRevisions.containsKey(id) ||
              _state != 'connected' ||
              _connectedAt != runtime ||
              _catalog?.selected != selection ||
              (_coreNodes[_coreStatus?['active']] ?? id) != id ||
              (_coreStatus?['switches'] ?? 0) != switches)) {
        throw PlatformException(code: automatic ? 'cancelled' : 'stale_probe');
      }
    }

    checkSession();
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
        await Future.any([
          Future<void>.delayed(Duration(milliseconds: nextStart - now)),
          ?interrupt?.future,
        ]);
        if (interrupt?.isCompleted ?? false) throw desktopError('cancelled');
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
    Future<void> Function()? releasePermit;
    if (protocol != 'icmp') {
      releasePermit = await _acquireExternalProbePermit(
        catalog,
        id,
        handshake: probeSendsHandshake(protocol),
        automatic: automatic,
        generation: generation,
        manualProbe: manualProbe,
        deadline: deadline,
        timeout: limit,
        interrupt: interrupt,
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
      // Ended while its start was granted: the permit goes back below.
      if (interrupt?.isCompleted ?? false) throw desktopError('cancelled');
      // A check that names no outbound cannot tell an XDNS server from Direct
      // or another server: its latency is shown only for a server known to
      // name no endpoint with a role (_roleFree), and automation keeps nothing
      // of a pass (_passed).
      if (!automatic &&
          protocol != 'tcp' &&
          protocol != 'icmp' &&
          !await _roleFree(catalog, id))
        throw PlatformException(code: 'unsupported_ping_method');
      int latency;
      Object? exit, verdict, transferBytes;
      List<int>? delays;
      if (protocol == 'icmp' && icmpAddress != null) {
        latency = await _icmp(icmpAddress, timeout, generation, manualProbe);
      } else if (protocol == 'tcp' || protocol == 'icmp') {
        final (:endpoint, :mapping) = await _probeTarget(
          catalog,
          id,
          manualProbe: manualProbe,
        );
        _directProbeAllowed(endpoint, protocol);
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
              'settings': _probeSettings(catalog.settings)
                  .copyWith(
                    socksPort: port,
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
        final response = manualProbe != null && !transfer && reserved != null
            ? await _pooledPing(
                id,
                payload,
                limit + const Duration(milliseconds: 250),
                manualProbe,
                bulk: args['bulk'] == true,
                left: limit - clock.elapsed,
              )
            : await _native(
                'ping',
                payload,
                timeout: automatic
                    ? limit + const Duration(seconds: 5)
                    : limit + const Duration(milliseconds: 250),
                manualProbe: manualProbe,
                interrupt: interrupt?.future,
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
      checkSession();
      return {
        'nodeId': id,
        'configurationRevision': active
            ? _coreRevisions[id]
            : catalog.node(id)['configurationRevision'] ?? id,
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
      checkSession();
      if (error is PlatformException &&
          ({'unsupported_ping_method', 'deadline', 'cancelled'}.contains(
                error.code,
              ) ||
              _isProbeSchedulerNonFailureError(error))) {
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
      const code = 'ping_failed';
      throw PlatformException(
        code: code,
        message: desktopError(code).message,
        details: error is PlatformException ? error.details : null,
      );
    } finally {
      if (reserved != null) _probePorts.remove(reserved);
      await releasePermit?.call();
    }
  }

  static const Set<String> _probeSchedulerNonFailureCodes = {
    'probe_queue_timeout',
    'probe_rate_limited',
    'probe_cancelled',
    'probe_network_changed',
    'probe_scheduler_closed',
    'probe_busy',
    'policy_session_changed',
    'policy_invalid',
  };

  static String? _probeSchedulerNonFailureCode(PlatformException error) {
    if (_probeSchedulerNonFailureCodes.contains(error.code)) return error.code;
    final details = error.details;
    if (details is Map) {
      final diag = details['diagnostics'];
      if (diag is Map) {
        final diagCode = diag['code'];
        if (diagCode is String && _probeSchedulerNonFailureCodes.contains(diagCode)) {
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
    String nodeId, {
    required bool handshake,
  }) {
    final raw = catalog.probeLanes(
      catalog.node(nodeId),
      handshake: handshake,
    );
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

  // While connected, a probe outside the running core starts only with the
  // permit of that core's probe scheduler (reserveProbeStart), which spaces and
  // limits the starts of the whole session. Queue waiting time is excluded from
  // the probe's network timeout, and scheduler errors never count as server
  // failure evidence. Returns the release, or null when no session runs.
  Future<Future<void> Function()?> _acquireExternalProbePermit(
    DesktopCatalog catalog,
    String nodeId, {
    required bool handshake,
    required bool automatic,
    required int generation,
    int? manualProbe,
    double? deadline,
    required Duration timeout,
    Completer<void>? interrupt,
  }) async {
    final session = _coreSessionId;
    if (_state != 'connected' || session == null) return null;
    final keys = _normalizedExternalProbeKeys(
      catalog,
      nodeId,
      handshake: handshake,
    );
    final target = _externalProbeTarget(catalog, nodeId, keys);
    if (target == null) throw desktopError('probe_scheduler_closed');
    final queue = Stopwatch()..start();
    final queueMs = (timeout.inMilliseconds * 2).clamp(500, 30000);
    for (;;) {
      _checkGeneration(generation, manualProbe);
      if (interrupt?.isCompleted ?? false) throw desktopError('cancelled');
      if (deadline != null && _now >= deadline) throw desktopError('deadline');
      if (_state != 'connected' || _coreSessionId != session) {
        throw desktopError('probe_scheduler_closed');
      }
      final leftMs = queueMs - queue.elapsedMilliseconds;
      if (leftMs <= 0) throw desktopError('probe_queue_timeout');
      try {
        final permit = await _reserveProbeStartLive({
          'session': session,
          'target': target,
          if (target['group'] == null &&
              target['outboundTag'] != _corePrimaryOutboundTag &&
              keys.isNotEmpty)
            'keys': keys,
          'priority': automatic ? 'background' : 'normal',
          'ttlMs': (timeout.inMilliseconds + 10000).clamp(5000, 120000),
          // Keep each reserveProbeStart slice short so releaseProbeStart and
          // session control commands never deadlock behind a queued waiter.
          'maxQueueWaitMs': min(100, leftMs),
        });
        final id = permit['permitId'];
        if (id is! String || id.isEmpty) {
          throw desktopError('probe_scheduler_closed');
        }
        return () => _releaseProbeStartLive(session, id);
      } on PlatformException catch (error) {
        // The scheduler is full, or the network changed while this one waited.
        if (!const {
          'probe_queue_timeout',
          'probe_rate_limited',
          'probe_network_changed',
        }.contains(error.code)) {
          rethrow;
        }
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
    }
  }

  Future<int> _directTcpConnect(InternetAddress address, int port, Duration timeout, int generation, int? manualProbe) async {
    final watch = Stopwatch()..start();
    final (:connected, :cancel) = await _tcpDial(address, port);
    final done = connected.then((_) => watch.elapsedMilliseconds);
    unawaited(done.then<void>((_) {}, onError: (Object _) {}));
    if (_stale(generation, manualProbe)) { cancel(); throw desktopError('cancelled'); }
    final aborted = Completer<int>();
    void abort() { cancel(); if (!aborted.isCompleted) aborted.completeError(desktopError('cancelled')); }
    _manualProbeCancels[abort] = manualProbe;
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
    if (manualProbe != null) _manualProbeCancels[cancelProbe] = manualProbe;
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

  // Whether [id] names no endpoint with a role (DesktopCatalog.roleFree): by
  // the domain's reply for its stored config or, when that one could not be
  // read, for the config it compiles to, which a direct probe reads too. A
  // server that does not compile fails the probe that asks.
  Future<bool> _roleFree(DesktopCatalog catalog, String id) async {
    final node = catalog.node(id);
    if (catalog.roleFree(node)) return true;
    if (catalog.resolverRoles(node)) return false;
    final compiled = await _compile(catalog.only(id, const {}), node);
    try {
      final reply = await _domainOffCall('profileEndpoints', {
        'config': jsonDecode(compiled),
      });
      return DesktopCatalog.endpointRoles(reply) == false;
    } on Object {
      return false;
    }
  }

  // Direct TCP and ICMP time the host of the server's first physical endpoint.
  // An endpoint with a role is not the server's (an XDNS server's resolver
  // answers for any server), and only TCP transports have a handshake to time.
  static void _directProbeAllowed(CatalogMap endpoint, String protocol) {
    if (endpoint['role'] != null)
      throw PlatformException(code: 'unsupported_ping_method');
    if (protocol == 'tcp' && endpoint['supportsTcpProbe'] != true)
      throw PlatformException(
        code: 'unsupported_ping_method',
        message:
            "Direct TCP is not supported by this endpoint's transport. Use Proxy testing.",
      );
  }

  // What a direct probe dials: the server's first physical endpoint, and the
  // profile's own address for its host. Both follow from the compiled config,
  // which the configuration revision stands for, so a probe compiles the
  // server once, not on each run. The compile gets that server and what it
  // depends on: the whole catalog, sent for each server of a large one, took
  // most of a test of all.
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
      final server = catalog.only(id, const {});
      final CatalogMap reply;
      if (_domainIO case final io?) {
        final compiled = await _compileTunnel(server, node);
        reply = await io(
          'profileEndpoints',
          DesktopProxy._endpointsOf(compiled.raw, compiled.policyManifest),
        );
      } else {
        reply = await DesktopProxy._compiledEndpointsOff(
          domainPath,
          server.compileSource,
          id,
        );
      }
      final endpoint = _ProxyCatalog._physicalEndpoints(reply).firstOrNull;
      if (endpoint == null ||
          endpoint['host'] is! String ||
          (endpoint['host']! as String).isEmpty)
        throw desktopError('invalid_profile');
      final mapping = _hostMappings(
        reply,
        endpoint['dnsSection'],
        [endpoint],
        assets: DesktopProxy._runtimeAssets(server, nodeId: id),
        manualProbe: manualProbe,
      ).then((mappings) => mappings[endpoint['host']] as Map?);
      // Whoever awaits it gets the failure; the next probe tries again.
      mapping.then((_) {}, onError: forget);
      return (endpoint: endpoint, mapping: mapping);
    }();
    target.then((_) {}, onError: forget);
    _probeTargets[id] = (revision: revision, target: target);
    return target;
  }

  // An [optional] endpoint is a backup's: the tunnel starts without it.
  // [names]: where the names looked up are kept, else _hostAddresses.
  // [live]: a switch of the running tunnel (_switchTunnel), whose lookups end
  // with it.
  Future<List<InternetAddress>> _endpointAddresses(
    CatalogMap endpoint,
    TunnelSettings settings, {
    Map? mapping,
    bool optional = false,
    int? manualProbe,
    Map<String, List<InternetAddress>>? names,
    Future<void>? live,
  }) async {
    if (mapping?['blocked'] == true) throw desktopError('connection_failed');
    final host = mapping?['alias'] as String? ?? endpoint['host']! as String;
    final hints =
        (mapping?['addresses'] as List? ?? endpoint['addresses'] as List? ?? [])
            .cast<String>();
    final literal = InternetAddress.tryParse(host);
    if (live != null && hints.isEmpty && literal == null) {
      // The running tunnel's core answers until [live] ends; without a usable
      // answer, one from the last 10 minutes. Neither may be a Fake DNS
      // placeholder or of a family the server does not take.
      final fresh = await Future.any([
        _native('lookupHost', {'host': host}).then(
          (reply) => [
            for (final address in reply['addresses']! as List)
              InternetAddress(address as String),
          ],
          onError: (Object _) => <InternetAddress>[],
        ),
        live.then((_) => <InternetAddress>[]),
      ]);
      for (final answer in [fresh, ?_recentAddresses(host)]) {
        final real = [
          for (final address in answer)
            if (!_fakeAddress(address)) address,
        ];
        final usable = _allowedAddresses(endpoint, settings, real);
        if (usable.isEmpty) continue;
        if (identical(answer, fresh)) names?[host] = real;
        return usable;
      }
      throw desktopError('connection_failed');
    }
    final addresses = _allowedAddresses(
      endpoint,
      settings,
      hints.isNotEmpty
          ? hints.map(InternetAddress.new).toList()
          : literal != null
          ? [literal]
          : await _hostLookup(
              host,
              optional: optional,
              manualProbe: manualProbe,
              names: names,
            ),
    );
    if (addresses.isEmpty) throw desktopError('connection_failed');
    return addresses;
  }

  // The answer for [host] from the last 10 minutes.
  List<InternetAddress>? _recentAddresses(String host) =>
      switch (_hostAnswered[host]) {
        final at? when _refreshClock().difference(at) <= const Duration(minutes: 10) =>
          _hostAddresses[host],
        _ => null,
      };

  // Inside the default Fake DNS pools, 198.18.0.0/15 and fc00::/18: a
  // placeholder of the tunnel's own DNS.
  static bool _fakeAddress(InternetAddress address) {
    final raw = address.rawAddress;
    return address.type == InternetAddressType.IPv4
        ? raw[0] == 198 && raw[1] & 0xfe == 18
        : raw[0] == 0xfc && raw[1] == 0 && raw[2] & 0xc0 == 0;
  }

  // Of [addresses], those of the families [endpoint]'s server takes, in its
  // order.
  List<InternetAddress> _allowedAddresses(
    CatalogMap endpoint,
    TunnelSettings settings,
    List<InternetAddress> addresses,
  ) {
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
    return addresses;
  }

  Future<List<InternetAddress>> _hostLookup(
    String host, {
    bool optional = false,
    int? manualProbe,
    Map<String, List<InternetAddress>>? names,
  }) async {
    if (_guardKept || _bootBlocked) {
      // A kept kill switch answers no lookup, nor does Block internet until
      // connected. A restart looked the name up through its old tunnel first
      // (_rememberAddresses).
      final known = _hostAddresses[host];
      if (known != null) return known;
      // The kill switch is not lifted for a backup's name, nor before the user
      // agreed to lose it.
      if (optional || _guardAwaitsUser) throw desktopError('connection_failed');
      // The user lifts that one, or picks a server whose address is known.
      if (_bootBlocked) throw desktopError('internet_blocked');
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
      if (names == null && _hostAddresses.length >= 2048) {
        _hostAddresses.clear();
        _hostAnswered.clear();
      }
      (names ?? _hostAddresses)[host] = found;
      if (names == null) _hostAnswered[host] = _refreshClock();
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
      final reply = await _domainOffCall('profileEndpoints', {
        if (compiled.policyManifest != null) ...{
          'configUtf8': compiled.raw,
          'policyManifest': compiled.policyManifest,
        } else
          'config': jsonDecode(compiled.raw),
        if (compiled.failover != null) 'failover': compiled.failover,
      });
      final (:mappings, :failed) = await _endpointMappings(
        reply,
        assets: DesktopProxy._runtimeAssets(catalog),
        allOptional: true,
      );
      final standby = DesktopAutomation.coreServers(
        compiled.failover,
        _coreBackups(catalog),
      );
      await Future.wait([
        for (final endpoint in _ProxyCatalog._physicalEndpoints(reply))
          if (!failed.contains(endpoint['addressPath']))
            _endpointAddresses(
              endpoint,
              _ProxyCatalog._endpointSettings(catalog, node, endpoint, standby),
              mapping: mappings[endpoint['addressPath']],
              optional: true,
            ).then<void>((_) {}, onError: (Object _) {}),
        // A dead tunnel answers nothing; the restart must not wait for it.
      ]).timeout(const Duration(seconds: 3));
    } on Object {
      // Left to the restart's own preparation.
    }
  }

  // What the hosts of the DNS each physical endpoint of a profileEndpoints
  // [reply] is found under say of its name, by the endpoint's address path. A
  // section whose endpoints are all optional (backups) is isolated: a matcher
  // error (such as a missing geosite list) marks only those endpoints failed
  // rather than aborting the primary's startup.
  Future<({Map<String, Map> mappings, Set<String> failed})> _endpointMappings(
    CatalogMap reply, {
    CatalogMap assets = const {},
    bool allOptional = false,
    int? manualProbe,
  }) async {
    final sections = <Object?, List<CatalogMap>>{};
    for (final endpoint in _ProxyCatalog._physicalEndpoints(reply)) {
      (sections[endpoint['dnsSection']] ??= []).add(endpoint);
    }
    final found = <String, Map>{};
    final failed = <String>{};
    await Future.wait([
      for (final MapEntry(key: section, value: its) in sections.entries)
        () async {
          try {
            final mappings = await _hostMappings(
              reply,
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
            if (!allOptional && !its.every((e) => e['optional'] == true) ||
                (manualProbe != null && !_manualTests.containsKey(manualProbe)))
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
    CatalogMap reply,
    Object? section,
    List<CatalogMap> endpoints, {
    CatalogMap assets = const {},
    int? manualProbe,
  }) {
    final hosts = endpoints
        .map((e) => e['host']! as String)
        .where((host) => InternetAddress.tryParse(host) == null)
        .toSet()
        .toList();
    final config = section == null
        ? null
        : (reply['dnsSections']! as List)[section as int] as String;
    return hosts.isEmpty || config == null || !_mayMapHosts(config, hosts)
        ? Future.value({})
        : _native('profileHostMappings', {
            'configJSON': config,
            'hosts': hosts,
            ...assets,
          }, manualProbe: manualProbe);
  }

  // Skips a core launch only where the core would return no mappings: no rule
  // of dns.hosts can match one of [hosts]. Go matches the config's keys
  // case-insensitively, folding some non-ASCII.
  static bool _mayMapHosts(String config, List<String> hosts) {
    bool named(Object? key, String name) {
      final text = key.toString();
      return text.toLowerCase() == name || text.codeUnits.any((c) => c > 127);
    }

    final names = hosts.map(_ruleName).toList();
    bool maps(Object? rules) =>
        rules != null &&
        (rules is! Map ||
            rules.keys.any((rule) => _hostRuleMayMatch('$rule', names)));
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
          value.entries.any((e) => named(e.key, 'hosts') && maps(e.value)))
        return true;
    }
    return false;
  }

  static String _ruleName(String name) {
    final lower = name.toLowerCase();
    return lower.endsWith('.') ? lower.substring(0, lower.length - 1) : lower;
  }

  // Whether [rule] of dns.hosts can match one of [names]. The core decides a
  // geosite list, a keyword, an expression and a name outside ASCII.
  static bool _hostRuleMayMatch(String rule, List<String> names) {
    final below = rule.startsWith('domain:');
    final value = _ruleName(
      below
          ? rule.substring(7)
          : rule.startsWith('full:')
          ? rule.substring(5)
          : rule,
    );
    final wildcard = !below && value.startsWith('*.');
    final name = wildcard ? value.substring(2) : value;
    if (name.isEmpty ||
        name.startsWith('.') ||
        name.contains(RegExp('[:*]')) ||
        [name, ...names].any((text) => text.codeUnits.any((c) => c > 127)))
      return true;
    return names.any(
      (host) =>
          !wildcard && host == name ||
          (wildcard || below) && host.endsWith('.$name'),
    );
  }

  // What a test's own core keeps of the user's settings, but for its listener.
  static TunnelSettings _probeSettings(TunnelSettings settings) =>
      settings.copyWith(
        xrayTunEnabled: false,
        systemProxyEnabled: false,
        perAppMode: 'off',
        perAppProcesses: const [],
        perAppTargets: const {},
        hideVPNIcon: false,
        socksPort: 1080,
        httpInboundEnabled: false,
        allowLAN: false,
        inboundAuthEnabled: true,
      );

  // Ends the user's tests of the servers [changed] names, and no other.
  void _cancelManualTests(bool Function(Object? nodeId) changed) {
    final ended = {
      for (final MapEntry(:key, :value) in _manualTests.entries)
        if (changed(value)) key,
    };
    _manualTests.removeWhere((test, _) => ended.contains(test));
    for (final MapEntry(key: cancel, value: test)
        in _manualProbeCancels.entries.toList()) {
      if (ended.contains(test)) cancel();
    }
  }

  // Callers validate this revision after awaiting cleanup so a newer Stop wins.
  Future<int> _interruptManualProbes() async {
    final generation = _generation;
    if (_manualProbes == 0) return generation;
    _interruptingProbes++;
    try {
      _manualTests.clear();
      for (final cancel in _manualProbeCancels.keys.toList()) cancel();
      await _manualProbesDone?.future;
      return generation;
    } finally {
      _interruptingProbes--;
    }
  }
}
