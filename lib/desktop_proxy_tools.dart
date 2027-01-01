part of 'desktop_proxy.dart';

/// The commands that need the controller's own state, one method each.
extension _ProxyTools on DesktopProxy {
  Future<CatalogMap> _checkUpdate(CatalogMap? arguments) {
    final url = arguments?['url'], held = arguments?['held'];
    if (url is! String || !isHttpsURL(url)) throw desktopError('invalid_url');
    if (held != null && held is! String) throw desktopError('invalid_request');
    // Through the tunnel while it is up, as the other downloads go.
    final proxy = _tunnelFetchProxy();
    return _native('checkUpdate', {
      'url': url,
      if (held is String && held.isNotEmpty) 'held': held,
      if (proxy != null) 'proxy': proxy,
    }, timeout: const Duration(seconds: 35));
  }

  Future<CatalogMap> _reserveIdleUpdate() async {
    if (_catalog == null && !_storageLost) {
      try {
        await _initialize();
      } on Object {
        // A broken catalog has no active connection blocking startup install.
      }
    }
    if (_disposed) throw desktopError('cancelled');
    final idle =
        !_updateReserved &&
        _pendingConnects == 0 &&
        _operation == null &&
        _manualProbes == 0 &&
        _disconnecting == null &&
        !_automation.intent &&
        (_state == 'disconnected' || _state == 'prepared');
    if (idle) _updateReserved = true;
    return <String, Object?>{'reserved': idle};
  }

  Future<CatalogMap> _downloadUpdate(CatalogMap? arguments) {
    final assets = arguments?['assets'];
    if (assets is! List || assets.any((asset) => asset is! Map))
      throw desktopError('invalid_request');
    // Through the tunnel while it is up, as the other downloads go.
    final proxy = _tunnelFetchProxy();
    return _native('downloadUpdate', {
      'assets': assets,
      if (proxy != null) 'proxy': proxy,
    }, timeout: const Duration(minutes: 35));
  }

  Future<CatalogMap> _installUpdate(CatalogMap? arguments) async {
    try {
      final reply = await _native('installUpdate', {
        'relaunch': arguments?['relaunch'] == true,
      }, timeout: const Duration(minutes: 20));
      if (reply['exit'] != true) _updateReserved = false;
      return reply;
    } on Object {
      _updateReserved = false;
      rethrow;
    }
  }

  Future<CatalogMap> _pingNode(CatalogMap args, int requestGeneration) async {
    // The timeout reaches PowerShell and process deadlines; the UI offers 5-15 s.
    final pingTimeout = args['timeout'];
    if (pingTimeout is! int || pingTimeout < 1 || pingTimeout > 60)
      throw desktopError('invalid_request');
    _checkGeneration(requestGeneration);
    final exclusive = args['protocol'] == 'icmp';
    if (exclusive) {
      if (_interruptingProbes > 0 ||
          _operation != null ||
          _manualProbes > 0 ||
          {'connecting', 'disconnecting'}.contains(_state))
        throw desktopError('busy');
      final done = _operation = Completer<void>();
      try {
        return await _pingICMP(args, requestGeneration);
      } finally {
        _operation = null;
        done.complete();
        _scheduleAutomation();
      }
    }
    if (_interruptingProbes > 0 ||
        {'connecting', 'disconnecting'}.contains(_state))
      throw desktopError('busy');
    final probeClock = Stopwatch()..start();
    final budget = Duration(
      seconds: DesktopAutomation.probeSeconds(
        pingTimeout,
        args['samples'] is int ? args['samples']! as int : 0,
      ),
    );
    while (_operation != null) {
      final remaining = budget - probeClock.elapsed;
      if (remaining <= Duration.zero) throw desktopError('ping_failed');
      try {
        await _operation!.future.timeout(remaining);
      } on TimeoutException {
        throw desktopError(
          _stale(requestGeneration) ? 'cancelled' : 'ping_failed',
        );
      }
      if (_disposed) throw desktopError('cancelled');
      if (_interruptingProbes > 0 ||
          _disconnecting != null ||
          {'connecting', 'disconnecting'}.contains(_state))
        throw desktopError('busy');
      _checkGeneration(requestGeneration);
    }
    if (probeClock.elapsed >= budget) throw desktopError('ping_failed');
    final done = _manualProbesDone ??= Completer<void>();
    _manualProbes++;
    final test = ++_manualProbeSeq;
    // What changes the running server restarts it, which ends every test.
    _manualTests[test] = args['protocol'] == 'activeProxy'
        ? null
        : args['nodeId'];
    try {
      return await _ping(
        args,
        requestGeneration,
        manualProbe: test,
        probeClock: probeClock,
      );
    } finally {
      _manualTests.remove(test);
      if (--_manualProbes == 0) {
        _manualProbesDone = null;
        done.complete();
      }
    }
  }

  CatalogMap _readLogs(CatalogMap args) {
    final after = args['after'] is int ? args['after']! as int : 0;
    return {
      'level': _catalog!.settings.logLevel,
      'entries': [
        for (final line in _logs)
          if ((line['seq']! as int) > after) line,
      ],
      'last': _logSeq,
    };
  }

  CatalogMap _readConnections(CatalogMap args) {
    if (_state != 'connected')
      return {'epoch': 0, 'seq': 0, 'connections': const <Object?>[]};
    final epoch = args['epoch'] is int ? args['epoch']! as int : 0;
    final after = epoch == _connectionsEpoch && args['after'] is int
        ? args['after']! as int
        : 0;
    return {
      'epoch': _connectionsEpoch,
      'seq': _connections.isEmpty ? 0 : _connections.values.last['seq'],
      'connections': [
        for (final entry in _connections.values)
          if ((entry['seq']! as int) > after) entry,
      ],
    };
  }

  Future<CatalogMap> _saveFile(CatalogMap args) async {
    final kind = args['kind'], bytes = args['bytes'];
    if (!{'text', 'png', 'json'}.contains(kind) ||
        bytes is! Uint8List ||
        bytes.isEmpty ||
        bytes.length > 16 * 1024 * 1024)
      throw desktopError('invalid_request');
    final CatalogMap picked;
    try {
      picked = await _platformRequest('pickSavePath', {'kind': kind});
    } on PlatformException catch (error) {
      if (error.code == 'cancelled') return {'saved': false};
      rethrow;
    }
    final path = picked['path'];
    if (path is! String || path.isEmpty) return {'saved': false};
    try {
      await File(path).writeAsBytes(bytes);
    } on FileSystemException {
      throw desktopError('save_failed');
    }
    return {'saved': true};
  }

  Future<CatalogMap> _exportRecording(CatalogMap args) async {
    if (args['headless'] == true) {
      await _native('diagnostics', {
        'action': 'export',
        'destination': args['destination'],
      });
      return {};
    }
    // The ZIP is built first, so an empty recording says so before any dialog.
    final temporary = await Directory.systemTemp.createTemp('elarni-');
    try {
      final source = '${temporary.path}${Platform.pathSeparator}rec.zip';
      await _native('diagnostics', {'action': 'export', 'destination': source});
      final picked = await _platformRequest('pickRecordingPath', {});
      final path = picked['path'];
      if (path is! String || path.isEmpty) throw desktopError('cancelled');
      try {
        await File(source).copy(path);
      } on FileSystemException {
        throw desktopError('recording_failed');
      }
    } finally {
      await temporary.delete(recursive: true).catchError((Object _) {
        return temporary;
      });
    }
    return {};
  }

  Future<CatalogMap> _repairTunnel() async {
    // Repair lifts the kill switch itself, elevated if it must, so its
    // stop asks for nothing. Before the catalog is read nothing has run.
    if (_initialized) await _stop(release: false);
    if (_operation != null || _initialized && _state != 'disconnected')
      throw desktopError('busy');
    final done = _operation = Completer<void>();
    try {
      final session = _vpnSession;
      await _reap(session);
      if (_vpnSession == session) _vpnSession = null;
      // A stopped helper's DNS guard stays until a helper removes it.
      if (Platform.isWindows || Platform.isLinux)
        await _native(
          'clearVPNGuard',
          {'bootBlock': true},
          timeout: const Duration(seconds: 90),
        );
      _guardKept = _guardHeld = _bootBlocked = false;
      return {'state': _state};
    } finally {
      _operation = null;
      done.complete();
    }
  }
}
