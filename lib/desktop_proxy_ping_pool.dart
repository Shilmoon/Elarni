part of 'desktop_proxy.dart';

// One core process that runs the proxy tests of many servers side by side, a
// core instance each (elarni-core's servePings).
class _PingPool {
  // Set once it takes tests; an error when it never does.
  final started = Completer<Process>();
  // The tests it has not answered yet, by the ID of their request. One that
  // was cancelled or ran out of time stays until its core is gone.
  final Map<String, Completer<CatalogMap>> tests = {};
  // Whether tests ran side by side since it last had none.
  bool many = false;
  Timer? idle;
  Process? process;
  bool ended = false;
}

// The process ended or refused a test: that says nothing of the test's server.
class _PingPoolLost implements Exception {
  const _PingPoolLost({this.many = false});

  // The test ran beside others.
  final bool many;
}

extension _ProxyPingPool on DesktopProxy {
  // How long a process without a test waits for the next, and one asked to end
  // a test may take to.
  static const _idle = Duration(seconds: 1);
  static const _overdue = Duration(seconds: 5);

  // A "ping" request beside the others of a bulk test. A process that is lost
  // takes no verdict with it: each of its tests runs again in a process of its
  // own, where a server's config that ends the core ends only its own test.
  // One of many is cancelled for that, and the window starts it again with its
  // whole time and at its server's turn.
  Future<CatalogMap> _pooledPing(
    String node,
    CatalogMap payload,
    Duration timeout,
    int manualProbe,
  ) async {
    final generation = _generation;
    // Only a bulk test is started again by the window.
    final bulk = payload['trace'] != true;
    if (bulk && _lostTests.remove(node))
      return _pingAlone(payload, timeout, generation, manualProbe);
    try {
      return await _askPingPool(payload, timeout, manualProbe);
    } on _PingPoolLost catch (lost) {
      _checkGeneration(generation, manualProbe);
      if (bulk && lost.many) {
        _lostTests.add(node);
        throw desktopError('cancelled');
      }
      return _pingAlone(payload, timeout, generation, manualProbe);
    } on Object {
      _checkGeneration(generation, manualProbe);
      rethrow;
    }
  }

  // Up to 32 of these processes run at a time. The newest test goes first: the
  // server of an old one, which had not answered yet, is most likely dead.
  Future<CatalogMap> _pingAlone(
    CatalogMap payload,
    Duration timeout,
    int generation,
    int manualProbe,
  ) async {
    if (_lonePings == 32) {
      final place = Completer<void>();
      _lonePingQueue.add(place);
      await place.future;
    } else {
      _lonePings++;
    }
    try {
      _checkGeneration(generation, manualProbe);
      return await _native(
        'ping',
        payload,
        timeout: timeout,
        manualProbe: manualProbe,
      );
    } finally {
      if (_lonePingQueue.isEmpty) {
        _lonePings--;
      } else {
        _lonePingQueue.removeLast().complete();
      }
    }
  }

  Future<CatalogMap> _askPingPool(
    CatalogMap payload,
    Duration timeout,
    int manualProbe,
  ) async {
    final revision = payload['assetRevision'] as String? ?? '';
    final id = '${++_pingSeq}';
    final request = jsonEncode({
      'apiVersion': 1,
      'id': id,
      'method': 'ping',
      'payload': payload,
    });
    // One process holds many: a config this large is sent to its own.
    if (request.length > 1024 * 1024) throw const _PingPoolLost();
    final pool = _pingPools[revision] ??= _startPingPool(revision);
    final answer = pool.tests[id] = Completer<CatalogMap>();
    pool.many = pool.tests.length > 1;
    pool.idle?.cancel();
    var sent = false;
    void end(Object error) {
      if (answer.isCompleted) return;
      answer.completeError(error);
      if (!sent) return _pingAnswered(pool, revision, id);
      unawaited(
        pool.started.future.then((process) {
          unawaited(
            _writeLine(
              process,
              jsonEncode({'apiVersion': 1, 'id': id, 'method': 'cancelPing'}),
            ).catchError((Object _) {}),
          );
          Timer(_overdue, () {
            if (pool.tests.containsKey(id)) _ProxyRuntime._killCore(process);
          });
        }),
      );
    }

    void cancel() => end(desktopError('cancelled'));
    _manualProbeCancels[cancel] = manualProbe;
    final bound = awakeTimeout(answer.future, timeout);
    unawaited(bound.then<void>((_) {}, onError: (Object _) {}));
    try {
      unawaited(
        pool.started.future.then<void>((process) {
          if (answer.isCompleted) return;
          sent = true;
          unawaited(_writeLine(process, request).catchError((Object _) {}));
        }, onError: (Object _) {}),
      );
      final reply = await bound;
      if (reply['success'] == true) return catalogMap(reply['data'] ?? {});
      final data = reply['data'];
      if (data is Map &&
          (data['diagnostics'] as Map?)?['code'] == 'probe_busy') {
        throw _PingPoolLost(many: pool.many);
      }
      throw PlatformException(
        code: 'ping_failed',
        message: desktopError('ping_failed').message,
        details: data,
      );
    } on TimeoutException {
      if (!sent) {
        // The process never said that it takes tests.
        final lost = _PingPoolLost(many: pool.many);
        end(lost);
        _endPingPool(pool, revision);
        throw lost;
      }
      end(desktopError('ping_failed'));
      throw desktopError('ping_failed');
    } finally {
      _manualProbeCancels.remove(cancel);
    }
  }

  void _pingAnswered(_PingPool pool, String revision, String id) {
    pool.tests.remove(id);
    if (pool.tests.isNotEmpty) return;
    pool.idle?.cancel();
    pool.idle = Timer(_idle, () => _endPingPool(pool, revision));
  }

  void _endPingPool(_PingPool pool, String revision) {
    if (_pingPools[revision] == pool) _pingPools.remove(revision);
    pool.idle?.cancel();
    pool.ended = true;
    if (pool.process case final process?) _ProxyRuntime._killCore(process);
  }

  _PingPool _startPingPool(String revision) {
    final pool = _PingPool();
    unawaited(pool.started.future.then<void>((_) {}, onError: (Object _) {}));
    unawaited(() async {
      Process? process;
      try {
        process = pool.process = await _startProcess(corePath);
        _workers.add(process);
        if (_disposed || pool.ended) return;
        unawaited(process.stderr.drain<void>().catchError((Object _) {}));
        await _writeLine(
          process,
          jsonEncode({
            'apiVersion': 1,
            'method': 'servePings',
            'payload': {'assetRevision': revision},
          }),
        );
        final lines = process.stdout
            .transform(utf8.decoder)
            .transform(const LineSplitter());
        await for (final line in lines) {
          final reply = catalogMap(jsonDecode(line));
          if (!pool.started.isCompleted) {
            if (reply['success'] != true) {
              // It cannot hold many and says so at once: its tests lost no
              // time, and run alone right away.
              if (_pingPools[revision] == pool) _pingPools.remove(revision);
              pool.many = false;
              return;
            }
            pool.started.complete(process);
            continue;
          }
          final id = reply['id'];
          final answer = pool.tests[id];
          if (id is! String || answer == null) return;
          final data = reply['data'];
          final diagnostics = data is Map ? data['diagnostics'] as Map? : null;
          // A core in it does not close: it ends its tests and takes no more.
          if ((diagnostics?['code'] == 'probe_busy' ||
                  diagnostics?['cleanupState'] == 'pending') &&
              _pingPools[revision] == pool)
            _pingPools.remove(revision);
          _pingAnswered(pool, revision, id);
          if (!answer.isCompleted) answer.complete(reply);
        }
      } on Object {
        // Lost, as below.
      } finally {
        if (_pingPools[revision] == pool) _pingPools.remove(revision);
        pool.idle?.cancel();
        if (process != null) {
          _ProxyRuntime._killCore(process);
          // Its listeners are free for the tests that run again.
          await process.exitCode
              .timeout(const Duration(seconds: 3))
              .then<void>((_) {}, onError: (Object _) {});
          _workers.remove(process);
        }
        if (!pool.started.isCompleted)
          pool.started.completeError(const _PingPoolLost());
        for (final answer in pool.tests.values.toList()) {
          if (!answer.isCompleted)
            answer.completeError(_PingPoolLost(many: pool.many));
        }
        pool.tests.clear();
      }
    }());
    return pool;
  }
}
