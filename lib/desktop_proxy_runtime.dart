part of 'desktop_proxy.dart';

extension _ProxyRuntime on DesktopProxy {
  Future<CatalogMap> _handleRequest(
    String method,
    CatalogMap? arguments, {
    bool automatic = false,
  }) async {
    if (_disposed) throw desktopError('cancelled');
    if (method == 'readPolicyGroups' || method == 'policyGroupStatus') {
      await _initialize();
      if (_disposed) throw desktopError('cancelled');
      if (_storageLost) throw desktopError('storage_unavailable');
      if (_state != 'connected') {
        return {
          'active': false,
          'unknown': false,
          'stale': false,
          'usingPreviousConfig': false,
          'runningSnapshotDiverged': false,
          'catalogRevision': _catalog!.revision,
          'groups': const <Object?>[],
        };
      }
      if (_runningPolicyManifest != null && _coreSessionId != null) {
        try {
          return {
            ..._namedPolicyGroups(await _readPolicyGroupsLive()),
            'stale': _runningSnapshotDiverged,
            'usingPreviousConfig': _runningSnapshotDiverged,
            'runningSnapshotDiverged': _runningSnapshotDiverged,
            'catalogRevision': _catalog!.revision,
          };
        } on PlatformException catch (error) {
          if (error.code == 'policy_session_changed') {
            return {
              'active': false,
              'unknown': false,
              'stale': false,
              'groups': const <Object?>[],
            };
          }
          if (_policyGroupsSnapshot case final cached?) {
            return {
              ..._namedPolicyGroups(cached),
              'stale': true,
              'error': error.code,
              'usingPreviousConfig': _runningSnapshotDiverged,
              'runningSnapshotDiverged': _runningSnapshotDiverged,
              'catalogRevision': _catalog!.revision,
            };
          }
          rethrow;
        }
      }
      if (_policyGroupsSnapshot case final cached?) {
        return {
          ..._namedPolicyGroups(cached),
          'stale': _runningSnapshotDiverged,
          'usingPreviousConfig': _runningSnapshotDiverged,
          'runningSnapshotDiverged': _runningSnapshotDiverged,
          'catalogRevision': _catalog!.revision,
        };
      }
      return {
        'active': false,
        'unknown': false,
        'stale': false,
        'usingPreviousConfig': _runningSnapshotDiverged,
        'runningSnapshotDiverged': _runningSnapshotDiverged,
        'catalogRevision': _catalog!.revision,
        'groups': const <Object?>[],
      };
    }
    if (method == 'checkPolicyGroup') {
      if (_disconnecting != null) throw desktopError('busy');
      await _initialize();
      if (_disposed) throw desktopError('cancelled');
      if (_storageLost) throw desktopError('storage_unavailable');
      const allowedCheckKeys = {
        'id',
        'groupId',
        'session',
        'revision',
        'expectedRevision',
        'expectedGroupGeneration',
      };
      if (arguments != null &&
          arguments.keys.any((key) => !allowedCheckKeys.contains(key))) {
        throw desktopError('policy_invalid');
      }
      final rawId = arguments?['id'];
      final rawGroupId = arguments?['groupId'];
      if (rawId != null && rawGroupId != null && rawId != rawGroupId) {
        throw desktopError('policy_invalid');
      }
      final groupId = rawId ?? rawGroupId;
      if (groupId is! String || groupId.isEmpty) {
        throw desktopError('policy_invalid');
      }
      if (!_policyGroupsEnabled) {
        throw desktopError('policy_runtime_unsupported');
      }
      if (_state != 'connected' ||
          _coreSessionId == null ||
          _runningPolicyManifest == null) {
        throw desktopError('policy_session_changed');
      }
      final callerSession = arguments?['session'];
      if (callerSession != null &&
          (callerSession is! String || callerSession != _coreSessionId)) {
        throw desktopError('policy_session_changed');
      }
      final revA = arguments?['expectedRevision'];
      final revB = arguments?['revision'];
      final expectedGen = arguments?['expectedGroupGeneration'];
      if ([revA, revB, expectedGen].any((v) => v != null && (v is! int || v < 0)) ||
          (revA != null && revB != null && revA != revB)) {
        throw desktopError('policy_invalid');
      }
      return _namedPolicyGroups(
        await _checkPolicyGroupLive(
          groupId,
          revision: (revA ?? revB) as int?,
          generation: expectedGen as int?,
        ),
      );
    }
    return _invoke(method, arguments, automatic: automatic);
  }

  /// What the core says of its server groups with their IDs and names, or `unknown` when it does not fit the groups
  /// this tunnel was started with.
  CatalogMap _namedPolicyGroups(CatalogMap status) {
    try {
      return {
        ..._domainRequest('policyLiveStatus', {
          'policyVersion': routingPolicyVersion,
          'status': status,
          'groups': [
            for (final info in _runningPolicySlotMap.values) info.installed,
          ],
        }),
        'active': true,
        'unknown': false,
      };
    } on PlatformException catch (error) {
      return {
        'active': true,
        'unknown': true,
        'error': error.code,
        'groups': const <Object?>[],
      };
    }
  }

  void _clearPolicyRuntimeState() {
    _policyRepairToken++;
    _policyRepair = null;
    _coreSessionId = null;
    _corePrimaryOutboundTag = null;
    _coreNeutralOutboundTag = null;
    _runningPolicyManifest = null;
    _runningPolicySlotMap = const {};
    _policyGroupsSnapshot = null;
    _runningPolicyRevision = null;
  }

  void _capturePolicyRevisionLabels(
    DesktopCatalog catalog,
    _Prepared ready,
    int? revision,
  ) {
    final manifest = ready.policyManifest;
    if (manifest == null) return;
    final manifestRev = (manifest['revision'] as num?)?.toInt() ?? revision;
    if (manifestRev == null || manifestRev < 0) return;
    final nodeNames = <String, String>{};
    for (final source in catalog.sources) {
      for (final node in [
        ...catalogList(source['nodes']),
        ...catalogList(source['hiddenNodes'] ?? const []),
      ]) {
        final id = node['id'] as String?;
        final manual = node['manualName'] as String?;
        final name = (manual != null && manual.isNotEmpty)
            ? manual
            : node['name'] as String?;
        if (id != null && name != null && name.isNotEmpty) {
          nodeNames[id] = name;
        }
      }
    }
    final groupsById = {
      for (final g in catalog.policyGroups)
        if (g['id'] is String) g['id']! as String: g,
    };
    final slotInfoBySlot = {
      for (final info in ready.policySlotMap.values) info.slot: info,
    };
    final groupsBySlot = <int, PolicyGroupLabelSnapshot>{};
    for (final rawGroup in catalogList(manifest['groups'])) {
      final slot = (rawGroup['slot'] as num?)?.toInt();
      if (slot == null || slot < 0) continue;
      final info = slotInfoBySlot[slot];
      if (info == null) continue;
      final rawCfg = groupsById[info.groupId];
      final groupName = rawCfg?['name'] as String?;
      if (groupName == null || groupName.isEmpty) continue;
      final memberLabels = <int, String>{};
      for (final rawMember in catalogList(rawGroup['members'])) {
        final mSlot = (rawMember['slot'] as num?)?.toInt();
        if (mSlot == null || mSlot < 0) continue;
        final nId = info.memberNodes[mSlot];
        final label = nId == null ? null : nodeNames[nId];
        if (label != null && label.isNotEmpty) memberLabels[mSlot] = label;
      }
      groupsBySlot[slot] = PolicyGroupLabelSnapshot(
        name: groupName,
        memberLabels: Map.unmodifiable(memberLabels),
      );
    }
    // Rust `PolicyRuleManifest` (`policy_manifest.rs:268`) maps `{slot, tags, group}`
    // for policy-group rules; map rule slots strictly to their owning manifest group slot.
    final ruleGroupSlots = <int, int>{};
    for (final r in catalogList(manifest['rules'])) {
      final rSlot = (r['slot'] as num?)?.toInt();
      final gSlot = (r['group'] as num?)?.toInt();
      if (rSlot != null &&
          rSlot >= 0 &&
          gSlot != null &&
          groupsBySlot.containsKey(gSlot)) {
        ruleGroupSlots[rSlot] = gSlot;
      }
    }
    if (groupsBySlot.isEmpty) return;
    _policyRevisionLabels.record(
      PolicyRevisionLabels(
        revision: manifestRev,
        groupsBySlot: Map.unmodifiable(groupsBySlot),
        ruleGroupSlots: Map.unmodifiable(ruleGroupSlots),
      ),
    );
  }

  void _armPolicyRepair(_Prepared ready) {
    _policyRepairToken++;
    final seed = ready.repairSeed;
    final sessionId = _coreSessionId;
    if (seed == null || seed.unresolvedPaths.isEmpty || sessionId == null) {
      _policyRepair = null;
      return;
    }
    final rev =
        (_policyGroupsSnapshot?['revision'] as num?)?.toInt() ??
        (ready.policyManifest?['revision'] as num?)?.toInt() ??
        0;
    _policyRepair = _PolicyRepairState(
      sessionId: sessionId,
      revision: rev,
      pathEpoch: _pathEpoch,
      generation: _generation,
      server: ready.server,
      backups: List<String>.from(ready.backups),
      rawConfig: seed.rawConfig,
      rawManifest: copyCatalog(seed.rawManifest),
      failoverCompiled: seed.failoverCompiled,
      resolvedEndpoints: Map<String, String>.from(seed.resolvedEndpoints),
      unresolvedPaths: Set<String>.from(seed.unresolvedPaths),
      staticUnavailable: Set<String>.from(seed.staticUnavailable),
      nonPolicyUnavailable: Set<String>.from(seed.nonPolicyUnavailable),
      preserveFailover: seed.preserveFailover,
      whole: seed.whole,
      endpointMeta: Map<String, CatalogMap>.from(seed.endpointMeta),
      endpointMappings: Map<String, Map>.from(seed.endpointMappings),
      slotMap: Map<String, _PolicyGroupSlotInfo>.from(seed.slotMap),
      preparedDigest: seed.preparedDigest,
      nextRetryAt: _now + _policyRepairBaseBackoff.inMilliseconds / 1000,
    );
  }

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
    // The elevated part of a helper a stop had to end owns the kill switch
    // until its core has stopped. A quit, after which nobody lifts it, looks
    // again until then. The core says whether that can help: not without such
    // an owner, nor where lifting takes an approval.
    // A look without an answer within the quit's limit counts as nothing left.
    final quits = deadline != null && _inFlightReaped;
    Future<CatalogMap> look() {
      final guard = _storage('staleVPNGuard', {if (quits) 'quit': true});
      return deadline == null
          ? guard
          : guard.timeout(
              _remainingBudget(deadline, timeout),
              onTimeout: () => {},
            );
    }

    const pause = Duration(milliseconds: 250);
    var guard = await look();
    while (guard['stale'] != true &&
        guard['wait'] == true &&
        _remainingBudget(deadline, pause) == pause) {
      await Future<void>.delayed(pause);
      guard = await look();
    }
    if (guard['stale'] != true) {
      // A helper whose reply to the stop was lost can have lifted it. One that
      // lives, or still ends, holds its own, which is not stale.
      if (_guardKept && _vpnSession == null) {
        _guardKept = _guardHeld = false;
        _inFlightReaped = true;
      }
      return;
    }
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
      final failure = desktopError('vpn_guard_stale');
      throw PlatformException(
        code: failure.code,
        message: failure.message,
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
      await _startCore(catalog, ready, generation);
      // The new tunnel's kill switch replaced any kept one.
      if (tunnel) _guardKept = _guardHeld = _inFlightReaped = false;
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
  Future<void> _startCore(
    DesktopCatalog catalog,
    _Prepared ready,
    int generation,
  ) async {
    if (ready.policyManifest != null) {
      final caps = await _queryPolicyCapabilities();
      final manifestGroups = ready.policyManifest!['groups'];
      final hasGroups = manifestGroups is List && manifestGroups.isNotEmpty;
      if (!caps.supportsManifest ||
          (hasGroups && !caps.supportsSelection) ||
          !caps.supportsReload ||
          !caps.supportsDns) {
        throw desktopError('policy_runtime_unsupported');
      }
    }
    final payload = _corePayload(
      catalog,
      ready.config,
      failover: ready.failover?.spec,
      policyManifest: ready.policyManifest,
      policyFallback: ready.policyFallback,
      policyLatency: ready.policyLatency,
    );
    // A Disconnect or a quit during the checks above found no core to stop.
    _checkGeneration(generation);
    _coreSession = payload;
    final data = await _native(
      catalog.settings.xrayTunEnabled ? 'runVPN' : 'runXrayFromJson',
      payload,
      timeout: ready.failover?.spec['reserve'] == null
          ? null
          : const Duration(seconds: 150),
    );
    _coreNamed(data, ready);
    _runningPolicyManifest = ready.policyManifest;
    _runningPolicySlotMap = ready.policySlotMap;
    _policyGroupsSnapshot = data['policy'] is Map
        ? catalogMap(data['policy'])
        : null;
    _runningPolicyRevision = ready.policyManifest != null
        ? ((_policyGroupsSnapshot?['revision'] as num?)?.toInt() ??
              (ready.policyManifest!['revision'] as num?)?.toInt())
        : null;
    _capturePolicyRevisionLabels(catalog, ready, _runningPolicyRevision);
    _armPolicyRepair(ready);
  }

  // Whether the tunnel that runs, or starts, has the kill switch. The catalog
  // does not say: a change of settings is saved once its tunnel is up.
  bool get _coreBlocks => switch (_coreSession?['routePolicy']) {
    final Map policy => policy['blockWithoutVPN'] == true,
    _ => false,
  };

  // The session and the outbounds the core that now runs answers to.
  void _coreNamed(CatalogMap data, _Prepared ready) {
    final session = data['session'];
    _coreSessionId = session is String && session.isNotEmpty ? session : null;
    _corePrimaryOutboundTag = ready.primaryTag;
    _coreNeutralOutboundTag = ready.neutralTag;
  }

  // The failover plan of a reload, whose helper takes only the plan it was
  // started with. That names the servers that had no address then as missing;
  // what the core was given back since shows in the configuration alone.
  CatalogMap? _runningFailover(CatalogMap? next) {
    final started = _coreSession?['failover'];
    if (started is! Map || next == null) return next;
    String others(Map plan) => jsonEncode({...plan}..remove('missing'));
    return others(started) == others(next) ? catalogMap(started) : next;
  }

  // What a core is started with. [failover] names the servers it changes
  // between by itself; a tunnel takes a reload only with the one it has, and
  // with the geofiles it holds ([running]).
  CatalogMap _corePayload(
    DesktopCatalog catalog,
    String config, {
    CatalogMap? failover,
    CatalogMap? policyManifest,
    CatalogMap? policyFallback,
    CatalogMap? policyLatency,
    String? policySession,
    int? expectedRevision,
    bool running = false,
  }) => {
    'configJSON': config,
    'failover': ?(running ? _runningFailover(failover) : failover),
    if (policyManifest != null) 'policyManifest': policyManifest,
    if (policyFallback != null) 'policyFallback': policyFallback,
    if (policyLatency != null) 'policyLatency': policyLatency,
    if (policySession != null) 'policySession': policySession,
    if (expectedRevision != null) 'expectedRevision': expectedRevision,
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

  Future<CatalogMap> _sendLiveControl(
    String method,
    CatalogMap payload, {
    bool priority = false,
    Duration? timeout,
  }) => _inControlTurn(
    () => _sendLiveControlNow(method, payload, timeout: timeout),
    priority: priority,
  );

  // Runs [command] when no live command is in flight: the tunnel's helper
  // takes one request at a time and ends when another meets it.
  Future<T> _inControlTurn<T>(
    Future<T> Function() command, {
    bool priority = false,
  }) {
    final result = Completer<T>();
    final entry = _ControlEntry(() async {
      try {
        final data = await command();
        if (!result.isCompleted) result.complete(data);
      } on Object catch (error, stack) {
        if (!result.isCompleted) result.completeError(error, stack);
      }
    }, priority: priority);
    if (priority) {
      final idx = _controlQueue.indexWhere((item) => !item.priority);
      if (idx < 0) {
        _controlQueue.add(entry);
      } else {
        _controlQueue.insert(idx, entry);
      }
    } else {
      _controlQueue.add(entry);
    }
    unawaited(_drainControlQueue());
    return result.future;
  }

  Future<void> _drainControlQueue() async {
    if (_controlBusy) return;
    _controlBusy = true;
    try {
      while (_controlQueue.isNotEmpty) {
        final next = _controlQueue.removeAt(0);
        await next.run();
      }
    } finally {
      _controlBusy = false;
    }
  }

  bool get _hasActiveVPNReply => _vpnPendingReplies.any((p) => !p.timedOut);
  bool get _hasActiveProxyReply => _proxyPendingReplies.any((p) => !p.timedOut);
  // Whether the tunnel's helper owes an answer to more than a live command (a
  // check's permit), which the next command waits for (_inControlTurn).
  bool get _vpnReplyOwed =>
      _vpnPendingReplies.any((p) => p.id == null || p.timedOut);

  void _rememberTimedOutControlId(String? id) {
    if (id == null) return;
    _timedOutControlIds.add(id);
    if (_timedOutControlIds.length > 64) {
      _timedOutControlIds.removeAt(0);
    }
  }

  void _failPendingReplies(List<_PendingControlReply> queue) {
    final drained = queue.toList();
    queue.clear();
    for (final entry in drained) {
      if (!entry.timedOut && !entry.completer.isCompleted) {
        entry.completer.completeError(desktopError('operation_failed'));
      }
    }
  }

  void _deliverRuntimeReply(
    bool session,
    Process process,
    CatalogMap value,
  ) {
    if (session && _vpnReplyProcess != process) {
      throw const FormatException();
    }
    if (!session && _proxyReplyProcess != process) {
      throw const FormatException();
    }
    final queue = session ? _vpnPendingReplies : _proxyPendingReplies;
    final replyId = value['id'] is String ? value['id']! as String : null;
    if (replyId != null) {
      final idx = queue.indexWhere((e) => e.id == replyId);
      if (idx >= 0) {
        final entry = queue.removeAt(idx);
        // Any older entries before a matched id that already timed out can be
        // pruned from the active queue while keeping their ids remembered so
        // late arrivals are still silently discarded.
        for (var i = idx - 1; i >= 0; i--) {
          if (queue[i].timedOut) {
            _rememberTimedOutControlId(queue[i].id);
            queue.removeAt(i);
          }
        }
        if (entry.timedOut) return;
        if (entry.completer.isCompleted) throw const FormatException();
        if (value['success'] == true)
          entry.succeeded?.call(catalogMap(value['data'] ?? const {}));
        entry.completer.complete(value);
        return;
      }
      if (_timedOutControlIds.remove(replyId)) return;
      throw const FormatException();
    }
    if (queue.isEmpty) throw const FormatException();
    final head = queue.removeAt(0);
    if (head.timedOut) return;
    if (head.completer.isCompleted) throw const FormatException();
    if (value['success'] == true)
      head.succeeded?.call(catalogMap(value['data'] ?? const {}));
    head.completer.complete(value);
  }

  Future<CatalogMap> _sendLiveControlNow(
    String method,
    CatalogMap payload, {
    Duration? timeout,
  }) async {
    final launch = _process;
    if (_disposed ||
        launch == null ||
        _state != 'connected' ||
        _stopping != null) {
      throw desktopError('policy_session_changed');
    }
    final isVpn = launch == _vpnSession && _vpnSession != null;
    final Process process;
    try {
      process = await launch;
    } on Object {
      throw desktopError('policy_session_changed');
    }
    if (_process != launch || _state != 'connected' || _stopping != null) {
      throw desktopError('policy_session_changed');
    }
    final queue = isVpn ? _vpnPendingReplies : _proxyPendingReplies;
    if (isVpn) {
      if (_vpnReplyProcess != process || _hasActiveVPNReply) {
        throw desktopError('policy_session_changed');
      }
    } else {
      if (_proxyReplyProcess != process || _hasActiveProxyReply) {
        throw desktopError('policy_session_changed');
      }
    }
    if (queue.length >= 8) {
      throw PlatformException(
        code: 'operation_failed',
        message: desktopError('operation_failed').message,
        details: 'control_timeout',
      );
    }
    final controlId = 'c${++_controlReplySeq}';
    final encoded = jsonEncode({
      'apiVersion': 1,
      'id': controlId,
      'method': method,
      'payload': payload,
    });
    const limit = 16 * 1024 * 1024;
    if (encoded.length * 3 > limit && utf8.encode(encoded).length > limit) {
      throw desktopError('request_too_large');
    }
    final completer = Completer<CatalogMap>();
    final pending = _PendingControlReply(completer, id: controlId);
    queue.add(pending);
    final response = awakeTimeout(
      completer.future,
      timeout ?? _replyTimeout,
    );
    var wrote = false;
    final write = Future<void>(() async {
      await _writeLine(process, encoded);
      wrote = true;
    });
    final CatalogMap reply;
    try {
      final values = await Future.wait<Object?>([
        response,
        write,
      ], eagerError: true);
      reply = catalogMap(values.first);
    } on TimeoutException {
      // Keep the timed-out entry in the queue so any late reply on this pipe
      // is discarded rather than misassociated with a subsequent command.
      pending.timedOut = true;
      _rememberTimedOutControlId(controlId);
      throw PlatformException(
        code: 'operation_failed',
        message: desktopError('operation_failed').message,
        details: 'control_timeout',
      );
    } on Object catch (error) {
      if (wrote) {
        pending.timedOut = true;
        _rememberTimedOutControlId(controlId);
      } else {
        queue.remove(pending);
      }
      if (error is PlatformException) rethrow;
      throw desktopError('policy_session_changed');
    }
    if (reply['success'] != true) {
      final failure = desktopFailureCode(
        reply['error'],
        runtime: false,
        method: method,
      );
      throw PlatformException(
        code: failure,
        message: desktopError(failure).message,
      );
    }
    return catalogMap(reply['data'] ?? const {});
  }

  Future<CatalogMap> _readPolicyGroupsLive() =>
      _policyGroupsLive('readPolicyGroups', const {});

  /// Sends a command of the running groups and keeps what the core answers.
  Future<CatalogMap> _policyGroupsLive(
    String method,
    CatalogMap payload, {
    Duration? timeout,
  }) async {
    final session = _coreSessionId;
    final status = await _sendLiveControl(method, payload, timeout: timeout);
    if (_disposed) throw desktopError('cancelled');
    if (_state != 'connected' ||
        _coreSessionId != session ||
        status['session'] != session) {
      throw desktopError('policy_session_changed');
    }
    return _policyGroupsSnapshot = status;
  }

  /// The running group [groupId] as the core compares it before a command: the revision and the generation the caller
  /// read, else the present ones.
  Future<CatalogMap> _policyGroupGuards(
    String groupId, {
    int? revision,
    int? generation,
  }) async {
    final slot = _runningPolicySlotMap[groupId]?.slot;
    if (slot == null) throw desktopError('policy_reference_missing');
    if (revision == null || generation == null) {
      final now = await _readPolicyGroupsLive();
      revision ??= now['revision'] as int?;
      generation ??= catalogList(now['groups'])
          .where((group) => group['slot'] == slot)
          .firstOrNull?['generation'] as int?;
    }
    return {
      'session': _coreSessionId,
      'revision': revision,
      'expectedGroupGeneration': generation,
      'group': slot,
    };
  }

  /// Selects a member of a running group. A lost reply is asked for once more: the core answers a request it has done
  /// with what it did. `operation_failed` when that fails too, and nobody knows what the core has.
  Future<CatalogMap> _selectPolicyMemberLive(CatalogMap payload) async {
    try {
      return await _policyGroupsLive('selectPolicyMember', payload);
    } on PlatformException catch (error) {
      if (error.code != 'operation_failed') rethrow;
    }
    try {
      return await _policyGroupsLive('selectPolicyMember', payload);
    } on PlatformException catch (error) {
      if (error.code == 'policy_session_changed') rethrow;
      throw desktopError('operation_failed');
    }
  }

  Future<CatalogMap> _checkPolicyGroupLive(
    String groupId, {
    int? revision,
    int? generation,
  }) async => _policyGroupsLive(
    'checkPolicyGroup',
    await _policyGroupGuards(
      groupId,
      revision: revision,
      generation: generation,
    ),
    timeout: const Duration(seconds: 35),
  );

  Future<CatalogMap> _reserveProbeStartLive(CatalogMap payload) =>
      _sendLiveControl(
        'reserveProbeStart',
        payload,
        timeout: const Duration(seconds: 35),
      );

  Future<void> _releaseProbeStartLive(String session, String permitId) async {
    try {
      await _sendLiveControl(
        'releaseProbeStart',
        {'session': session, 'permitId': permitId},
        priority: true,
        timeout: const Duration(seconds: 5),
      );
    } on Object {
      // Expiring permit TTL bounds stale permits if the session already stopped.
    }
  }

  Future<CatalogMap> _applyPolicyReloadLive({
    required DesktopCatalog catalog,
    required _Prepared ready,
    required String session,
    required int expectedRevision,
  }) async {
    if (catalog.settings.xrayTunEnabled) {
      return _sendLiveControl(
        'reloadVPN',
        _corePayload(
          catalog,
          ready.config,
          failover: ready.failover?.spec,
          policyManifest: ready.policyManifest,
          policyFallback: ready.policyFallback,
          policyLatency: ready.policyLatency,
          policySession: session,
          expectedRevision: expectedRevision,
          running: true,
        ),
        timeout: const Duration(seconds: 50),
      );
    }
    return _sendLiveControl(
      'reloadRoutingWithPolicy',
      {
        'configJSON': ready.config,
        'policyManifest': ready.policyManifest,
        'session': session,
        'expectedRevision': expectedRevision,
        ..._heldAssets(catalog),
      },
      timeout: const Duration(seconds: 50),
    );
  }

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
        _stopping != null ||
        candidate.selected == null ||
        candidate.selected != before.selected ||
        before.settings.xrayTunEnabled != candidate.settings.xrayTunEnabled ||
        jsonEncode(_corePayload(candidate, '', running: true)) !=
            jsonEncode(_corePayload(before, '', running: true)) ||
        jsonEncode(perAppLess(candidate.settings)) !=
            jsonEncode(perAppLess(before.settings)))
      return false;
    final policyReload =
        _runningPolicyManifest != null && _coreSessionId != null;
    if (!policyReload) {
      if (launch != _vpnSession ||
          _vpnReplyOwed ||
          !before.settings.xrayTunEnabled ||
          // Legacy reload handles per-app routing edits only.
          jsonEncode(_runtimeSettings(candidate.settings)) ==
              jsonEncode(_runtimeSettings(before.settings)))
        return false;
    } else if (candidate.settings.xrayTunEnabled && launch != _vpnSession) {
      return false;
    }
    try {
      final ready = await _prepareTunnel(candidate, reload: true, automatic: true);
      _checkGeneration(generation);
      if (_process != launch || _state != 'connected') return false;
      if (policyReload) {
        if (ready.policyManifest == null || _coreSessionId == null) {
          return false;
        }
        final expectedRev =
            (_policyGroupsSnapshot?['revision'] as num?)?.toInt() ??
            (_runningPolicyManifest?['revision'] as num?)?.toInt() ??
            0;
        final snap = await _applyPolicyReloadLive(
          catalog: candidate,
          ready: ready,
          session: _coreSessionId!,
          expectedRevision: expectedRev,
        );
        _runningPolicyManifest = ready.policyManifest;
        _runningPolicySlotMap = ready.policySlotMap;
        _corePrimaryOutboundTag = ready.primaryTag;
        _coreNeutralOutboundTag = ready.neutralTag;
        if (snap.containsKey('groups')) {
          _policyGroupsSnapshot = snap;
          _runningPolicyRevision =
              (snap['revision'] as num?)?.toInt() ?? candidate.revision;
        } else {
          _runningPolicyRevision = candidate.revision;
        }
        _capturePolicyRevisionLabels(candidate, ready, _runningPolicyRevision);
        _armPolicyRepair(ready);
      } else {
        await _sendLiveControl(
          'reloadVPN',
          _corePayload(
            candidate,
            ready.config,
            failover: ready.failover?.spec,
            running: true,
          ),
          priority: true,
          // Longer than the helper waits for its tunnel to load the
          // configuration, so the helper's answer is the one that counts.
          timeout: const Duration(seconds: 50),
        );
      }
      // Keep the stored session payload synced with the reloaded tunnel so a
      // subsequent failover restore submits the live config and manifest.
      if (_coreSession case final session?) {
        _coreSession = {
          ...session,
          'configJSON': ready.config,
          if (ready.policyManifest != null)
            'policyManifest': ready.policyManifest,
        };
      }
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
        !_vpnReplyOwed &&
        _stopping == null &&
        (_state == 'connected' || _state == 'connecting' && _coreSwitched);
    if (!live() ||
        ready == null ||
        session == null ||
        to.selected == null ||
        !running.settings.xrayTunEnabled ||
        to.settings.blockWithoutVPN ||
        // A core takes the servers of routing rules at its start only.
        ready.policyManifest != null ||
        _ProxyCatalog._nodeHasActivePolicy(to, to.node(to.selected!)) ||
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
    final switched = await _inControlTurn(() async {
      _checkGeneration(generation);
      if (automationEpoch != null)
        _checkAutomation(automationEpoch, failover: false);
      if (!live()) return false;
      final payload = _corePayload(to, next.config, failover: next.failover?.spec);
      final previous = _state;
      _state = 'connecting';
      _vpnSwitched = (data) {
        // As at a start, before the new core's first status: nothing of the
        // old core's selector is left.
        _coreRuns(to, null);
        _coreRuns(to, next);
        _coreNamed(data, next);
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
      return true;
    }, priority: true);
    if (!switched) return false;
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
            ? () {
                final completer = Completer<CatalogMap>();
                _vpnPendingReplies.add(
                  _PendingControlReply(
                    completer,
                    succeeded: method == 'switchVPN' ? _vpnSwitched : null,
                  ),
                );
                return completer.future;
              }()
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
      final write = Future<void>(() => _writeLine(process, request));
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
        if (timeout != null && !runtime && !lease) _killCore(process);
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
    if (session) {
      _vpnPendingReplies.clear();
      _vpnPendingReplies.add(_PendingControlReply(ready));
    } else {
      _proxyPendingReplies.clear();
      _proxyPendingReplies.add(_PendingControlReply(ready));
      _proxyReplyProcess = process;
    }
    final bytes = BytesBuilder(copy: false);
    void failed() {
      if (!ready.isCompleted)
        ready.completeError(desktopError('operation_failed'));
      if (session && _vpnReplyProcess == process) {
        _failPendingReplies(_vpnPendingReplies);
        _vpnReplyProcess = null;
      }
      if (!session && _proxyReplyProcess == process) {
        _failPendingReplies(_proxyPendingReplies);
        _proxyReplyProcess = null;
      }
      _killCore(process);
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
            final isKnownEvent =
                event == 'metrics' ||
                event == 'logs' ||
                event == 'connections' ||
                event == 'failover' ||
                event == 'policyGroups' ||
                event == 'path' ||
                event == 'systemDNS' ||
                event == 'stopped';
            if (!isKnownEvent) {
              _deliverRuntimeReply(session, process, value);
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
            } else if (event == 'policyGroups' && value['data'] is Map) {
              if (_metricsProcess == process) {
                _policyGroupsSnapshot = catalogMap(value['data']);
                if (!_disposed) _stateListener?.call();
              }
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
    // Invalidate any in-flight F3 repair lookups from the previous path and
    // trigger an immediate bounded retry on the new path.
    _policyRepairToken++;
    if (_policyRepair case final repair?) {
      repair.pathEpoch = _pathEpoch;
      repair.failures = 0;
      repair.nextRetryAt = _now;
    }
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
    _clearPolicyRuntimeState();
    _state = 'failed';
    final blocked = session && _coreBlocks;
    if (blocked) _guardKept = true;
    unawaited(_syncSystemProxy());
    // Settings edits reconnect, so the catalog matches the running session.
    final settings = _catalog?.settings;
    _listener?.call(
      !session
          // The OS proxy stays on the closed listener.
          ? settings != null && settings.systemProxy && settings.blockWithoutVPN
                ? 'connection_stopped_proxy_blocked'
                : 'connection_stopped'
          : blocked
          ? 'connection_stopped_blocked'
          // A killed helper can leave its DNS guard; Repair VPN setup clears it.
          : 'connection_stopped_repair',
    );
  }

  // At once: a Linux core with a tunnel takes SIGTERM for the end of the whole
  // service, and waits for the stop of the daemon that ends with it.
  static void _killCore(Process process) =>
      process.kill(ProcessSignal.sigkill);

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
    unawaited(
      (_writes[process] ?? Future<void>.value())
          .catchError((Object _) {})
          .then<void>((_) => process.stdin.close())
          .catchError((Object _) {}),
    );
    try {
      // The VPN broker waits for its elevated child and owned network cleanup.
      await process.exitCode.timeout(grace ?? _helperExitGrace);
    } on TimeoutException {
      _killCore(process);
      final waitAfterKill = killWait ?? const Duration(seconds: 3);
      if (waitAfterKill <= Duration.zero) return;
      try {
        await process.exitCode.timeout(waitAfterKill);
      } on TimeoutException {
        // Shutdown and later stops must still complete.
      }
    }
  }

  // Input that is still flushed takes no other write and cannot be closed. On
  // Windows a flush can end after the answer to what it wrote.
  Future<void> _writeLine(Process process, String line) {
    Future<void> write() async {
      process.stdin.writeln(line);
      await process.stdin.flush();
    }

    return _writes[process] = switch (_writes[process]) {
      final last? => last.then((_) => write(), onError: (Object _) => write()),
      null => write(),
    };
  }

  Duration _remainingBudget(DateTime? deadline, Duration fallback) {
    if (deadline == null) return fallback;
    final left = deadline.difference(_refreshClock());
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
          'invalid_vpn_config',
          'policy_invalid',
          'policy_reference_missing',
          'policy_identity_changed',
          'policy_target_chained',
          'policy_target_ambiguous',
          'policy_group_cycle',
          'policy_group_empty',
          'policy_group_in_use',
          'policy_member_unavailable',
          'policy_strategy_unsupported',
          'policy_budget_exceeded',
          'policy_assets_missing',
          'policy_dns_conflict',
          'policy_runtime_unsupported',
          'policy_revision_conflict',
          'policy_session_changed',
        }.contains(code) ||
        wintunFailure(code);
  }

  Duration _inFlightReleaseWait() =>
      Duration(milliseconds: max(1, _helperExitGrace.inMilliseconds ~/ 4));

  // Waits briefly for the in-flight replies so that stopVPN can follow over
  // the live elevated session instead of reaping via stdin EOF, which keeps
  // Block without VPN armed and costs the next start another prompt. [live]:
  // only for the replies to live commands.
  Future<({bool timedOut, Duration elapsed})> _awaitInFlightVPNReply({
    DateTime? deadline,
    bool live = false,
  }) async {
    final clock = Stopwatch();
    final limit = _remainingBudget(deadline, _inFlightReleaseWait());
    for (;;) {
      final inFlight = _vpnPendingReplies.where((p) => !p.timedOut).firstOrNull;
      if (inFlight == null || live && inFlight.id == null)
        return (timedOut: false, elapsed: clock.elapsed);
      final left = limit - clock.elapsed;
      if (left <= Duration.zero) return (timedOut: true, elapsed: clock.elapsed);
      clock.start();
      try {
        await inFlight.completer.future.timeout(left);
      } on TimeoutException {
        return (timedOut: true, elapsed: clock.elapsed);
      } on Object {
        // An error reply or broken pipe already completed the in-flight call.
      }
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
    // The kill switch of the tunnel that ends, or the one a restart holds
    // until that tunnel is up.
    final blockingSession =
        launch != null &&
        launch == _vpnSession &&
        (_coreBlocks || _guardHeld);
    var inFlightTimedOut = false;
    var inFlightElapsed = Duration.zero;
    // A quit that comes during the wait below lifts what this stop holds.
    final asksHelper =
        launch != null &&
        launch == _vpnSession &&
        (!_disposed || release) &&
        !_storageLost;
    if (asksHelper) {
      final result = await _awaitInFlightVPNReply(
        deadline: deadline,
        live: !release || hold || !blockingSession,
      );
      inFlightTimedOut = result.timedOut;
      inFlightElapsed = result.elapsed;
    }
    if (asksHelper &&
        launch == _vpnSession &&
        _vpnPendingReplies.isEmpty &&
        !_storageLost) {
      try {
        final stopped = await _native(
          'stopVPN',
          {if (hold) 'hold': true else if (release) 'release': true},
          // Quitting waits for it no longer than half of what is left until its
          // shared release deadline: the rest is for a fallback clear.
          timeout: _disposed
              ? _remainingBudget(deadline, _helperExitGrace) ~/ 2
              : null,
        );
        _guardKept = _guardHeld = hold && blockingSession;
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
        if (blockingSession) _guardKept = _inFlightReaped = true;
      }
    } else {
      // The helper is busy with a start or a command. It reads this once its
      // input ends, and then lifts the kill switch it would keep.
      if (release && blockingSession && !_storageLost) {
        unawaited(
          launch
              .then(
                (process) => _writeLine(
                  process,
                  jsonEncode({
                    'apiVersion': 1,
                    'method': 'stopVPN',
                    'payload': {'release': true},
                  }),
                ),
              )
              .catchError((Object _) {}),
        );
      }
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
      if (blockingSession) {
        _guardKept = true;
        if (inFlightTimedOut) _inFlightReaped = true;
      }
      if (!hold) await _liftHeldGuard(release: release, deadline: deadline);
    }
    if (_process == launch) _process = null;
    _metricsProcess = null;
    _failPendingReplies(_proxyPendingReplies);
    _proxyReplyProcess = null;
    _coreStatus = null;
    _systemDnsUnavailable = null;
    _clearPolicyRuntimeState();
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
        _hasActiveVPNReply &&
        !_storageLost) {
      await _awaitInFlightVPNReply(deadline: deadline);
    }
    final session = _vpnSession;
    final reachable =
        session != null &&
        _vpnPendingReplies.isEmpty &&
        (!_disposed || release) &&
        !_storageLost;
    _guardHeld = false;
    if (!reachable) return;
    _guardKept = false;
    try {
      await _native(
        'stopVPN',
        {if (release) 'release': true},
        timeout: _disposed
            ? _remainingBudget(deadline, _helperExitGrace) ~/ 2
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
      _guardKept = _inFlightReaped = true;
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
    final deadline = _disposed ? _refreshClock().add(_helperExitGrace) : null;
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
    // unless a stop since the last tunnel had to end a helper with a blocking
    // session, in which case a fallback clear runs within the shared quit
    // release deadline.
    if (release &&
        (!_disposed || _inFlightReaped) &&
        !_storageLost &&
        _vpnSession == null &&
        (_guardKept || stale || _inFlightReaped)) {
      try {
        await _clearStaleGuard(
          timeout: _disposed ? _helperExitGrace : const Duration(seconds: 90),
          deadline: deadline,
          allowDisposed: _disposed,
        );
        _guardKept = _guardHeld = _inFlightReaped = false;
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
    'policy_group_import_disabled',
    'unencrypted_server',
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
    'invalid_vpn_config',
    'vpn_reload_restart',
    'vpn_reload_failed',
    'probe_queue_timeout',
    'probe_rate_limited',
    'probe_cancelled',
    'probe_network_changed',
    'probe_scheduler_closed',
    'probe_busy',
    'probe_budget_exhausted',
    ...policyErrorCodes,
  };
  if (code is String && (safe.contains(code) || wintunFailure(code)))
    return code;
  return runtime ? 'connection_failed' : 'operation_failed';
}
