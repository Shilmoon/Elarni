part of 'desktop_proxy.dart';

extension _ProxyAutomation on DesktopProxy {
  // The wait of a user's change for the work the app began itself, null when
  // none of it holds the controller. The change fails busy only behind another
  // operation of the user.
  Future<void>? get _automaticWork =>
      _disconnecting != null ||
          _operation != null &&
              (_automationBusy ||
                  _followingCore ||
                  _policyRepairBusy ||
                  _restoring ||
                  _wifiBusy)
      ? _turn()
      : null;

  // A save can follow the work at once, and a change that waited longer goes
  // first. So does a Disconnect: the change after it is only saved. A quit ends
  // the wait, and the change finds the work still there.
  Future<void> _turn() async {
    _changeWaits(true);
    try {
      while (!_quitAsked.isCompleted) {
        final Future<void> work;
        if (_disconnecting case final stop?) {
          work = stop.then((_) {}, onError: (Object _) {});
        } else if (_operation case final operation?) {
          work = operation.future;
        } else {
          return;
        }
        await Future.any([work, _quitAsked.future]);
      }
    } finally {
      _changeWaits(false);
    }
  }

  /// Tells the window when the first change of the user begins to wait for its
  /// turn, and when the last one has it.
  void _changeWaits(bool waits) {
    _waitingChanges += waits ? 1 : -1;
    if (_waitingChanges == (waits ? 1 : 0)) _waitingListener?.call(waits);
  }

  // Everything that is due, one item after another, each at most once a pass,
  // with a pause for the window between them. A change of the user goes first.
  Future<void> _refreshDue() async {
    if (_refreshPass) return;
    _refreshPass = true;
    try {
      final asked = <String>{};
      while (await _refreshNext(asked)) {
        await Future<void>.delayed(
          _refreshInterval < DesktopProxy._refreshPause
              ? _refreshInterval
              : DesktopProxy._refreshPause,
        );
        while (!_disposed && _operation != null) await _operation!.future;
      }
    } finally {
      _refreshPass = false;
    }
  }

  // Refreshes the first item that is due and not among [asked], those whose
  // last refresh failed after the others. Returns whether the pass goes on.
  Future<bool> _refreshNext(Set<String> asked) async {
    if (_disposed ||
        _automationBusy ||
        _download != null ||
        _operation != null ||
        _catalog == null ||
        _storageLost)
      return false;
    final catalog = _catalog!, now = _refreshClock();
    bool ready(String key) =>
        !asked.contains(key) &&
        !(_refreshBackoff[key]?.until.isAfter(now) ?? false);
    // An answer that could not be kept leaves a back-off, and one that the
    // provider refused for good counts no failures.
    bool failed(String key, CatalogMap item, String failures) =>
        _refreshBackoff.containsKey(key) || (item[failures] ?? 0) != 0;
    // Lazy: whether an item is due is asked of the library.
    Iterable<({String kind, String id, bool failed})> due() sync* {
      for (final source in catalog.sources) {
        final id = source['id']! as String;
        if (ready('source:$id') && catalog.subscriptionRefreshDue(source))
          yield (
            kind: 'source',
            id: id,
            failed:
                source['status'] == 'failed' ||
                failed('source:$id', source, 'failures'),
          );
      }
      for (final (kind, at, longest, failures) in const [
        ('managed', 'nextManagedRefreshAt', 86400, 'managedFailures'),
        ('geo', 'nextGeoRefreshAt', 604800, 'geoFailures'),
      ])
        for (final route in catalog.routes) {
          final id = route['id']! as String;
          if (ready('$kind:$id') && catalog.refreshDue(route[at], longest))
            yield (
              kind: kind,
              id: id,
              failed: failed('$kind:$id', route, failures),
            );
        }
    }

    ({String kind, String id, bool failed})? next;
    for (final item in due()) {
      if (!item.failed) {
        next = item;
        break;
      }
      next ??= item;
    }
    if (next == null) return false;
    final (:kind, :id, failed: _) = next;
    asked.add('$kind:$id');
    var fetchFailed = false;
    final download = _download = _Download(
      kind,
      id,
      _refreshMark(catalog, kind, id),
      _generation,
      _tunnelChanges,
    );
    final key = download.key;
    try {
      // The user never started this refresh, so nothing of theirs waits for
      // its download, only while its result is applied.
      try {
        await _downloadDue(download, catalog);
      } on PlatformException catch (error) {
        // A user action ended it; the next tick decides again. Any other
        // failure is met again, and recorded, where the result is applied.
        if (error.code == 'cancelled') return true;
      }
      download.routed = false;
      if (download.failed && download.tunnel != _tunnelChanges) return true;
      fetchFailed = download.failed;
      while (await _turnToApply(download)) {
        // The user's edits wait for this instead of failing busy, as they do
        // behind automation.
        _automationBusy = true;
        try {
          await _applyDue(download);
          break;
        } on PlatformException catch (error) {
          // Another operation started first.
          if (error.code != 'busy') rethrow;
        } finally {
          _automationBusy = false;
        }
      }
    } on Object catch (error) {
      // A result that no longer fits, or that a user action cancelled, is no
      // refresh failure, and the next tick retries.
      if (error is PlatformException && error.code == 'cancelled') return true;
      // A subscription's failure is recorded on it, also one whose
      // publication rolled back, and follows its schedule (D-9f). Only one
      // whose record could not be saved waits here, on the same retry steps;
      // without that this item would starve the rest.
      final kept = _catalog;
      final source = kept?.sources
          .where((source) => kind == 'source' && source['id'] == id)
          .firstOrNull;
      if (source != null && !kept!.subscriptionRefreshDue(source)) {
        _refreshBackoff.remove(key);
        _listener?.call('scheduled_refresh_failed');
      } else {
        final failures = (_refreshBackoff[key]?.failures ?? 0) + 1;
        _refreshBackoff[key] = (
          until: now.add(
            Duration(seconds: (kept ?? catalog).managedRetryDelay(failures)),
          ),
          failures: failures,
        );
        _listener?.call('scheduled_refresh_failed');
      }
    } finally {
      _download = null;
      _scheduleAutomation();
    }
    // Without a network, as right after a wake, the others would only fail too.
    return !fetchFailed || (await _physicalPath()).isNotEmpty;
  }

  // Makes every request of [download] on a draft of [catalog], which is then
  // dropped: only the answers count.
  Future<void> _downloadDue(_Download download, DesktopCatalog catalog) async {
    final copy = catalog.draft(), id = download.id;
    Future<CatalogMap> ask(String method, CatalogMap payload) =>
        _askFor(download, method, payload);
    switch (download.kind) {
      case 'source':
        final fetched = await copy.fetchFeed(id, fetch: ask);
        if (fetched['imported'] case final Map imported)
          copy.importFeedRouting(id, catalogMap(imported));
      case 'managed':
        await copy.refreshManaged(id, proxy: _tunnelFetchProxy(), fetch: ask);
      case 'geo':
        await _refreshGeofiles(copy, id, refresh: true, fetch: ask);
    }
    // New routing and changed lists bring geofiles of their own.
    await _refreshChangedGeofiles(
      catalog,
      copy,
      needed: _state == 'connected'
          ? _ProxyRuntime._missingGeofiles(copy)
          : null,
      generation: download.generation,
      fetch: ask,
    );
  }

  Future<CatalogMap> _askFor(
    _Download download,
    String method,
    CatalogMap payload,
  ) async {
    void check() {
      if (_stale(download.generation) || download.replaced.isCompleted)
        throw desktopError('cancelled');
    }

    // A subscription's own address is never asked through the tunnel's proxy.
    if (download.kind == 'managed' || method == 'prepareRoutingAssets')
      download
        ..routed = true
        ..proxy = payload['proxy'] as String?;
    if (method == 'prepareRoutingAssets') {
      download.files = _sweepOwed = true;
      await _sweeping;
    }
    check();
    try {
      final data = await _native(
        method,
        payload,
        interrupt: download.replaced.future,
      );
      check();
      download.keep(method, payload, data: data);
      return data;
    } on PlatformException catch (error) {
      check();
      if (error.code != 'cancelled')
        download.keep(method, payload, error: error);
      rethrow;
    }
  }

  // Waits until nothing holds the controller and no change of the user waits
  // for it, and returns whether [download] is still wanted then. A Connect
  // has several operations, and none of them may find this one between.
  Future<bool> _turnToApply(_Download download) async {
    bool wanted() =>
        !_stale(download.generation) &&
        !download.replaced.isCompleted &&
        !_storageLost;
    while (wanted() &&
        (_operation != null ||
            _disconnecting != null ||
            _automationBusy ||
            _pendingConnects > 0 ||
            _waitingChanges > 0 ||
            {'connecting', 'disconnecting'}.contains(_state))) {
      await _operation?.future;
      // Whoever waited for that operation too has its turn by then.
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    return wanted();
  }

  Future<void> _applyDue(_Download download) async {
    final id = download.id;
    switch (download.kind) {
      case 'source':
        final result = await _invoke(
          'refreshSubscription',
          {'id': id},
          automatic: true,
          download: download,
        );
        // A network that answered unexpectedly (a captive portal, a redirect)
        // leaves the subscription as it was until a retry in two hours.
        if (result['warning'] != null && _reviewNoticed.add(id))
          _listener?.call('scheduled_refresh_needs_review');
      case 'managed':
        await _mutate(
          (candidate) async {
            await candidate.refreshManaged(id, fetch: download.reply);
            return {};
          },
          automatic: true,
          download: download,
        );
      case 'geo':
        await _invoke(
          'refreshRoutingGeofiles',
          {'id': id},
          automatic: true,
          download: download,
        );
    }
    _refreshBackoff.remove(download.key);
  }

  // What a refresh writes on its item: another one since then left another
  // mark. Null for an item that is gone.
  static String? _refreshMark(DesktopCatalog catalog, String kind, String id) {
    final item = (kind == 'source' ? catalog.sources : catalog.routes)
        .where((item) => item['id'] == id)
        .firstOrNull;
    if (item == null) return null;
    return jsonEncode([
      for (final field in switch (kind) {
        'source' => const [
          'status',
          'nextRefreshAt',
          'failures',
          'refreshError',
          'lastSuccessfulFetch',
        ],
        'managed' => const [
          'nextManagedRefreshAt',
          'managedFailures',
          'managedError',
          'managedRevisions',
        ],
        _ => const ['nextGeoRefreshAt', 'geoFailures', 'assetRevision'],
      })
        item[field],
    ]);
  }

  // The user's own refresh of the same item takes the place of the app's,
  // whose download ends now.
  void _replaceDownload(String kind, String id) {
    if (_download case final download?
        when download.key == '$kind:$id' && !download.replaced.isCompleted)
      download.replaced.complete();
  }

  // Connect on untrusted Wi-Fi: joining a network that is not on the trusted
  // list, or whose name cannot be read, connects, once per join. Other
  // networks and a Stop stay as they are.
  Future<void> _wifiTick() async {
    if (_catalog?.settings.connectOnUntrustedWiFi != true) {
      _wifi = _wifiStatus = _wifiPath = null;
      return;
    }
    if (_wifiBusy || _disposed || _storageLost) return;
    _wifiBusy = true;
    try {
      // Linux reads the name with a process; a join changes the addresses, so
      // read on a change and otherwise every 12th interval (a minute).
      final path = await _physicalPath();
      if (path == _wifiPath && ++_wifiSkips < 12) return;
      if (_operation != null || _disconnecting != null) return;
      final reading = await _wifiNetwork();
      final settings = _catalog?.settings;
      if (settings == null || !settings.connectOnUntrustedWiFi) return;
      _wifiStatus = !reading.denied
          ? 'ok'
          : Platform.isLinux
          ? 'nameUnreadable'
          : 'locationDenied';
      // A network whose name cannot be read is untrusted, and its addresses
      // tell it from the next one: the IPv4 ones when it has any, since IPv6
      // privacy addresses rotate on the same network and would undo a Stop.
      // Another address change counts as a new join, which errs toward
      // connecting.
      final key = reading.denied ? '\u0000${_stablePath(path)}' : reading.name;
      // A busy controller leaves the join and _wifiPath for the next reading.
      if (_operation != null || _disconnecting != null) return;
      _wifiPath = path;
      _wifiSkips = 0;
      if (_wifi?.name == key && _wifi != null) return;
      if (key == null ||
          !reading.denied && settings.trustedWiFiNetworks.contains(key) ||
          _catalog!.selected == null ||
          {'connected', 'connecting'}.contains(_state)) {
        _wifi = (name: key);
        return;
      }
      try {
        await _invoke('connect', {});
        _wifi = (name: key);
      } on PlatformException catch (error) {
        if (error.code == 'busy') {
          _wifiPath = null;
          return;
        }
        _wifi = (name: key);
      }
    } on Object {
      // A failed Connect shows as the connection's own error.
    } finally {
      _wifiBusy = false;
    }
  }

  // The IPv4 entries of a path ("index:address" joined by "|"), or the whole
  // path when it has none.
  static String _stablePath(String path) {
    final v4 = path
        .split('|')
        .where((entry) => entry.indexOf(':') == entry.lastIndexOf(':'))
        .join('|');
    return v4.isEmpty ? path : v4;
  }

  // The addresses of usable physical links, sorted; empty when offline.
  Future<String> _physicalPath() async {
    final interfaces = await NetworkInterface.list(
      includeLoopback: false,
      includeLinkLocal: false,
    );
    final paths = <String>[];
    for (final interface in interfaces) {
      if (!DesktopAutomation.physicalInterface(
        interface.name,
        linux: Platform.isLinux,
      ))
        continue;
      if (Platform.isLinux) {
        // Addresses survive an unplugged/admin-down link. Linux considers
        // UP and UNKNOWN usable; the latter supports virtual/older drivers.
        // Sync: sysfs answers from memory; an async read would hop through
        // the IO thread pool for every interface, every second.
        try {
          final state = File(
            '/sys/class/net/${interface.name}/operstate',
          ).readAsStringSync().trim();
          if (state != 'up' && state != 'unknown') continue;
        } on FileSystemException {
          continue; // The interface may disappear during enumeration.
        }
      }
      paths.addAll(
        interface.addresses.map((a) => '${interface.index}:${a.address}'),
      );
    }
    paths.sort();
    return paths.join('|');
  }

  CatalogMap _automationStatus() => {
    'schemaVersion': 1,
    'enabled': _automationConfig['enabled'],
    'policy': _automationConfig['policy'],
    'configuration': copyCatalog(_automationConfig),
    'policySupported': true,
    'healthNodeID': _healthNode(_catalog),
    'healthAgeSeconds': _healthNode(_catalog) != null
        ? _now - _verifiedHealth!.at
        : null,
    'status': _automation.status,
    'attempts': _automation.attempts,
    'exhausted': _automation.exhausted,
    'pendingRetry': _automation.retryAt != null,
    'pathAvailable': _automation.online,
    'wifi': _wifiStatus,
    'sleeping': _automation.sleeping,
    'targetIDs': catalogList(
      _automationConfig['targets'],
    ).map((t) => t['id']).toList(),
    'physicalPaths': [],
    'candidateFailures': Map<String, Object?>.from(_candidateFailures),
    'diagnostics': [],
    'whitelistMode': _automation.whitelist,
    // The core's own failover, while it runs: the server it sends new
    // connections to and what it found of the others.
    if (_state == 'connected')
      if (_coreStatus case final status?)
        if (DesktopAutomation.coreStatus(status, _coreNodes) case final core?)
          'core': {
            ...core,
            if (_coreGroup) 'instance': _connectedAt?.microsecondsSinceEpoch,
          },
    // Why the running tunnel's System DNS cannot ask the network, which the
    // DNS editor and the routing overview say.
    if (_state == 'connected')
      if (_systemDnsUnavailable case final reason?)
        'systemDnsUnavailable': reason,
    // The local port the last start could not use and why, which the window
    // names; gone while the next start runs, and after Disconnect.
    if (_listenerFailure case final failure?)
      'listener': {'port': failure.port, 'reason': failure.reason},
    if (_state == 'connected' && _policyGroupsSnapshot != null)
      'policyGroups': _namedPolicyGroups(_policyGroupsSnapshot!),
  };

  // F3 background retry backoff + protected repair for existing policy members
  // that failed DNS resolution at startup on a stable network. Never mutates
  // catalog membership, never resurrects removed/superseded members, and
  // cancels/invalidates obsolete completions on network move, session
  // stop/restart, or catalog revision change.
  Future<void> _policyRepairTick() async {
    final repair = _policyRepair;
    if (_disposed ||
        _policyRepairBusy ||
        repair == null ||
        repair.unresolvedPaths.isEmpty ||
        _state != 'connected' ||
        _operation != null ||
        _disconnecting != null ||
        _catalog == null ||
        _storageLost ||
        _automation.sleeping ||
        _now < repair.nextRetryAt) {
      return;
    }
    final token = _policyRepairToken;
    final sessionId = repair.sessionId;
    final generation = repair.generation;
    final pathEpoch = repair.pathEpoch;
    final catalog = _catalog!;
    bool isObsolete() =>
        _disposed ||
        _state != 'connected' ||
        _policyRepair != repair ||
        _policyRepairToken != token ||
        _coreSessionId != sessionId ||
        _generation != generation ||
        _pathEpoch != pathEpoch ||
        _catalog == null ||
        !_ProxyCatalog._policyMembershipMatchesCatalog(repair, _catalog!);

    if (isObsolete()) {
      if (_policyRepair == repair) _policyRepair = null;
      return;
    }
    _policyRepairBusy = true;
    try {
      final newlyResolved = <String, String>{};
      final paths = repair.unresolvedPaths.toList();
      if (catalog.findNodeById(repair.server) == null) {
        if (_policyRepair == repair) _policyRepair = null;
        return;
      }
      await Future.wait([
        for (final path in paths)
          () async {
            final endpoint = repair.seed.endpointMeta[path];
            if (endpoint == null) return;
            try {
              final addrs = await _endpointAddresses(
                endpoint,
                DesktopProxy._preferring(catalog.settings, 'automatic'),
                mapping: repair.seed.endpointMappings[path],
                optional: true,
              );
              if (addrs.isNotEmpty) newlyResolved[path] = addrs.first.address;
            } on Object {
              // Still unresolved; keep on backoff.
            }
          }(),
      ]);
      if (isObsolete()) return;
      if (newlyResolved.isEmpty) {
        repair.backOff(_now, _policyRepairBaseBackoff);
        return;
      }
      // Rebuild prepared config + manifest from the immutable compiled raw
      // config/manifest so already-resolved endpoints stay untouched.
      final nextResolved = <String, String>{
        ...repair.resolvedEndpoints,
        ...newlyResolved,
      };
      final remainingUnresolved = repair.unresolvedPaths.difference(
        newlyResolved.keys.toSet(),
      );
      final stillUnavailable = <String>[
        ...repair.seed.nonPolicyUnavailable,
        ...repair.seed.staticUnavailable,
        ...remainingUnresolved,
      ];
      final manifestInput = _manifestWithCurrentManualSelections(
        repair.rawManifest,
        catalog,
        repair.seed.slotMap,
      );
      final prepared = await _domainOffCall('prepareConfig', {
        'configUtf8': repair.seed.rawConfig,
        'policyManifest': manifestInput,
        if (repair.seed.failoverCompiled != null)
          'failover': repair.seed.failoverCompiled,
        'allowRecoveryFallback': false,
        if (repair.seed.preserveFailover) 'preserveFailoverMembers': true,
        if (catalog.settings.xrayTunEnabled) 'desktopTunnel': true,
        'resolved': nextResolved,
        'unavailable': stillUnavailable,
        'pin': catalog.settings.resolveServer,
        'pinHosts': repair.seed.endpointMappings.keys.toList(),
      });
      if (isObsolete()) return;
      final nextDigest = prepared['preparationDigest'] as String? ?? '';
      if (nextDigest.isNotEmpty && nextDigest == repair.preparedDigest) {
        repair.resolvedEndpoints
          ..clear()
          ..addAll(nextResolved);
        repair.unresolvedPaths
          ..clear()
          ..addAll(remainingUnresolved);
        if (repair.unresolvedPaths.isEmpty) _policyRepair = null;
        return;
      }
      if (prepared['configUtf8'] is! String ||
          prepared['policyManifest'] is! Map) {
        return;
      }
      final nextConfigMap = catalogMap(
        jsonDecode(prepared['configUtf8']! as String),
      );
      // The raw config closes each server the start found no address for. One
      // the core was given back since (_restoreOnce) stays as it runs: the
      // core takes no reload that closes it, and a restart would drop it.
      final started = _coreReady;
      final running = {
        for (final outbound in catalogList(
          catalogMap(jsonDecode(started?.config ?? '{}'))['outbounds'] ??
              const [],
        ))
          if (_coreNodes.containsKey(outbound['tag']) &&
              outbound['protocol'] != 'blackhole')
            outbound['tag']: outbound,
      };
      final outbounds = catalogList(nextConfigMap['outbounds'] ?? const []);
      bool returned(CatalogMap outbound) =>
          outbound['protocol'] == 'blackhole' &&
          running.containsKey(outbound['tag']);
      if (outbounds.any(returned)) {
        // A tunnel's helper answered that it took it. Of a local proxy only the
        // core knows: after a network change it refuses it, without a word.
        if (!catalog.settings.xrayTunEnabled) {
          final status = catalogMap(
            (await _sendLiveControl('readFailover', {}))['status'] ?? const {},
          );
          if (isObsolete()) return;
          final open = {
            for (final member in catalogList(status['members'] ?? const []))
              if (member['state'] != 'missing') member['tag'],
          };
          running.removeWhere((tag, _) => !open.contains(tag));
        }
        nextConfigMap['outbounds'] = [
          for (final outbound in outbounds)
            returned(outbound) ? running[outbound['tag']] : outbound,
        ];
      }
      // What the core was given meanwhile is not in there yet.
      if (_restoring || _coreReady != started) {
        repair.nextRetryAt = _now + 1;
        return;
      }
      final nextManifest = catalogMap(prepared['policyManifest']);
      final currentRev =
          (_policyGroupsSnapshot?['revision'] as num?)?.toInt() ??
          repair.revision;
      final nextRev = max(
        currentRev + 1,
        ((nextManifest['revision'] as num?)?.toInt() ?? 0) + 1,
      );
      if (nextConfigMap['elarniPolicy'] is Map) {
        final marker = catalogMap(nextConfigMap['elarniPolicy']);
        marker['revision'] = nextRev;
        nextConfigMap['elarniPolicy'] = marker;
      }
      final nextConfigUtf8 = jsonEncode(nextConfigMap);
      nextManifest['revision'] = nextRev;
      nextManifest['configDigest'] = sha256
          .convert(utf8.encode(nextConfigUtf8))
          .toString();
      // Acquire operation slot so reload / fallback core switch never races
      // with user edits or disconnect.
      if (_operation != null || _disconnecting != null) {
        repair.nextRetryAt = _now + 1;
        return;
      }
      final done = _operation = Completer<void>();
      try {
        if (isObsolete()) return;
        final policySpecs = _policyControllerSpecs(catalog, nextManifest);
        final group = _coreConfig(catalog);
        final members = [
          for (final id in group['nodeIDs'] as List? ?? const [])
            if (id is String) id,
        ];
        final reserve = {
          ...?(group['reserveNodeIDs'] as List?)?.cast<String>(),
        };
        final readyForRepair = (
          config: nextConfigUtf8,
          server: repair.server,
          backups: repair.backups,
          failover: repair.backups.isEmpty
              ? null
              : DesktopAutomation.corePlan(
                  prepared: nextConfigMap,
                  compiled: repair.seed.failoverCompiled,
                  selected: repair.server,
                  backups: repair.backups,
                  targets: catalogList(group['targets']),
                  transfers: _transferTargets,
                  reserve: reserve,
                  whole: repair.seed.whole,
                  group: [
                    for (final id in members)
                      if (id != repair.server) id,
                  ],
                ),
          policyManifest: nextManifest,
          policyFallback: policySpecs.fallback,
          policyLatency: policySpecs.latency,
          policySlotMap: repair.seed.slotMap,
          primaryTag: _corePrimaryOutboundTag,
          neutralTag: _coreNeutralOutboundTag,
          repairSeed: null,
          serverUse: started?.serverUse,
        );
        var applied = false;
        try {
          final snap = await _applyPolicyReloadLive(
            catalog: catalog,
            ready: readyForRepair,
            session: sessionId,
            expectedRevision: currentRev,
          );
          if (isObsolete()) return;
          _runningPolicyManifest = nextManifest;
          _coreReady = readyForRepair;
          if (_coreSession case final session?) {
            _coreSession = {
              ...session,
              'configJSON': readyForRepair.config,
              'policyManifest': nextManifest,
            };
          }
          if (snap.containsKey('groups')) {
            _policyGroupsSnapshot = snap;
            _runningPolicyRevision =
                (snap['revision'] as num?)?.toInt() ?? nextRev;
          } else {
            _runningPolicyRevision = nextRev;
          }
          repair.revision = _runningPolicyRevision ?? nextRev;
          repair.resolvedEndpoints
            ..clear()
            ..addAll(nextResolved);
          repair.unresolvedPaths
            ..clear()
            ..addAll(remainingUnresolved);
          repair.preparedDigest = nextDigest;
          repair.failures = 0;
          if (repair.unresolvedPaths.isEmpty) {
            _policyRepair = null;
          } else {
            repair.nextRetryAt =
                _now + _policyRepairBaseBackoff.inMilliseconds / 1000;
          }
          applied = true;
        } on PlatformException catch (error) {
          if (error.code != 'vpn_reload_restart') {
            repair.backOff(_now, _policyRepairBaseBackoff);
            return;
          }
        }
        if (!applied && !isObsolete()) {
          // Reload refused as restart-needed (never relax routingDiff): fall
          // back to a protected core switch with pre-stop validateConfig and
          // Kill Switch hold, rolling back cleanly if startup fails.
          final validation = await _native('validateConfig', {
            'configJSON': nextConfigUtf8,
            'policyManifest': nextManifest,
            ...DesktopProxy._runtimeAssets(catalog),
          });
          if (validation['valid'] != true || isObsolete()) return;
          final hold = catalog.settings.xrayTunEnabled;
          await _stopProcess(hold: hold);
          try {
            _checkGeneration(generation);
            await _start(catalog, generation, prepared: readyForRepair);
            if (remainingUnresolved.isNotEmpty && _coreSessionId != null) {
              _policyRepair = _PolicyRepairState(
                sessionId: _coreSessionId!,
                revision: _runningPolicyRevision ?? nextRev,
                pathEpoch: _pathEpoch,
                generation: generation,
                server: repair.server,
                backups: repair.backups,
                seed: repair.seed,
                rawManifest: manifestInput,
                resolvedEndpoints: nextResolved,
                unresolvedPaths: remainingUnresolved,
                preparedDigest: nextDigest,
                nextRetryAt:
                    _now + _policyRepairBaseBackoff.inMilliseconds / 1000,
              );
            }
            applied = true;
          } on Object {
            await _stopProcess(hold: hold);
            try {
              _checkGeneration(generation);
              await _start(catalog, generation);
            } on Object {
              await _stopProcess(hold: hold);
              // A sleep cancels the restart but leaves the connection on: no
              // core runs for it now. A Disconnect sets its own state.
              if (generation == _generation ||
                  {'connecting', 'connected'}.contains(_state)) {
                _state = 'failed';
              }
              await _syncSystemProxy();
              if (!_disposed) _stateListener?.call();
            }
          }
        }
        if (applied && _state == 'connected' && _coreSessionId != null) {
          // Trigger ordinary eligibility check on recovered automatic groups.
          final recoveredGroups = <int>{};
          for (final path in newlyResolved.keys) {
            final meta = repair.seed.endpointMeta[path];
            if (meta?['memberSlots'] case final List slots) {
              for (final item in slots) {
                if (item is Map && item['group'] is num) {
                  recoveredGroups.add((item['group']! as num).toInt());
                }
              }
            }
          }
          for (final info in _runningPolicySlotMap.values) {
            if (!recoveredGroups.contains(info.slot) ||
                (info.strategy != 'fallback' && info.strategy != 'url-test')) {
              continue;
            }
            try {
              await _checkPolicyGroupLive(info.groupId);
            } on Object {
              // Background controllers continue probing on their schedule.
            }
          }
          if (!_disposed) _stateListener?.call();
        }
      } finally {
        _operation = null;
        done.complete();
      }
    } on Object {
      if (_policyRepair == repair) {
        repair.backOff(_now, _policyRepairBaseBackoff);
      }
    } finally {
      _policyRepairBusy = false;
      _scheduleAutomation();
    }
  }

  // Whether the running core changes servers by itself and still has one to
  // try. Then it is the one that leaves a failed server, at once and without
  // a restart, and the checks here only report. Once every server it has
  // failed, recovery is this controller's again: a restart looks the servers'
  // names up anew and reaches the servers the core was not given.
  bool get _coreSelecting =>
      _state == 'connected' &&
      _coreStatus != null &&
      _coreStatus!['exhausted'] != true;

  // A provider group's core that tried every member and found none working.
  // It keeps trying on its own until this controller's retry, the only one,
  // stops it and starts the tunnel again; until then the connection reports
  // no traffic, whatever the small checks through it say.
  bool get _coreGroupExhausted =>
      _coreGroup && _state == 'connected' && _coreStatus?['exhausted'] == true;

  // The core's failover status, each time it changes.
  void _coreChanged(CatalogMap status) {
    if (DesktopAutomation.coreStatus(status, _coreNodes) == null) return;
    final moved = _coreStatus?['active'] != status['active'] ||
        _coreStatus?['switches'] != status['switches'];
    _coreStatus = status;
    // A provider's reserve group keeps its automatic entry selected while the
    // core moves among the group's servers: the checks of the server it left
    // say nothing of the one it took.
    if (moved && _coreGroup) {
      // Checks still running through the tunnel end unheard.
      _coreMoves++;
      if (_coreNodes[status['active']] case final node?) {
        _lastActiveMove[node] = _coreMoves;
      }
      _liveness = _livenessAt = null;
      _livenessFailures = 0;
      _transferStalls = 0;
      _stallRestart = null;
      _listener?.call(null);
    }
    _checkLivenessChanged();
    // The core asks again for the names of a provider group's servers that
    // had no address: those that have one now take their outbounds back. An
    // ask that comes while one is answered waits for it.
    final resolve = status['resolve'];
    if (resolve is int && resolve != _coreResolve) {
      _coreResolve = resolve;
      _restoreAsked = status;
      unawaited(_restoreMissing());
    }
    for (final member in status['members'] as List? ?? const []) {
      if (member is! Map) continue;
      final node = _coreNodes[member['tag']];
      if (node == null) continue;
      if (member['state'] == 'failed') {
        _candidateFailures[node] = member['reason'] == 'stalled'
            ? 'stalled'
            : 'endpointFailure';
      } else {
        _candidateFailures.remove(node);
      }
    }
    unawaited(_followCore());
    _scheduleAutomation();
  }

  // Answers the core's asks to look its missing servers' names up again, the
  // latest last; one at a time. An ask waits for an operation that runs (a
  // refresh, a restart), and is answered after it if its core still asks.
  Future<void> _restoreMissing() async {
    if (_restoring) return;
    _restoring = true;
    try {
      for (
        var asked = _restoreAsked;
        asked != null && !_disposed;
        asked = _restoreAsked
      ) {
        if (_operation case final busy?) {
          await busy.future;
          continue;
        }
        _restoreAsked = null;
        await _restoreOnce(asked);
      }
    } finally {
      _restoring = false;
    }
  }

  CatalogMap? _rebindPolicyManifestDigest(
    CatalogMap? manifest,
    String configJson,
  ) {
    if (manifest == null) return null;
    final rebound = copyCatalog(manifest);
    rebound['configDigest'] = sha256
        .convert(utf8.encode(configJson))
        .toString();
    return rebound;
  }

  // Looks up the names of the running core's missing servers again, as the
  // start did, and hands the core the outbounds of those that have an address
  // now, pinned as at a start, with the token of the [status] that asked: the
  // core takes them only on the path and for the selector it asked on. The
  // tunnel keeps running on the server it is on: a VPN tunnel takes them
  // through its helper's reload, in the session it was started with, and a
  // local proxy core on its input. An answer found before a path change is
  // not given, nor kept for the next. What fails leaves them missing; the
  // core asks again on its next step or network change.
  Future<void> _restoreOnce(CatalogMap status) async {
    final catalog = _catalog, ready = _coreReady, launch = _process;
    final session = _coreSession, path = _pathEpoch;
    final token = status['restoreToken'];
    final missing = {
      for (final member in status['members'] as List? ?? const [])
        if (member is Map && member['state'] == 'missing') member['tag'],
    };
    // The core's latest ask, on the path, selector and core it asked on.
    bool asking() =>
        _process == launch &&
        _pathEpoch == path &&
        _coreResolve == status['resolve'] &&
        (_coreStatus?['restoreToken'] == null ||
            _coreStatus?['restoreToken'] == token) &&
        _state == 'connected';
    bool current() => asking() && _coreReady == ready && _operation == null;
    if (token is! String ||
        token.isEmpty ||
        missing.isEmpty ||
        catalog == null ||
        ready?.failover == null ||
        launch == null ||
        !current())
      return;
    final tunnel = catalog.settings.xrayTunEnabled;
    if (tunnel && session == null) return;
    late void Function() publishAddresses;
    try {
      final fresh = await _prepareTunnel(
        catalog,
        reload: true,
        automatic: true,
        stageAddresses: (publish) => publishAddresses = publish,
      );
      if (!current()) throw desktopError('cancelled');
      final running = catalogMap(jsonDecode(ready!.config));
      final next = catalogMap(jsonDecode(fresh.config));
      // Only a server whose config is the one the core runs.
      bool runs(Object? tag) => switch (_coreNodes[tag]) {
        final String node =>
          _coreRevisions[node] ==
              (catalog.node(node)['configurationRevision'] ?? node),
        _ => false,
      };
      final opened = <String, Object?>{
        for (final outbound in next['outbounds'] as List? ?? const [])
          if (outbound is Map &&
              missing.contains(outbound['tag']) &&
              outbound['protocol'] != 'blackhole' &&
              runs(outbound['tag']))
            outbound['tag']! as String: outbound,
      };
      if (opened.isEmpty) throw desktopError('cancelled');
      final config = jsonEncode({
        ...running,
        'outbounds': [
          for (final outbound in running['outbounds'] as List? ?? const [])
            if (outbound is Map) opened[outbound['tag']] ?? outbound,
        ],
      });
      final reboundManifest = _rebindPolicyManifestDigest(
        ready.policyManifest,
        config,
      );
      if (tunnel) {
        // One session request at a time: no stop or reload meanwhile, and
        // serialized through _controlQueue with live policy/probe control calls.
        final done = _operation = Completer<void>();
        try {
          final expectedRev =
              (_policyGroupsSnapshot?['revision'] as num?)?.toInt() ??
              _runningPolicyRevision ??
              (ready.policyManifest?['revision'] as num?)?.toInt() ??
              0;
          final snap = await _sendLiveControl(
            'reloadVPN',
            {
              ...session!,
              'configJSON': config,
              'restoreToken': token,
              if (reboundManifest != null) 'policyManifest': reboundManifest,
              if (reboundManifest != null && _coreSessionId != null)
                'policySession': _coreSessionId,
              if (reboundManifest != null) 'expectedRevision': expectedRev,
            },
            timeout: const Duration(seconds: 50),
          );
          if (_coreSession == session) {
            _coreSession = {
              ...session,
              'configJSON': config,
              if (reboundManifest != null) 'policyManifest': reboundManifest,
            };
          }
          if (reboundManifest != null &&
              _process == launch &&
              _state == 'connected') {
            _runningPolicyManifest = reboundManifest;
            if (snap.containsKey('groups')) {
              _policyGroupsSnapshot = snap;
              _runningPolicyRevision =
                  (snap['revision'] as num?)?.toInt() ?? _runningPolicyRevision;
            }
          }
        } finally {
          _operation = null;
          done.complete();
        }
      } else {
        final process = await launch;
        if (!current()) throw desktopError('cancelled');
        await _writeLine(
          process,
          jsonEncode({
            'apiVersion': 1,
            'method': 'restoreFailover',
            'payload': {
              'outbounds': opened.values.toList(),
              'restoreToken': token,
            },
          }),
        );
      }
      // What the core runs now, for the next restore to start from.
      if (!current()) throw desktopError('cancelled');
      publishAddresses();
      if (!tunnel && reboundManifest != null) {
        _runningPolicyManifest = reboundManifest;
      }
      _coreReady = (
        config: config,
        server: ready.server,
        backups: ready.backups,
        failover: ready.failover,
        policyManifest: reboundManifest,
        policyFallback: ready.policyFallback,
        policyLatency: ready.policyLatency,
        policySlotMap: ready.policySlotMap,
        primaryTag: ready.primaryTag,
        neutralTag: ready.neutralTag,
        repairSeed: ready.repairSeed,
        serverUse: ready.serverUse,
      );
    } on Object {
      // An operation that began meanwhile goes first; the ask waits for it.
      if (asking() && (_operation != null || _coreReady != ready)) {
        _restoreAsked ??= status;
      }
    }
  }

  // The selection follows the core: the server it moved new connections to
  // becomes the selected one, as after a failover by restart, so the next
  // start begins from a server that works. Nothing restarts: the core runs
  // the tunnel it was started with. A busy controller is followed up by the
  // next tick.
  Future<void> _followCore() async {
    final node = _coreNodes[_coreStatus?['active']];
    final catalog = _catalog;
    if (node == null ||
        catalog == null ||
        _coreGroup ||
        _followingCore ||
        _disposed ||
        _storageLost ||
        _state != 'connected' ||
        _operation != null ||
        _disconnecting != null ||
        node == catalog.selected)
      return;
    _followingCore = true;
    final done = _operation = Completer<void>();
    final generation = _generation, runtime = _connectedAt;
    try {
      final previous = catalog.selected, candidate = catalog.copy();
      candidate.data['selectedNodeId'] = node;
      candidate.validate();
      // What the core's own check proved (_attributable): the config it has,
      // which a refresh may have replaced in the catalog since, of a server
      // Direct could not have answered for.
      final proven = _attributable(candidate);
      _recordConnection(candidate, proven: proven);
      await _save({'version': 1, 'committed': candidate.data});
      // What was saved is the catalog, also when a Stop arrived meanwhile: it
      // waits for this save, and its own then starts from the same catalog.
      _catalog = candidate;
      if (_disposed || generation != _generation || _connectedAt != runtime)
        return;
      if (previous != null) {
        _automation.observe(previous, false, _russianEntry(previous));
        _automation.cooldown[previous] = _now + 60;
      }
      if (proven) _automation.observe(node, true, _russianEntry(node));
      _automation.lastSwitch = _now;
      _automation.coreSwitch(_now);
      _automation.healthy(_now);
      _passed(candidate);
      _automation.status = 'selected';
      // The checks of the server that was left say nothing of this one.
      _liveness = _livenessAt = _trafficServer = null;
      _livenessFailures = 0;
      _transferStalls = 0;
      _stallRestart = null;
      _checkLivenessChanged();
      _listener?.call(null);
    } on Object {
      // The next status, or the next tick, tries again.
    } finally {
      _operation = null;
      done.complete();
      _followingCore = false;
      _scheduleAutomation();
    }
  }

  static String _serverRevision(DesktopCatalog catalog) {
    final node = catalog.node(catalog.selected!);
    return '${node['id']}:${node['configurationRevision']}';
  }

  bool _russianEntry(String id) =>
      (_automationConfig['russianEntryNodeIDs'] as List? ?? []).contains(id);

  List<String> _recoveryOrder(String current) {
    final order = (_automationConfig['nodeIDs']! as List).cast<String>();
    return _automation.recoveryOrder(
      order,
      current,
      {
        for (final id in order)
          if (DesktopAutomation.tcp443(
            catalogMap(_catalog!.node(id)['config'] ?? {}),
            domain: _domainRequest,
          ))
            id,
      },
      {...order.where(_russianEntry)},
    );
  }

  Future<void> _persistAutomation() async {
    if (_disposed || _storageLost) return;
    final data = _catalog!.data, episode = _automation.episode;
    final saved = catalogMap(data['automationEpisode'] ?? {});
    final writeEpisode =
        data.containsKey('automationEpisode') || _automation.recovering;
    final writeIntent =
        data.containsKey('connectionIntent') || _automation.intent;
    // An episode's start, exhaustion and end are saved, not each attempt.
    if ((!writeEpisode ||
            saved['exhausted'] == episode['exhausted'] &&
                saved['interrupted'] == episode['interrupted']) &&
        (!writeIntent || data['connectionIntent'] == _automation.intent))
      return;
    if (_operation != null) throw desktopError('busy');
    final done = _operation = Completer<void>();
    final generation = _generation;
    final candidate = _catalog!.copy();
    try {
      if (writeEpisode) candidate.data['automationEpisode'] = episode;
      if (writeIntent) candidate.data['connectionIntent'] = _automation.intent;
      // Only a connection to return to needs its servers' addresses.
      if (!_automation.intent) candidate.data.remove('connectionAddresses');
      await _save({'version': 1, 'committed': candidate.data});
      // Mirror the saved intent even when a Stop cancelled this save, so the
      // Stop's own save sees the difference and overwrites it.
      _catalog = candidate;
      _checkGeneration(generation);
    } finally {
      _operation = null;
      done.complete();
    }
  }

  // The 120 s budget and exhaustion end failover, not retrying the selected server.
  void _checkAutomation(int epoch, {bool failover = true}) {
    if (failover &&
        !_disposed &&
        _automation.intent &&
        epoch == _automation.epoch &&
        _automation.episodeStarted != null &&
        _now >= _automation.episodeStarted! + 120) {
      _automation.expireEpisode(_now);
      throw desktopError('exhausted');
    }
    if (_disposed ||
        !_automation.intent ||
        !_automation.online ||
        _automation.sleeping ||
        failover && _automation.exhausted) {
      throw desktopError('cancelled');
    }
    if (!_automation.acceptCompletion(epoch, _now).accepted) {
      throw desktopError('cancelled');
    }
  }

  Future<void> _automaticHealth(DesktopCatalog catalog) async {
    // A running server whose transfers stalled twice in a row fails the check
    // whatever its small probes do.
    if (_transferStalls >= 2 && _state == 'connected') {
      _automation.observe(
        catalog.selected!,
        false,
        _russianEntry(catalog.selected!),
      );
      _automation.cooldown[catalog.selected!] = _now + 60;
      throw desktopError('endpointFailure');
    }
    var qualifying = 0;
    var invalidTarget = false;
    String? schedulerCode;
    final targets = catalogList(_automationConfig['targets']);
    final runtime = _connectedAt, path = _pathEpoch;
    final switches = _coreStatus?['switches'] ?? 0;
    // A server whose check passed before: when its requests are now refused,
    // reset or closed, its service or route has gone. One that never passed
    // may be rejecting the credentials, or its exit the check targets, which
    // a restart does not change: that counts only while failover can move to
    // another server, which must pass the same check to be kept.
    final passedBefore = _healthNode(catalog) == catalog.selected;
    // "Can move" means a server to move to: with none allowed now (a list of
    // one, the others cooling down) such a failure stays indeterminate and
    // the connection is kept, not retried until the budget runs out.
    // Asked only when a refused request is classified: the order reads every server.
    late final canLeave =
        _automationConfig['enabled'] == true &&
        _automationConfig['policy'] != 'fixed' &&
        !_automation.exhausted &&
        _automation
            .recoveryCandidates(
              _automationConfig['policy']! as String,
              _recoveryOrder(catalog.selected!),
              catalog.selected!,
              _now,
            )
            .isNotEmpty;
    for (final target in targets) {
      // A check the core's path left ends at once, cancelled: its next target
      // would hold the checker the new path's check waits for.
      _checkPath(path);
      try {
        await _ping(
          {
            ...target,
            'nodeId': catalog.selected,
            'protocol': 'activeProxy',
            'method': 'GET',
            'mode': 'default',
            'timeout': _automationProbeSeconds,
          },
          _generation,
          usingCatalog: catalog,
          automatic: true,
        );
        // A pass measured on a path the core has since left says nothing
        // about the new one, which the path change asked to check at once.
        _checkPath(path);
        final sameCore = (_coreStatus?['switches'] ?? 0) == switches;
        if (sameCore && _attributable(catalog))
          _automation.observe(
            catalog.selected!,
            true,
            _russianEntry(catalog.selected!),
          );
        if (sameCore) {
          _passed(catalog);
        } else {
          _verifiedHealth = null;
        }
        // Traffic passed, so liveness need not launch its own probe core.
        if (_connectedAt == runtime &&
            _state == 'connected' &&
            sameCore &&
            (_coreGroup ||
                (_coreNodes[_coreStatus?['active']] ?? catalog.selected) ==
                    catalog.selected)) {
          _liveness = 'ok';
          _livenessFailures = 0;
          _trafficServer = _trafficIdentity(catalog);
          _livenessAt = _now;
          _livenessUplink = (_latestMetrics['uplinkBytes'] as num?)?.toInt();
          _checkLivenessChanged();
        }
        return;
      } on PlatformException catch (error) {
        // Nor does its failure count on the new path.
        _checkPath(path);
        if (error.code == 'cancelled') rethrow;
        final nonFailureCode = _ProxyProbes._probeSchedulerNonFailureCode(error);
        if (nonFailureCode != null) {
          // Scheduler refusal, cancellation, or network invalidation is
          // inconclusive — never server failure evidence, even after an earlier
          // target failed.
          schedulerCode = nonFailureCode;
          break;
        }
        final details = error.details is Map
            ? catalogMap(error.details)
            : <String, Object?>{};
        final diagnostic = catalogMap(details['diagnostics'] ?? {});
        if (diagnostic['code'] == 'timeout' ||
            ((unattended || passedBefore || canLeave) &&
                diagnostic['stage'] == 'target_request' &&
                {
                  'failed',
                  'eof',
                  'unexpected_eof',
                  'closed_pipe',
                }.contains(diagnostic['code']))) {
          qualifying++;
        }
        if (diagnostic['code'] == 'target_dns_failed' ||
            (diagnostic['httpStatus'] as num? ?? 0) != 0)
          invalidTarget = true;
      }
    }
    // Nor does a failure, which would count or postpone that check.
    _checkPath(path);
    if (schedulerCode != null) {
      throw PlatformException(
        code: 'indeterminate',
        message: desktopError('indeterminate').message,
        details: {'schedulerCode': schedulerCode},
      );
    }
    final code = invalidTarget
        ? 'invalidTarget'
        // Switching servers needs both targets to fail, when there are two.
        : qualifying >=
              (_automationConfig['policy'] == 'fixed' || targets.length == 1
                  ? 1
                  : 2)
        ? 'endpointFailure'
        : 'indeterminate';
    if (code == 'endpointFailure')
      _automation.observe(
        catalog.selected!,
        false,
        _russianEntry(catalog.selected!),
      );
    throw desktopError(code);
  }

  // A check begun on an earlier path ends as cancelled: it publishes no
  // result and changes no schedule.
  void _checkPath(int path) {
    if (path != _pathEpoch) throw desktopError('cancelled');
  }

  Future<void> _recoverAllowed(int epoch) async {
    final current = _catalog!.selected!;
    final candidates = _automation.recoveryCandidates(
      _automationConfig['policy']! as String,
      _recoveryOrder(current),
      current,
      _now,
    );
    final deadline = _now + 60;
    var index = 0;
    String nextCandidate() {
      _checkAutomation(epoch);
      if (index == candidates.length) throw desktopError('exhaustedCandidates');
      if (_now + 10 > deadline) throw desktopError('deadline');
      return candidates[index++];
    }

    var node = nextCandidate();
    _automation.status = 'replacing';
    // Validate traffic through the managed replacement itself. Never send a
    // direct-path candidate probe merely because the current path failed.
    // One checkpoint covers the round: a failed candidate is followed by the
    // next, not by a rollback save and a restart of the server that failed.
    await _mutate(
      (candidate) async {
        _checkAutomation(epoch);
        candidate.data['selectedNodeId'] = node;
        return {};
      },
      forceRestart: true,
      refreshAssets: false,
      // Each attempt, the first and every backup after a failed one, waits
      // out 500 ms since the last probe toward its SNI or server (the failed
      // server's check included); its own check records its start.
      beforeAttempt: (candidate) async {
        _checkAutomation(epoch);
        final keys = candidate.probeLanes(candidate.node(candidate.selected!));
        final now = _clock.elapsedMilliseconds;
        final start = _probeSpacing.earliestStart(keys, now);
        if (start > now) {
          await Future<void>.delayed(Duration(milliseconds: start - now));
        }
        _checkAutomation(epoch);
        if (_now + 10 > deadline) throw desktopError('deadline');
      },
      automationEpoch: epoch,
      verifyRuntime: (candidate) async {
        await _automaticHealth(candidate);
        _checkAutomation(epoch);
        // The server failover is about to keep must pass transfers too.
        final verdict = await _transferCheck(
          candidate,
          candidate.selected!,
          _generation,
        );
        _checkAutomation(epoch);
        if (verdict == 'stalled') {
          _automation.observe(
            candidate.selected!,
            false,
            _russianEntry(candidate.selected!),
          );
          throw desktopError('stalled');
        }
      },
      next: (error) {
        _checkAutomation(epoch);
        final code = error is PlatformException
            ? error.code
            : 'operation_failed';
        if (_storageLost ||
            {
              'elevation_denied',
              'elevation_failed',
              'listener_unavailable',
              'storage_unavailable',
            }.contains(code))
          return null;
        if (error is PlatformException &&
            (_ProxyProbes._isProbeSchedulerNonFailureError(error) ||
                (error.details is Map &&
                    (error.details as Map)['schedulerCode'] is String))) {
          // Scheduler refusal, cancellation, or busy response is inconclusive:
          // never penalize the recovery candidate with failure evidence or a
          // 60 s cooldown.
          return null;
        }
        _automation.cooldown[node] = _now + 60;
        _candidateFailures[node] = code;
        return node = nextCandidate();
      },
    );
    _checkAutomation(epoch);
    _candidateFailures.remove(node);
    _automation.lastSwitch = _now;
    _automation.coreSwitch(_now);
    _automation.healthy(_now);
    _passed(_catalog!);
    _automation.status = 'selected';
  }

  // A check through the running tunnel passed: the last that speaks for
  // [catalog]'s selected server, or for none when it cannot (_attributable).
  void _passed(DesktopCatalog catalog) {
    final id = catalog.selected!;
    _verifiedHealth = _attributable(catalog)
        ? (
            node: id,
            revision: catalog.node(id)['configurationRevision'] ?? id,
            at: _now,
            epoch: _automation.epoch,
          )
        : null;
  }

  // Whether a pass through the running tunnel speaks for [catalog]'s selected
  // server as [catalog] has it: the core, when it said, sends new connections
  // to it and runs that revision of it, which a refresh may have replaced in
  // a backup the core moved to since its start (_coreRevisions). Neither this
  // app's checks nor the core's name an outbound or the answer they expect,
  // so Direct or another server could have answered them: a server not known
  // to be role-free (DesktopCatalog.roleFree), such as an XDNS one, is left
  // unverified by them.
  // A provider group's core moves among its servers while its automatic entry
  // stays selected: a pass then speaks for the server the core reported in
  // use, by the same rules.
  bool _attributable(DesktopCatalog catalog) {
    final selected = catalog.selected!;
    final id = _coreGroup
        ? _coreNodes[_coreStatus?['active']] ?? selected
        : selected;
    final CatalogMap node;
    try {
      node = catalog.node(id);
    } on PlatformException {
      return false; // A refresh removed the member the core runs on.
    }
    final revision = node['configurationRevision'] ?? id;
    return (_coreNodes[_coreStatus?['active']] ?? id) == id &&
        _coreRevisions[id] == revision &&
        catalog.roleFree(node);
  }

  // The server the last passed check speaks for: in this automation epoch,
  // and while [catalog] has the revision of it that check went through, which
  // a refresh may have replaced since.
  String? _healthNode(DesktopCatalog? catalog) {
    final health = _verifiedHealth;
    if (health == null ||
        health.epoch != _automation.epoch ||
        catalog == null ||
        catalog.selected != health.node ||
        (_coreNodes[_coreStatus?['active']] ?? health.node) != health.node)
      return null;
    try {
      final node = catalog.node(health.node);
      final revision = node['configurationRevision'] ?? health.node;
      return revision == health.revision &&
              _coreRevisions[health.node] == revision
          ? health.node
          : null;
    } on PlatformException {
      return null; // Deleted since.
    }
  }

  // What traffic that passed through the running tunnel says of the selected
  // server: its revision, or nothing when the pass does not speak for it
  // (_attributable).
  String? _trafficIdentity(DesktopCatalog catalog) =>
      _attributable(catalog) ? _serverRevision(catalog) : null;

  // Checks the connection once after Connect, then each interval while traffic
  // leaves or the last check failed. Two failures in a row restart the core
  // (see _automationTick).
  Future<void> _livenessTick() async {
    if (_livenessBusy ||
        _disposed ||
        _state != 'connected' ||
        _operation != null ||
        _disconnecting != null ||
        _catalog == null ||
        _transferNow &&
            !_coreSelecting &&
            _transferTargets.isNotEmpty &&
            _transferAt != null)
      return;
    int? counter(String key) => (_latestMetrics[key] as num?)?.toInt();
    if (_livenessAt != null) {
      if (_now - _livenessAt! < _livenessSeconds) return;
      // The downlink proves nothing: SOCKS replies and direct routes move it
      // while the server is gone.
      final uplink = counter('uplinkBytes');
      final active = uplink != null && uplink > (_livenessUplink ?? 0);
      if (_liveness == 'ok' && !active) {
        _livenessAt = _now;
        _livenessUplink = uplink;
        return;
      }
    }
    _livenessBusy = true;
    final generation = _generation, catalog = _catalog!, runtime = _connectedAt;
    final path = _pathEpoch, moves = _coreMoves;
    final switches = _coreStatus?['switches'] ?? 0;
    var result = 'noTraffic';
    var schedulerInconclusive = false;
    try {
      for (final target in _livenessTargets) {
        try {
          await _ping(
            {
              ...target,
              'nodeId': catalog.selected,
              'protocol': 'activeProxy',
              'method': 'GET',
              'mode': 'default',
              'timeout': _automationProbeSeconds,
            },
            generation,
            usingCatalog: catalog,
            automatic: true,
          );
          result = 'ok';
          break;
        } on PlatformException catch (error) {
          if (error.code == 'cancelled') return;
          if (_ProxyProbes._isProbeSchedulerNonFailureError(error)) {
            schedulerInconclusive = true;
            break;
          }
          // The next target may still answer.
        }
      }
    } finally {
      _livenessBusy = false;
      _scheduleAutomation();
    }
    // A restart during the check reset liveness for the new core. A result
    // measured on a path the core has since left says nothing about this one:
    // the next tick checks again. Nor does one begun before the selection
    // followed the core, which runs on, or a refresh changed the server.
    if (generation != _generation ||
        _state != 'connected' ||
        _connectedAt != runtime ||
        path != _pathEpoch ||
        moves != _coreMoves ||
        _catalog?.selected == null ||
        _serverRevision(catalog) != _serverRevision(_catalog!) ||
        // A provider group's automatic entry stays selected while its core
        // moves among the group's servers (_coreMoves above).
        (!_coreGroup &&
            (_coreNodes[_coreStatus?['active']] ?? catalog.selected) !=
                catalog.selected) ||
        (_coreStatus?['switches'] ?? 0) != switches)
      return;
    // Scheduler refusal, cancellation, or network invalidation before a target
    // answers makes the liveness round inconclusive — even if an earlier target
    // failed — so never count it as failure evidence or trigger `noTraffic`.
    if (result != 'ok' && schedulerInconclusive) {
      _livenessAt = _now;
      _livenessUplink = counter('uplinkBytes');
      _scheduleAutomation();
      return;
    }
    _liveness = result;
    _livenessFailures = result == 'ok' ? 0 : _livenessFailures + 1;
    if (result == 'ok') _trafficServer = _trafficIdentity(catalog);
    _livenessAt = _now;
    _livenessUplink = counter('uplinkBytes');
    if (result == 'noTraffic') _transferNow = true;
    _checkLivenessChanged();
    _scheduleAutomation();
  }

  // One transfer check of a server: 'ok' when a target passed, 'stalled' when
  // every target that answered stalled, else 'inconclusive'. The selected
  // server is checked through its running tunnel, another through a probe core.
  // A check with an [interrupt] starts no next target once that completes, which
  // also kills the running worker, or once the tunnel stopped.
  Future<String> _transferCheck(
    DesktopCatalog catalog,
    String id,
    int generation, {
    Completer<void>? interrupt,
  }) async {
    var stalled = false;
    for (final target in _transferTargets) {
      if (interrupt != null &&
          (interrupt.isCompleted || _state != 'connected'))
        break;
      try {
        final result = await _ping(
          {
            ...target,
            'nodeId': id,
            'protocol': id == catalog.selected ? 'activeProxy' : 'proxy',
            'method': 'GET',
            'timeout': 8,
            'transfer': true,
            'transferIdleMs': ?_transferIdleMs,
          },
          generation,
          usingCatalog: catalog,
          automatic: true,
          interrupt: interrupt,
        );
        if (result['verdict'] == 'ok') return 'ok';
        if (result['verdict'] == 'stalled') stalled = true;
      } on PlatformException catch (error) {
        if (error.code == 'cancelled') rethrow;
        if (_ProxyProbes._isProbeSchedulerNonFailureError(error)) {
          return 'inconclusive';
        }
        // A check that could not run says nothing about a freeze.
      }
    }
    return stalled ? 'stalled' : 'inconclusive';
  }

  // Checks the running server's transfers 5 s after it came up (10 s later
  // again after a first stall), then every 15 min while traffic leaves or a
  // stall was seen, and at once when liveness finds no traffic. Two stalls in
  // a row make the connection 'stalled', which the health check counts as a
  // failure.
  Future<void> _transferTick() async {
    // A core that changes servers by itself checks their transfers itself.
    if (_coreSelecting) return;
    if (_transferBusy ||
        _disposed ||
        _state != 'connected' ||
        _operation != null ||
        _automationBusy ||
        _livenessBusy ||
        _disconnecting != null ||
        _catalog == null ||
        _transferTargets.isEmpty ||
        _transferAt == null ||
        !_transferNow && _now < _transferAt!)
      return;
    final uplink = (_latestMetrics['uplinkBytes'] as num?)?.toInt();
    // The 15 min checks wait for traffic while no stall was seen; the first
    // one and those after a stall do not: pages that hang send nothing, and
    // only a passing check clears the stall.
    if (!_transferNow &&
        _transferStalls == 0 &&
        _transferUplink != null &&
        !(uplink != null && uplink > _transferUplink!)) {
      _transferAt = _now + _transferSeconds;
      _transferUplink = uplink;
      return;
    }
    _transferBusy = true;
    _transferNow = false;
    // Like a health check it holds the operation slot, so no other probe
    // competes with its download; the user's actions end it instead of
    // waiting for it.
    _automationBusy = true;
    final done = _operation = Completer<void>();
    final interrupt = _transferInterrupt = Completer<void>();
    final catalog = _catalog!, runtime = _connectedAt;
    final path = _pathEpoch;
    late final int generation;
    String verdict;
    try {
      generation = await _interruptManualProbes();
      _checkGeneration(generation);
      if (_state != 'connected' || _connectedAt != runtime) return;
      if (path != _pathEpoch) {
        _transferNow = true;
        return;
      }
      verdict = await _transferCheck(
        catalog,
        catalog.selected!,
        generation,
        interrupt: interrupt,
      );
      // An ended check has no verdict: it counts no stall, clears none and
      // leaves the due time.
      if (interrupt.isCompleted) return;
    } on Object {
      return;
    } finally {
      _transferInterrupt = null;
      // It is due again, at the next tick that finds the slot free.
      if (interrupt.isCompleted) _transferNow = true;
      _operation = null;
      done.complete();
      _automationBusy = false;
      _transferBusy = false;
      _scheduleAutomation();
    }
    // A restart during the check starts the schedule over for the new core;
    // a path change, with a check on the new path.
    if (generation != _generation ||
        _state != 'connected' ||
        _connectedAt != runtime)
      return;
    if (path != _pathEpoch) {
      _transferNow = true;
      _scheduleAutomation();
      return;
    }
    // An inconclusive check neither counts as a stall nor ends a run of them.
    if (verdict == 'ok') {
      _transferStalls = 0;
      _stallRestart = null;
    }
    if (verdict == 'stalled') _transferStalls++;
    _transferAt =
        _now +
        (verdict == 'stalled' && _transferStalls == 1
            ? _transferRecheck
            : _transferSeconds);
    _transferUplink = (_latestMetrics['uplinkBytes'] as num?)?.toInt();
    // Recovery takes a confirmed stall at its next health check, now.
    if (verdict == 'stalled' &&
        _transferStalls == 2 &&
        _automation.healthAt != null &&
        _automation.healthAt! > _now)
      _automation.healthAt = _now;
    _checkLivenessChanged();
    _scheduleAutomation();
  }

  // A user's action ends the transfer check _transferTick runs, up to two
  // pages of 8 s, instead of waiting for it. Recovery's checks and other
  // automatic work keep the slot until they end.
  void _interruptTransferCheck() {
    if (_transferInterrupt case final interrupt? when !interrupt.isCompleted)
      interrupt.complete();
  }

  Future<void> _automationTick() async {
    // A change of server the core made while the controller was busy.
    if (_coreFollowPending) await _followCore();
    if (_disposed ||
        _disconnecting != null ||
        _automationBusy ||
        _operation != null ||
        _catalog == null ||
        _storageLost)
      return;
    final enabled = _automationConfig['enabled'] == true;
    // Saved intent alone reconnects the selected server; only failover to
    // other servers needs automation.
    // Without a server every connect fails, so retrying only rewrites storage.
    if (!_automation.intent || _catalog!.selected == null) {
      _automation.status = 'intentRequired';
      return;
    }
    if (_automation.stillSleeping(_now)) {
      _automation.status = 'sleeping';
      return;
    }
    // The core runs, but a server that passed traffic failed two liveness
    // checks in a row, on the path it runs on now. One that never passed (its
    // exit may refuse the check targets) is only reported, so it cannot
    // restart forever.
    // A core that changes servers by itself leaves this one without it.
    // So does a provider group's core that found no member working: this
    // controller's retry is then the one that starts the tunnel again.
    bool deadNow() =>
        _coreGroupExhausted ||
        _state == 'connected' &&
            !_coreSelecting &&
            _livenessFailures >= 2 &&
            _trafficServer == _serverRevision(_catalog!);
    final dead = deadNow();
    // A plain session that is up needs no path reads or saves; one that
    // passes traffic again ends its episode.
    if (!enabled &&
        _state == 'connected' &&
        !dead &&
        (_liveness != 'ok' || !_automation.recovering))
      return;
    _automationBusy = true;
    try {
      if (!enabled && _state == 'connected' && !dead) {
        _automation.healthy(_now);
        await _persistAutomation();
        return;
      }
      // Each read costs about a millisecond; a running session needs fewer.
      if (_state != 'connected' || _now - _pathReadAt >= 5) {
        _pathReadAt = _now;
        final path = await _physicalPath(), before = _automation.path;
        _automation.pathChanged(path, path.isNotEmpty, _now);
        if (_automation.path != before) _stallRestart = null;
      }
      if (!_automation.online) {
        _automation.status = 'offline';
        return;
      }
      if (_automation.exhausted) {
        _automation.status = 'exhausted';
        // A daemon allows failover again after the SNI freeze has passed.
        if (unattended && _automation.rearmUnattended(_now))
          await _persistAutomation();
      }
      if (_operation != null) return;
      final epoch = _automation.epoch;
      _checkAutomation(epoch, failover: false);
      if ((_state != 'connected' || dead) && _automation.retryAt == null) {
        _automation.scheduleRetry(_now);
        await _persistAutomation();
        return;
      }
      final retry = _automation.beginRetry(_now);
      if (!retry &&
          (_automation.retryAt != null ||
              _automation.healthAt == null ||
              _now < _automation.healthAt!))
        return;
      if (retry) await _persistAutomation();
      _checkAutomation(epoch, failover: false);
      if (enabled) DesktopAutomation.validate(_automationConfig, _catalog!);
      final policy = _automationConfig['policy']! as String;
      final failover = enabled && policy != 'fixed' && !_automation.exhausted;
      if (_state != 'connected') {
        try {
          await _invoke('connect', {}, automatic: true);
        } on PlatformException catch (error) {
          _checkAutomation(epoch, failover: false);
          if (!failover ||
              !const {
                'connection_failed',
                'assets_missing',
                'missing_geodata',
              }.contains(error.code))
            rethrow;
          await _recoverAllowed(epoch);
          await _persistAutomation();
          return;
        }
        _checkAutomation(epoch, failover: false);
        // Liveness, or the health check, ends the episode once traffic passes.
        if (!enabled) return;
      } else if (dead) {
        // A path change since the tick began cleared the failures.
        if (!deadNow()) return;
        await _restart();
        _automation.healthAt = _now;
        return;
      }
      var healthy = false;
      // The check below fails for a confirmed stall whatever else it sees.
      final stalled = _transferStalls >= 2 && _state == 'connected';
      final done = _operation = Completer<void>();
      try {
        final generation = await _interruptManualProbes();
        _checkGeneration(generation);
        _checkAutomation(epoch, failover: false);
        await _automaticHealth(_catalog!);
        healthy = true;
        _automation.healthy(_now);
      } on PlatformException catch (error) {
        // A failure measured on a path the core has since left, or before a
        // sleep, neither counts nor restarts anything, and does not postpone
        // the new check that change asked for.
        _checkAutomation(epoch, failover: false);
        if (error.code != 'endpointFailure') rethrow;
        // The core has seen the same traffic fail and is moving, or has found
        // the server alive by its own probe: this check only reports, for as
        // long as DesktopAutomation.leftToCore says. After that it fails over
        // as a retry's does.
        final selecting = _coreSelecting;
        if (selecting &&
            _automation.leftToCore(_now, recheck: _automationRetrySeconds))
          return;
        if (!_automation.checkFailed(
          _now,
          retrying: retry || selecting,
          recheck: _automationRetrySeconds,
          stall: stalled,
        ))
          return;
      } finally {
        _operation = null;
        done.complete();
      }
      _checkAutomation(epoch, failover: false);
      final current = _catalog!.selected!;
      if (!healthy && failover) {
        await _recoverAllowed(epoch);
        await _persistAutomation();
        return;
      }
      String? chosen = current;
      if (healthy &&
          policy != 'fixed' &&
          (_now - (_automation.lastOptimization ?? -1000) >= 300 &&
              _now - (_automation.lastSwitch ?? -1000) >= 60)) {
        _automation.lastOptimization = _now;
        final order = (_automationConfig['nodeIDs']! as List).cast<String>();
        final scores = <String, double>{};
        final deadline = _now + 60;
        // The first server the deadline left unmeasured opens the next round.
        String? unmeasured;
        for (final id in _automation.round(order, current, _now)) {
          _checkAutomation(epoch);
          // A probe core's check names no outbound either, and the current
          // server's goes through the running tunnel (_attributable).
          bool measurable() => id == current
              ? _catalog!.selected == current && _attributable(_catalog!)
              : _catalog!.roleFree(_catalog!.node(id));
          if (!measurable()) continue;
          // A measurement holds for the config it was taken with.
          final reference =
              '${_catalog!.node(id)['configurationRevision'] ?? id}';
          final cached = _automation.score(id, reference, _now);
          if (cached != null) {
            scores[id] = cached;
            continue;
          }
          // The probe's warm-up and samples each keep their timeout; one that
          // cannot end by the deadline does not start.
          if (!DesktopAutomation.sampledProbeFits(
            _now,
            deadline,
            _automationProbeSeconds,
          )) {
            unmeasured ??= id;
            continue;
          }
          final switches = _coreStatus?['switches'] ?? 0;
          bool stillCurrent() =>
              measurable() &&
              (id != current || (_coreStatus?['switches'] ?? 0) == switches) &&
              '${_catalog!.node(id)['configurationRevision'] ?? id}' == reference;
          // The last measurement yielded; a user change may now own the slot.
          if (_operation != null) return;
          final done = _operation = Completer<void>();
          try {
            final generation = await _interruptManualProbes();
            _checkGeneration(generation);
            _checkAutomation(epoch);
            final result = await _ping(
              {
                ...catalogList(_automationConfig['targets']).first,
                'nodeId': id,
                'protocol': 'proxy',
                'method': 'GET',
                'mode': 'default',
                'samples': DesktopAutomation.roundSamples,
                'timeout': _automationProbeSeconds,
              },
              generation,
              automatic: true,
              deadline: deadline,
            );
            _checkAutomation(epoch);
            if (!stillCurrent()) continue;
            _automation.observe(id, true, _russianEntry(id));
            _candidateFailures.remove(id);
            // Warm-up-only replies omit `delays` because they include the handshake
            // and are not comparable to post-warm-up request samples.
            final delays = result['delays'];
            if (delays is List && delays.isNotEmpty) {
              scores[id] = (result['latencyMs']! as int).toDouble();
              _automation.measurements[id] = (
                score: scores[id]!,
                at: _now,
                epoch: epoch,
                reference: reference,
              );
            }
          } on PlatformException catch (error) {
            _checkAutomation(epoch);
            if (error.code == 'cancelled') rethrow;
            if (!stillCurrent()) continue;
            // Waiting its turn took the time it needed, and a refusal of the
            // probe scheduler says nothing of the server: neither is a failure.
            if (error.code == 'deadline' ||
                _ProxyProbes._isProbeSchedulerNonFailureError(error)) {
              unmeasured ??= id;
              continue;
            }
            _automation.observe(id, false, _russianEntry(id));
            _automation.cooldown[id] = _now + 60;
            _candidateFailures[id] = error.code;
          } finally {
            _operation = null;
            done.complete();
          }
        }
        if (unmeasured != null) _automation.roundStopped(unmeasured);
        _checkAutomation(epoch);
        chosen = _automation.choose(
          policy,
          order,
          current,
          scores,
          healthy,
          _now,
        );
        // The round's winner must pass transfers too before the switch; one
        // that stalls is skipped like a failed measurement.
        for (
          var skipped = false;
          _transferTargets.isNotEmpty && chosen != null && chosen != current;
          skipped = true
        ) {
          // The next winner, unchecked, does not replace a working server.
          if (skipped && _now >= deadline) {
            chosen = current;
            break;
          }
          if (_operation != null) return;
          final done = _operation = Completer<void>();
          String verdict;
          try {
            final generation = await _interruptManualProbes();
            _checkGeneration(generation);
            _checkAutomation(epoch);
            verdict = await _transferCheck(_catalog!, chosen, generation);
          } finally {
            _operation = null;
            done.complete();
          }
          _checkAutomation(epoch);
          if (verdict != 'stalled') break;
          _automation.observe(chosen, false, _russianEntry(chosen));
          _automation.cooldown[chosen] = _now + 60;
          _candidateFailures[chosen] = 'stalled';
          scores.remove(chosen);
          chosen = _automation.choose(
            policy,
            order,
            current,
            scores,
            healthy,
            _now,
          );
        }
      }
      // Restarting the selected server after failed checks is no failover.
      final switching = chosen != current;
      // One restart per stall episode (see _stallRestart): after it the
      // server keeps running, still stalled, while the retries go on.
      if (!healthy && !switching && stalled) {
        final server = _serverRevision(_catalog!);
        if (_stallRestart == server) throw desktopError('endpointFailure');
        _stallRestart = server;
      }
      if ((!healthy || switching) && chosen != null) {
        _automation.status = 'replacing';
        await _mutate(
          (candidate) async {
            _checkAutomation(epoch, failover: switching);
            candidate.data['selectedNodeId'] = chosen;
            return {};
          },
          forceRestart: !healthy,
          automationEpoch: epoch,
          verifyRuntime: (candidate) async {
            await _automaticHealth(candidate);
            _checkAutomation(epoch, failover: switching);
          },
        );
        _checkAutomation(epoch, failover: switching);
        _automation.lastSwitch = _now;
        _automation.coreSwitch(_now);
        _automation.healthy(_now);
        _passed(_catalog!);
        _automation.status = 'selected';
      } else if (!healthy) {
        throw desktopError('unavailableProbePath');
      }
      await _persistAutomation();
    } on PlatformException catch (error) {
      // Another operation held the controller; that is no failed attempt.
      if (_disposed ||
          !_automation.intent ||
          _automation.sleeping ||
          {'cancelled', 'busy'}.contains(error.code))
        return;
      if ([
        'invalidTarget',
        'indeterminate',
        'invalid_automation',
      ].contains(error.code)) {
        // That starts the count of failures over and leaves the time of the next check alone.
        _automation.classifyHealth('otherFailure', _now, healthInterval: 30);
        _automation.healthAt = _now + 30;
        _automation.status = error.code;
      } else if (_ProxyProbes._isProbeSchedulerNonFailureError(error)) {
        _automation.healthAt = _now + 30;
        _automation.status = error.code;
      } else {
        _automation.status = error.code;
        _automation.scheduleRetry(_now);
      }
      if (_operation == null && !_storageLost) {
        try {
          await _persistAutomation();
        } on Object {
          _automation.status = 'storage_unavailable';
        }
      }
    } on Object {
      _automation.status = 'waitingForPath';
    } finally {
      _automationBusy = false;
      _scheduleAutomation();
    }
  }
}
