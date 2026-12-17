part of 'desktop_proxy.dart';

extension _ProxyCommands on DesktopProxy {
  Future<CatalogMap> _stop({required bool release}) {
    if (_manualDisconnecting != null) return _manualDisconnecting!;
    final prior = _disconnecting;
    Future<CatalogMap>? task;
    task = () async {
      if (prior != null) {
        await prior.catchError((Object _) => <String, Object?>{});
      }
      try {
        _automation.manualStop();
      } on Object {
        // manualStop already cleared intent, bumped epoch, and cancelled pending timers.
      }
      await _disconnect(release: release);
      // Stop must clear persisted intent even as the first command. Loading
      // replaces the automation object, so stop the restored episode too.
      await _initialize();
      try {
        _automation.manualStop();
      } on Object {
        // manualStop already cleared intent, bumped epoch, and cancelled pending timers.
      }
      _state = 'disconnected';
      if (!_storageLost) await _persistAutomation();
      return <String, Object?>{'state': _state};
    }().whenComplete(() {
      if (_manualDisconnecting == task) _manualDisconnecting = null;
      if (_disconnecting == task) _disconnecting = null;
      _scheduleAutomation();
    });
    return _manualDisconnecting = _disconnecting = task;
  }

  Future<CatalogMap> _invoke(
    String method,
    CatalogMap? arguments, {
    bool automatic = false,
  }) async {
    if (_disposed) throw desktopError('cancelled');
    if (method == 'connect') {
      if (_updateReserved) throw desktopError('busy');
      _pendingConnects++;
    }
    try {
      return await _invokeGuarded(method, arguments, automatic: automatic);
    } finally {
      if (method == 'connect') _pendingConnects--;
    }
  }

  Future<CatalogMap> _invokeGuarded(
    String method,
    CatalogMap? arguments, {
    bool automatic = false,
  }) async {
    if (_disposed) throw desktopError('cancelled');
    // The user's stop (the window, the tray, links, the CLI) lifts Block
    // traffic without VPN, also the kill switch a lost tunnel kept.
    if (method == 'disconnect') return _stop(release: true);
    if (method == 'openUpdateLink') {
      // The page an update feed named needs no catalog.
      final url = arguments?['url'];
      if (url is! String || !isHttpsURL(url)) throw desktopError('invalid_url');
      return _platformRequest('openURL', {'url': url});
    }
    if (method == 'checkUpdate') {
      final url = arguments?['url'], held = arguments?['held'];
      if (url is! String || !isHttpsURL(url)) throw desktopError('invalid_url');
      if (held != null && held is! String)
        throw desktopError('invalid_request');
      // Through the tunnel while it is up, as the other downloads go.
      final proxy = _tunnelFetchProxy();
      return _native('checkUpdate', {
        'url': url,
        if (held is String && held.isNotEmpty) 'held': held,
        if (proxy != null) 'proxy': proxy,
      }, timeout: const Duration(seconds: 35));
    }
    // Updates replace the app, not the catalog. The core checks each file.
    if (method == 'updateStatus') return _native('updateStatus', {});
    if (method == 'discardUpdate') return _native('discardUpdate', {});
    if (method == 'fetchProxy') {
      final proxy = _tunnelFetchProxy();
      return <String, Object?>{if (proxy != null) 'proxy': proxy};
    }
    if (method == 'reserveIdleUpdate') {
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
    if (method == 'releaseIdleUpdate') {
      _updateReserved = false;
      return <String, Object?>{};
    }
    // The trusted Wi-Fi editor shows the joined network; it needs no catalog.
    if (method == 'currentWiFi') {
      final reading = await _wifiNetwork();
      return <String, Object?>{'name': reading.name, 'denied': reading.denied};
    }
    // Why the catalog cannot be read: asking never starts a load, it only
    // waits for the one in flight.
    if (method == 'storageStatus') {
      await _initializing?.then<void>((_) {}, onError: (Object _) {});
      return _storageStatus();
    }
    if (method == 'resetStorage') return _resetStorage();
    if (method == 'downloadUpdate') {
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
    if (method == 'installUpdate') {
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
    if (method == 'checkProcessRules') {
      // Rule checks read this computer's programs, not the catalog.
      final rules = arguments?['rules'];
      final apps = arguments?['apps'] ?? const <String>[];
      if (rules is! List ||
          rules.any((rule) => rule is! String) ||
          apps is! List ||
          apps.any((app) => app is! String))
        throw desktopError('invalid_rules');
      return _native('checkProcessRules', {'rules': rules, 'apps': apps});
    }
    if (const {
          'routingOverview',
          'routingCheck',
          'routingLists',
          'routingEntries',
          'routingDescribe',
          'routePlan',
          'perAppRouting',
          'dnsDraft',
          'dnsCompose',
          'routingPresets',
          'routingDraft',
        }.contains(method) &&
        !(const {'routingOverview', 'routingCheck'}.contains(method) &&
            (arguments?['id'] != null || arguments?['profileId'] != null))) {
      final raw = arguments ?? const <String, Object?>{};
      if (raw['headless'] == true) {
        if (raw.containsKey('files') ||
            raw.containsKey('sites') ||
            raw.containsKey('networks') ||
            raw.containsKey('path') ||
            raw.containsKey('file') ||
            raw.containsKey('filePath')) {
          throw desktopError('policy_invalid');
        }
        final cleaned = {...raw}..remove('headless');
        return _domainOffCall(method, cleaned);
      }
      // Routing explanations, route planning, per-app checks, presets, DNS editor, and routing draft are pure domain operations.
      return _domainOffCall(method, raw);
    }
    final readOnly = {
      'state',
      'subscriptions',
      'routingProfiles',
      'tunnelSettings',
      'automationStatus',
      'runtimeMetrics',
      'readLogs',
      'readConnections',
      'nodeConfig',
      'inboundCredentials',
      'policyCapabilities',
      'policyGroups',
      'policyRepairState',
      'routingPolicy',
      'validateRoutingPolicy',
      'routingPolicyImpact',
      'routingPolicyBudget',
      'exportRoutingProfile',
      'routingOverview',
      'routingCheck',
    }.contains(method);
    // Stop publishes "disconnected" before it saves the cleared intent; a
    // Connect issued in that window follows the Stop instead of failing busy.
    if (method == 'connect' && !automatic && _disconnecting != null)
      await _disconnecting!.catchError((Object _) => <String, Object?>{});
    if (_disconnecting != null && !readOnly) throw desktopError('busy');
    // A probe belongs to the generation it was asked in: a sleep while it
    // waits for the catalog or the operation slot cancels it.
    final requestGeneration = _generation;
    final stopGeneration = _linkStopGeneration;
    await _initialize();
    if (_disposed || !readOnly && stopGeneration != _linkStopGeneration)
      throw desktopError('cancelled');
    if (_storageLost) throw desktopError('storage_unavailable');
    final args = arguments ?? <String, Object?>{};
    switch (method) {
      case 'state':
        final repairSummary = _catalog!.isV2
            ? _catalog!.policyRepairSummary()
            : null;
        final repairCount = repairSummary == null
            ? 0
            : (repairSummary['unavailableRules'] as int? ?? 0) +
                  (repairSummary['blockedGroups'] as int? ?? 0) +
                  (repairSummary['pendingConfirmations'] as int? ?? 0);
        return {
          'state': _state,
          if (_state == 'connected') 'liveness': _reportedLiveness,
          if (_runningSnapshotDiverged || repairCount > 0) ...{
            'usingPreviousConfig': _runningSnapshotDiverged,
            'runningSnapshotDiverged': _runningSnapshotDiverged,
            'policyRepairCount': repairCount,
          },
        };
      case 'subscriptions':
        return _catalog!.snapshot();
      case 'routingProfiles':
        final snap = _catalog!.routingSnapshot();
        final filterId = args['id'] ?? args['profileId'];
        if (filterId != null) {
          if (filterId is! String || filterId.isEmpty) {
            throw desktopError('invalid_request');
          }
          final match = catalogList(snap['profiles'])
              .where((p) => p['id'] == filterId)
              .firstOrNull;
          if (match == null) throw desktopError('not_found');
          return {...snap, 'profile': match, 'profiles': [match]};
        }
        return snap;
      case 'tunnelSettings':
        return _catalog!.settingsSnapshot();
      case 'inboundCredentials':
        return catalogMap(_catalog!.data['inboundCredentials'] ?? {});
      case 'connect':
        if (_updateReserved) throw desktopError('busy');
        if (!automatic) {
          final generation = await _interruptManualProbes();
          // A scheduled refresh can hold the controller while it reads
          // disconnected; queue behind it instead of failing busy.
          while (_operation != null) await _operation!.future;
          _checkGeneration(generation);
          if (_updateReserved) throw desktopError('busy');
          _automation.intent = true;
          _automation.rearm(_now);
          await _persistAutomation();
          _scheduleAutomation();
        }
        if (_updateReserved) throw desktopError('busy');
        try {
          return await _connectPreparingLostAssets(automatic: automatic);
        } on PlatformException catch (error) {
          // Recovery must not repeat a consent prompt the user declined; one
          // that timed out unanswered is asked again by the next retry.
          if (error.code == 'elevation_denied' ||
              error.code == 'vpn_guard_stale' &&
                  error.details == 'elevation_denied') {
            _automation.manualStop();
            await _persistAutomation();
          }
          rethrow;
        }
      case 'configureAutomation':
        final configuration = {...args}..remove('selectedNodeId');
        final selected = unattended ? args['selectedNodeId'] as String? : null;
        final proposed = _catalog!.copy();
        if (selected != null) proposed.data['selectedNodeId'] = selected;
        DesktopAutomation.validate(configuration, proposed);
        _automation.invalidate();
        if (_automationBusy) await _operation?.future;
        await _mutate((candidate) async {
          if (selected != null) candidate.data['selectedNodeId'] = selected;
          candidate.data['automation'] = copyCatalog(configuration);
          return {};
        });
        _automation.rearm(_now);
        _automation.status = args['enabled'] == true
            ? 'waitingForPath'
            : 'disabled';
        _candidateFailures.clear();
        await _persistAutomation();
        _scheduleAutomation();
        return _automationStatus();
      case 'automationStatus':
        return _automationStatus();
      case 'systemInfo':
        // Asked once: each question starts a core process.
        try {
          _coreVersion ??=
              (await _native('xrayVersion', {}))['version'] as String?;
        } on Object {
          // The page is still useful without the core's version.
        }
        // The UI reloads on every backend event, so this one is asked again
        // only after half a minute.
        final known = _vpnService;
        final vpnServicePlatform = Platform.isWindows || Platform.isLinux;
        if (vpnServicePlatform &&
            (known == null || _clock.elapsedMilliseconds - known.at >= 30000)) {
          try {
            final status = await _native('vpnServiceStatus', {});
            _vpnService = (
              enabled: status['enabled'],
              // Windows always has its service; Linux needs systemd.
              supported: Platform.isWindows || status['supported'] == true,
              at: _clock.elapsedMilliseconds,
            );
          } on Object {
            // The row then reads as off.
            _vpnService = null;
          }
        }
        return {
          ...await _platformRequest(method, args),
          'os': desktopOSVersion(),
          'appVersion': ?desktopAppVersion,
          'coreVersion': ?_coreVersion,
          'vpnService': ?_vpnService?.enabled,
          if (vpnServicePlatform)
            'vpnServiceSupported':
                Platform.isWindows || _vpnService?.supported == true,
        };
      case 'setVPNService':
        if (!Platform.isWindows && !Platform.isLinux) {
          throw desktopError('unsupported_method');
        }
        _vpnService = null;
        // The consent prompt waits for the user.
        final service = await _native('setVPNService', {
          'enabled': args['enabled'] == true,
        }, timeout: const Duration(seconds: 90));
        _vpnService = (
          enabled: service['enabled'],
          supported: Platform.isWindows || service['supported'] == true,
          at: _clock.elapsedMilliseconds,
        );
        return {'vpnService': service['enabled']};
      // Settings replace their system info with this reply.
      case 'setLaunchAtLogin':
        return {
          ...await _platformRequest(method, args),
          'appVersion': ?desktopAppVersion,
        };
      case 'routeTable':
        if (_platformIO == null && _linux) {
          return readLinuxRouteTableSnapshot(
            run: _runRouteCommand,
            clock: _refreshClock,
          );
        }
        return _platformRequest(method, args);
      case 'runtimeMetrics':
        return _runtimeMetrics();
      case 'pingNode':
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
        final budget = Duration(seconds: DesktopAutomation.probeSeconds(pingTimeout, args['samples'] is int ? args['samples']! as int : 0));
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
        try {
          return await _ping(args, requestGeneration, manualProbe: _manualProbeGeneration, probeClock: probeClock);
        } finally {
          if (--_manualProbes == 0) {
            _manualProbesDone = null;
            done.complete();
          }
        }
      case 'readLogs':
        final after = args['after'] is int ? args['after']! as int : 0;
        return {
          'level': _catalog!.settings.logLevel,
          'entries': [
            for (final line in _logs)
              if ((line['seq']! as int) > after) line,
          ],
          'last': _logSeq,
        };
      case 'readConnections':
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
      case 'saveLogs':
        final content = args['content'];
        if (content is! String ||
            content.isEmpty ||
            utf8.encode(content).length > 4 * 1024 * 1024)
          throw desktopError('invalid_settings');
        await _platformRequest('saveLogs', {'content': content});
        return {};
      case 'saveFile':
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
      case 'exportEvidence':
        final repairSummary = _catalog!.policyRepairSummary();
        final repairItems = repairSummary['items'];
        final repairPending = repairSummary['pending'];
        final pendingRepairCount =
            (repairItems is List ? repairItems.length : 0) +
            (repairPending is List
                ? repairPending.length
                : (repairSummary['pendingConfirmations'] as int? ?? 0));
        final policyLive = _state == 'connected' && _policyGroupsSnapshot != null
            ? _translatePolicyGroupsSnapshot(_policyGroupsSnapshot!)
            : null;
        final policyDiag = _catalog!.isV2 || policyLive != null
            ? <String, Object?>{
                'snapshotState': _state != 'connected'
                    ? 'inactive'
                    : (policyLive == null
                          ? 'inactive'
                          : LivePolicyGroupsSnapshot.decode(policyLive)
                                .snapshotState
                                .name),
                'diverged': _runningSnapshotDiverged,
                'groupCount': policyLive != null
                    ? (policyLive['groups'] as List? ?? const []).length
                    : _catalog!.policyGroups.length,
                'pendingRepairCount': pendingRepairCount,
                if (policyLive != null) 'groups': policyLive['groups'],
              }
            : null;
        final evidence = connectionDiagnostics(
          platform: Platform.isLinux ? 'linux' : 'windows',
          state: _state,
          provider: _runtimeMetrics(),
          automation: _automationStatus(),
          issueCodes: (args['issueCodes'] as List? ?? []).whereType<String>(),
          policy: policyDiag,
        );
        if (args['headless'] != true)
          await _platformRequest('saveEvidence', {
            'content': jsonEncode(evidence),
          });
        return evidence;
      case 'markRecording' when recordingBuild:
        await _native('diagnostics', {'action': 'mark'});
        return {};
      case 'exportRecording' when recordingBuild:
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
          await _native('diagnostics', {
            'action': 'export',
            'destination': source,
          });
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
      // Subscriptions a backup may not hold are left out; the result names them.
      case 'exportCatalogBackup':
        final backup = _catalog!.backupAuto();
        final CatalogMap sealed;
        try {
          if (backup.version == catalogBackupVersionV2) {
            // Go's sealCatalogBackupV2 re-runs SanitizeCatalogBackupV2 and
            // treats remote subscriptions without confirmed/sharingStatus as
            // unconfirmed; mark the already Rust-sanitized surviving remote
            // subscriptions as eligible+confirmed so Go seals them intact and
            // strips those transient flags before encrypting.
            final sealInput = copyCatalog(backup.document);
            sealInput['subscriptions'] = [
              for (final sub in catalogList(sealInput['subscriptions']))
                sub['url'] != null
                    ? {
                        ...sub,
                        'sharingStatus': 'eligible',
                        'confirmed': true,
                      }
                    : sub,
            ];
            sealed = await RoutingPolicyBridge.sealCatalogBackupV2(
              _native,
              catalog: sealInput,
              password: args['password']! as String,
              policyGroupImportVersion: _trustedPolicyGroupImportVersion(),
            );
          } else {
            sealed = await _native('sealCatalogBackup', {
              'catalog': backup.document,
              'password': args['password'],
            });
          }
        } on PlatformException catch (error) {
          // Sealing validates like restore; the UI checks the password first.
          if (error.code == 'invalid_backup')
            throw desktopError('backup_unsupported');
          rethrow;
        }
        if (args['headless'] == true)
          return {
            'text': sealed['text'],
            'excluded': backup.excluded,
            if (backup.version == catalogBackupVersionV2) ...{
              'version': catalogBackupVersionV2,
              if (backup.exclusionCounts != null)
                'exclusionCounts': backup.exclusionCounts,
            },
          };
        await _platformRequest('saveBackup', {'content': sealed['text']});
        return {
          'excluded': backup.excluded,
          if (backup.version == catalogBackupVersionV2) ...{
            'version': catalogBackupVersionV2,
            if (backup.exclusionCounts != null)
              'exclusionCounts': backup.exclusionCounts,
          },
        };
      case 'restoreCatalogBackup':
        if (_operation != null ||
            !{'disconnected', 'prepared', 'failed'}.contains(_state)) {
          throw desktopError('busy');
        }
        await _invoke('disconnect', {});
        final generation = _generation;
        final text = args['headless'] == true
            ? args['content'] as String
            : await _importContent('backup', null);
        _checkGeneration(generation);
        if (!{'disconnected', 'prepared', 'failed'}.contains(_state))
          throw desktopError('busy');
        int? envelopeVersion;
        try {
          final decoded = jsonDecode(text);
          if (decoded is Map && decoded['version'] is int) {
            envelopeVersion = decoded['version'] as int;
          }
        } on Object {
          envelopeVersion = null;
        }
        if (envelopeVersion != null &&
            envelopeVersion != catalogVersionV1 &&
            envelopeVersion != catalogBackupVersionV2) {
          throw desktopError('invalid_backup');
        }
        final restored = await _mutate(
          (candidate) async {
            if (envelopeVersion == catalogBackupVersionV2) {
              if (_policyGroupImportReleaseCap > 0 &&
                  _policyCapabilities == null) {
                await _queryPolicyCapabilities();
              }
              final opened = await RoutingPolicyBridge.openCatalogBackupV2(
                _native,
                text: text,
                password: args['password']! as String,
                policyGroupImportVersion: _trustedPolicyGroupImportVersion(),
                remapIds: false,
              );
              final openedCatalog = catalogMap(opened['catalog']);
              if (backupCatalogContainsPolicyGroups(openedCatalog) &&
                  !_policyGroupsEnabled) {
                throw desktopError('policy_runtime_unsupported');
              }
              if (backupCatalogContainsFixedPolicy(openedCatalog) &&
                  !_fixedTargetsEnabled) {
                throw desktopError('policy_runtime_unsupported');
              }
              final v2Result = candidate.restoreBackupV2(openedCatalog);
              return {
                ...candidate.snapshot(),
                'backupVersion': catalogBackupVersionV2,
                'remap': v2Result['remap'],
                'repair': v2Result['repair'],
                if (v2Result['budget'] != null) 'budget': v2Result['budget'],
              };
            }
            final opened = await _native('openCatalogBackup', {
              'text': text,
              'password': args['password'],
            });
            final validated = await _native('validateCatalogBackup', {
              'catalog': opened['catalog'],
            });
            candidate.restoreBackup(catalogMap(validated['catalog']));
            return candidate.snapshot();
          },
          refreshAssets: false,
          journalKind: 'restore_backup',
        );
        _challenges.clear();
        return restored;
      case 'repairTunnel':
        // Repair lifts the kill switch itself, elevated if it must, so its
        // stop asks for nothing.
        await _stop(release: false);
        if (_operation != null || _state != 'disconnected')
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
              {},
              timeout: const Duration(seconds: 90),
            );
          _guardKept = _guardHeld = false;
          return {'state': _state};
        } finally {
          _operation = null;
          done.complete();
        }
      // Showing a server's config is subject to the same provider limits as sharing it.
      case 'shareClient':
      case 'nodeConfig':
        final id = args['id']! as String;
        final subscription =
            method == 'shareClient' && args['subscription'] == true;
        final source = subscription
            ? _catalog!.source(id)
            : _catalog!.sources.firstWhere(
                (source) => catalogList(
                  source['nodes'],
                ).any((node) => node['id'] == id),
                orElse: () => throw desktopError('not_found'),
              );
        final sourceSummary = DesktopCatalog.sharingSourceSummary(source);
        String text;
        if (subscription) {
          final eligibility = _catalog!.sharingEligibility({
            'action': 'shareSubscription',
            'source': sourceSummary,
          });
          if (eligibility['allowed'] != true) {
            throw desktopError(eligibility['reason']! as String);
          }
          text = (source['shareLink'] ?? source['url'])! as String;
        } else {
          final node = _catalog!.node(id);
          final eligibility = _catalog!.sharingEligibility({
            'action': method == 'nodeConfig' ? 'nodeConfig' : 'shareNode',
            'source': sourceSummary,
            'node': DesktopCatalog.sharingNodeSummary(node),
            if (method == 'nodeConfig') 'formatFirst': false,
          });
          if (eligibility['allowed'] != true) {
            throw desktopError(eligibility['reason']! as String);
          }
          if (method == 'nodeConfig') {
            return {'config': node['config']};
          }
          if (node['format'] == 'telegram') {
            text = catalogMap(node['config'])['url']! as String;
          } else {
            text = jsonEncode({
              ...catalogMap(node['config']),
              'remarks': node['manualName'] ?? node['name'],
            });
          }
        }
        return {
          'text': text,
          ...await _native('clientQR', {'text': text}),
        };
      // A local group has no subscription link; its servers are shared as
      // their links, one per line in group order, as macOS, iOS and Android do.
      case 'shareLinks':
        final ids = args['nodeIds'];
        if (ids is! List || ids.any((id) => id is! String))
          throw desktopError('invalid_request');
        final source = _catalog!.source(args['subscriptionId']! as String);
        final nodes = [
          for (final node in catalogList(source['nodes']))
            if (ids.contains(node['id'])) node,
        ];
        final eligibility = _catalog!.sharingEligibility({
          'action': 'shareLinks',
          'source': DesktopCatalog.sharingSourceSummary(source),
          'nodes': [
            for (final node in nodes) DesktopCatalog.sharingNodeSummary(node),
          ],
          'checkLinkable': true,
        });
        final refusedNodeId = eligibility['nodeId'] as String?;
        final refusedReason = eligibility['reason'] as String?;
        if (eligibility['allowed'] != true && refusedNodeId == null) {
          throw desktopError(refusedReason!);
        }
        final links = <String>[];
        for (final node in nodes) {
          if (refusedNodeId != null && node['id'] == refusedNodeId) {
            if (refusedReason == 'no_share_link') {
              final name = eligibility['nodeName'] as String? ?? '';
              // The window words this in its language, with the name it is given.
              throw PlatformException(
                code: 'no_share_link',
                message: '$name has no share link. Share it from its own page.',
                details: name,
              );
            }
            throw desktopError(refusedReason!);
          }
          if (node['format'] == 'telegram') {
            links.add(catalogMap(node['config'])['url']! as String);
            continue;
          }
          final name = (node['manualName'] ?? node['name'])! as String;
          // The window words this in its language, with the name it is given.
          final none = PlatformException(
            code: 'no_share_link',
            message: '$name has no share link. Share it from its own page.',
            details: name,
          );
          final outbounds = catalogList(
            catalogMap(node['config'])['outbounds'],
          );
          final CatalogMap converted;
          try {
            converted = await _native('convertXrayJsonToShareLinks', {
              // The link takes its name from the outbound tag.
              'xrayJson': jsonEncode({
                'outbounds': [
                  {...outbounds.single, 'tag': name},
                ],
              }),
            });
          } on PlatformException catch (error) {
            // The core's refusal of a protocol it writes no link for, such as
            // WireGuard or HTTP, reads as operation_failed.
            if (error.code != 'operation_failed') rethrow;
            throw none;
          }
          final text = converted['links'];
          // An outbound whose link would lose settings comes back as the JSON
          // it was given.
          if (text is! String || text.isEmpty || text.startsWith('{'))
            throw none;
          links.add(text);
        }
        return {'text': links.join('\n')};
      case 'qrCode':
        final text = args['text'];
        if (text is! String || text.isEmpty)
          throw desktopError('invalid_request');
        return _native('clientQR', {'text': text});
      case 'composeServer':
        return _native('composeServer', {
          if (args['fields'] case final Map<Object?, Object?> fields)
            'fields': fields,
          if (args['text'] case final String text) 'text': text,
        });
      case 'openTelegramProxy':
        final node = _catalog!.node(args['id']! as String);
        if (node['format'] != 'telegram') throw desktopError('invalid_profile');
        final url = catalogMap(node['config'])['url']! as String;
        final parsed = catalogList(
          (await _native('importClientProfiles', {
            'text': url,
            'policyGroupImportVersion': _trustedPolicyGroupImportVersion(),
          }))['profiles'],
        );
        if (parsed.length != 1 || parsed.single['format'] != 'telegram')
          throw desktopError('invalid_url');
        return _platformRequest('openURL', {'url': parsed.single['url']});
      case 'policyCapabilities':
        return {
          ...(await _queryPolicyCapabilities()).toMap(
            releaseGate: _policyGroupImportReleaseCap,
          ),
          'releaseCheckpoint': _releaseCheckpoint.wire,
          'fixedTargetsEnabled': _fixedTargetsEnabled,
          'policyGroupsEnabled': _policyGroupsEnabled,
        };
      case 'policyGroups':
        final groups = _catalog!.policyGroupsSnapshot();
        final filterId = args['id'] ?? args['groupId'];
        if (filterId != null) {
          if (filterId is! String || filterId.isEmpty) {
            throw desktopError('policy_invalid');
          }
          final match = groups.where((g) => g['id'] == filterId).firstOrNull;
          if (match == null) throw desktopError('policy_reference_missing');
          return {
            'revision': _catalog!.revision,
            'group': match,
            'groups': [match],
          };
        }
        return {
          'revision': _catalog!.revision,
          'groups': groups,
        };
      case 'routingPolicy':
        final id = args['id'] ?? args['profileId'];
        if (id is! String || id.isEmpty) throw desktopError('policy_invalid');
        final route = _catalog!.route(id);
        return {
          'id': route['id'],
          'revision': _catalog!.revision,
          'policy': route['policy'],
        };
      case 'routingOverview':
      case 'routingCheck':
        if (args['headless'] == true &&
            (args.containsKey('files') ||
                args.containsKey('sites') ||
                args.containsKey('networks') ||
                args.containsKey('path') ||
                args.containsKey('file') ||
                args.containsKey('filePath'))) {
          throw desktopError('policy_invalid');
        }
        final profileId = args['id'] ?? args['profileId'];
        if (profileId is! String || profileId.isEmpty) {
          throw desktopError('policy_invalid');
        }
        final route = _catalog!.route(profileId);
        final profileMap = copyCatalog(catalogMap(route['profile']));
        final lists = catalogMap(route['lists'] ?? const {});
        final revs = catalogMap(route['managedRevisions'] ?? const {});
        final managedLists = <String, Object?>{
          for (final src in catalogList(profileMap['ManagedSources']))
            if (src['id'] case final String sid)
              sid: lists[sid] is List
                  ? {
                      'state': 'ready',
                      'domains': lists[sid],
                      if (revs[sid] is String) 'revision': revs[sid],
                    }
                  : const {'state': 'missing'},
        };
        final geoFiles = <String, Object?>{};
        for (final file in catalogList(route['geofiles'] ?? const [])) {
          final original = file['original'];
          if (original is! String || original.isEmpty) continue;
          if (file['name'] == 'geosite') geoFiles['sites'] = original;
          if (file['name'] == 'geoip') geoFiles['networks'] = original;
        }
        CatalogMap? runtimeSnapshot;
        final selectedSub = _catalog!.selected == null
            ? null
            : _catalog!.findNodeById(_catalog!.selected!)?.subscriptionId;
        if (_state == 'connected' &&
            _policyGroupsSnapshot != null &&
            selectedSub != null &&
            _catalog!.assignments[selectedSub] == route['id']) {
          final translated = _translatePolicyGroupsSnapshot(
            _policyGroupsSnapshot!,
          );
          final decoded = LivePolicyGroupsSnapshot.decode(translated);
          if (decoded.isFresh) {
            runtimeSnapshot = decoded
                .toRuntimeExplainSnapshot(
                  usingPreviousConfig: _runningSnapshotDiverged,
                )
                ?.toMap();
          }
        }
        final payload = <String, Object?>{
          'policyVersion': routingPolicyVersion,
          'profile': jsonEncode(profileMap),
          if (route['policy'] is Map) 'policy': route['policy'],
          'catalog': {
            'servers': _catalog!.explainServerMetadata(),
            'groups': _catalog!.policyGroupsSnapshot(),
          },
          if (managedLists.isNotEmpty) 'managedLists': managedLists,
          'files': geoFiles,
          'validationMode': 'trustedRepair',
          if (runtimeSnapshot != null) 'runtimeSnapshot': runtimeSnapshot,
        };
        if (method == 'routingCheck') {
          final target = args['target'];
          if (target is! String || target.trim().isEmpty) {
            throw desktopError('policy_invalid');
          }
          payload['target'] = target;
          final s = _catalog!.settings;
          if (s.xrayTunEnabled) {
            payload['routes'] = {
              'included': s.includedRoutes,
              'excluded': s.excludedRoutes,
              'includeAll': s.includeAllNetworks,
            };
          }
          return _domainOffCall('routingCheck', payload);
        }
        final overview = await _domainOffCall('routingOverview', payload);
        return {
          ...overview,
          'id': route['id'],
          'name': route['name'],
          'enabled': route['enabled'] == true,
          'edited': route['edited'] == true,
          'revision': _catalog!.revision,
        };
      case 'validateRoutingPolicy':
        final routeId = args['id'] ?? args['profileId'];
        if (routeId is! String || routeId.isEmpty) {
          throw desktopError('policy_invalid');
        }
        final route = _catalog!.route(routeId);
        final profile = copyCatalog(catalogMap(route['profile']));
        final hasDraft = args['policy'] != null;
        if (hasDraft && args['policy'] is! Map) {
          throw desktopError('policy_invalid');
        }
        final storedPolicy = route['policy'] is Map
            ? RoutingPolicy.fromMap(catalogMap(route['policy']))
            : null;
        final policy = hasDraft
            ? RoutingPolicy.fromMap(catalogMap(args['policy']))
            : (storedPolicy ?? RoutingPolicy.materializeFromProfile(profile));
        profile['RouteOrder'] = policy.routeOrder;
        DesktopCatalog.syncManagedDestinations(profile, policy);
        final lists = catalogMap(route['lists'] ?? const {});
        final revs = catalogMap(route['managedRevisions'] ?? const {});
        final validated = RoutingPolicyBridge.validateRoutingPolicy(
          _domainRequest,
          profile: profile,
          policy: policy,
          servers: _catalog!.explainServerMetadata(),
          groups: validatePolicyGroups(
            _catalog!.policyGroups,
            PolicyValidationMode.trustedRepair,
          ),
          managedLists: {
            for (final src in catalogList(profile['ManagedSources']))
              if (src['id'] case final String sid)
                sid: lists[sid] is List
                    ? {
                        'state': 'ready',
                        'domains': lists[sid],
                        if (revs[sid] is String) 'revision': revs[sid],
                      }
                    : const {'state': 'missing'},
          },
          mode: hasDraft || storedPolicy == null
              ? PolicyValidationMode.userEdit
              : PolicyValidationMode.trustedRepair,
          previousPolicy: storedPolicy,
        );
        final issues = <CatalogMap>[];
        if (!hasDraft && storedPolicy != null) {
          final summary = _catalog!.policyRepairSummary();
          final referencedGroupIds = {
            for (final rule in policy.rules)
              if (rule.target?.kind == 'group' && rule.target?.groupId != null)
                rule.target!.groupId!,
          };
          for (final item in catalogList(summary['items'])) {
            if (item['profileId'] == routeId ||
                (item['kind'] == 'group' &&
                    referencedGroupIds.contains(item['groupId']))) {
              issues.add(item);
            }
          }
          for (final pending in catalogList(summary['pending'])) {
            final loc = catalogMap(pending['locator']);
            if (loc['profileId'] == routeId ||
                referencedGroupIds.contains(loc['groupId'])) {
              issues.add(pending);
            }
          }
        }
        return {
          ...validated,
          'id': route['id'],
          'revision': _catalog!.revision,
          'valid': issues.isEmpty,
          'issues': issues,
        };
      case 'routingPolicyImpact':
        if (args['mutations'] is List) {
          return _catalog!.policyBatchImpact(catalogList(args['mutations']));
        }
        if (args['mutation'] is Map) {
          return _catalog!.policyImpact(catalogMap(args['mutation']));
        }
        if (args['kind'] is String) {
          return _catalog!.policyImpact(args);
        }
        final impactProfileId = args['id'] ?? args['profileId'];
        if (impactProfileId is String && impactProfileId.isNotEmpty) {
          final route = _catalog!.route(impactProfileId);
          final reset = _catalog!.resetRoutePreview(impactProfileId);
          final policy = route['policy'] is Map
              ? RoutingPolicy.fromMap(catalogMap(route['policy']))
              : null;
          final refGroups = <String>{};
          final refServers = <CatalogMap>[];
          final seenServers = <String>{};
          var customRules = 0;
          var managedRules = 0;
          var unavailableRules = 0;
          if (policy != null) {
            for (final rule in policy.rules) {
              if (rule.kind == 'custom') customRules++;
              if (rule.kind == 'managed') managedRules++;
              final target = rule.target;
              if (target == null) continue;
              if (target.kind == 'group' && target.groupId != null) {
                refGroups.add(target.groupId!);
              } else if (target.kind == 'server' && target.server != null) {
                final key =
                    '${target.server!.subscriptionId}:${target.server!.nodeId}';
                if (seenServers.add(key)) refServers.add(target.server!.toMap());
              } else if (target.kind == 'unavailable') {
                unavailableRules++;
              }
            }
          }
          final affectedAssignments = [
            for (final entry in _catalog!.assignments.entries)
              if (entry.value == impactProfileId)
                {'subscriptionId': entry.key, 'profileId': impactProfileId},
          ];
          final summary = _catalog!.policyRepairSummary();
          final pendingForProfile = catalogList(summary['pending'])
              .where((p) => catalogMap(p['locator'])['profileId'] == impactProfileId)
              .length;
          final resetRemovesBindings =
              reset['hasLocalPolicy'] == true ||
              (reset['customRules'] as int? ?? 0) > 0;
          return {
            'policyVersion': routingPolicyVersion,
            'revision': _catalog!.revision,
            'profileId': impactProfileId,
            'enabled': route['enabled'] == true,
            'hasPolicy': policy != null,
            'hasImpact':
                affectedAssignments.isNotEmpty ||
                refGroups.isNotEmpty ||
                refServers.isNotEmpty ||
                resetRemovesBindings,
            'affectedAssignments': affectedAssignments,
            'referencedGroups': refGroups.toList()..sort(),
            'referencedServers': refServers,
            'customRuleCount': customRules,
            'managedRuleCount': managedRules,
            'unavailableRuleCount': unavailableRules,
            'pendingIdentityChanges': pendingForProfile,
            'resetRemovesBindings': resetRemovesBindings,
          };
        }
        throw desktopError('policy_invalid');
      case 'routingPolicyBudget':
        return _catalog!.policyBudget(
          routeId: args['routeId'] as String?,
          selectedNodeId: args['nodeId'] as String?,
          deviceClass: args['deviceClass'] as String? ?? 'desktop',
        );
      case 'exportRoutingProfile':
        final exportId = args['id'] ?? args['profileId'];
        if (exportId is! String || exportId.isEmpty) {
          throw desktopError('policy_invalid');
        }
        final mode = args['mode'] ?? 'preview';
        final format = args['format'] ?? 'json';
        final acceptLoss = args['acceptLoss'] ?? false;
        final allowManaged = args['allowManagedSnapshot'] ?? false;
        if ((mode != 'preview' && mode != 'export') ||
            (format != 'json' && format != 'base64') ||
            acceptLoss is! bool ||
            allowManaged is! bool) {
          throw desktopError('policy_invalid');
        }
        return _catalog!.exportRoutingProfile(
          exportId,
          mode: mode as String,
          format: format as String,
          acceptLoss: acceptLoss,
          allowManagedSnapshot: allowManaged,
        );
      case 'policyRepairState':
        final summary = _catalog!.policyRepairSummary();
        final repairCount =
            (summary['unavailableRules'] as int? ?? 0) +
            (summary['blockedGroups'] as int? ?? 0) +
            (summary['pendingConfirmations'] as int? ?? 0);
        return {
          ...summary,
          'usingPreviousConfig': _runningSnapshotDiverged,
          'runningSnapshotDiverged': _runningSnapshotDiverged,
          'policyRepairCount': repairCount,
          'affectedCount': repairCount,
          'hasRepairs': repairCount > 0,
          if (_runningPolicyRevision != null)
            'runningPolicyRevision': _runningPolicyRevision,
        };
      case 'resetRoutingProfilePreview':
        return _catalog!.resetRoutePreview(args['id']! as String);
      case 'subscriptionDeviceID':
        return _native(
          'subscriptionDeviceID',
          _catalog!.deviceIdentity(args['id']! as String),
        );
      // Asked when the subscription's details open (D-4): whether the
      // account is on or online changes by the minute and is never stored.
      case 'subscriptionAccountInfo':
        final id = args['id']! as String;
        final request = _catalog!.accountInfoRequest(id);
        final CatalogMap reply;
        try {
          // Outside the catalog's lock: a slow provider holds nothing up.
          reply = await _native('subscriptionAccountInfo', request);
        } on PlatformException catch (error) {
          // A provider without a 3x-ui account page answers with its feed.
          if (error.code == 'invalid_feed') return {'info': null};
          rethrow;
        }
        // An answer that needs the user's approval shows nothing here; the
        // next refresh asks for it.
        if (reply['warning'] != null) return {'info': null};
        // The format links it names and a hide-url restriction last (D-4,
        // D-9b): wait behind any active catalog operation and recheck the
        // subscription ID and URL so a sharing restriction is never dropped.
        final url = request['url']! as String;
        await _persistAccountInfo(id, url, reply);
        return {'info': reply};
      case 'openProviderLink':
        final source = _catalog!.source(args['id']! as String);
        if (!{'support', 'account', 'banner'}.contains(args['action']))
          throw desktopError('invalid_action');
        // A provider's page may route by fragment (D-9c).
        final url = DesktopCatalog.safeURL(
          catalogMap(source['links'] ?? {})[args['action']],
          display: true,
        );
        if (url == null) throw desktopError('invalid_url');
        return _platformRequest('openURL', {'url': url});
    }
    const mutations = {
      'importClientProfiles',
      'addSubscription',
      'refreshSubscription',
      'selectNode',
      'selectProfileGroup',
      'setNodeIPPreference',
      'setNodeFavorite',
      'renameNode',
      'deleteNode',
      'deleteNodes',
      'showNode',
      'updateNodeConfig',
      'renameSubscription',
      'resetSubscriptionDeviceID',
      'updateSubscriptionFetchOptions',
      'deleteSubscription',
      'updateTunnelSettings',
      'updateInboundCredentials',
      'importRouting',
      'createRoutingProfile',
      'updateRoutingProfile',
      'duplicateRoutingProfile',
      'deleteRoutingProfile',
      'resetRoutingProfile',
      'setRoutingProfileEnabled',
      'assignRoutingProfile',
      'refreshRoutingGeofiles',
      'refreshManagedLists',
      'createPolicyGroup',
      'updatePolicyGroup',
      'deletePolicyGroup',
      'selectPolicyMember',
      'updateRoutingPolicy',
      'confirmRoutingTarget',
    };
    if (!mutations.contains(method))
      throw desktopError('unsupported_operation');
    if (args.containsKey('expectedRevision') &&
        args['expectedRevision'] != null &&
        (args['expectedRevision'] is! int ||
            (args['expectedRevision']! as int) < 0)) {
      throw desktopError('policy_invalid');
    }
    final expectedRevision = args['expectedRevision'] is int
        ? args['expectedRevision'] as int
        : null;
    if (method == 'selectPolicyMember' &&
        args['expectedLiveRevision'] != null &&
        (args['expectedLiveRevision'] is! int ||
            (args['expectedLiveRevision']! as int) < 0)) {
      throw desktopError('policy_invalid');
    }
    if (!automatic) {
      _automation.invalidate();
      if (_automationBusy) await _operation?.future;
      if (_automation.intent) _automation.healthAt = _now;
    }
    PlatformException? refreshError;
    String? selectedBeforeRefresh;
    // The subscription whose fetched feed this publication carries, and
    // whether it ended the connection intent.
    String? published;
    var intentEnded = false;
    var refreshedSubscription = method == 'refreshSubscription';
    final publication = _mutate((candidate) async {
      CatalogMap? warning;
      String addSource(CatalogMap input) {
        final existing = {for (final s in candidate.sources) s['id']};
        final id = candidate.addSource(input['text']! as String);
        if (existing.contains(id)) refreshedSubscription = true;
        final source = candidate.source(id);
        final name = candidate.display(input['name']);
        candidate.putSource({
          ...source,
          if (input['shareLink'] is String) 'shareLink': input['shareLink'],
          if (name != null) ...{
            'importedName': name,
            if (source['manualName'] == null && source['providerName'] == null)
              'name': name,
          },
        });
        return id;
      }

      // [explicitImport]: the user's add or import, which selects a server
      // when none is selected (D-6).
      Future<void> refresh(String id, {bool explicitImport = false}) async {
        List<String>? approval;
        var format = args['format'] as String?;
        var explicit = explicitImport;
        if (args['challenge'] != null) {
          final token = args['challenge'];
          final challenge = _challenges[token];
          final verdict = candidate.domain('approvalEligibility', {
            'hasEntry': challenge != null,
            'tokenMatches': true,
            'subjectMatches': challenge != null && challenge.id == id,
            'formatMatches':
                format == null ||
                (challenge != null && format == challenge.format),
            'revisionMatches': true,
            'now': _refreshClock().microsecondsSinceEpoch / 1000000,
            'expiresAt': challenge == null
                ? null
                : challenge.expires.microsecondsSinceEpoch / 1000000,
            'strictExpiry': false,
            'clearOnMismatch': true,
          });
          if (verdict['consume'] == true) _challenges.remove(token);
          if (verdict['allowed'] != true || challenge == null)
            throw desktopError('invalid_challenge');
          approval = challenge.chain;
          format = challenge.format;
          // Approving the answer to the user's add or import finishes it
          // (D-6); the warning kept which it was.
          explicit = explicit || challenge.explicitImport;
        }
        final beforeRefresh = copyCatalog(candidate.data);
        final startGeneration = _generation;
        selectedBeforeRefresh = candidate.selected;
        try {
          final fetched = await candidate.fetchFeed(
            id,
            approval: approval,
            format: format,
          );
          if (_disposed || _generation != startGeneration) {
            final guard = candidate.planRefreshOutcome(
              'cancelled',
              expectedRevision: startGeneration,
              currentRevision: _generation,
            );
            if (guard['apply'] != true) throw desktopError('cancelled');
          }
          warning = fetched['warning'] as CatalogMap?;
          if (warning == null) {
            var ended = candidate.applyFeed(
              id,
              fetched,
              explicitImport: explicit,
              expectedRevision: startGeneration,
              currentRevision: _generation,
            );
            // Servers the compiler refuses fail this refresh, which records
            // it, rather than the publication, which would record nothing.
            // The publication reuses these compiles. A refused server is left
            // out, like a line the importer cannot read, and takes no stored
            // server's place (N-7): the feed is applied again without it.
            // With none left the refresh fails.
            final source = candidate.source(id);
            final nodes = [
              ...catalogList(source['nodes']),
              ...catalogList(source['hiddenNodes'] ?? const []),
            ];
            Set<String> refused;
            try {
              final semantics = await _semantics(candidate);
              // The publication compiles neither hidden servers nor those
              // whose per-app server is gone; they are checked here.
              final visible = {
                for (final node in catalogList(source['nodes'])) node['id'],
              };
              final unchecked = {
                for (final node in nodes)
                  if (!visible.contains(node['id']) ||
                      const {
                        'per_app_target_missing',
                        'per_app_target_chained',
                      }.contains(semantics[node['id']]?.compiled))
                    node['id']! as String,
              };
              refused = unchecked.isEmpty
                  ? const {}
                  : await DesktopProxy._refusedOff(
                      domainPath,
                      candidate.data,
                      unchecked,
                      portableDefaults: candidate.portableDefaults,
                      policyGroupImportVersion:
                          candidate.policyGroupImportVersion,
                      releaseCheckpoint: candidate.releaseCheckpoint,
                    );
            } on PlatformException catch (error) {
              if (error.code != 'unsupported_profile') rethrow;
              refused = await DesktopProxy._refusedOff(
                domainPath,
                candidate.data,
                {for (final node in nodes) node['id']! as String},
                portableDefaults: candidate.portableDefaults,
                policyGroupImportVersion: candidate.policyGroupImportVersion,
                releaseCheckpoint: candidate.releaseCheckpoint,
              );
              if (refused.isEmpty) rethrow;
            }
            if (refused.isNotEmpty) {
              candidate.data
                ..clear()
                ..addAll(copyCatalog(beforeRefresh));
              ended = candidate.applyFeed(
                id,
                fetched,
                refused: {
                  for (final node in nodes)
                    if (refused.contains(node['id'])) node['feedIndex']! as int,
                },
                explicitImport: explicit,
                expectedRevision: startGeneration,
                currentRevision: _generation,
              );
              await _semantics(candidate);
            }
            // No server is left to take the selected one's place: the
            // connection intent ends with this publication (D-5), even with
            // the tunnel already down, so a later selection connects nothing
            // the user did not ask for.
            if (ended) {
              if (candidate.data.containsKey('connectionIntent') ||
                  _automation.intent)
                candidate.data['connectionIntent'] = false;
              if (candidate.data.containsKey('automationEpisode') ||
                  _automation.recovering)
                candidate.data['automationEpisode'] = DesktopAutomation(
                  const {},
                ).episode;
              candidate.data.remove('connectionAddresses');
            }
            intentEnded = ended;
            published = id;
          }
        } on PlatformException catch (error) {
          if (isPolicyGroupImportRefusal(error)) rethrow;
          candidate.data
            ..clear()
            ..addAll(beforeRefresh);
          if (error.code == 'cancelled' ||
              _disposed ||
              _generation != startGeneration) {
            final guard = candidate.planRefreshOutcome(
              'cancelled',
              expectedRevision: startGeneration,
              currentRevision: _generation,
            );
            if (guard['apply'] != true) throw desktopError('cancelled');
          }
          candidate.refreshFailed(id, error.code, manual: !automatic);
          refreshError = error;
        }
        final pending = warning;
        if (pending != null) {
          final issuedAt = _refreshClock();
          _challenges.removeWhere(
            (_, value) => value.id == id || issuedAt.isAfter(value.expires),
          );
          final token = desktopID();
          _challenges[token] = (
            id: id,
            format: pending['format']! as String,
            chain: List<String>.from(pending['chain']! as List),
            expires: issuedAt.add(const Duration(minutes: 5)),
            explicitImport: explicit,
          );
          warning = {
            'subscriptionId': id,
            'riskCodes': pending['riskCodes'],
            'destinations': pending['destinations'] ?? <Object?>[],
            'challenge': token,
          };
        }
      }

      String? duplicatedId, createdId;
      CatalogMap? policyMutationResult;
      final policyResolution = args['policyResolution'] is Map
          ? catalogMap(args['policyResolution'])
          : null;
      switch (method) {
        case 'importClientProfiles':
          final input = await _native('normalizeClientInput', {
            'text': await _importContent(
              args['source'] as String? ?? 'text',
              args['content'],
            ),
          });
          final content = input['text']! as String;
          if (candidate.isRoutingInput(content)) {
            candidate.importRouting(content);
          } else if (input['kind'] == 'subscription') {
            // The core tells a subscription from a proxy link, as on every
            // platform: an http(s) URL is an HTTP proxy at a root path
            // unless it is a panel's https://host/#Name.
            await refresh(
              addSource({...input, 'text': content.trim()}),
              explicitImport: true,
            );
          } else {
            final local = await candidate.importLocal(content);
            final added = {
              for (final node in local.added) node['id']! as String,
            };
            try {
              final semantics = await _semantics(candidate);
              // The publication does not compile a server whose per-app
              // server is gone; it is checked here.
              final unchecked = {
                for (final id in added)
                  if (const {
                    'per_app_target_missing',
                    'per_app_target_chained',
                  }.contains(semantics[id]?.compiled))
                    id,
              };
              if (unchecked.isNotEmpty) {
                final refused = await DesktopProxy._refusedOff(
                  domainPath,
                  candidate.data,
                  unchecked,
                  portableDefaults: candidate.portableDefaults,
                  policyGroupImportVersion: candidate.policyGroupImportVersion,
                  releaseCheckpoint: candidate.releaseCheckpoint,
                );
                if (refused.isNotEmpty &&
                    !candidate.dropRefused(local.id, refused, added: added))
                  throw desktopError('unsupported_profile');
              }
            } on PlatformException catch (error) {
              // As in a refresh, a server the compiler refuses is left out;
              // only those this import brought may go, and with none of them
              // left the import fails.
              if (error.code != 'unsupported_profile') rethrow;
              final refused = await DesktopProxy._refusedOff(
                domainPath,
                candidate.data,
                added,
                portableDefaults: candidate.portableDefaults,
                policyGroupImportVersion: candidate.policyGroupImportVersion,
                releaseCheckpoint: candidate.releaseCheckpoint,
              );
              if (!candidate.dropRefused(local.id, refused, added: added))
                rethrow;
              await _semantics(candidate);
            }
            // Pasting a server is the user's import (D-6).
            candidate.selectImported(added);
          }
        case 'addSubscription':
        case 'refreshSubscription':
          final String id;
          if (method == 'addSubscription') {
            final input = await _native('normalizeClientInput', {
              'text': args['url'],
            });
            // Only what the shared reader calls a subscription comes in as
            // one: a server's link, an HTTP proxy or a routing link does not.
            if (input['kind'] != 'subscription')
              throw desktopError('not_subscription_url');
            id = addSource(input);
          } else {
            id = args['id']! as String;
          }
          await refresh(id, explicitImport: method == 'addSubscription');
        case 'selectNode':
          if (candidate.node(args['id']! as String)['format'] != 'xrayProfile')
            throw desktopError('unsupported_profile');
          candidate.data['selectedNodeId'] = args['id'];
          if (_automationConfig['enabled'] == true) {
            final source = candidate.sources.firstWhere(
              (source) => catalogList(
                source['nodes'],
              ).any((node) => node['id'] == args['id']),
            );
            // The picked server becomes the primary; the allowed backups stay.
            final ids = [
              args['id']! as String,
              if (_automationConfig['policy'] != 'fixed')
                ...(_automationConfig['nodeIDs']! as List).cast<String>().where(
                  (id) => id != args['id'],
                ),
            ].take(1000).toList();
            candidate.data['automation'] = {
              ..._automationConfig,
              'subscriptionID': source['id'],
              'nodeIDs': ids,
              if (_automationConfig['russianEntryNodeIDs'] case final List old)
                'russianEntryNodeIDs': old.where(ids.contains).toList(),
            };
          }
        case 'setNodeIPPreference':
          candidate.setNodeIPPreference(
            args['nodeId']! as String,
            args['preference'],
          );
        case 'setNodeFavorite':
          if (args['favorite'] is! bool) throw desktopError('invalid_settings');
          candidate.updateNode(args['nodeId']! as String, {
            'favorite': args['favorite'],
          });
        case 'renameNode':
          final text = (args['name'] as String?)?.trim() ?? '';
          final name = candidate.display(text);
          if (text.isNotEmpty && (name == null || name.length > 256))
            throw desktopError('invalid_name');
          // `name` stays the provider's, which refresh matches on.
          candidate.updateNode(args['nodeId']! as String, {'manualName': name});
        case 'deleteNode':
          candidate.deleteNode(
            args['nodeId']! as String,
            policyResolution: policyResolution,
          );
        case 'deleteNodes':
          // One save for a whole selection; any refusal keeps every server.
          candidate.deleteNodes(
            [for (final id in args['nodeIds']! as List) id as String],
            policyResolution: policyResolution,
          );
        case 'showNode':
          candidate.showNode(args['nodeId']! as String);
        case 'updateNodeConfig':
          await candidate.replaceNodeConfig(
            args['nodeId']! as String,
            args['content']! as String,
          );
        case 'selectProfileGroup':
          candidate.selectGroup(
            args['nodeId']! as String,
            args['group']! as String,
            args['choice']! as String,
          );
        case 'updateSubscriptionFetchOptions':
          final source = candidate.source(args['id']! as String);
          final options = catalogMap(args['options']);
          if (source['url'] == null) throw desktopError('invalid_settings');
          final CatalogMap validated;
          try {
            validated = candidate.domain('subscriptionFetchOptions', {
              'options': options,
              'requireFallbackHosts': false,
              'deduplicateFallbackHosts': true,
            });
          } on PlatformException catch (error) {
            if (error.code == 'native_unavailable') rethrow;
            throw desktopError('invalid_settings');
          }
          if (validated['schemaVersion'] != 1 ||
              validated['ok'] != true ||
              validated['fallbackHosts'] is! List ||
              validated['fetchOptions'] is! Map ||
              validated['transportValidation'] is! Map) {
            throw desktopError('invalid_settings');
          }
          final hosts = [
            for (final host in validated['fallbackHosts']! as List)
              host is String ? host : throw desktopError('invalid_settings'),
          ];
          final fetchOptions = {
            for (final entry in catalogMap(validated['fetchOptions']).entries)
              entry.key: entry.value is String
                  ? entry.value! as String
                  : throw desktopError('invalid_settings'),
          };
          await _native('validateSubscriptionFetchOptions', {
            'url': source['url'],
            ...catalogMap(validated['transportValidation']),
          });
          candidate.putSource({
            ...source,
            'fallbackHosts': hosts,
            'fetchOptions': fetchOptions,
          });
        case 'resetSubscriptionDeviceID':
          final source = candidate.source(args['id']! as String);
          if (source['url'] == null) throw desktopError('invalid_profile');
          // A random key of the subscription's own; every refresh sends the ID
          // it makes. The next scheduled refresh sends the new one at once:
          // after a device reply the provider may take it.
          candidate.putSource({
            ...source,
            'deviceSalt': desktopID(),
            'nextRefreshAt': candidate.now,
          });
        case 'renameSubscription':
          final source = candidate.source(args['id']! as String);
          final text = (args['name'] as String?)?.trim();
          final name = candidate.display(text);
          if (text != null &&
              text.isNotEmpty &&
              (name == null || name.length > 256))
            throw desktopError('invalid_name');
          candidate.putSource({
            ...source,
            'manualName': name,
            'name':
                name ??
                source['providerName'] ??
                source['importedName'] ??
                (source['url'] == null
                    ? 'Local profiles'
                    : Uri.parse(source['url']! as String).host),
          });
        case 'deleteSubscription':
          candidate.deleteSubscription(
            args['id']! as String,
            policyResolution: policyResolution,
          );
          // Recovery starts from the selected server, so it turns off with it.
          if (candidate.selected == null &&
              _automationConfig['enabled'] == true)
            candidate.data['automation'] = {
              ...catalogMap(candidate.data['automation']),
              'enabled': false,
            };
        case 'updateTunnelSettings':
          // Custom DNS is fields or nothing: anything else, such as text from
          // headless control, would read as no resolvers.
          if (args['customDNS'] case final custom? when custom is! Map) {
            throw desktopError('invalid_settings');
          }
          final settings = TunnelSettings.fromMap(args);
          final plan = _planSettingsRoutes(settings);
          candidate.data['settings'] = settings
              .copyWith(
                includedRoutes: plan.canonicalIncluded,
                excludedRoutes: plan.canonicalExcluded,
              )
              .toMap();
          _validateSettings(candidate);
        case 'updateInboundCredentials':
          final username = args['username'], password = args['password'];
          final controls = RegExp(r'[\x00-\x1f\x7f-\x9f]');
          if (username is! String ||
              password is! String ||
              utf8.encode(username).isEmpty ||
              utf8.encode(username).length > 255 ||
              utf8.encode(password).isEmpty ||
              utf8.encode(password).length > 255 ||
              username.contains(':') ||
              controls.hasMatch(username) ||
              controls.hasMatch(password))
            throw desktopError('invalid_settings');
          candidate.data['inboundCredentials'] = {
            'username': username,
            'password': password,
          };
          candidate.data['settings'] = candidate.settings
              .copyWith(inboundAuthEnabled: true)
              .toMap();
        case 'importRouting':
          candidate.importRouting(
            await _importContent('text', args['content']),
            overwritePolicy: args['overwritePolicy'] == true,
            discardPolicy: args['discardPolicy'] == true,
          );
        case 'updateRoutingProfile':
          final rawContent = await _importContent('text', args['content']);
          if (args['policy'] is Map) {
            final policyMap = catalogMap(args['policy']);
            if (policyDocumentUsesGroups(policyMap) && !_policyGroupsEnabled) {
              throw desktopError('policy_runtime_unsupported');
            }
            if (!_fixedTargetsEnabled) {
              throw desktopError('policy_runtime_unsupported');
            }
            candidate.saveRoutingProfileWithPolicy(
              rawContent,
              updateId: args['id']! as String,
              policy: policyMap,
              overwritePolicy: args['overwritePolicy'] == true,
              discardPolicy: args['discardPolicy'] == true,
            );
          } else {
            candidate.importRouting(
              rawContent,
              update: args['id']! as String,
              overwritePolicy: args['overwritePolicy'] == true,
              discardPolicy: args['discardPolicy'] == true,
            );
            if (candidate.isV2) candidate.bumpRevision();
          }
        case 'createRoutingProfile':
          final rawContent = await _importContent('text', args['content']);
          if (args['policy'] is Map) {
            final policyMap = catalogMap(args['policy']);
            if (policyDocumentUsesGroups(policyMap) && !_policyGroupsEnabled) {
              throw desktopError('policy_runtime_unsupported');
            }
            if (!_fixedTargetsEnabled) {
              throw desktopError('policy_runtime_unsupported');
            }
            createdId = candidate.saveRoutingProfileWithPolicy(
              rawContent,
              asNew: true,
              policy: policyMap,
            )['createdId'] as String?;
          } else {
            createdId = candidate.importRouting(
              rawContent,
              asNew: true,
            );
            if (candidate.isV2) candidate.bumpRevision();
          }
        case 'duplicateRoutingProfile':
          duplicatedId =
              candidate.duplicateRoute(args['id']! as String)['id']! as String;
        case 'deleteRoutingProfile':
          candidate.deleteRoute(args['id']! as String);
        case 'resetRoutingProfile':
          candidate.resetRoute(args['id']! as String);
        case 'setRoutingProfileEnabled':
          if (args['enabled'] is! bool) throw desktopError('invalid_routing');
          candidate.putRoute({
            ...candidate.route(args['id']! as String),
            'enabled': args['enabled'],
          });
        case 'assignRoutingProfile':
          final sourceId =
              candidate.source(args['subscriptionId']! as String)['id']!
                  as String;
          final routeId = args['profileId'] == null
              ? null
              : candidate.route(args['profileId']! as String)['id']! as String;
          // Enabling and assigning run in one transaction so a failed
          // assignment never leaves the profile enabled for other groups.
          if (routeId != null && args['enable'] == true) {
            candidate.putRoute({...candidate.route(routeId), 'enabled': true});
          }
          candidate.assignRouting(sourceId, routeId);
        case 'refreshRoutingGeofiles':
          try {
            await _refreshGeofiles(
              candidate,
              args['id']! as String,
              refresh: true,
              file: args['file'] as String?,
            );
          } on PlatformException catch (error) {
            candidate.geofilesFailed(args['id']! as String, error);
            refreshError = error;
          }
        // Like a geofile refresh, a failed download is recorded on the
        // profile, which keeps the list's last good copy, and reported.
        case 'refreshManagedLists':
          final failure = await candidate.refreshManaged(
            args['id']! as String,
            sourceId: args['sourceId'] as String?,
            proxy: _tunnelFetchProxy(),
          );
          if (failure != null) refreshError = desktopError(failure);
        case 'createPolicyGroup':
          if (!_policyGroupsEnabled) {
            throw desktopError('policy_runtime_unsupported');
          }
          final source = args['group'] is Map ? catalogMap(args['group']) : args;
          final groupName = source['name'];
          final rawMembers = source['members'];
          if (groupName is! String || rawMembers is! List) {
            throw desktopError('policy_invalid');
          }
          final group = candidate.createPolicyGroup(
            name: groupName,
            strategy: source['strategy'] as String? ?? 'select',
            members: catalogList(rawMembers),
            selectedMemberId: source['selectedMemberId'] as String?,
          );
          policyMutationResult = {
            'revision': candidate.revision,
            'group': group,
            'groups': candidate.policyGroupsSnapshot(),
          };
        case 'updatePolicyGroup':
          if (!_policyGroupsEnabled) {
            throw desktopError('policy_runtime_unsupported');
          }
          final source = args['group'] is Map ? catalogMap(args['group']) : args;
          final groupId = args['id'] ?? source['id'];
          if (groupId is! String || groupId.isEmpty) {
            throw desktopError('policy_invalid');
          }
          if (source['members'] != null && source['members'] is! List) {
            throw desktopError('policy_invalid');
          }
          final group = candidate.updatePolicyGroup(
            groupId,
            name: source['name'] as String?,
            strategy: source['strategy'] as String?,
            members: source['members'] is List
                ? catalogList(source['members'])
                : null,
            selectedMemberId: source['selectedMemberId'] as String?,
            clearSelectedMember:
                args['clearSelectedMember'] == true ||
                source['clearSelectedMember'] == true,
          );
          policyMutationResult = {
            'revision': candidate.revision,
            'group': group,
            'groups': candidate.policyGroupsSnapshot(),
          };
        case 'deletePolicyGroup':
          if (!_policyGroupsEnabled) {
            throw desktopError('policy_runtime_unsupported');
          }
          final groupId = args['id'] ?? args['groupId'];
          if (groupId is! String || groupId.isEmpty) {
            throw desktopError('policy_invalid');
          }
          final impact = candidate.deletePolicyGroup(
            groupId,
            resolution: policyResolution,
          );
          policyMutationResult = {
            'revision': candidate.revision,
            'impact': impact,
            'groups': candidate.policyGroupsSnapshot(),
          };
        case 'selectPolicyMember':
          if (!_policyGroupsEnabled) {
            throw desktopError('policy_runtime_unsupported');
          }
          final groupId = args['id'] ?? args['groupId'];
          final memberId = args['memberId'];
          if (groupId is! String ||
              groupId.isEmpty ||
              memberId is! String ||
              memberId.isEmpty) {
            throw desktopError('policy_invalid');
          }
          final group = candidate.selectPolicyMember(groupId, memberId);
          policyMutationResult = {
            'revision': candidate.revision,
            'group': group,
            'groups': candidate.policyGroupsSnapshot(),
          };
        case 'updateRoutingPolicy':
          final routeId = args['id'] ?? args['profileId'];
          if (routeId is! String ||
              routeId.isEmpty ||
              args['policy'] is! Map) {
            throw desktopError('policy_invalid');
          }
          final policyMap = catalogMap(args['policy']);
          if (policyDocumentUsesGroups(policyMap) && !_policyGroupsEnabled) {
            throw desktopError('policy_runtime_unsupported');
          }
          if (!_fixedTargetsEnabled) {
            throw desktopError('policy_runtime_unsupported');
          }
          policyMutationResult = candidate.updateRoutingPolicy(
            routeId,
            policyMap,
          );
        case 'confirmRoutingTarget':
          final List<CatalogMap> confirmations;
          if (args['confirmations'] is List) {
            confirmations = catalogList(args['confirmations']);
          } else if (args['confirmation'] is Map) {
            confirmations = [catalogMap(args['confirmation'])];
          } else if (args['locator'] is Map) {
            confirmations = [copyCatalog(args)];
          } else {
            throw desktopError('policy_invalid');
          }
          policyMutationResult = candidate.confirmRoutingTargets(
            confirmations,
          );
      }
      return switch (method) {
        'createPolicyGroup' ||
        'updatePolicyGroup' ||
        'deletePolicyGroup' ||
        'selectPolicyMember' ||
        'updateRoutingPolicy' ||
        'confirmRoutingTarget' => policyMutationResult ?? const {},
        'importClientProfiles' ||
        'addSubscription' ||
        'refreshSubscription' ||
        'setNodeIPPreference' ||
        'selectProfileGroup' => {
          'subscriptions': candidate.snapshot(),
          'warning': warning,
        },
        'selectNode' => {'subscriptions': candidate.snapshot()},
        'renameSubscription' ||
        'resetSubscriptionDeviceID' ||
        'setNodeFavorite' ||
        'renameNode' ||
        'deleteNode' ||
        'deleteNodes' ||
        'showNode' ||
        'updateNodeConfig' ||
        'deleteSubscription' ||
        'updateSubscriptionFetchOptions' => candidate.snapshot(),
        'updateTunnelSettings' ||
        'updateInboundCredentials' => candidate.settingsSnapshot(),
        'duplicateRoutingProfile' => {
          ...candidate.routingSnapshot(),
          'duplicatedId': duplicatedId,
        },
        'createRoutingProfile' => {
          ...candidate.routingSnapshot(),
          'createdId': createdId,
        },
        _ => candidate.routingSnapshot(),
      };
    },
      isSubscriptionRefresh: () => refreshedSubscription,
      automatic: automatic,
      expectedRevision: expectedRevision,
      journalKind: method,
      journalSubscriptionId: method == 'refreshSubscription'
          ? args['id'] as String?
          : null,
      selectGroupId:
          method == 'selectPolicyMember' && args['id'] is String
          ? args['id']! as String
          : null,
      selectSession: method == 'selectPolicyMember' && args['session'] is String
          ? args['session']! as String
          : null,
      selectExpectedLiveRevision:
          method == 'selectPolicyMember' && args['expectedLiveRevision'] is int
          ? args['expectedLiveRevision']! as int
          : null,
      selectExpectedGroupGeneration:
          method == 'selectPolicyMember' &&
              args['expectedGroupGeneration'] is int
          ? args['expectedGroupGeneration']! as int
          : null,
      selectRequestId:
          method == 'selectPolicyMember' && args['requestId'] is String
          ? args['requestId']! as String
          : null,
    );
    final CatalogMap result;
    try {
      result = await publication;
    } on PlatformException catch (error) {
      // The feed compiled, but its publication failed (the runtime refused
      // it, a restart or the save failed) and the old catalog is back. The
      // failure is recorded on the subscription as any other is (D-9f);
      // only when that cannot be saved does a scheduled refresh wait on its
      // own (_refreshDue).
      if (published case final id?
          when !const {
                'busy',
                'cancelled',
                'policy_revision_conflict',
              }.contains(error.code) &&
              !isPolicyGroupImportRefusal(error)) {
        try {
          await _mutate((candidate) async {
            if (candidate.sources.any((source) => source['id'] == id))
              candidate.refreshFailed(id, error.code, manual: !automatic);
            return {};
          });
        } on Object {
          // The refresh's own failure is reported; unrecorded, a scheduled
          // refresh waits on its own.
        }
      }
      rethrow;
    }
    if (refreshError != null) throw refreshError!;
    // The publication ended the connection intent (D-5): this stops the
    // recovery episode too.
    if (intentEnded) {
      _automation.manualStop();
      _scheduleAutomation();
    }
    // The refresh removed the selected server and selected another; manual
    // and scheduled refreshes both say so, once.
    if (_catalog!.replacedSelection(selectedBeforeRefresh))
      _listener?.call('selected_server_replaced');
    // A refresh that succeeded, scheduled or not, restarts the scheduled one's backoff.
    if (method == 'refreshSubscription') {
      _refreshBackoff.remove('source:${args['id']}');
      // One that needed no review lets the next one that does say so again.
      if (result['warning'] == null) _reviewNoticed.remove(args['id']);
    }
    if (method == 'refreshRoutingGeofiles')
      _refreshBackoff.remove('geo:${args['id']}');
    if (method == 'refreshManagedLists')
      _refreshBackoff.remove('managed:${args['id']}');
    if (method == 'selectNode') result['state'] = _state;
    if (result.containsKey('profiles')) {
      return {
        ..._catalog!.routingSnapshot(),
        if (result['duplicatedId'] case final String id) 'duplicatedId': id,
        if (result['createdId'] case final String id) 'createdId': id,
      };
    }
    return result;
  }

  Future<CatalogMap> _platformRequest(
    String method,
    CatalogMap payload,
  ) async => _platformIO != null
      ? _platformIO(method, payload)
      : await DesktopProxy._platform.invokeMapMethod<String, Object?>(
              method,
              payload,
            ) ??
            {};

  // The core sends lines already filtered and redacted; malformed ones are dropped.
  void _appendLogs(CatalogMap data) {
    for (final line in data['entries'] as List? ?? const []) {
      if (line is! Map ||
          line['time'] is! int ||
          !TunnelSettings.logLevels.contains(line['level']) ||
          line['text'] is! String)
        continue;
      _logs.add({
        'seq': ++_logSeq,
        'time': line['time'],
        'level': line['level'],
        'text': line['text'],
      });
    }
    if (_logs.length > 1000) _logs.removeRange(0, _logs.length - 1000);
  }

  // The core's list, relayed by its tunnel owner on Windows and Linux.
  void _appendConnections(CatalogMap data) {
    final epoch = data['epoch'];
    if (epoch is! int || epoch == 0) return;
    if (epoch != _connectionsEpoch) {
      _connectionsEpoch = epoch;
      _connections.clear();
    }
    for (final item in data['connections'] as List? ?? const []) {
      if (item is! Map || item['key'] is! int || item['seq'] is! int) continue;
      final key = item['key'] as int;
      final entry = catalogMap(item);
      final parsed = RecentConnection.fromMap(entry);
      if (parsed != null && parsed.policyRevision != null) {
        final resolved = _policyRevisionLabels.resolve(parsed);
        if (resolved != null) {
          if (resolved.groupName != null && !entry.containsKey('policyGroupLabel')) {
            entry['policyGroupLabel'] = resolved.groupName;
          }
          if (resolved.memberName != null && !entry.containsKey('policyMemberLabel')) {
            entry['policyMemberLabel'] = resolved.memberName;
          }
          if (resolved.serverName != null && !entry.containsKey('policyServerLabel')) {
            entry['policyServerLabel'] = resolved.serverName;
          }
        }
      }
      _connections.remove(key);
      _connections[key] = entry;
    }
    while (_connections.length > 500) {
      _connections.remove(_connections.keys.first);
    }
  }

  /// Persists format links and a hide-url restriction from a live account
  /// reply, waiting behind any in-flight catalog operation or state transition
  /// and rechecking [id] and [url] on the latest catalog each time.
  Future<void> _persistAccountInfo(
    String id,
    String url,
    CatalogMap reply,
  ) async {
    while (!_disposed && !_storageLost) {
      final catalog = _catalog;
      if (catalog == null || !catalog.copy().learnAccountInfo(id, url, reply)) {
        return;
      }
      if (_operation case final op?) {
        await op.future;
        continue;
      }
      if (_stopping case final stop?) {
        await stop;
        continue;
      }
      if ({'connecting', 'disconnecting'}.contains(_state)) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
        continue;
      }
      try {
        await _mutate((candidate) async {
          candidate.learnAccountInfo(id, url, reply);
          return {};
        });
        return;
      } on PlatformException catch (error) {
        if (error.code == 'busy' || error.code == 'cancelled') continue;
        rethrow;
      }
    }
  }

  CatalogMap _runtimeMetrics() => {
    'schemaVersion': 1,
    'state': _state,
    'backend': _catalog!.settings.xrayTunEnabled ? 'xrayTun' : 'xrayProxy',
    'timestamp': (_metricsAt ?? DateTime.now()).millisecondsSinceEpoch / 1000,
    'metricsAvailable':
        _state == 'connected' &&
        _metricsAt != null &&
        // The core holds back unchanged metrics for up to 10 s at each of its two
        // relays (metricsHeartbeat in Vendor/libXray/cmd/elarni-core/main.go).
        DateTime.now().difference(_metricsAt!).inSeconds < 25,
    'connectedSince': _state == 'connected'
        ? _connectedAt?.millisecondsSinceEpoch
        : null,
    'counters': _state == 'connected' ? _latestMetrics : <String, Object?>{},
    'liveness': _state == 'connected' ? _reportedLiveness : null,
  };
}
