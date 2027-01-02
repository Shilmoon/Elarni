part of 'elarni_app.dart';

typedef TrafficSample = ({num down, num up, DateTime at});
typedef TrafficSpeed = ({double down, double up});

/// Computes the next traffic baseline and download/upload speeds (bytes/s).
/// A missing counter resets both baseline and speed; the first sample, a
/// non-advancing timestamp, or a decreased counter (core restart) updates
/// the baseline and returns `null` speed.
({TrafficSample? sample, TrafficSpeed? rate}) computeTrafficRate(
  TrafficSample? previous, {
  required num? down,
  required num? up,
  required DateTime at,
}) {
  if (down == null || up == null) return (sample: null, rate: null);
  final next = (down: down, up: up, at: at);
  final seconds = previous == null
      ? 0
      : at.difference(previous.at).inMicroseconds /
            Duration.microsecondsPerSecond;
  final rate =
      previous != null &&
          seconds > 0 &&
          down >= previous.down &&
          up >= previous.up
      ? (down: (down - previous.down) / seconds, up: (up - previous.up) / seconds)
      : null;
  return (sample: next, rate: rate);
}

extension _HomeController on _ElarniHomeState {
  Future<void> _load({bool pingOnLoad = false}) async {
    await Future.wait(<Future<void>>[
      _refreshState(),
      _refreshSubscriptions(),
      _refreshRouting(),
      _refreshSettings(),
      _refreshSystemInfo(),
      _refreshAutomation(),
      _refreshPolicyState(),
    ]);
    _firstLoaded = true;
    _captureCurrentPolicyRevisionLabels();
    if (_state == TunnelState.connected) {
      unawaited(_refreshLivePolicyGroups());
    }
    _followDirectSources();
    if (mounted && _connectAfterLoad) {
      _connectAfterLoad = false;
      if (_canConnect) unawaited(_connect());
    }
    if (mounted && pingOnLoad)
      await _pingAllNodes(report: false, only: _openServerIds());
  }

  void _recordIssue(ConnectionIssue issue) {
    _message = issue.description;
    // A repeated issue keeps one line, in its latest words: a local port
    // failure names the port that fails now.
    if (_recentIssues.lastOrNull?.code == issue.code) {
      _recentIssues.last = issue;
    } else {
      _recentIssues.add(issue);
      if (_recentIssues.length > 8) _recentIssues.removeAt(0);
    }
    // Every storage failure shares one support code; the core says which.
    if (issue.code == 'storage_unavailable') _checkStorage();
    if (issue.code == 'internet_blocked')
      _messageAction = (
        message: issue.description,
        label: l10n.liftBlock,
        onPressed: _repairTunnel,
      );
  }

  /// Notes the local port failure [error] names, which the window's own
  /// operation says, so recovery's status does not say it again.
  void _saidListener(Object error) {
    if (error is PlatformException && error.code == 'listener_unavailable')
      _listenerSaid = (port: error.details, reason: error.message);
  }

  /// A connection that came up, or one that was stopped, ends a local port's
  /// streak: that port failing again later is said again.
  void _noteTunnelState(TunnelState state) {
    if ((state == TunnelState.disconnected || state == TunnelState.prepared) &&
        _probePath != null) {
      _applyAutomation({..._automation}..remove('core'));
    }
    if (state == TunnelState.connected || state == TunnelState.disconnected)
      _listenerSaid = null;
  }

  /// Whether [error] says the saved catalog could not be read or saved; then
  /// the backend (the desktop core, or macOS's own) is asked why, which words
  /// the message.
  bool _storageFailed(Object error) {
    if (error is! PlatformException ||
        supportIssueCode(error.code) != 'storage_unavailable')
      return false;
    _checkStorage(error.code);
    return true;
  }

  // Each failed load asks once, not once per page it failed for.
  void _checkStorage([String? failed]) {
    _storageCheck ??= _refreshStorage(
      failed: failed,
    ).whenComplete(() => _storageCheck = null);
  }

  /// Asks the backend why its catalog did not load, shows that failure's
  /// text, with Reset where it applies, and returns its code; null once the
  /// catalog loads. [failed] is the code a command just failed with.
  Future<String?> _refreshStorage({String? failed}) async {
    var status = const <String, Object?>{};
    try {
      status = await widget.tunnelControl.storageStatus();
    } on Object {
      // The failure's own code still says what happened.
    }
    if (!mounted) return null;
    final code = status['code'] is String ? status['code'] as String : failed;
    final resettable = code != null && status['resettable'] == true;
    _set(() {
      _storageResettable = resettable;
      if (code == null) return;
      final text = ConnectionIssue.forCode(code).description;
      _message = text;
      _messageAction = resettable
          ? (message: text, label: l10n.reset, onPressed: _resetStorage)
          : null;
    });
    return code;
  }

  // The backend keeps the unreadable file beside the new, empty catalog.
  Future<void> _resetStorage() async {
    if (_busy) return;
    final confirmed = await _showEditorDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        constraints: const BoxConstraints(minWidth: 280, maxWidth: 508),
        title: Text(l10n.resetElarniQuestion),
        content: SizedBox(width: 460, child: Text(l10n.resetElarniBody)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(l10n.cancel),
          ),
          ElarniDangerButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(l10n.reset),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted || _busy) return;
    _set(() {
      _busy = true;
      _message = null;
    });
    try {
      await widget.tunnelControl.resetStorage();
      if (!mounted) return;
      _set(() {
        _busy = false;
        _storageResettable = false;
      });
      await _load();
      if (mounted) _set(() => _message = l10n.elarniWasReset);
    } on Object catch (error) {
        _set(() {
          _busy = false;
          _recordIssue(ConnectionIssue.from(error));
        });
    } finally {
      if (mounted && _busy) _set(() => _busy = false);
    }
  }

  void _applyAutomation(Map<String, Object?> value) {
    final old = _probePath;
    _automation = value;
    final next = _probePath;
    if (old != next) {
      _healthRun++;
      _health = 'unknown';
      _healthAt = null;
      for (final id in [old?.$1, next?.$1]) {
        _pingResults.remove(id);
        _pingUnavailable.remove(id);
        _exitResults.remove(id);
        _exitProblems.remove(id);
      }
    }
  }

  bool _obsoleteProbe(Object error) =>
      error is PlatformException &&
      const {
        'cancelled',
        'operation_cancelled',
        'automation_staleContext',
        'stale_probe',
        'probe_cancelled',
        'probe_network_changed',
        'probe_scheduler_closed',
        'probe_busy',
        'probe_rate_limited',
        'probe_queue_timeout',
        'policy_session_changed',
      }.contains(error.code);

  Future<void> _refreshAutomation() async {
    final revision = _stateRevision;
    try {
      final value = await widget.tunnelControl.automationStatus();
      if (!mounted || revision != _stateRevision) return;
      final previous = _automation;
      final changed = value['status'] != previous['status'];
      // The age grows every poll; the page shows only whether it is under 90 s.
      Map<String, Object?> shown(Map<String, Object?> status) => {
        ...status,
        'healthAgeSeconds': switch (status['healthAgeSeconds']) {
          final num age => age < 90,
          _ => null,
        },
      };
      if (!_sameJson(shown(value), shown(_automation))) {
        _set(() => _applyAutomation(value));
      }
      // A connect the window did not start (a saved connection, recovery)
      // failed on a local port; only this status says which one and why.
      // Recovery retries it, so the window says so when the port or why
      // first shows, not at every retry, nor after its own Connect said it.
      if (value['listener'] case final Map listener) {
        final failure = (port: listener['port'], reason: listener['reason']);
        if (failure != _listenerSaid) {
          _listenerSaid = failure;
          _set(
            () => _recordIssue(
              ConnectionIssue.listenerPort(failure.port, failure.reason),
            ),
          );
        }
      }
      if (changed && value['status'] == 'selected')
        await _refreshSubscriptions();
    } on Object {
      // Failure to read recovery settings is not proof of connection failure.
      if (mounted && revision == _stateRevision) _set(() => _applyAutomation({}));
    }
  }

  Future<void> _configureRecovery() async {
    await _refreshAutomation();
    final node = _selectedNode;
    if (!mounted || node == null) return;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => ConnectionRecoveryDialog(
        groups: _subscriptions.subscriptions,
        selectedId: node.id,
        snapshot: _automation,
        save: (configuration) async {
          final result = await widget.tunnelControl.configureAutomation(
            configuration,
          );
          if (mounted) _set(() => _applyAutomation(result));
        },
      ),
    );
  }

  Future<void> _checkConnection() async {
    final node = _runningNode;
    if (_busy ||
        node == null ||
        !_stateAvailable ||
        _state != TunnelState.connected ||
        (_health == 'checking' && _healthNodeId == node.id))
      return;
    final run = ++_healthRun;
    _set(() {
      _health = 'checking';
      _healthNodeId = node.id;
      _healthRevision = node.revision;
      _healthAt = null;
    });
    try {
      final result = await widget.tunnelControl.pingNode(
        node.id,
        protocol: 'activeProxy',
        method: 'GET',
        mode: 'default',
        timeout: _pingTimeout,
        url: _pingURL.text.trim(),
        expectedStatus: _expectedStatus,
        expectedBody: _pingExpectedBody.text,
      );
      if (mounted &&
          run == _healthRun &&
          _runningNode?.id == node.id &&
          _runningNode?.revision == node.revision &&
          _stateAvailable &&
          _state == TunnelState.connected) {
        _set(() {
          final compatible =
              result.nodeId == node.id &&
              (result.configurationRevision == null ||
                  result.configurationRevision == node.revision);
          // The check names no outbound: Direct or another server may have
          // answered it, so it verifies no DNS tunnel.
          _health = compatible
              ? (result.status != 'success'
                    ? 'failed'
                    : node.dnsTunnel
                    ? 'unverified'
                    : 'passed')
              : 'unknown';
          _healthAt = compatible
              ? DateTime.fromMillisecondsSinceEpoch(
                  (result.timestamp * 1000).round(),
                )
              : null;
        });
      }
    } on Object catch (error) {
      if (mounted && run == _healthRun)
        _set(() {
          if (_obsoleteProbe(error)) {
            _health = 'unknown';
            _healthAt = null;
            return;
          }
          final code = error is PlatformException ? error.code : null;
          // The backend refused a check of a DNS tunnel that would have named
          // no outbound: that is neither a failure nor a pass.
          if (code == 'unsupported_ping_method' && node.dnsTunnel) {
            _health = 'unverified';
            _healthAt = null;
            return;
          }
          final unavailable = code == 'automation_unsupportedPolicy';
          _health = unavailable ? 'unavailable' : 'failed';
          _healthAt = unavailable ? null : DateTime.now();
          _recordIssue(ConnectionIssue.from(error));
        });
    }
  }

  Future<void> _exportDiagnostics() async {
    try {
      await widget.tunnelControl.exportEvidence(
        issueCodes: _recentIssues.map((issue) => issue.code).toList(),
      );
    } on Object catch (error) {
      if (error is PlatformException &&
          const {'cancelled', 'operation_cancelled'}.contains(error.code))
        return;
        _set(
          () => _recordIssue(
            ConnectionIssue(
              'export_failed',
              l10n.diagnosticsNotSaved,
              l10n.chooseWritableLocation,
            ),
          ),
        );
    }
  }

  // The log view saves its level; reload so a later settings save keeps it.
  Future<void> _openLogs() async {
    await showLogsDialog(context, widget.tunnelControl);
    if (mounted) await _refreshSettings();
  }

  Future<void> _markRecording() async {
    try {
      await widget.tunnelControl.markRecording();
      final now = DateTime.now();
      final time = [
        now.hour,
        now.minute,
        now.second,
      ].map((part) => '$part'.padLeft(2, '0')).join(':');
      if (mounted) _set(() => _message = l10n.problemMarkedAt(time));
    } on Object {
      if (mounted) _set(() => _message = l10n.markNotSaved);
    }
  }

  Future<void> _exportRecording() async {
    try {
      await widget.tunnelControl.exportRecording();
      if (mounted) _set(() => _message = l10n.recordingSaved);
    } on Object catch (error) {
      final code = error is PlatformException ? error.code : '';
      if (const {'cancelled', 'operation_cancelled'}.contains(code)) return;
        _set(
          () => _message = code == 'recording_empty'
              ? l10n.recordingEmpty
              : l10n.recordingNotSaved,
        );
    }
  }

  /// Reads the settings again. A failure is said over the page unless
  /// [quiet], whose caller says it where the edit is.
  Future<void> _refreshSettings({bool quiet = false}) async {
    try {
      final value = await widget.tunnelControl.tunnelSettings();
      if (mounted) {
        _set(() {
          _settings = value;
          _settingsLoaded = true;
          _dropSavedRouteChecks();
        });
        _configureMonitoring();
        await _loadInboundLogin();
      }
    } on Object catch (error) {
      if (mounted && !_storageFailed(error) && !quiet) {
        _set(() => _message = l10n.tunnelSettingsNotLoaded);
      }
    }
  }

  Future<void> _loadInboundLogin() async {
    var value = const <String, String>{};
    if (_settings.inboundCredentialsConfigured) {
      try {
        value = await widget.tunnelControl.inboundCredentials();
      } on Object {
        // The row then offers Set; saving new credentials still works.
      }
    }
    if (mounted && !mapEquals(value, _inboundLogin))
      _set(() => _inboundLogin = value);
  }

  // Only Windows and Linux have a local-proxy mode; with the VPN on, the
  // listeners always need a login, and System proxy mode forces auth off.
  bool get _openLocalProxy =>
      widget.desktopCore &&
      _settingsLoaded &&
      !_settings.xrayTunEnabled &&
      !_settings.systemProxy &&
      !_settings.inboundAuthEnabled;

  // Only while it blocks: the connection failed and the guard, or on macOS
  // the kill switch at Standard or Strict, keeps traffic from leaving outside
  // the tunnel. In System proxy mode the OS proxy stays on the closed listener.
  bool get _blockingWithoutVPN =>
      _stateAvailable &&
      _state == TunnelState.failed &&
      (widget.desktopCore
          ? (_settings.xrayTunEnabled || _settings.systemProxy) &&
                _settings.blockWithoutVPN
          : _settings.killSwitchLevel != KillSwitchLevel.off);

  /// Saves the macOS kill switch at [level], as its switch saved it.
  void _saveKillSwitchLevel(KillSwitchLevel level) {
    final next = _settings.withKillSwitchLevel(level);
    if (next.routeEnforcementError case final error?) {
      _set(() => _message = routeEnforcementText(error));
    } else {
      unawaited(_saveSettings(next));
    }
  }

  /// macOS under Strict or Standard: asks where traffic goes Direct when what
  /// the answer depends on changed, surfaces Standard-mode info on Routing
  /// Overview, and offers the one-time Strict popup only in Strict mode.
  void _followDirectSources() {
    if (!mounted || widget.desktopCore || !_firstLoaded) return;
    if (_settings.killSwitchLevel == KillSwitchLevel.off) {
      if (_directSourcesAsked != null) {
        _directSourcesRun++;
        _set(() {
          _directSources = null;
          _directSourcesAsked = _directSourcesFor = null;
        });
      }
      return;
    }
    final inputs = (_settings, _subscriptions, _routing);
    final asked = _directSourcesAsked;
    if (asked != null && _sameDirectInputs(asked, inputs)) {
      _offerStrictNotice();
      return;
    }
    _directSourcesAsked = inputs;
    final run = ++_directSourcesRun;
    unawaited(() async {
      List<DirectSource>? answer;
      try {
        answer = await widget.tunnelControl.directSources();
      } on Object {
        // Not known: no warning.
      }
      if (!mounted || run != _directSourcesRun) return;
      _set(() {
        _directSources = answer;
        _directSourcesFor = inputs;
      });
    }());
  }

  /// Asks where the selected server's own configuration sends the rest, for
  /// the Routing page's last step.
  void _followServerRest() {
    if (!mounted) return;
    final node = _selectedNode;
    final asked = node == null || !node.serverRouting
        ? null
        : (node.id, node.revision);
    if (asked == _serverRestAsked) return;
    _serverRestAsked = asked;
    if (asked == null) return;
    unawaited(() async {
      final direct = await widget.tunnelControl.serverRestDirect(asked.$1);
      if (!direct || !mounted || _serverRestAsked != asked) return;
      _set(() => _serverRestDirect = asked);
    }());
  }

  // Periodic reads give new objects: equal values ask nothing.
  static bool _sameDirectInputs(_DirectInputs a, _DirectInputs b) =>
      (identical(a.$1, b.$1) || _sameJson(a.$1.toMap(), b.$1.toMap())) &&
      (identical(a.$2, b.$2) ||
          a.$2.signature != null && a.$2.signature == b.$2.signature) &&
      identical(a.$3, b.$3);

  /// Strict blocks what goes Direct: says from where, with the change to
  /// Standard. Null while nothing is known to go Direct.
  Widget? _strictDirectWarning() {
    final sources = _directSources;
    if (widget.desktopCore ||
        _settings.killSwitchLevel != KillSwitchLevel.strict ||
        sources == null ||
        sources.isEmpty) {
      return null;
    }
    final brightness = Theme.of(context).brightness;
    final userNames = [
      for (final s in sources)
        if (s.id != DirectSourceId.profileOwn) directSourceNames([s]),
    ];
    final profileOwn = [
      for (final s in sources)
        if (s.id == DirectSourceId.profileOwn) directSourceNames([s]),
    ];
    final showBreakdown =
        profileOwn.isNotEmpty || hasPossibleDirectSource(sources);
    return Column(
      key: const Key('strict-direct-warning'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        DetailNotice(
          icon: CupertinoIcons.exclamationmark_triangle,
          title: l10n.strictDirectWarningTitle,
          body: l10n.strictDirectWarningBody(directSourceNames(sources)),
          warning: true,
          action: OutlinedButton(
            onPressed: _busy
                ? null
                : () => _saveKillSwitchLevel(KillSwitchLevel.standard),
            child: Text(l10n.switchToStandard),
          ),
        ),
        if (showBreakdown)
          Padding(
            padding: const EdgeInsets.only(top: 4, left: 12, right: 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (userNames.isNotEmpty)
                  Text(
                    '${l10n.directSourcesUserLabel}: ${userNames.join(', ')}',
                    key: const Key('strict-direct-user-sources'),
                    style: TextStyle(
                      fontSize: 12,
                      color: ElarniPalette.secondary.of(brightness),
                    ),
                  ),
                if (profileOwn.isNotEmpty)
                  Text(
                    '${l10n.directSourcesProfileOwnLabel}: ${profileOwn.join(', ')}',
                    key: const Key('strict-direct-profile-own'),
                    style: TextStyle(
                      fontSize: 12,
                      color: ElarniPalette.secondary.of(brightness),
                    ),
                  ),
                if (hasPossibleDirectSource(sources))
                  Text(
                    l10n.directSourcesPossibleLoopbackNote,
                    key: const Key('strict-direct-possible-note'),
                    style: TextStyle(
                      fontSize: 12,
                      color: ElarniPalette.secondary.of(brightness),
                    ),
                  ),
              ],
            ),
          ),
      ],
    );
  }

  /// Says once, over the window, that Strict blocks what goes Direct: for
  /// those who had the kill switch on before its levels. Remembered once it
  /// is on screen; while the answer is not known, the window is hidden or
  /// another dialog is over the page, it waits and is offered every second.
  void _offerStrictNotice() {
    final sources = _directSources;
    if (_settings.killSwitchLevel != KillSwitchLevel.strict ||
        _strictNoticeOpen ||
        _busy ||
        !_windowShown ||
        sources == null ||
        sources.isEmpty ||
        !identical(_directSourcesAsked, _directSourcesFor) ||
        !widget.desktop.available ||
        widget.desktop.strictDirectNoticeShown ||
        ModalRoute.of(context)?.isCurrent != true) {
      return;
    }
    _strictNoticeOpen = true;
    final choice = showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.strictDirectWarningTitle),
        content: Text(l10n.strictDirectWarningBody(directSourceNames(sources))),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(l10n.notNow),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(l10n.switchToStandard),
          ),
        ],
      ),
    );
    WidgetsBinding.instance.addPostFrameCallback(
      (_) => unawaited(widget.desktop.rememberStrictDirectNotice()),
    );
    unawaited(
      choice.then((standard) {
        _strictNoticeOpen = false;
        if (standard == true &&
            mounted &&
            _settings.killSwitchLevel == KillSwitchLevel.strict) {
          _saveKillSwitchLevel(KillSwitchLevel.standard);
        }
      }),
    );
  }

  Future<void> _allowAppsWithoutLogin() async {
    final ports = _settings.httpInboundEnabled
        ? l10n.portsPair(_settings.socksPort, _settings.httpPort)
        : l10n.portSingle(_settings.socksPort);
    final allow = await _confirm(
      l10n.allowAppsWithoutLogin,
      Text(l10n.allowWithoutLoginBody(ports)),
      l10n.allowWithoutLogin,
    );
    if (allow == true && mounted)
      await _saveSettings(
        _settings.copyWith(inboundAuthEnabled: false, allowLAN: false),
      );
  }

  // Without a saved login, a random one is generated, as on a fresh install.
  Future<void> _requireLogin() async {
    if (_settings.inboundCredentialsConfigured) {
      await _saveSettings(_settings.copyWith(inboundAuthEnabled: true));
      return;
    }
    final random = Random.secure();
    String token() => [
      for (var i = 0; i < 16; i++)
        random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ].join();
    await _saveInboundCredentials(token(), token());
  }

  // A launch at login turned on starts with the window unless [launchHidden].
  Future<void> _refreshSystemInfo({
    bool? launchAtLogin,
    bool launchHidden = false,
    bool? vpnService,
    bool? bootBlock,
  }) async {
    if (_systemBusy) return;
    _set(() {
      _systemBusy = true;
      _systemError = null;
    });
    try {
      final value = vpnService != null
          ? {
              ..._systemInfo,
              ...await widget.tunnelControl.setVPNService(vpnService),
            }
          : bootBlock != null
          ? {
              ..._systemInfo,
              ...await widget.tunnelControl.setBootBlock(bootBlock),
            }
          : launchAtLogin == null
          ? await widget.tunnelControl.systemInfo()
          : {
              ..._systemInfo,
              ...await widget.tunnelControl.setLaunchAtLogin(
                launchAtLogin,
                hidden: launchHidden,
              ),
            };
      if (mounted) {
        _set(() => _systemInfo = value);
        final version = value['appVersion'];
        widget.desktop.appVersion = version is String ? version : null;
      }
    } on PlatformException catch (error) {
        _set(() {
          // Native messages are English: only a code without text shows one.
          _systemError =
              failureText(error.code) ??
              error.message ??
              l10n.systemSettingsNotLoaded;
          if (error.details is Map) {
            _systemInfo = {
              ..._systemInfo,
              ...Map<String, Object?>.from(error.details as Map),
            };
          }
        });
      if (mounted) _storageFailed(error);
    } on Object {
      if (mounted) _set(() => _systemError = l10n.systemInfoUnavailable);
    } finally {
      if (mounted) _set(() => _systemBusy = false);
    }
  }

  Future<void> _refreshRouteTable() async {
    if (_routesBusy) return;
    _set(() {
      _routesBusy = true;
      _routesError = null;
    });
    try {
      final value = await widget.tunnelControl.routeTable();
      if (mounted) _set(() => _routeTable = value['table'] as String?);
    } on Object {
      if (mounted) _set(() => _routesError = l10n.routeTableUnreadable);
    } finally {
      if (mounted) _set(() => _routesBusy = false);
    }
  }

  Future<void> _saveDesktop(Future<void> update) async {
    try {
      await update;
    } on Object {
      /* The desktop owner publishes its fixed error beside the controls. */
    }
  }

  Future<void> _pingNode(String nodeId) async {
    if (_pingControlsDisabled) return;
    if (_pingProtocol == 'icmp' && !await _confirmICMP()) return;
    if (!mounted || _pingControlsDisabled) return;
    final exclusive = _pingProtocol == 'icmp';
    _set(() {
      if (exclusive) _busy = true;
      _pinging = true;
      _pingPending.add(nodeId);
      _message = null;
      _pingResults.remove(nodeId);
      _pingUnavailable.remove(nodeId);
      _pingSkipped.remove(nodeId);
    });
    final run = ++_pingRun, path = _probePathFor(nodeId);
    final revision = _findNode(nodeId)?.revision;
    try {
      final result = await _measureNode(nodeId);
      if (mounted && run == _pingRun) {
        _set(() {
          _pingResults[nodeId] = result;
          _pingUnavailable.remove(nodeId);
        });
      }
    } on Object catch (error) {
      if (path != _probePathFor(nodeId) ||
          revision != _findNode(nodeId)?.revision ||
          _obsoleteProbe(error))
        return;
      if (mounted && run == _pingRun) {
        _set(() {
          if (_skippedProbe(error)) {
            _pingSkipped.add(nodeId);
          } else if (pingFailureFor(error, DateTime.now())
              case final failure?) {
            _pingUnavailable[nodeId] = failure;
          }
          _message = switch (error is PlatformException ? error.code : null) {
            'unsupported_ping_method' =>
              _findNode(nodeId)?.dnsTunnel == true
                  ? l10n.pingDnsTunnelUnsupported
                  : l10n.pingDirectTcpUnsupported,
            'disconnect_to_test' => l10n.pingNeedsDisconnect,
            'unavailableProbePath' => l10n.pingIcmpUnavailable,
            'icmp_failed_restored' => l10n.pingIcmpNoReplyRestored,
            'icmp_restore_failed' => l10n.pingIcmpRestoreFailed,
            _ => l10n.pingFailedForNode,
          };
        });
      }
    } finally {
      if (exclusive) await _refreshState();
      if (mounted) {
        _set(() {
          _pingPending.remove(nodeId);
          _pinging = _pingCancelled = false;
          if (exclusive) _busy = false;
        });
        _pingQueuedServers();
      }
    }
  }

  /// Ends the running test without asking the backend: its late results are
  /// ignored, and no server is shown as being tested.
  void _cancelPings() {
    if (!_pinging || _busy) return;
    _set(() {
      _pingRun++;
      _pinging = false;
      _pingCancelled = true;
      _pingPending.clear();
      _pingQueued.clear();
    });
  }

  // macOS refuses what its tunnel would answer itself while connected.
  bool _skippedProbe(Object error) =>
      error is PlatformException &&
      const {
        'unsupported_ping_method',
        'disconnect_to_test',
      }.contains(error.code);

  // The core accepts only a successful status, so a cleared or bad field
  // falls back to the default check instead of failing every server.
  int get _expectedStatus {
    final status = int.tryParse(_pingExpectedStatus.text.trim());
    return status != null && status >= 200 && status <= 299 ? status : 204;
  }

  Future<PingResult> _measureNode(
    String nodeId, {
    int? timeout,
    bool bulk = false,
  }) async {
    final node = _findNode(nodeId);
    if (node == null) throw PlatformException(code: 'stale_probe');
    final protocol = _pingProtocol;
    final path = _probePathFor(nodeId);
    final result = await widget.tunnelControl.pingNode(
      nodeId,
      protocol: _pingProtocol,
      method: _pingMethod,
      mode: _pingMode,
      timeout: timeout ?? _pingTimeout,
      url: _pingURL.text.trim(),
      expectedStatus: _expectedStatus,
      expectedBody: _pingExpectedBody.text,
      bulk: bulk && (widget.windows || widget.linux),
    );
    if (path != _probePathFor(nodeId) ||
        _findNode(nodeId)?.revision != node.revision ||
        result.nodeId != nodeId ||
        (result.configurationRevision != null &&
            result.configurationRevision != node.revision))
      throw PlatformException(code: 'stale_probe');
    return PingResult(
      nodeId: nodeId,
      status: result.status,
      latencyMs: result.latencyMs,
      timestamp: result.timestamp,
      configurationRevision: node.revision,
      protocol: result.protocol ?? protocol,
    );
  }

  SubscriptionNode? _findNode(String id) {
    if (!identical(_indexedSubscriptions, _subscriptions)) {
      final nodes = <String, SubscriptionNode>{};
      for (final group in _subscriptions.subscriptions)
        for (final node in group.nodes) nodes.putIfAbsent(node.id, () => node);
      _indexedSubscriptions = _subscriptions;
      _nodesById = nodes;
    }
    return _nodesById[id];
  }

  bool _probeFresh(PingResult result) =>
      probeFresh(result, _findNode(result.nodeId)?.revision, DateTime.now());

  /// Whether a server's result is older than five minutes, or it has none and was not just tried.
  bool _pingStale(String id) {
    if (_pingPending.contains(id)) return false;
    final result = _pingResults[id];
    if (result != null) return !_probeFresh(result);
    final tried = _pingTriedAt[id];
    return tried == null ||
        DateTime.now().millisecondsSinceEpoch / 1000 - tried >=
            probeFreshness.inSeconds;
  }

  /// Opening a group tests its stale servers, after any test already running.
  void _pingOpened(Iterable<SubscriptionNode> nodes) {
    final stale = [
      for (final node in nodes)
        if (node.isVPN && _pingStale(node.id)) node.id,
    ];
    if (stale.isEmpty) return;
    if (_pingControlsDisabled) {
      _pingQueued.addAll(stale);
    } else {
      unawaited(_pingAllNodes(report: false, only: stale));
    }
  }

  void _pingQueuedServers() {
    if (_pingControlsDisabled || _pingQueued.isEmpty) return;
    final stale = _pingQueued.where(_pingStale).toList();
    _pingQueued.clear();
    if (stale.isNotEmpty) unawaited(_pingAllNodes(report: false, only: stale));
  }

  Future<void> _pingAllNodes({
    bool report = true,
    String? subscriptionId,
    Iterable<String>? only,
  }) async {
    if (_pingControlsDisabled || _pingProtocol == 'icmp') return;
    final wanted = only?.toSet();
    final nodeIds = <String>[
      for (final group in _subscriptions.subscriptions)
        if (subscriptionId == null || group.id == subscriptionId)
          for (final node in group.nodes.where((node) => node.isVPN))
            if (wanted == null || wanted.contains(node.id)) node.id,
    ];
    if (nodeIds.isEmpty) return;
    final run = ++_pingRun;
    final now = DateTime.now().millisecondsSinceEpoch / 1000;
    _set(() {
      _pinging = true;
      if (report) _message = null;
      for (final id in nodeIds) {
        _pingTriedAt[id] = now;
      }
      if (subscriptionId == null && wanted == null) {
        _pingResults.clear();
        _pingUnavailable.clear();
        _pingSkipped.clear();
      } else {
        for (final id in nodeIds) {
          _pingResults.remove(id);
          _pingUnavailable.remove(id);
          _pingSkipped.remove(id);
        }
      }
      _pingPending.addAll(nodeIds);
    });
    final settled = <String>{};
    // Cap concurrent probes and space starts that share an address or a name
    // their handshakes send. The stored test type can load during the batch,
    // so a server's keys are those of the type its own test has.
    final queues = {for (final id in nodeIds) id: _findNode(id)};
    Set<String> keysOf(SubscriptionNode? node) =>
        node?.keysOfProbe(_pingProtocol) ?? const {};
    final busy = <String, int>{};
    // While connected, the core of Windows and Linux lets 8 tests run at a
    // time; tests queued behind them would run out their 7 s bound.
    final coreLimited =
        (widget.windows || widget.linux) &&
        !{TunnelState.disconnected, TunnelState.prepared}.contains(_state);
    final places = coreLimited ? 8 : 32;
    // A test without an answer after a second, of a server that is most
    // likely dead, leaves its place to the next one and runs on. A proxy test
    // on a Mac is a process of its own, so there it keeps the place.
    int mostRunning() =>
        coreLimited ||
            !widget.windows && !widget.linux && _pingProtocol != 'tcp'
        ? places
        : 96;
    var running = 0;
    final again = <String>{};
    var listed = _subscriptions;
    var needsDisconnect = false;
    Completer<void>? freed;
    void wakeWorkers() {
      final released = freed;
      freed = null;
      released?.complete();
    }

    Future<void> test(String nodeId, Set<String> lanes) async {
      final bound = _pingTimeout.clamp(5, 7);
      final isProxy =
          _pingProtocol == 'proxy' || _pingProtocol == 'activeProxy';
      final bulkTimeout = isProxy && _pingMode == 'double'
          ? Duration(seconds: max(7, bound + 1))
          : isProxy && bound == 7
          ? const Duration(seconds: 7, milliseconds: 500)
          : const Duration(seconds: 7);
      final watch = Stopwatch()..start();
      final path = _probePathFor(nodeId);
      final revision = _findNode(nodeId)?.revision;
      try {
        final result = await _measureNode(
          nodeId,
          timeout: bound,
          bulk: true,
        ).timeout(bulkTimeout);
        if (mounted && run == _pingRun) {
          _set(() {
            settled.add(nodeId);
            _pingResults[nodeId] = result;
          });
        }
      } on Object catch (error) {
        final node = _findNode(nodeId);
        final altered = revision != node?.revision;
        if (node != null &&
            (altered ||
                error is PlatformException &&
                    const {
                      'cancelled',
                      'operation_cancelled',
                    }.contains(error.code)) &&
            again.add(nodeId)) {
          // A change ended it: it runs once more, on what the server is now.
          queues[nodeId] = node;
        } else if (path != _probePathFor(nodeId) ||
            altered ||
            _obsoleteProbe(error)) {
          settled.add(nodeId);
        } else if (mounted && run == _pingRun) {
          _set(() {
            if (_skippedProbe(error)) {
              _pingSkipped.add(nodeId);
              needsDisconnect |=
                  (error as PlatformException).code == 'disconnect_to_test';
            } else if (pingFailureFor(
                  error,
                  DateTime.now(),
                  // Under a longer timeout of the user's, a test that ran
                  // out the bound was cut short, not given that timeout.
                  cutShort:
                      _pingTimeout > bound &&
                      (error is TimeoutException ||
                          watch.elapsed >= Duration(seconds: bound)),
                )
                case final failure?) {
              settled.add(nodeId);
              _pingUnavailable[nodeId] = failure;
            }
          });
        }
      } finally {
        for (final key in lanes) {
          busy[key] = busy[key]! - 1;
        }
        if (mounted && run == _pingRun && !queues.containsKey(nodeId)) {
          _set(() => _pingPending.remove(nodeId));
        }
      }
    }

    Future<void> worker() async {
      // The last ones stay for a test that has to run again.
      while (mounted && (running > 0 || run == _pingRun && queues.isNotEmpty)) {
        if (!identical(listed, _subscriptions)) {
          listed = _subscriptions;
          for (final id in queues.keys.toList()) {
            final node = _findNode(id);
            if (node == null) {
              queues.remove(id);
              settled.add(id);
            } else {
              queues[id] = node;
            }
          }
        }
        final next = run != _pingRun || _busy || running >= mostRunning()
            ? null
            : queues.entries
                  .where(
                    (candidate) => keysOf(candidate.value).every(
                      (key) =>
                          (busy[key] ?? 0) < 2 &&
                          !_probeStartHolds.containsKey(key),
                    ),
                  )
                  .firstOrNull;
        if (next == null) {
          if (queues.isEmpty && running == 0) continue;
          await (freed ??= Completer<void>()).future;
          continue;
        }
        final nodeId = next.key;
        final lanes = keysOf(queues.remove(nodeId));
        for (final key in lanes) {
          busy[key] = (busy[key] ?? 0) + 1;
          _probeStartHolds[key]?.cancel();
          _probeStartHolds[key] = Timer(const Duration(milliseconds: 500), () {
            _probeStartHolds.remove(key);
            for (final wake in [..._probeHoldWaiters]) {
              wake();
            }
          });
        }
        final place = Completer<void>();
        // One that runs again may be a process of its own, as on a Mac.
        final leaves = mostRunning() == places || again.contains(nodeId)
            ? null
            : Timer(const Duration(seconds: 1), place.complete);
        running++;
        unawaited(
          test(nodeId, lanes).whenComplete(() {
            leaves?.cancel();
            if (!place.isCompleted) place.complete();
            running--;
            wakeWorkers();
          }),
        );
        await place.future;
        // Let input and result frames run before preparing another node.
        await Future<void>.delayed(Duration.zero);
      }
    }

    _probeHoldWaiters.add(wakeWorkers);
    try {
      await Future.wait(
        List.generate(nodeIds.length.clamp(0, places), (_) => worker()),
      );
      if (mounted && run == _pingRun) {
        _set(() {
          // A finished result cleared by a move stays clear.
          final at = DateTime.now();
          for (final id in nodeIds) {
            if (settled.contains(id)) continue;
            if (!_pingResults.containsKey(id) && !_pingSkipped.contains(id)) {
              _pingUnavailable.putIfAbsent(
                id,
                () => (at: at, unreachable: false),
              );
            }
          }
          if (report) {
            final tested = nodeIds.where(_pingResults.containsKey).length;
            final skipped = nodeIds.where(_pingSkipped.contains).length;
            _message = [
              l10n.pingTested(tested, nodeIds.length - skipped),
              if (skipped != 0)
                needsDisconnect
                    ? l10n.pingSkippedWhileConnected(skipped)
                    : l10n.pingSkippedIncompatible(skipped),
            ].join(' ');
          }
        });
      }
    } finally {
      _probeHoldWaiters.remove(wakeWorkers);
      if (mounted) {
        _set(() => _pinging = _pingCancelled = false);
        _pingQueuedServers();
      }
    }
  }

  (Object?, Object?, Object?)? get _probePath {
    final core = _automation['core'];
    if (core is! Map) return null;
    return (core['activeNodeID'], core['switches'], core['instance']);
  }

  (Object?, Object?, Object?)? _probePathFor(String id) =>
      _probePath?.$1 == id ? _probePath : null;

  /// Where a server reaches the internet, from Cloudflare's trace through it.
  Future<void> _checkExit(SubscriptionNode node) async {
    if (_busy || _exitPending.contains(node.id)) return;
    _set(() {
      _exitPending.add(node.id);
      _exitResults.remove(node.id);
      _exitProblems.remove(node.id);
    });
    final path = _probePathFor(node.id);
    try {
      final result = await widget.tunnelControl.pingNode(
        node.id,
        protocol: 'proxy',
        method: 'GET',
        mode: 'default',
        timeout: _pingTimeout,
        url: 'https://cp.cloudflare.com/cdn-cgi/trace',
        expectedStatus: 200,
        trace: true,
      );
      if (!mounted ||
          path != _probePathFor(node.id) ||
          _findNode(node.id)?.revision != node.revision) return;
      if (result.configurationRevision != null &&
          result.configurationRevision != node.revision) return;
      _set(() {
        if (result.status == 'success' && result.exitCountry != null) {
          _exitResults[node.id] = PingResult(
            nodeId: node.id,
            status: result.status,
            latencyMs: result.latencyMs,
            timestamp: result.timestamp,
            configurationRevision: node.revision,
            exitIP: result.exitIP,
            exitCountry: result.exitCountry,
          );
        } else {
          _exitProblems[node.id] = (revision: node.revision, refused: false);
        }
      });
    } on Object catch (error) {
      if (_obsoleteProbe(error)) return;
      if (!mounted ||
          path != _probePathFor(node.id) ||
          _findNode(node.id)?.revision != node.revision) return;
      final refused = node.dnsTunnel &&
          error is PlatformException &&
          error.code == 'unsupported_ping_method';
      _set(() {
        _exitProblems[node.id] = (revision: node.revision, refused: refused);
      });
    } finally {
      if (mounted) _set(() => _exitPending.remove(node.id));
    }
  }

  /// What the per-app editor edits. Outside VPN mode per-app routing is saved
  /// off and the mode it resumes with is remembered, as [_saveVpnMode] does;
  /// the editor shows that mode. One object per change of either, so the
  /// editor's draft only rebases when something changed.
  TunnelSettings get _perAppSettings {
    final settings = _settings, paused = widget.desktop.pausedPerAppMode;
    if (_perAppShown case (
      final from,
      final mode,
      final shown,
    ) when identical(from, settings) && mode == paused)
      return shown;
    final shown = settings.xrayTunEnabled
        ? settings
        : settings.copyWith(
            perAppMode: paused.isNotEmpty && settings.perAppProcesses.isNotEmpty
                ? paused
                : 'off',
          );
    _perAppShown = (settings, paused, shown);
    return shown;
  }

  /// Saves a switch into or out of VPN mode. Per-app routing works only in VPN
  /// mode, so leaving it turns per-app routing off and remembers its mode, which
  /// the switch back turns on again if nothing set another meanwhile. The app
  /// list and targets stay saved either way.
  Future<void> _saveVpnMode(TunnelSettings next) async {
    final before = _settings, paused = widget.desktop.pausedPerAppMode;
    final leaving = before.xrayTunEnabled && !next.xrayTunEnabled;
    final returning = !before.xrayTunEnabled && next.xrayTunEnabled;
    final saved = await _saveSettings(
      next.copyWith(
        perAppMode: !next.xrayTunEnabled
            ? 'off'
            : returning &&
                  next.perAppMode == 'off' &&
                  paused.isNotEmpty &&
                  next.perAppProcesses.isNotEmpty
            ? paused
            : next.perAppMode,
      ),
    );
    if (!saved) return;
    if (leaving) {
      await widget.desktop.rememberPerAppMode(
        before.perAppMode == 'off' ? '' : before.perAppMode,
      );
    } else if (returning) {
      await widget.desktop.rememberPerAppMode('');
    }
  }

  /// Saves [value] and tells whether it was saved. A refusal is said over the
  /// page, or given to [refused] instead, whose caller says it where the
  /// edit is.
  Future<bool> _saveSettings(
    TunnelSettings value, {
    void Function(ConnectionIssue issue)? refused,
    // The caller keeps _busy set across this save and what follows it.
    bool held = false,
  }) async {
    if (!mounted || (!held && _busy)) return false;
    if (!_settingsLoaded) {
      // The change was made on defaults; show the stored settings instead.
      await _refreshSettings(quiet: refused != null);
      if (!mounted) return false;
      if (refused != null) {
        // An editor that keeps its draft saves it again on the read settings.
        refused(
          _settingsLoaded
              ? ConnectionIssue(
                  'settings_reloaded',
                  l10n.settingsReloadedSaveAgain,
                  '',
                )
              : ConnectionIssue(
                  'settings_unavailable',
                  l10n.tunnelSettingsNotLoaded,
                  '',
                ),
        );
      } else if (_settingsLoaded) {
        _set(() => _message = l10n.settingsReloaded);
      }
      return false;
    }
    _set(() {
      if (!held) _beginEdit();
      _message = null;
    });
    try {
      final saved = await widget.tunnelControl.updateTunnelSettings(value);
      if (mounted) {
        _set(() {
          _settings = saved;
          _dropSavedRouteChecks();
        });
        _configureMonitoring();
      }
      await _refreshState();
      return true;
    } on Object catch (error) {
      if (mounted) {
        final issue = ConnectionIssue.from(error);
        _saidListener(error);
        if (refused != null) {
          refused(issue);
        } else {
          _set(
            // An occupied port says which setting to change on its own; it is
            // named when the platform says which one.
            () => _message =
                error is PlatformException &&
                    error.code == 'listener_unavailable'
                ? issue.description
                : issue.code == 'operation_failed'
                ? l10n.settingNotAppliedCheck
                : l10n.settingNotApplied(issue.description),
          );
        }
      }
      await _refreshSettings();
      return false;
    } finally {
      if (mounted && !held) _set(() => _busy = false);
      // Such a change turns Block internet until connected off, also when its
      // save then fails.
      if (mounted &&
          _systemInfo['bootBlock'] == true &&
          !(value.xrayTunEnabled && value.blockWithoutVPN))
        unawaited(_refreshSystemInfo());
    }
  }

  /// Whether the window is shown; a shown window that lost focus still counts,
  /// while a hidden or minimized one does not.
  bool get _windowShown => switch (WidgetsBinding.instance.lifecycleState) {
    null || AppLifecycleState.resumed || AppLifecycleState.inactive => true,
    _ => false,
  };

  /// Whether Home shows the traffic rates: connected, with the window shown.
  bool get _ratesWanted =>
      _stateAvailable && _state == TunnelState.connected && _windowShown;

  bool get _hiddenCalm =>
      !_windowShown &&
      _stateAvailable &&
      !_busy &&
      (_state == TunnelState.connected ||
          _state == TunnelState.disconnected ||
          widget.desktopCore && _state == TunnelState.prepared) &&
      (_liveness == null || _liveness == 'ok');

  /// A visible macOS window that is calmly disconnected falls back to polling
  /// every 5 s; `setStateListener` still delivers status changes immediately.
  bool get _disconnectedCalm =>
      !widget.desktopCore &&
      _windowShown &&
      _stateAvailable &&
      !_busy &&
      _state == TunnelState.disconnected;

  void _configureMonitoring() {
    _monitorTimer?.cancel();
    _monitorTimer = null;
    if (!_ratesWanted) _forgetTraffic();
    if (!_settings.monitoringEnabled) _metrics.value = const {};
    if (!_settings.monitoringEnabled && !_ratesWanted) return;
    _refreshMetrics();
    _monitorTimer = Timer.periodic(
      const Duration(seconds: 2),
      (_) => _refreshMetrics(),
    );
  }

  /// Starts or stops the counter reads when the connection or the window
  /// changes whether the rates are shown.
  void _followMonitoring() {
    final wanted = _settings.monitoringEnabled || _ratesWanted;
    if (wanted != (_monitorTimer != null)) {
      _configureMonitoring();
    } else if (!_ratesWanted) {
      _forgetTraffic();
    }
  }

  void _forgetTraffic() {
    _trafficSample = null;
    _trafficRate.value = null;
  }

  /// Turns the traffic counters of two reads into rates. A missing counter,
  /// one that went down as after a restart of the core, or no time between
  /// the reads gives no rate. The macOS tunnel counts packets as its TUN
  /// device sees them: bytes out of it are the download, bytes into it the
  /// upload.
  void _recordTraffic(Map<String, Object?> metrics) {
    final counters = metrics['counters'];
    final down = counters is Map
        ? counters['downlinkBytes'] ?? counters['bytesOut']
        : null;
    final up = counters is Map
        ? counters['uplinkBytes'] ?? counters['bytesIn']
        : null;
    if (!_ratesWanted || down is! num || up is! num) {
      _forgetTraffic();
      return;
    }
    final next = computeTrafficRate(
      _trafficSample,
      down: down,
      up: up,
      at: (widget.clock ?? DateTime.now)(),
    );
    _trafficSample = next.sample;
    _trafficRate.value = next.rate;
  }

  Future<void> _refreshMetrics() async {
    if (_metricsLoading) return;
    _metricsLoading = true;
    Map<String, Object?> value;
    try {
      value = await widget.tunnelControl.runtimeMetrics();
    } on Object {
      value = const <String, Object?>{};
    } finally {
      _metricsLoading = false;
    }
    if (!mounted) return;
    _recordTraffic(value);
    if (!_settings.monitoringEnabled) return;
    if (!_sameJson(_metrics.value, value)) _metrics.value = value;
  }

  /// Leaving the per-app page with edits not saved asks whether to save them,
  /// as an import, which lands on Home, and a quit do. Stay keeps the page,
  /// Don't save drops them, and Save saves as the save bar does: edits that
  /// cannot be saved keep the page open, where the editor says why.
  /// Whether the Routing view open now may close: an editor's changes not
  /// saved are asked about, per-app edits are saved or not as asked.
  Future<bool> _leaveRoutingView({bool forQuit = false}) async {
    if (_page != DesktopPage.routing) return true;
    // Network route switches flipped and not saved are asked about as
    // per-app edits are; a save of them running decides instead, and only
    // a switch flipped while it ran is still asked about.
    if (_routingTab == 2) {
      if (_routeChecksSave case final running?) {
        if (!await running || !mounted) return false;
      }
      if (_routeChecks == null) return true;
      if (forQuit) {
        await widget.quitGate?.beginConfirming();
        if (!mounted) return true;
      }
      final bool? save;
      try {
        save = await _askSavePerApp(_routeChecksSummary());
      } finally {
        if (forQuit) widget.quitGate?.confirming = false;
      }
      if (save == null || !mounted) return false;
      if (!save) {
        _set(() => _routeChecks = null);
        return true;
      }
      return await _saveRouteChecks() && _routeChecks == null;
    }
    if (_routingTab == 3) {
      final editing = _routingEditing;
      if (editing == null || !editing.draft.dirty) return true;
      if (forQuit) {
        await widget.quitGate?.beginConfirming();
        if (!mounted) return true;
      }
      try {
        return await _confirmRouting(
          l10n.discardRoutingChanges,
          l10n.discardRoutingChangesMessage(editing.name),
          l10n.discard,
        );
      } finally {
        if (forQuit) widget.quitGate?.confirming = false;
      }
    }
    final draft = _perAppDraft;
    if (_routingTab != 1 || draft == null) return true;
    // A save running decides, and nothing is asked: saved, the page closes;
    // refused, it stays, where the editor says why.
    if (draft.saving case final running?) return await running;
    if (draft.hasUnsavedTextEdit) {
      if (forQuit) {
        await widget.quitGate?.beginConfirming();
        if (!mounted) return true;
      }
      try {
        final discard = await _confirmRouting(
          l10n.discardRoutingChanges,
          l10n.discardRoutingChangesMessage(l10n.perAppRouting),
          l10n.discard,
        );
        if (!discard) return false;
      } finally {
        if (forQuit) widget.quitGate?.confirming = false;
      }
    }
    if (!draft.dirty) return true;
    if (forQuit) {
      await widget.quitGate?.beginConfirming();
      if (!mounted) return true;
    }
    final bool? save;
    try {
      save = await _askSavePerApp(draft.summary?.call() ?? '');
    } finally {
      if (forQuit) widget.quitGate?.confirming = false;
    }
    if (save == null || !mounted) return false;
    if (!save) {
      _set(draft.discard);
      return true;
    }
    return await draft.save?.call() ?? true;
  }

  Future<void> _navigate(DesktopPage page) async {
    // Routing again, from one of its views, goes back to its overview.
    if (page == DesktopPage.routing && _page == page) {
      return _openRoutingTab(null);
    }
    if (page == _page || !await _leaveRoutingView() || !mounted) return;
    _set(() => _leaveRoutingFor(page));
  }

  /// Shows [page] once the Routing view open now may close: an editor left
  /// without saving is not reopened, as it was opened on what is replaced.
  void _leaveRoutingFor(DesktopPage page) {
    _routingOpenEpoch++;
    if (_page == DesktopPage.routing && _routingTab == 3) {
      _routingTab = _routingEditing?.back;
      _routingEditing = null;
    }
    if (_page == DesktopPage.routing && _routingTab == 1) {
      _perAppDraft?.resetView();
      _perAppSubView = false;
    }
    _page = page;
    _detailsPanel = null;
    // Why a route change was refused is said on the tab it was made on.
    _routesNotice = null;
  }

  /// Opens the page [place] is on, or Settings without one.
  Future<void> _openSetting(SettingPlace? place) async {
    if (place?.routingTab case final tab?) return _openRoutingTab(tab);
    if (place?.category case final category?) _selectSettingsCategory(category);
    await _navigate(DesktopPage.settings);
  }

  Future<void> _hideResetSettings() async {
    _set(() => _beginEdit());
    try {
      final settings = await widget.tunnelControl.hideResetSettings();
      if (mounted) _set(() => _settings = settings);
    } on Object {
      if (mounted) _set(() => _message = l10n.settingNotAppliedCheck);
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  /// Opens a view of the Routing page, see [_routingTab]; per-app edits not
  /// saved are asked about first.
  Future<void> _openRoutingTab(int? index) async {
    if (_page == DesktopPage.routing && index == _routingTab ||
        !await _leaveRoutingView() ||
        !mounted) {
      return;
    }
    _set(() {
      _leaveRoutingFor(DesktopPage.routing);
      _routingTab = index;
    });
    if (_routingScroll.hasClients) _routingScroll.jumpTo(0);
  }

  /// [settings] with the network route checkboxes as flipped and not saved yet.
  TunnelSettings _withRouteChecks(TunnelSettings settings) =>
      switch (_routeChecks) {
        null => settings,
        final checks => settings.copyWith(
          enforceRoutes: checks.enforceRoutes ?? settings.enforceRoutes,
          includeAllNetworks:
              checks.includeAllNetworks ?? settings.includeAllNetworks,
          hideVPNIcon: checks.hideVPNIcon ?? settings.hideVPNIcon,
        ),
      };

  /// Flips a network route checkbox. One the routes as they are cannot take,
  /// such as enforcement of the default routes, stays as it is and the tab
  /// says why; the rest wait in the save bar until saved or discarded.
  void _flipRoute(TunnelSettings Function(TunnelSettings) update) {
    final before = _withRouteChecks(_settings);
    final next = update(before);
    final error = next.routeEnforcementError;
    // Only what was flipped here is kept: a setting saved elsewhere in the
    // meantime, such as the kill switch, stays as it was saved.
    T? flipped<T>(T Function(TunnelSettings) field, T? kept) =>
        field(next) != field(before) ? field(next) : kept;
    _set(() {
      _routesNotice = error == null ? null : routeEnforcementText(error);
      if (error == null) {
        _routeChecks = (
          enforceRoutes: flipped(
            (value) => value.enforceRoutes,
            _routeChecks?.enforceRoutes,
          ),
          includeAllNetworks: flipped(
            (value) => value.includeAllNetworks,
            _routeChecks?.includeAllNetworks,
          ),
          hideVPNIcon: flipped(
            (value) => value.hideVPNIcon,
            _routeChecks?.hideVPNIcon,
          ),
        );
        _dropSavedRouteChecks();
      }
    });
  }

  /// Keeps of [_routeChecks] only the switches that differ from the settings
  /// as saved: one flipped back, or saved so meanwhile, is no change.
  void _dropSavedRouteChecks() {
    final checks = _routeChecks;
    if (checks == null) return;
    bool? unsaved(bool? flipped, bool saved) =>
        flipped == saved ? null : flipped;
    final kept = (
      enforceRoutes: unsaved(checks.enforceRoutes, _settings.enforceRoutes),
      includeAllNetworks: unsaved(
        checks.includeAllNetworks,
        _settings.includeAllNetworks,
      ),
      hideVPNIcon: unsaved(checks.hideVPNIcon, _settings.hideVPNIcon),
    );
    _routeChecks =
        kept ==
            (enforceRoutes: null, includeAllNetworks: null, hideVPNIcon: null)
        ? null
        : kept;
  }

  /// What the route switches flipped and not saved change, as the save bar
  /// and the question on leaving say it.
  String _routeChecksSummary() {
    final checks = _routeChecks;
    String item(String name, bool on) => on
        ? l10n.networkRouteSummaryOn(name)
        : l10n.networkRouteSummaryOff(name);
    return [
      if (checks?.enforceRoutes case final on?)
        item(l10n.enforceTunnelRoutes, on),
      if (checks?.includeAllNetworks case final on?)
        item(l10n.includeAllNetworks, on),
      if (checks?.hideVPNIcon case final on?)
        item(l10n.compatibilityRouteExclusions, on),
    ].join(' · ');
  }

  /// Saves the flipped route checkboxes, as the save bar's Save does; false
  /// when they could not be saved as flipped, and the window says why. A
  /// refused save keeps them in the bar.
  Future<bool> _saveRouteChecks() {
    if (_routeChecksSave case final active?) return active;
    if (!mounted) return Future.value(false);
    if (_routeChecks == null) return Future.value(true);
    // Another save is running; the bar keeps them.
    if (_busy) return Future.value(false);
    final sent = _routeChecks!;
    final next = _withRouteChecks(_settings);
    // Settings saved elsewhere since the flip, such as the kill switch. Only
    // the flip in conflict goes: Enforce, or else Include all networks while
    // enforcement is saved on; the others stay in the bar.
    if (next.routeEnforcementError case final error?) {
      _set(() {
        _routeChecks = (
          enforceRoutes: null,
          includeAllNetworks: sent.enforceRoutes == null
              ? null
              : sent.includeAllNetworks,
          hideVPNIcon: sent.hideVPNIcon,
        );
        _dropSavedRouteChecks();
        _routesNotice = routeEnforcementText(error);
      });
      return Future.value(false);
    }
    late final Future<bool> save;
    save = _saveSettings(next).whenComplete(() {
      if (identical(_routeChecksSave, save)) _routeChecksSave = null;
    });
    _routeChecksSave = save;
    return save;
  }

  /// A quit waits for a route-list or route checkbox save already running
  /// and stays when it is refused; then asks what leaving the open routing
  /// view asks.
  Future<bool> _beforeQuit() async {
    final gate = widget.quitGate;
    gate?.deciding = true;
    try {
      for (var pass = 0; pass < 8; pass++) {
        final active = _routeListSave ?? _routeChecksSave;
        if (active == null) break;
        if (!await active) return false;
      }
      if (_routeListSave != null || _routeChecksSave != null) return false;
      return await _leaveRoutingView(forQuit: true);
    } finally {
      gate?.deciding = false;
    }
  }

  Future<void> _toggleHideVPNIcon(bool enabled) async {
    if (enabled) {
      final confirmed = await _confirm(
        l10n.hideVpnIconQuestion,
        Text(l10n.hideVpnIconBody),
        l10n.continueAction,
      );
      if (confirmed != true) return;
    }
    // Confirmed after Network routes was left (Cmd+, an import): no bar would
    // show the flip, so it is not kept.
    if (!mounted || _page != DesktopPage.routing || _routingTab != 2) return;
    _flipRoute((settings) => settings.copyWith(hideVPNIcon: enabled));
  }

  Future<void> _refreshSubscriptions() async {
    try {
      final value = await widget.tunnelControl.subscriptions();
      _subscriptionsLoaded = true;
      // An unchanged periodic snapshot must not rebuild every server row.
      if (mounted &&
          (value.signature == null ||
              value.signature != _subscriptions.signature))
        _set(() => _applySnapshot(value));
      // The catalog loads again, so nothing is left to reset.
      if (mounted && _storageResettable) _set(() => _storageResettable = false);
    } on Object catch (error) {
      _subscriptionsLoaded = false;
      if (mounted && !_storageFailed(error)) {
        _set(() => _message = l10n.subscriptionsNotLoaded);
      }
    }
  }

  void _applySnapshot(SubscriptionSnapshot value) {
    final oldNodes = {
      for (final group in _subscriptions.subscriptions)
        for (final node in group.nodes) node.id: node.revision,
    };
    final newNodes = {
      for (final group in value.subscriptions)
        for (final node in group.nodes) node.id: node.revision,
    };
    final changed = oldNodes.entries.any(
      (entry) => newNodes[entry.key] != entry.value,
    );
    if (changed) {
      _pingPending.removeWhere((id) => !newNodes.containsKey(id));
      _pingUnavailable.removeWhere((id, _) => oldNodes[id] != newNodes[id]);
      _pingSkipped.removeWhere((id) => oldNodes[id] != newNodes[id]);
    }
    _pingResults.removeWhere(
      (id, result) => newNodes[id] != result.configurationRevision,
    );
    // A later successful download, such as a scheduled one, ends the failure.
    final fetched = {
      for (final group in _subscriptions.subscriptions)
        group.id: group.lastSuccessfulFetch ?? 0,
    };
    _failedRefreshes.removeWhere((id, _) {
      final group = value.subscriptions.where((g) => g.id == id).firstOrNull;
      return group == null ||
          (group.lastSuccessfulFetch ?? 0) > (fetched[id] ?? 0);
    });
    _subscriptions = value;
    // The chosen country stays only while a server is in it.
    final location = _locationFilter;
    if (location != null &&
        !value.subscriptions.any(
          (group) => group.nodes.any(
            (node) => _HomePages._locationKey(node) == location,
          ),
        ))
      _locationFilter = null;
    if (_healthRevision != _runningNode?.revision) {
      _healthRun++;
      _health = 'unknown';
      _healthAt = null;
    }
  }

  Future<void> _toggleFavorite(SubscriptionNode node) async {
    try {
      final snapshot = await widget.tunnelControl.setNodeFavorite(
        node.id,
        !node.favorite,
      );
      if (mounted) _set(() => _applySnapshot(snapshot));
    } on Object {
      if (mounted) _set(() => _message = l10n.favoriteNotSaved);
    }
  }

  Future<void> _hideSubscriptionMove(SubscriptionGroup group) async {
    try {
      final snapshot = await widget.tunnelControl.hideSubscriptionMove(
        group.id,
      );
      if (mounted) _set(() => _applySnapshot(snapshot));
    } on Object catch (error) {
      if (mounted) _set(() => _recordIssue(ConnectionIssue.from(error)));
    }
  }

  /// Opens the per-app editor filled with what [group]'s provider suggests;
  /// nothing changes until the user saves it there.
  Future<void> _reviewPerAppOffer(SubscriptionGroup group) async {
    final offer = group.perApp;
    if (offer == null) return;
    await _openRoutingTab(1);
    if (!mounted || _page != DesktopPage.routing || _routingTab != 1) return;
    _set(
      () => (_perAppDraft ??= PerAppRoutingDraft(
        _perAppSettings,
      )).offer(group.id, offer, windows: widget.windows),
    );
  }

  Future<void> _hidePerAppOffer(String subscription, PerAppOffer offer) async {
    try {
      final snapshot = await widget.tunnelControl.hideSubscriptionPerApp(
        subscription,
        offer,
      );
      if (mounted) _set(() => _applySnapshot(snapshot));
    } on Object catch (error) {
      if (mounted) _set(() => _recordIssue(ConnectionIssue.from(error)));
    }
  }

  /// What [offer] sets, in a line: its mode and how many apps.
  String _perAppOfferText(PerAppOffer offer) =>
      '${offer.mode == 'bypass' ? l10n.perAppBypassSelected : l10n.perAppOnlySelected} · ${l10n.perAppOfferApps(offer.processes.length)}';

  Future<void> _repairTunnel() async {
    final confirmed = await _confirm(
      l10n.repairVpnSetupQuestion,
      Text(
        widget.desktopCore ? l10n.repairVpnDesktopBody : l10n.repairVpnMacBody,
      ),
      l10n.repair,
    );
    if (confirmed != true || !mounted || _busy) return;
    _set(() => _busy = true);
    try {
      await widget.tunnelControl.repairTunnel();
      await _refreshState();
      if (mounted) _set(() => _message = l10n.vpnSetupReset);
    } on Object {
      if (mounted) _set(() => _message = l10n.vpnSetupNotRepaired);
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  Future<void> _refreshSubscription(String id, {String? format}) async {
    _set(() => _beginEdit());
    try {
      final completed = await _applySubscriptionOperation(
        await widget.tunnelControl.refreshSubscription(id, format: format),
        format: format,
      );
      if (mounted && completed) _set(() => _failedRefreshes.remove(id));
      // A provider's update can bring, change or drop its routing profile.
      if (completed) await _refreshRouting();
      await _refreshState();
    } on Object catch (error) {
        _set(() {
          // Another operation holding the backend is not a failed download.
          if (error is PlatformException && error.code == 'busy') {
            _message = l10n.issueBusy;
            return;
          }
          final code = error is PlatformException ? error.code : '';
          _failedRefreshes[id] = code;
          final group = _subscriptions.subscriptions
              .where((group) => group.id == id)
              .firstOrNull;
          // A subscription without servers, one that never downloaded, has
          // none to keep.
          final message = [
            group == null
                ? l10n.refreshFailedSentence
                : _refreshFailure(group, code),
            if (group != null && group.nodes.isNotEmpty)
              l10n.lastWorkingServersKept,
          ].join(' ');
          _message = message;
          if (group != null &&
              _HomePages._providerFaults.contains(code) &&
              group.actions.contains('support'))
            _messageAction = (
              message: message,
              label: l10n.contactProvider,
              onPressed: () => _openProviderLink(id, 'support'),
            );
        });
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  /// Refreshes each subscription that has a URL, one after another; one that
  /// fails keeps its notice and the rest still refresh.
  Future<void> _refreshAllSubscriptions() async {
    if (_busy || _refreshingAll) return;
    _set(() => _refreshingAll = true);
    try {
      final ids = [
        for (final group in _subscriptions.subscriptions)
          if (!group.isLocal) group.id,
      ];
      for (final id in ids) {
        // Another operation took over, or the subscription was deleted.
        if (!mounted || _busy) return;
        if (!_subscriptions.subscriptions.any((group) => group.id == id))
          continue;
        await _refreshSubscription(id);
      }
    } finally {
      if (mounted) _set(() => _refreshingAll = false);
    }
  }

  Future<bool> _applySubscriptionOperation(
    SubscriptionOperationResult operation, {
    String? format,
  }) async {
    var current = operation;
    while (true) {
      if (!mounted) return false;
      final notice = current.notice;
      _set(() {
        _applySnapshot(current.snapshot);
        // macOS words what the refresh changed, such as the server it replaced.
        if (current.warning == null && notice != null)
          _message = listenerNotice(notice);
      });
      final warning = current.warning;
      if (warning == null) return true;
      final approved = await _approveDownload(
        l10n.approveUnsafeSubscription,
        warning.risks,
        warning.destinations,
      );
      if (approved != true) return false;
      current = await widget.tunnelControl.refreshSubscription(
        warning.subscriptionId,
        challenge: warning.challenge,
        format: format,
      );
    }
  }

  /// Asks to approve a download with these [risks].
  Future<bool?> _approveDownload(
    String title,
    List<SubscriptionRisk> risks,
    List<String> destinations,
  ) => _confirm(
    title,
    Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: 6,
      children: [
        for (final risk in risks) Text(_riskMessage(risk)),
        // What the approval is for: each address this download goes to.
        if (destinations.isNotEmpty)
          Text(l10n.subscriptionDestinations(destinations.join(', '))),
      ],
    ),
    l10n.continueAction,
    scrollable: true,
  );

  Future<void> _openProviderLink(String id, String action) async {
    try {
      await widget.tunnelControl.openProviderLink(id, action);
    } on Object {
      if (mounted) _set(() => _message = l10n.providerLinkNotOpened);
    }
  }

  Future<void> _openUpdateLink(String url) async {
    try {
      await widget.tunnelControl.openUpdateLink(url);
    } on Object {
      if (mounted) _set(() => _message = l10n.downloadPageNotOpened);
    }
  }

  Future<void> _importProfiles(String source) async {
    if (_busy) return;
    // Before the clipboard is read or a file is asked for.
    if (!await _leaveRoutingView() || !mounted || _busy) return;
    var previousSubscriptions = {
      for (final group in _subscriptions.subscriptions) group.id,
    };
    // A typed subscription link is added by its dialog; what that returned
    // goes on as any import's result does.
    final typed = switch (source) {
      'url' => await _enterSubscriptionUrl(),
      'server' => await _newServer(),
      _ => null,
    };
    if (!mounted || (const {'url', 'server'}.contains(source) && typed == null))
      return;
    if (typed != null) previousSubscriptions = typed.before;
    _set(() {
      _busy = _importing = true;
      _message = null;
    });
    try {
      if (typed?.error case final error?) throw error;
      final clipboard = source == 'clipboard'
          ? (await Clipboard.getData(Clipboard.kTextPlain))?.text?.trim()
          : null;
      if (!mounted) return;
      if (source == 'clipboard' && (clipboard == null || clipboard.isEmpty)) {
        _set(() => _message = l10n.clipboardEmpty);
        return;
      }
      final result =
          typed?.result ??
          await widget.tunnelControl.importClientProfiles(
            source: source == 'clipboard' ? 'text' : source,
            content: clipboard,
          );
      if (await _applySubscriptionOperation(result)) {
        await _refreshRouting();
        // An import lands on Home, even when it brings a routing profile; an
        // editor open before it showed the profile as it was.
        if (mounted) _set(() => _leaveRoutingFor(DesktopPage.home));
      }
    } on Object catch (error) {
      if (mounted &&
          !(error is PlatformException &&
              const {
                'cancelled',
                'operation_cancelled',
              }.contains(error.code))) {
        // A new subscription stays saved when its first download fails.
        await _refreshSubscriptions();
        if (!mounted) return;
        final added = _subscriptions.subscriptions.any(
          (group) => !previousSubscriptions.contains(group.id),
        );
        _set(() => _message = _importFailure(error, added: added));
      }
    } finally {
      if (mounted) _set(() => _busy = _importing = false);
    }
  }

  /// Enter subscription URL: adds the link the user types as a subscription
  /// only, never as a server, an HTTP proxy or a routing profile. Null when the
  /// user cancels; otherwise what adding it returned, or the error of a first
  /// download that failed after the subscription was kept, with the
  /// subscriptions stored [before] that add. A link refused with nothing added
  /// shows in the dialog, which keeps it.
  Future<
    ({SubscriptionOperationResult? result, Object? error, Set<String> before})?
  >
  _enterSubscriptionUrl() async {
    ({SubscriptionOperationResult? result, Object? error, Set<String> before})?
    outcome;
    await showDialog<void>(
      context: context,
      builder: (context) => SubscriptionUrlDialog(
        onSubmit: (url) async {
          _set(() {
            _busy = _importing = true;
            _message = null;
          });
          try {
            // What is stored as this add starts: a subscription added while
            // the dialog was open is not the typed link's.
            await _refreshSubscriptions();
            if (!mounted) return null;
            final before = {
              for (final group in _subscriptions.subscriptions) group.id,
            };
            try {
              outcome = (
                result: await widget.tunnelControl.addSubscription(url),
                error: null,
                before: before,
              );
              return null;
            } on Object catch (error) {
              // Only a link the shared reader calls no subscription is
              // refused before anything is stored; any other failure may come
              // from the first download of a subscription that was kept.
              if (error case PlatformException(code: 'not_subscription_url')) {
                return l10n.notSubscriptionLink;
              }
              if (!mounted) return null;
              await _refreshSubscriptions();
              if (!mounted) return null;
              if (_subscriptions.subscriptions.any(
                (group) => !before.contains(group.id),
              )) {
                outcome = (result: null, error: error, before: before);
                return null;
              }
              return switch (error) {
                PlatformException(
                  code:
                      'invalid_url' ||
                      'invalid_input' ||
                      'invalid_feed' ||
                      'invalid_target',
                ) =>
                  l10n.invalidSubscriptionUrl,
                _ => _importFailure(error, added: false),
              };
            }
          } finally {
            if (mounted) _set(() => _busy = _importing = false);
          }
        },
      ),
    );
    return outcome;
  }

  /// New server: adds the one server the user typed, field by field or as
  /// one link or Xray configuration, through the import a pasted link takes.
  /// Nothing is downloaded. Null when the user cancels; otherwise what the
  /// import returned. A server refused stays in the dialog with the reason.
  Future<
    ({SubscriptionOperationResult? result, Object? error, Set<String> before})?
  >
  _newServer() async {
    ({SubscriptionOperationResult? result, Object? error, Set<String> before})?
    outcome;
    await showDialog<void>(
      context: context,
      builder: (context) => NewServerDialog(
        onSubmit: ({fields, text}) async {
          _set(() {
            _busy = _importing = true;
            _message = null;
          });
          try {
            final composed = await widget.tunnelControl.composeServer(
              fields: fields,
              text: text,
            );
            final server = composed.text;
            if (server == null || server.isEmpty) {
              return (field: composed.field ?? 'server', message: null);
            }
            outcome = (
              result: await widget.tunnelControl.importClientProfiles(
                source: 'text',
                content: server,
              ),
              error: null,
              before: {
                for (final group in _subscriptions.subscriptions) group.id,
              },
            );
            return null;
          } on Object catch (error) {
            return (field: null, message: _importFailure(error, added: false));
          } finally {
            if (mounted) _set(() => _busy = _importing = false);
          }
        },
      ),
    );
    return outcome;
  }

  /// What a failed import says; [added] when it kept a new subscription.
  String _importFailure(Object error, {required bool added}) =>
      switch (error) {
      // The provider sent what Elarni cannot read: no network problem.
      PlatformException(code: 'unencrypted_server') when added =>
        l10n.subscriptionAddedUnencrypted,
      PlatformException(
        code: 'unsupported_profile' || 'policy_group_import_disabled',
      )
          when added =>
        l10n.subscriptionAddedUnreadable,
      _ when added => l10n.subscriptionAddedFirstDownloadFailed,
      PlatformException(
        code: 'unsupported_profile' || 'policy_group_import_disabled',
      ) =>
        l10n.unsupportedProfileTryJson,
      PlatformException(code: 'unencrypted_server') =>
        l10n.unencryptedServer,
      PlatformException(code: 'catalog_limit') => l10n.catalogLimit,
      PlatformException(code: 'no_selected_subscription') =>
        l10n.selectServerFirstRoutingLink,
      PlatformException(code: 'import_too_large' || 'input_too_large') =>
        l10n.importFileTooLarge,
      PlatformException(code: 'invalid_qr_image') => l10n.noQrCodeInImage,
      _ => l10n.couldNotImport,
    };

  Future<void> _openTelegram(String id) async {
    try {
      await widget.tunnelControl.openTelegramProxy(id);
    } on Object {
      if (mounted) _set(() => _message = l10n.telegramNotOpened);
    }
  }

  Future<void> _setNodeIPPreference(String nodeID, String? preference) async {
    _set(() => _beginEdit());
    try {
      await _applySubscriptionOperation(
        await widget.tunnelControl.setNodeIPPreference(nodeID, preference),
      );
      await _refreshState();
    } on Object {
      await _refreshSubscriptions();
      if (mounted) _set(() => _message = l10n.serverIpPreferenceNotApplied);
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  Future<void> _selectProfileGroup(
    String nodeID,
    String group,
    String choice,
  ) async {
    _set(() {
      _beginEdit();
      if (_state == TunnelState.connected) _resetLivePolicySession();
    });
    try {
      await _applySubscriptionOperation(
        await widget.tunnelControl.selectProfileGroup(nodeID, group, choice),
      );
      await _refreshState();
      if (mounted && _state == TunnelState.connected) {
        unawaited(_refreshLivePolicyGroups());
      }
    } on Object {
      await _refreshState();
      await _refreshSubscriptions();
      if (mounted) _set(() => _message = l10n.groupSelectionFailed);
      if (mounted && _state == TunnelState.connected) {
        unawaited(_refreshLivePolicyGroups());
      }
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  Future<bool> _saveSubscription(
    Future<SubscriptionSnapshot> Function() save,
    String failure, {
    // Words a refused delete or hide by the backend's reason; [failure]
    // otherwise.
    Future<String> Function(Object error)? why,
    // The caller keeps _busy set across this save and what follows it.
    bool held = false,
  }) async {
    _set(() {
      if (!held) _beginEdit();
      _message = null;
    });
    try {
      final value = await save();
      if (mounted) _set(() => _applySnapshot(value));
      return true;
    } on Object catch (error) {
      final message = why == null || !mounted ? failure : await why(error);
      if (mounted) _set(() => _message = message);
      return false;
    } finally {
      if (mounted && !held) _set(() => _busy = false);
    }
  }

  /// [failure], followed by what the error's code says, if it is a known one.
  String _failedWhy(Object error, String failure) {
    final issue = ConnectionIssue.from(error);
    return issue.code == 'operation_failed'
        ? failure
        : '$failure ${issue.description}';
  }

  Future<void> _selectNode(String id) async {
    _set(() {
      _connectFailed = false;
      if (_state == TunnelState.connected) {
        _busy = true;
        _state = TunnelState.reconnecting;
        _resetLivePolicySession();
      } else {
        _beginEdit();
      }
      _message = null;
      _connectNotice = null;
    });
    final revision = _stateRevision;
    try {
      final value = await widget.tunnelControl.selectNode(id);
      if (mounted && revision == _stateRevision) {
        _set(() {
          final previousNode = _subscriptions.selectedNodeId;
          _applySnapshot(value.subscriptions);
          // Follow the newly chosen server's routing instead of keeping an old preview pinned.
          if (_subscriptions.selectedNodeId != previousNode) {
            _viewedRoutingProfile = null;
          }
          _state = _parseState(value.state);
          _stateAvailable = true;
          _lastKnownState = _state;
          _noteTunnelState(_state);
          if (_state != TunnelState.connected) {
            _resetLivePolicySession();
          }
          // A notice the backend sent while the tunnel restarted on the new
          // server stays, as after Connect.
          _message = _connectNotice;
        });
        if (_state == TunnelState.connected) {
          unawaited(_refreshLivePolicyGroups());
          unawaited(_refreshPolicyState());
        }
      }
    } on Object catch (error) {
      if (!mounted || revision != _stateRevision) return;
      _set(() {
        _saidListener(error);
        _recordIssue(ConnectionIssue.from(error));
      });
      await _refreshState();
      if (!mounted || revision != _stateRevision) return;
      await _refreshSubscriptions();
      if (mounted &&
          revision == _stateRevision &&
          _state == TunnelState.connected) {
        unawaited(_refreshLivePolicyGroups());
      }
    } finally {
      if (mounted && revision == _stateRevision) {
        _set(() => _busy = false);
        await _refreshAutomation();
      }
    }
  }

  Future<void> _connect({bool retrySelected = false}) async {
    final selectedId = _selectedNode?.id;
    final needsStop = retrySelected && _state == TunnelState.connected;
    _set(() {
      _connectFailed = false;
      _state = needsStop ? TunnelState.reconnecting : TunnelState.connecting;
      _busy = true;
      _message = null;
      _connectNotice = null;
      _resetLivePolicySession();
    });
    final revision = _stateRevision;
    try {
      if (needsStop) {
        final stopped = await widget.tunnelControl.disconnect();
        if (!mounted || revision != _stateRevision) return;
        if (stopped != 'disconnected') {
          throw PlatformException(code: 'disconnect_timed_out');
        }
        _set(() => _noteTunnelState(TunnelState.disconnected));
      }
      if (retrySelected && selectedId != null) {
        final selected = await widget.tunnelControl.selectNode(selectedId);
        if (!mounted || revision != _stateRevision) return;
        _set(() => _applySnapshot(selected.subscriptions));
      }
      final state = await widget.tunnelControl.connect();
      if (mounted && revision == _stateRevision) {
        _set(() {
          _state = _parseState(state);
          _stateAvailable = true;
          _lastKnownState = _state;
          _noteTunnelState(_state);
          // A notice the backend sent while connecting stays.
          _message = _connectNotice;
        });
        await _pollTransition(revision);
        if (mounted && revision == _stateRevision) {
          _set(() {
            _connectFailed =
                _stateAvailable &&
                const {
                  TunnelState.disconnected,
                  TunnelState.failed,
                  TunnelState.invalid,
                }.contains(_state);
            _message = switch (_state) {
              TunnelState.connected => _connectNotice,
              TunnelState.failed ||
              TunnelState.invalid ||
              TunnelState.disconnected => ConnectionIssue.forCode(
                'connection_failed',
              ).description,
              _ => _message,
            };
          });
          if (_state == TunnelState.connected) {
            unawaited(_refreshLivePolicyGroups());
          }
        }
      }
    } on Object catch (error) {
      if (mounted &&
          revision == _stateRevision &&
          !(error is PlatformException &&
              const {
                'cancelled',
                'operation_cancelled',
              }.contains(error.code))) {
        _set(() {
          _connectFailed = true;
          _state = TunnelState.failed;
          _stateAvailable = false;
          _saidListener(error);
          _recordIssue(ConnectionIssue.from(error));
        });
        await _refreshState();
      }
    } finally {
      if (mounted && revision == _stateRevision) {
        _set(() => _busy = false);
        if (retrySelected) await _refreshAutomation();
      }
    }
  }

  Future<void> _disconnect() async {
    _set(() {
      _connectFailed = false;
      _state = TunnelState.disconnecting;
      _busy = true;
      _resetLivePolicySession();
    });
    final revision = _stateRevision;
    try {
      final state = await widget.tunnelControl.disconnect();
      if (mounted && revision == _stateRevision) {
        _set(() {
          _state = _parseState(state);
          _stateAvailable = true;
          _lastKnownState = _state;
          _noteTunnelState(_state);
          _message = null;
        });
        await _pollTransition(revision);
      }
    } on Object catch (error) {
      if (mounted && revision == _stateRevision)
        _set(() {
          _stateAvailable = false;
          _recordIssue(ConnectionIssue.from(error));
        });
    } finally {
      if (mounted && revision == _stateRevision) _set(() => _busy = false);
    }
  }

  TunnelState _parseState(String value) => TunnelState.values.firstWhere(
    (state) => state.name == value,
    orElse: () => TunnelState.failed,
  );

  Future<void> _refreshState({
    bool onlyWhenIdle = false,
    bool queue = false,
  }) async {
    if (_statePolling) {
      if (queue) _stateRefreshQueued = true;
      return;
    }
    _statePolling = true;
    final revision = _stateRevision;
    try {
      final value = await widget.tunnelControl.state();
      if (!mounted || revision != _stateRevision || onlyWhenIdle && _busy)
        return;
      final state = _parseState(value);
      _noteTunnelState(state);
      final liveness = state == TunnelState.connected
          ? widget.tunnelControl.liveness
          : null;
      final serverUse = state == TunnelState.connected
          ? widget.tunnelControl.serverUse
          : null;
      final internetBlocked = widget.tunnelControl.internetBlocked;
      final available = supportStates.contains(value) && value != 'unavailable';
      // The poll runs every second; an unchanged unavailable state must not repaint.
      if (_state != state ||
          _stateAvailable != available ||
          _liveness != liveness ||
          _serverUse != serverUse ||
          _internetBlocked != internetBlocked) {
        final previousState = _state;
        _set(() {
          if (liveness == 'noTraffic' && _liveness != 'noTraffic')
            _noTrafficAt = DateTime.now();
          _liveness = liveness;
          _serverUse = serverUse;
          _internetBlocked = internetBlocked;
          if (state == TunnelState.connected) _connectFailed = false;
          if (const {
                TunnelState.connecting,
                TunnelState.reconnecting,
                TunnelState.reasserting,
              }.contains(_state) &&
              state == TunnelState.disconnected)
            _connectFailed = true;
          // The macOS provider keeps its routes when its core stops, so
          // the system says reconnecting until the app reads the failure.
          if (!_busy &&
              state == TunnelState.failed &&
              (_state == TunnelState.connected ||
                  !widget.desktopCore && _state == TunnelState.reasserting)) {
            _message = l10n.connectionStoppedUnexpectedly;
          }
          if (_state != state) {
            _healthRun++;
            _health = 'unknown';
            _healthAt = null;
          }
          _state = state;
          _stateAvailable = available;
          if (_stateAvailable) _lastKnownState = state;
          if (state != TunnelState.connected) {
            _resetLivePolicySession();
          }
        });
        if (state == TunnelState.connected &&
            previousState != TunnelState.connected) {
          unawaited(_refreshLivePolicyGroups());
        }
      }
    } on Object {
      if (!mounted || revision != _stateRevision || onlyWhenIdle && _busy)
        return;
      if (_stateAvailable)
        _set(() {
          _stateAvailable = false;
          _healthRun++;
          _health = 'unknown';
          _healthAt = null;
          _recordIssue(ConnectionIssue.forCode('status_unavailable'));
        });
    } finally {
      _statePolling = false;
      if (_stateRefreshQueued) {
        _stateRefreshQueued = false;
        if (mounted) unawaited(_refreshState());
      }
    }
  }

  Future<void> _pollTransition(int revision) async {
    for (
      var attempt = 0;
      attempt < 20 && mounted && revision == _stateRevision;
      attempt++
    ) {
      if (_state != TunnelState.connecting &&
          _state != TunnelState.disconnecting &&
          _state != TunnelState.reasserting &&
          _state != TunnelState.reconnecting) {
        return;
      }
      await Future<void>.delayed(const Duration(milliseconds: 500));
      if (!mounted || revision != _stateRevision) return;
      await _refreshState();
    }
  }

  List<Object?> _geofileSignature(RoutingSnapshot snapshot) => [
    for (final profile in snapshot.profiles) [profile.id, profile.geofiles],
  ];

  void _setRouting(RoutingSnapshot value, {bool clearExplain = false}) {
    if (clearExplain ||
        !_sameJson(_geofileSignature(_routing), _geofileSignature(value))) {
      _explainClient.clearCache();
    }
    _routing = value;
    _captureCurrentPolicyRevisionLabels();
  }

  void _resetLivePolicySession() {
    _livePolicyEpoch++;
    _livePolicyAppliedSeq = 0;
    _livePolicyLastSession = null;
    _livePolicyLastSequence = null;
    _livePolicyGroups = const LivePolicyGroupsSnapshot.inactive();
  }

  bool _acceptLivePolicySnapshot(
    LivePolicyGroupsSnapshot next, {
    required int epoch,
    required int requestSeq,
  }) {
    if (!mounted || epoch != _livePolicyEpoch || _state != TunnelState.connected) {
      return false;
    }
    // Within a session the core's own sequence goes before the request's.
    final order = next.isFresh && next.session == _livePolicyLastSession
        ? next.policySequence! - _livePolicyLastSequence!
        : 0;
    if (order < 0 || order == 0 && requestSeq < _livePolicyAppliedSeq) {
      return false;
    }
    if (next.isFresh) {
      _livePolicyLastSession = next.session;
      _livePolicyLastSequence = next.policySequence;
    }
    _livePolicyAppliedSeq = max(_livePolicyAppliedSeq, requestSeq);
    _livePolicyGroups = next;
    return true;
  }

  void _captureCurrentPolicyRevisionLabels({LivePolicyGroupsSnapshot? live}) {
    final activeLive = live ?? _livePolicyGroups;
    if (!activeLive.isFresh || activeLive.revision == null) return;
    if (_policyRepair['runningSnapshotDiverged'] == true) return;
    final catalogRev = _effectivePolicyRevision;
    final liveRev = activeLive.revision!;
    if (catalogRev <= 0 || catalogRev != liveRev) return;
    final serverNames = <String, String>{
      for (final group in _subscriptions.subscriptions)
        for (final node in group.nodes) node.id: node.name,
    };
    _policyRevisionLabels.captureFromSnapshot(
      revision: liveRev,
      catalogRevision: catalogRev,
      groups: _effectivePolicyGroups,
      serverLabelsByNodeId: serverNames,
      live: activeLive,
    );
  }

  Future<void> _refreshLivePolicyGroups() async {
    final control = _policyControl;
    if (control == null) return;
    if (_state != TunnelState.connected) {
      if (!_livePolicyGroups.isInactive && mounted) {
        _set(_resetLivePolicySession);
      }
      return;
    }
    final epoch = _livePolicyEpoch;
    final requestSeq = ++_livePolicyRequestSeq;
    try {
      final snap = await control.policyGroupStatus();
      if (!mounted || epoch != _livePolicyEpoch || _state != TunnelState.connected) {
        return;
      }
      final shown = _livePolicyGroups;
      if (!_acceptLivePolicySnapshot(
        snap,
        epoch: epoch,
        requestSeq: requestSeq,
      )) {
        return;
      }
      // Asked every few seconds: the same answer draws nothing.
      if (!snap.showsSameAs(shown) || _agesMoved()) _set(() {});
      if (snap.isFresh) {
        try {
          final repair = await control.policyRepairState();
          if (mounted &&
              epoch == _livePolicyEpoch &&
              _state == TunnelState.connected &&
              requestSeq >= _livePolicyAppliedSeq &&
              !_sameJson(repair, _policyRepair)) {
            _set(() => _policyRepair = repair);
          }
        } on Object {
          // Non-fatal repair read failure; keep live snapshot.
        }
        if (mounted &&
            epoch == _livePolicyEpoch &&
            _state == TunnelState.connected &&
            requestSeq >= _livePolicyAppliedSeq) {
          _captureCurrentPolicyRevisionLabels(live: snap);
        }
      }
    } on Object {
      if (!mounted || epoch != _livePolicyEpoch || _state != TunnelState.connected) {
        return;
      }
      if (requestSeq < _livePolicyAppliedSeq) return;
      final shown = _livePolicyGroups;
      _livePolicyAppliedSeq = max(_livePolicyAppliedSeq, requestSeq);
      _livePolicyGroups = shown.isFresh
          ? shown.markStale()
          : const LivePolicyGroupsSnapshot.unknown('status_unavailable');
      if (!_livePolicyGroups.showsSameAs(shown) || _agesMoved()) _set(() {});
    }
  }

  /// Whether the clock alone changed what the window shows since it was drawn:
  /// a server test or the connection check went stale, or a minute passed, in
  /// which the other ages are told.
  bool _agesMoved() {
    final now = DateTime.now();
    if (now.difference(_drawnAt).inSeconds.abs() >= 60) return true;
    bool moved(bool Function(DateTime at) fresh) =>
        fresh(now) != fresh(_drawnAt);
    final checked = _healthAt;
    return checked != null &&
            moved((at) => at.difference(checked).inSeconds < 90) ||
        _pingResults.values.any(
          (result) => moved(
            (at) => probeFresh(result, result.configurationRevision, at),
          ),
        );
  }

  Future<void> _selectPolicyMemberLive(
    String groupId,
    String memberId, {
    required String session,
    required int expectedRevision,
    int? expectedLiveRevision,
    required int expectedGroupGeneration,
    required String requestId,
  }) async {
    final control = _policyControl;
    if (control == null) {
      throw PlatformException(code: 'unsupported_operation');
    }
    final epoch = _livePolicyEpoch;
    final requestSeq = ++_livePolicyRequestSeq;
    try {
      final reply = await control.selectPolicyMember(
        groupId,
        memberId,
        expectedRevision: expectedRevision,
        expectedLiveRevision: expectedLiveRevision,
        session: session,
        expectedGroupGeneration: expectedGroupGeneration,
        requestId: requestId,
      );
      if (!mounted) return;
      _explainClient.clearCache();
      var acceptedLive = false;
      _set(() {
        _policyGroupsOverride = reply.groups;
        _policyRevisionOverride = reply.revision;
        if (reply.live != null) {
          acceptedLive = _acceptLivePolicySnapshot(
            reply.live!,
            epoch: epoch,
            requestSeq: requestSeq,
          );
        }
      });
      if (reply.live == null) {
        await _refreshLivePolicyGroups();
      } else if (acceptedLive) {
        _captureCurrentPolicyRevisionLabels(live: reply.live);
      }
    } on PlatformException catch (error) {
      if (error.code == 'policy_revision_conflict' ||
          error.code == 'policy_session_changed') {
        unawaited(_refreshLivePolicyGroups());
        unawaited(_refreshPolicyState());
      }
      rethrow;
    }
  }

  Future<void> _checkPolicyGroupLive(
    String groupId, {
    required String session,
    required int expectedRevision,
    required int expectedGroupGeneration,
  }) async {
    final control = _policyControl;
    if (control == null) {
      throw PlatformException(code: 'unsupported_operation');
    }
    final epoch = _livePolicyEpoch;
    final requestSeq = ++_livePolicyRequestSeq;
    try {
      final snap = await control.checkPolicyGroup(
        groupId,
        session: session,
        expectedRevision: expectedRevision,
        expectedGroupGeneration: expectedGroupGeneration,
      );
      if (!mounted) return;
      _explainClient.clearCache();
      var accepted = false;
      _set(() {
        accepted = _acceptLivePolicySnapshot(
          snap,
          epoch: epoch,
          requestSeq: requestSeq,
        );
      });
      if (accepted) _captureCurrentPolicyRevisionLabels(live: snap);
    } on PlatformException catch (error) {
      if (error.code == 'policy_revision_conflict' ||
          error.code == 'policy_session_changed') {
        unawaited(_refreshLivePolicyGroups());
      }
      rethrow;
    }
  }

  Future<void> _refreshRouting() async {
    try {
      final value = await widget.tunnelControl.routingProfiles();
      if (mounted) _set(() => _setRouting(value));
    } on Object catch (error) {
      if (mounted && !_storageFailed(error)) {
        _set(() => _message = l10n.routingProfilesNotLoaded);
      }
    }
  }

  Future<bool> _runRouting(
    Future<RoutingSnapshot> Function() operation, {
    bool clearExplain = false,
  }) async {
    // An open editor can save while the tray runs Connect.
    if (_busy) return false;
    _set(() {
      _beginEdit();
      _message = null;
    });
    try {
      final value = await operation();
      if (mounted) _set(() => _setRouting(value, clearExplain: clearExplain));
      await _refreshState();
      return true;
    } on Object {
      if (mounted) {
        _set(() => _message = l10n.routingChangeFailed);
        // A failed download keeps its error in the profile, which the page
        // then shows with how to recover.
        await _refreshRouting();
      }
      return false;
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  /// Downloads the geofiles of the profile [id], or only [file], and its
  /// [lists] again. Asks about each address that needs the user's approval.
  Future<void> _refreshRoutingData(
    String id, {
    String? file,
    bool geofiles = true,
    bool lists = false,
  }) async {
    final control = widget.tunnelControl;
    ResourceApproval? approved, asked;
    do {
      approved = asked;
      asked = null;
      await _runRouting(() async {
        Object? failure;
        RoutingSnapshot? latest;
        for (final refresh in [
          if (geofiles)
            () => control.refreshRoutingGeofiles(
              id,
              file: file,
              approved: approved,
            ),
          if (lists) () => control.refreshManagedLists(id, approved: approved),
        ]) {
          try {
            latest = await refresh();
          } on Object catch (error) {
            asked ??= ResourceApproval.of(error);
            failure ??= error;
          }
        }
        if (failure != null) throw failure;
        return latest!;
      }, clearExplain: geofiles);
    } while (asked != null &&
        mounted &&
        await _approveDownload(
              l10n.reviewDownloadDestination,
              asked!.risks,
              asked!.destinations,
            ) ==
            true);
  }

  void _selectSettingsCategory(SettingsCategory category) {
    // Choosing a category ends a search and supersedes any pending editor open.
    _routingOpenEpoch++;
    _settingsSearch.clear();
    _set(() => _settingsCategory = category);
    if (category == SettingsCategory.system ||
        category == SettingsCategory.general) {
      unawaited(_refreshSystemInfo());
    }
    if (category == SettingsCategory.routes) unawaited(_refreshRouteTable());
  }
}
