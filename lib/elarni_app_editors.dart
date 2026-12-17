part of 'elarni_app.dart';

/// What a saved backup left out and why, in one message; null when it left
/// out nothing.
String? _backupLeftOut(List<BackupExclusion> excluded) {
  final forbidden = [
    for (final item in excluded)
      if (item.reason == 'sharing_disabled') item.name,
  ];
  final unrefreshed = [
    for (final item in excluded)
      if (item.reason != 'sharing_disabled') item.name,
  ];
  final text = [
    if (forbidden.isNotEmpty)
      l10n.backupSavedWithoutForbidden(forbidden.length, forbidden.join(', ')),
    if (unrefreshed.isNotEmpty)
      forbidden.isEmpty
          ? l10n.backupSavedWithoutUnrefreshed(
              unrefreshed.length,
              unrefreshed.join(', '),
            )
          : l10n.backupAlsoWithoutUnrefreshed(
              unrefreshed.length,
              unrefreshed.join(', '),
            ),
  ].join(' ');
  return text.isEmpty ? null : text;
}

/// Hides a [TextField]'s counter while keeping [TextField.maxLength].
Widget? _noCounter(
  BuildContext context, {
  required int currentLength,
  required bool isFocused,
  required int? maxLength,
}) => null;

Widget _warningNote(BuildContext context, Widget child) {
  final (foreground, background) = statusToneColors(
    context,
    StatusTone.warning,
  );
  return Container(
    width: double.infinity,
    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
    decoration: BoxDecoration(
      color: background,
      borderRadius: BorderRadius.circular(10),
    ),
    child: IconTheme(
      data: IconThemeData(color: foreground, size: 18),
      child: DefaultTextStyle.merge(
        style: TextStyle(fontSize: 12.5, color: foreground),
        child: child,
      ),
    ),
  );
}

extension _HomeEditors on _ElarniHomeState {
  Future<void> _troubleshoot() async {
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => LayoutBuilder(
        builder: (context, constraints) {
          final narrow =
              (constraints.maxWidth - 80).clamp(280.0, 548.0) - 48 < 360;
          return StatefulBuilder(
            builder: (context, refresh) {
          _troubleshootRefresh = (update) {
            if (context.mounted) refresh(update);
          };
          final refreshButton = OutlinedButton(
            key: const Key('troubleshoot-refresh'),
            onPressed: () async {
              await _refreshState();
              await _refreshAutomation();
              if (context.mounted) refresh(() {});
            },
            child: Text(l10n.refreshStatus),
          );
          final checkButton = OutlinedButton(
            key: const Key('troubleshoot-check'),
            onPressed:
                _stateAvailable &&
                    _state == TunnelState.connected &&
                    !_busy &&
                    (_health != 'checking' ||
                        _healthNodeId != _selectedNode?.id)
                ? () async {
                    final check = _checkConnection();
                    refresh(() {});
                    await check;
                    if (context.mounted) refresh(() {});
                  }
                : null,
            child: Text(l10n.checkConnection),
          );
          final retryButton = OutlinedButton(
            key: const Key('troubleshoot-retry'),
            onPressed:
                !_busy &&
                    _stateAvailable &&
                    _selectedNode != null &&
                    (_canConnect || _state == TunnelState.connected)
                ? () async {
                    final retry = _connect(retrySelected: true);
                    refresh(() {});
                    await retry;
                    if (context.mounted) refresh(() {});
                  }
                : null,
            child: Text(l10n.retrySelectedServer),
          );
          final exportButton = OutlinedButton(
            key: const Key('troubleshoot-export'),
            onPressed: _exportDiagnostics,
            child: Text(l10n.exportDiagnostics),
          );
          final logsButton = OutlinedButton(
            key: const Key('troubleshoot-logs'),
            onPressed: _openLogs,
            child: Text(l10n.logs),
          );
          Widget pair(Widget left, Widget right) => narrow
              ? Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [left, const SizedBox(height: 8), right],
                )
              : Row(
                  children: [
                    Expanded(child: left),
                    const SizedBox(width: 8),
                    Expanded(child: right),
                  ],
                );
          return AlertDialog(
            constraints: const BoxConstraints(minWidth: 280, maxWidth: 548),
            title: Text(l10n.connectionTroubleshooting),
            scrollable: true,
            content: SizedBox(
              width: 500,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    _stateAvailable
                        ? l10n.connectionStateLine(
                            _connectionStateLabel(_state.name),
                          )
                        : l10n.connectionStatusUnavailable,
                  ),
                  if (_healthLabel.isNotEmpty) Text(_healthLabel),
                  const SizedBox(height: 12),
                  Text(l10n.passingCheckScope),
                  if (_automation['enabled'] == true) ...[
                    const SizedBox(height: 12),
                    Text(
                      _automation['policy'] == 'fixed'
                          ? l10n.recoveryStaysOnServer
                          : l10n.recoveryTriesAllowedBackups,
                    ),
                    if (const {
                      'unsupportedPolicy',
                      'exhausted',
                      'exhaustedCandidates',
                      'invalidTarget',
                      'indeterminate',
                      'healthFailure',
                      'restorationFailed',
                    }.contains(_automation['status']))
                      Text(
                        ConnectionIssue.forCode(
                          _automation['status']! as String,
                        ).description,
                      ),
                  ],
                  for (final issue in _recentIssues.reversed)
                    Padding(
                      padding: const EdgeInsets.only(top: 12),
                      child: Text(issue.description),
                    ),
                  const SizedBox(height: 16),
                  Text(l10n.diagnosticsContents),
                  const SizedBox(height: 16),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      pair(refreshButton, checkButton),
                      const SizedBox(height: 8),
                      retryButton,
                      const SizedBox(height: 8),
                      pair(exportButton, logsButton),
                    ],
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(l10n.close),
              ),
            ],
          );
            },
          );
        },
      ),
    );
    _troubleshootRefresh = null;
  }

  Widget _dialogError(BuildContext context, String error) => Padding(
    padding: const EdgeInsets.only(top: 12),
    child: Semantics(
      liveRegion: true,
      child: Text(
        error,
        style: Theme.of(context).textTheme.bodyMedium?.copyWith(
          color: Theme.of(context).colorScheme.error,
          height: 1.4,
        ),
      ),
    ),
  );

  /// Moves the latest page-level failure message into an open dialog so it is
  /// visible above the modal barrier and leaves no stale banner after Cancel.
  String? _takeDialogError() {
    final failure = _message;
    if (failure != null && mounted) _set(() => _message = null);
    return failure;
  }

  Future<bool?> _commitEditor(
    BuildContext dialogContext,
    Future<bool> Function() save,
  ) async {
    if (_busy) return null;
    final route = ModalRoute.of(dialogContext);
    final bool saved;
    _editorSaving.value = true;
    try {
      saved = await save();
    } finally {
      _editorSaving.value = false;
    }
    if (saved && dialogContext.mounted && route?.isCurrent == true) {
      Navigator.pop(dialogContext);
    }
    return saved;
  }

  Future<void> _editListenerPorts() async {
    final socks = TextEditingController(text: '${_settings.socksPort}');
    final http = TextEditingController(text: '${_settings.httpPort}');
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: Text(l10n.socksAndHttpPorts),
          scrollable: true,
          content: SizedBox(
            width: 360,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                for (final entry in {
                  socks: l10n.socksPort,
                  http: l10n.httpPort,
                }.entries)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 18),
                    child: ElarniField(
                      label: entry.value,
                      child: TextField(
                        controller: entry.key,
                        keyboardType: TextInputType.number,
                        inputFormatters: [
                          FilteringTextInputFormatter.digitsOnly,
                          LengthLimitingTextInputFormatter(5),
                        ],
                      ),
                    ),
                  ),
                if (error != null)
                  Text(
                    error!,
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
              ],
            ),
          ),
          actions: [
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                final socksPort = int.tryParse(socks.text);
                final httpPort = int.tryParse(http.text);
                if (socksPort == null ||
                    httpPort == null ||
                    socksPort < 1 ||
                    socksPort > 65535 ||
                    httpPort < 1 ||
                    httpPort > 65535 ||
                    socksPort == httpPort) {
                  update(() => error = l10n.useDifferentPorts);
                  return;
                }
                await _commitEditor(
                  context,
                  () => _saveSettings(
                    _settings.copyWith(
                      socksPort: socksPort,
                      httpPort: httpPort,
                    ),
                  ),
                );
                if (context.mounted && _message != null)
                  update(() => error = _message);
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    socks.dispose();
    http.dispose();
  }

  Future<void> _editUpdateFeed() async {
    final controller = TextEditingController(
      text: widget.desktop.updateFeedURL,
    );
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: Text(l10n.updateFeed),
          content: SizedBox(
            width: 420,
            child: ElarniField(
              label: l10n.feedAddress,
              child: TextField(
                key: const Key('update-feed-url'),
                controller: controller,
                autofocus: true,
                keyboardType: TextInputType.url,
                decoration: InputDecoration(
                  hintText: 'https://',
                  helperText: l10n.feedEmptyTurnsOff,
                  errorText: error,
                  errorMaxLines: 3,
                ),
              ),
            ),
          ),
          actions: [
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () {
                final url = controller.text.trim();
                if (url.isNotEmpty && !isHttpsURL(url)) {
                  update(() => error = l10n.feedNeedsHttps);
                  return;
                }
                _commitEditor(context, () async {
                  try {
                    await widget.desktop.update(updateFeedURL: url);
                    return true;
                  } on Object {
                    if (context.mounted)
                      update(
                        () => error = widget.desktop.error ?? l10n.feedNotSaved,
                      );
                    return false;
                  }
                });
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    controller.dispose();
  }

  Future<void> _editFragmentation() async {
    final packets = TextEditingController(text: _settings.fragmentPackets);
    final length = TextEditingController(text: _settings.fragmentLength);
    final interval = TextEditingController(text: _settings.fragmentInterval);
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          constraints: const BoxConstraints(minWidth: 280, maxWidth: 488),
          title: Text(l10n.fragmentationOptions),
          scrollable: true,
          content: SizedBox(
            width: 440,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                ElarniField(
                  label: l10n.fragmentPackets,
                  child: TextField(
                    controller: packets,
                    maxLength: 11,
                    buildCounter: _noCounter,
                    decoration: InputDecoration(
                      helperText: l10n.fragmentPacketsHelp,
                    ),
                  ),
                ),
                const SizedBox(height: 18),
                ElarniField(
                  label: l10n.fragmentLengthBytes,
                  child: TextField(
                    controller: length,
                    maxLength: 11,
                    buildCounter: _noCounter,
                    decoration: InputDecoration(
                      helperText: l10n.fragmentLengthHelp,
                    ),
                  ),
                ),
                const SizedBox(height: 18),
                ElarniField(
                  label: l10n.intervalMs,
                  child: TextField(
                    controller: interval,
                    maxLength: 11,
                    buildCounter: _noCounter,
                    decoration: InputDecoration(
                      helperText: l10n.fragmentIntervalHelp,
                    ),
                  ),
                ),
                if (error != null) ...[
                  const SizedBox(height: 12),
                  Text(
                    error!,
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ],
              ],
            ),
          ),
          actions: [
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                final value = _settings.copyWith(
                  fragmentPackets: packets.text.trim(),
                  fragmentLength: length.text.trim(),
                  fragmentInterval: interval.text.trim(),
                );
                if (!value.validFragmentation) {
                  update(() => error = l10n.useValidRanges);
                } else {
                  await _commitEditor(context, () => _saveSettings(value));
                  if (context.mounted && _message != null)
                    update(() => error = _message);
                }
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    packets.dispose();
    length.dispose();
    interval.dispose();
  }

  Future<void> _editInboundCredentials() async {
    final username = TextEditingController();
    final password = TextEditingController();
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: ElarniHelpLabel(
            l10n.proxyLogin,
            help: l10n.proxyCredentialsStored,
          ),
          actionsOverflowButtonSpacing: 8,
          scrollable: true,
          content: SizedBox(
            width: 400,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.setProxyCredentials,
                  style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                    height: 1.4,
                  ),
                ),
                const SizedBox(height: 16),
                ElarniField(
                  label: l10n.username,
                  child: TextField(
                    controller: username,
                    autocorrect: false,
                    enableSuggestions: false,
                    textInputAction: TextInputAction.next,
                    decoration: InputDecoration(hintText: l10n.enterUsername),
                  ),
                ),
                const SizedBox(height: 16),
                ElarniField(
                  label: l10n.password,
                  child: TextField(
                    controller: password,
                    obscureText: true,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: InputDecoration(hintText: l10n.enterPassword),
                  ),
                ),
                if (error != null) ...[
                  const SizedBox(height: 16),
                  Semantics(
                    liveRegion: true,
                    child: Text(
                      error!,
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                        color: Theme.of(context).colorScheme.error,
                        height: 1.4,
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
          actions: [
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                if ([username.text, password.text].any(
                      (text) =>
                          text.isEmpty ||
                          utf8.encode(text).length > 255 ||
                          text.runes.any((rune) => rune < 32 || rune == 127),
                    ) ||
                    username.text.contains(':')) {
                  update(() => error = l10n.credentialRules);
                  return;
                }
                await _commitEditor(
                  context,
                  () => _saveInboundCredentials(username.text, password.text),
                );
                if (context.mounted && _message != null)
                  update(() => error = _message);
              },
              child: Text(l10n.saveAndEnable),
            ),
          ],
        ),
      ),
    );
    username.clear();
    password.clear();
    username.dispose();
    password.dispose();
  }

  Future<bool> _saveInboundCredentials(String username, String password) async {
    _set(() => _busy = true);
    try {
      final settings = await widget.tunnelControl.updateInboundCredentials(
        username,
        password,
      );
      if (mounted)
        _set(() {
          _settings = settings;
          _dropSavedRouteChecks();
          _message = null;
        });
      await _loadInboundLogin();
      return true;
    } on Object {
      await _refreshSettings();
      if (mounted) _set(() => _message = l10n.credentialsNotApplied);
      return false;
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  Future<bool> _confirmICMP() async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(l10n.runIcmpTestQuestion),
          content: Text(l10n.icmpDisconnectsTunnel),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(l10n.cancel),
            ),
            ElarniDangerButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(l10n.continueAction),
            ),
          ],
        ),
      ) ??
      false;

  /// Edits the included or excluded routes; Save saves the list alone, on the
  /// route checkboxes as saved: ones flipped stay in the save bar. A list the
  /// saved checkboxes cannot take, or one the platform refuses, keeps the
  /// dialog open with the reason.
  Future<void> _editRoutes({required bool included}) async {
    final shown = _withRouteChecks(_settings);
    final controller = TextEditingController(
      text: (included ? shown.includedRoutes : shown.excludedRoutes).join('\n'),
    );
    // Pasted lists also use commas and spaces. Every platform takes CIDR
    // only, so a bare address is that one host.
    String cidr(String route) {
      if (route.contains('/')) return route;
      try {
        Uri.parseIPv4Address(route);
        return '$route/32';
      } on FormatException {
        // Not IPv4; perhaps IPv6.
      }
      try {
        Uri.parseIPv6Address(route);
        return '$route/128';
      } on FormatException {
        // Saving reports the invalid entry.
        return route;
      }
    }

    List<String> parse(String value) => value
        .split(RegExp(r'[\s,]+'))
        .where((route) => route.isNotEmpty)
        .map(cidr)
        .toSet()
        .toList(growable: false);

    final title = included ? l10n.includedRoutes : l10n.excludedRoutes;
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: Text(title),
          content: Semantics(
            label: title,
            child: TextField(
              controller: controller,
              minLines: 6,
              maxLines: 12,
              decoration: InputDecoration(
                hintText: l10n.oneCidrPerLine,
                errorText: error,
                errorMaxLines: 4,
              ),
            ),
          ),
          actions: <Widget>[
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                final routes = parse(controller.text);
                final base = _settings;
                final next = included
                    ? base.copyWith(includedRoutes: routes)
                    : base.copyWith(excludedRoutes: routes);
                if (next.routeEnforcementError case final code?) {
                  update(() => error = routeEnforcementText(code));
                  return;
                }
                await _commitEditor(context, () {
                  late final Future<bool> save;
                  save = () async {
                    final saved = await _saveSettings(next);
                    if (saved && mounted) _set(() => _routesNotice = null);
                    return saved;
                  }().whenComplete(() {
                    if (identical(_routeListSave, save)) _routeListSave = null;
                  });
                  _routeListSave = save;
                  return save;
                });
                if (context.mounted && _message != null)
                  update(() => error = _message);
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    controller.dispose();
  }

  Future<void> _editTrustedWiFi() async {
    final controller = TextEditingController(
      text: _settings.trustedWiFiNetworks.join('\n'),
    );
    String? error;
    // Windows and Linux read the joined network's name, and a failed or late
    // reading shows nothing. The read starts once the dialog's first frame is
    // drawn: the Windows reader answers on this isolate, and a slow one must
    // not keep the dialog from opening.
    final joined = widget.desktopCore
        ? WidgetsBinding.instance.endOfFrame
              .then((_) => widget.tunnelControl.currentWiFi())
              .then<String?>(
                (reading) => switch (reading) {
                  {'name': final String name, 'denied': false}
                      when name.isNotEmpty =>
                    name,
                  _ => null,
                },
                onError: (Object _) => null,
              )
        : null;
    void trust(String name) {
      final text = controller.text;
      final lines = text.isEmpty || text.endsWith('\n') ? text : '$text\n';
      controller.value = TextEditingValue(
        text: '$lines$name',
        selection: TextSelection.collapsed(offset: lines.length + name.length),
      );
    }

    Widget joinedNetwork(BuildContext context, String name) =>
        ListenableBuilder(
          listenable: controller,
          builder: (context, _) {
            final trusted = controller.text
                .split('\n')
                .any((line) => line.trim() == name);
            // Save trims each line and splits at line ends: a name that would
            // not come back as itself is shown, and cannot be trusted here.
            final savable =
                name == name.trim() &&
                _settings
                    .copyWith(trustedWiFiNetworks: [name])
                    .validTrustedWiFi;
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.wifiConnectedNow,
                  style: elarniFieldLabelStyle(context),
                ),
                const SizedBox(height: elarniFieldLabelGap),
                // A plain ListTile: the scrollable AlertDialog measures its
                // content's intrinsic size, which a LayoutBuilder cannot give.
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(name),
                  subtitle: Text(
                    trusted ? l10n.wifiTrustedHere : l10n.wifiNotTrustedHere,
                  ),
                  onTap: trusted || !savable ? null : () => trust(name),
                  trailing: trusted || !savable
                      ? const SizedBox.shrink()
                      : OutlinedButton(
                          onPressed: () => trust(name),
                          child: Text(l10n.trustWifi),
                        ),
                ),
                const SizedBox(height: 12),
              ],
            );
          },
        );
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          constraints: const BoxConstraints(minWidth: 280, maxWidth: 508),
          title: Text(l10n.trustedWifiNetworks),
          scrollable: true,
          content: SizedBox(
            width: 460,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (joined != null)
                  FutureBuilder<String?>(
                    future: joined,
                    builder: (context, reading) => switch (reading.data) {
                      final name? => joinedNetwork(context, name),
                      null => const SizedBox.shrink(),
                    },
                  ),
                Semantics(
                  label: l10n.trustedWifiNetworks,
                  child: TextField(
                    controller: controller,
                    minLines: 6,
                    maxLines: 12,
                    decoration: InputDecoration(
                      hintText: l10n.oneNetworkPerLine,
                      errorText: error,
                      errorMaxLines: 4,
                    ),
                  ),
                ),
              ],
            ),
          ),
          actions: <Widget>[
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                final names = controller.text
                    .split('\n')
                    .map((line) => line.trim())
                    .where((line) => line.isNotEmpty)
                    .toSet()
                    .toList(growable: false);
                final next = _settings.copyWith(trustedWiFiNetworks: names);
                if (!next.validTrustedWiFi) {
                  update(() => error = l10n.trustedWifiRules);
                  return;
                }
                if (error != null) update(() => error = null);
                final saved = await _commitEditor(
                  context,
                  () => _saveSettings(next),
                );
                if (saved == false && context.mounted) {
                  final failure = _takeDialogError();
                  if (failure != null) update(() => error = failure);
                }
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    controller.dispose();
  }

  Future<void> _catalogBackup({required bool restore}) async {
    // A restore replaces a catalog that loads; while it does not, the reason
    // is said before a password that could not help.
    if (restore && await _refreshStorage() != null) return;
    if (!mounted) return;
    final password = TextEditingController();
    final confirmation = TextEditingController();
    String? error;
    final secret = await _showEditorDialog<String>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          constraints: const BoxConstraints(minWidth: 280, maxWidth: 508),
          title: Text(
            restore ? l10n.restoreBackup : l10n.createEncryptedBackup,
          ),
          content: SizedBox(
            width: 460,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (restore)
                    _warningNote(
                      context,
                      ElarniHelpLabel(
                        l10n.restoreBackupWarning,
                        help: l10n.restoreBackupReplacesHelp,
                      ),
                    )
                  else
                    DefaultTextStyle.merge(
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                      child: ElarniHelpLabel(
                        l10n.createBackupSummary,
                        help: l10n.createBackupDetails,
                      ),
                    ),
                  const SizedBox(height: 14),
                  ElarniField(
                    label: l10n.backupPassword,
                    child: TextField(
                      controller: password,
                      obscureText: true,
                      maxLength: 1024,
                      buildCounter: _noCounter,
                      decoration: InputDecoration(
                        helperText: l10n.atLeast12Characters,
                      ),
                    ),
                  ),
                  if (!restore) ...[
                    const SizedBox(height: 12),
                    ElarniField(
                      label: l10n.confirmPassword,
                      child: TextField(
                        controller: confirmation,
                        obscureText: true,
                        maxLength: 1024,
                        buildCounter: _noCounter,
                      ),
                    ),
                    const SizedBox(height: 12),
                    _warningNote(context, Text(l10n.backupPasswordWarning)),
                  ],
                  if (error != null) ...[
                    const SizedBox(height: 12),
                    Text(
                      error!,
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: Text(l10n.cancel),
            ),
            Builder(
              builder: (context) {
                void submit() {
                  final bytes = utf8.encode(password.text).length;
                  if (password.text.runes.length < 12 ||
                      bytes > 1024 ||
                      !restore && password.text != confirmation.text) {
                    update(() => error = l10n.backupPasswordRules);
                  } else {
                    Navigator.pop(context, password.text);
                  }
                }

                // Restoring replaces the catalog; saving a backup changes nothing.
                return restore
                    ? ElarniDangerButton(
                        onPressed: submit,
                        child: Text(l10n.chooseBackupAndRestore),
                      )
                    : FilledButton(
                        onPressed: submit,
                        child: Text(l10n.saveBackup),
                      );
              },
            ),
          ],
        ),
      ),
    );
    password.dispose();
    confirmation.dispose();
    if (secret == null || !mounted || _busy) return;
    _set(() => _busy = true);
    try {
      var excluded = const <BackupExclusion>[];
      var moved = const <String>[];
      if (restore) {
        final before = _settings.perAppTargets;
        await widget.tunnelControl.restoreCatalogBackup(secret);
        await _load();
        // The rules whose server the backup did not have: the restore gave
        // them the routing target. With Per-app routing off no app was
        // routed through a server, so none is named.
        moved = [
          if (_settings.perAppMode != 'off')
            for (final MapEntry(:key, :value) in before.entries)
              if (value.startsWith('node:') &&
                  _settings.perAppTargets[key] == 'routing')
                key,
        ];
      } else {
        excluded = await widget.tunnelControl.exportCatalogBackup(secret);
      }
      if (mounted)
        _set(
          () => _message = restore
              ? [
                  l10n.backupRestored,
                  if (moved.isNotEmpty)
                    l10n.backupRestoredPerAppTargets(
                      moved.map(perAppRuleName).toSet().join(', '),
                    ),
                ].join(' ')
              : _backupLeftOut(excluded) ?? l10n.encryptedBackupSaved,
        );
    } on PlatformException catch (error) {
      if (mounted &&
          !{'cancelled', 'operation_cancelled'}.contains(error.code)) {
        _set(
          () => _message = switch (error.code) {
            'sharing_disabled' => l10n.sharingDisabledByProvider,
            'sharing_refresh_required' => l10n.refreshBeforeBackup,
            'rollback_failed' => l10n.restoreRollbackFailed,
            'backup_unsupported' => l10n.backupUnsupported,
            // The store failed, not the password or the file.
            final code
                when restore &&
                    supportIssueCode(code) == 'storage_unavailable' =>
              ConnectionIssue.forCode(code).description,
            _ => restore ? l10n.restoreFailedCheck : l10n.backupNotSavedCheck,
          },
        );
        _storageFailed(error);
      }
      if (restore) await _load();
    } on Object {
      if (mounted)
        _set(
          () =>
              _message = restore ? l10n.backupNotRestored : l10n.backupNotSaved,
        );
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  /// Shows the share link of a subscription, or of one server, as a QR code
  /// to scan and text to copy.
  Future<void> _shareSubscription(String id, {bool subscription = true}) async {
    _set(() => _busy = true);
    try {
      final shared = await widget.tunnelControl.shareClient(
        id,
        subscription: subscription,
      );
      final text = shared['text'] as String;
      final png = shared['png'] is String
          ? base64Decode(shared['png']! as String)
          : null;
      if (!mounted) return;
      await _showShared(
        subscription ? l10n.shareSubscription : l10n.shareServer,
        text,
        [
          if (png != null)
            Image.memory(
              png,
              width: 384,
              height: 384,
              semanticLabel: l10n.connectionQrCode,
            )
          else
            Text(l10n.configTooLargeForQr),
          const SizedBox(height: 12),
          Text(l10n.anyoneCanUseDetails),
        ],
        png: png,
      );
    } on Object {
      if (mounted) _set(() => _message = l10n.sharingUnavailable);
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  /// Shows a routing profile's JSON to copy, the text Android and iOS share,
  RoutingPolicyControl? get _policyControl =>
      widget.tunnelControl is RoutingPolicyControl
      ? widget.tunnelControl as RoutingPolicyControl
      : null;

  List<PolicyGroup> get _effectivePolicyGroups =>
      _policyGroupsOverride ?? _routing.policyGroups;

  int get _effectivePolicyRevision =>
      max(_policyRevisionOverride ?? 0, max(_routing.revision, _subscriptions.revision));

  Map<String, String> get _routingProfileNames => {
    for (final profile in _routing.profiles) profile.id: profile.name,
  };

  Map<String, int> get _linkedGroupCounts {
    final counts = <String, int>{};
    for (final profile in _routing.profiles) {
      final policy = profile.policy;
      if (policy == null) continue;
      for (final groupId in policy.referencedGroups) {
        counts[groupId] = (counts[groupId] ?? 0) + 1;
      }
    }
    return counts;
  }

  int get _pendingRepairCount {
    final items = _policyRepair['items'];
    final pendingList = _policyRepair['pending'];
    final pendingCount = pendingList is List
        ? pendingList.length
        : (_policyRepair['pendingConfirmations'] as int? ?? 0);
    return (items is List ? items.length : 0) + pendingCount;
  }

  bool _isPolicyUnsupported(Object error) =>
      error is MissingPluginException ||
      (error is PlatformException && error.code == 'unsupported_operation');

  void _markPolicyUnsupported() {
    if (mounted && !_policyUnsupported) {
      _set(() => _policyUnsupported = true);
    }
  }

  Future<void> _refreshPolicyState() async {
    final control = _policyControl;
    if (control == null || _policyUnsupported) return;
    try {
      final groupsReply = await control.policyGroups();
      Map<String, Object?> repair = const {};
      try {
        repair = await control.policyRepairState();
      } on Object catch (e) {
        if (!_isPolicyUnsupported(e)) rethrow;
      }
      if (!mounted) return;
      _set(() {
        _policyGroupsOverride = groupsReply.groups;
        _policyRevisionOverride = groupsReply.revision;
        _policyRepair = repair;
      });
    } on Object catch (e) {
      if (_isPolicyUnsupported(e)) {
        _markPolicyUnsupported();
        return;
      }
      // Non-fatal: fallback to routing snapshot's groups.
    }
  }

  /// Prepares safe portable Happ JSON for Copy, File export, and QR sharing
  /// via `exportRoutingProfile`, previewing loss, requiring explicit consent,
  /// failing closed on non-representable profiles, and never mutating the
  /// source catalog.
  Future<String?> _prepareSafeRoutingExport(RoutingProfile profile) async {
    final control = _policyControl;
    if (control == null || _policyUnsupported) {
      if (profile.policy != null) {
        if (mounted) {
          _set(
            () => _message = _policyUnsupported
                ? l10n.policyErrorRuntimeUnsupported
                : l10n.policyErrorExportNotRepresentable,
          );
        }
        return null;
      }
      return profile.json;
    }
    final Map<String, Object?> preview;
    try {
      preview = await control.exportRoutingProfile(
        profile.id,
        mode: 'preview',
        format: 'json',
      );
    } on Object catch (error) {
      if (_isPolicyUnsupported(error)) {
        _markPolicyUnsupported();
        if (profile.policy == null) return profile.json;
        if (mounted) {
          _set(() => _message = l10n.policyErrorRuntimeUnsupported);
        }
        return null;
      }
      if (mounted) _set(() => _message = policyErrorMessage(error));
      return null;
    }
    final status = preview['status'] as String?;
    final representable = preview['representable'] == true;
    final loss = preview['loss'] is Map
        ? Map<String, Object?>.from(preview['loss']! as Map)
        : preview;
    if (status == 'notRepresentable' ||
        preview['refusalCode'] == 'routing_export_not_representable' ||
        (!representable &&
            status != 'consentRequired' &&
            status != 'lossy')) {
      if (mounted) {
        _set(() => _message = l10n.policyErrorExportNotRepresentable);
      }
      return null;
    }
    int count(String key) => loss[key] is int ? loss[key]! as int : 0;
    final needsConsent =
        status == 'consentRequired' ||
        status == 'lossy' ||
        loss['hasLoss'] == true ||
        loss['requiresLossConsent'] == true ||
        loss['requiresManagedSnapshotConsent'] == true ||
        count('downgradedServerRules') > 0 ||
        count('downgradedGroupRules') > 0 ||
        count('downgradedUnavailableRules') > 0 ||
        count('downgradedManagedRules') > 0 ||
        count('snapshottedManagedSources') > 0;
    var acceptLoss = false;
    var allowManagedSnapshot = false;
    if (needsConsent) {
      if (!mounted) return null;
      final consent = await showRoutingExportConsentDialog(
        context,
        profileName: profile.name,
        loss: {
          ...loss,
          if (status == 'lossy') 'hasLoss': true,
        },
      );
      if (consent == null || !mounted) return null;
      acceptLoss = consent.acceptLoss;
      allowManagedSnapshot = consent.allowManagedSnapshot;
    }
    final Map<String, Object?> exported;
    try {
      exported = await control.exportRoutingProfile(
        profile.id,
        mode: 'export',
        format: 'json',
        acceptLoss: acceptLoss,
        allowManagedSnapshot: allowManagedSnapshot,
      );
    } on Object catch (error) {
      if (_isPolicyUnsupported(error)) {
        _markPolicyUnsupported();
        if (profile.policy == null) return profile.json;
        if (mounted) {
          _set(() => _message = l10n.policyErrorRuntimeUnsupported);
        }
        return null;
      }
      if (mounted) _set(() => _message = policyErrorMessage(error));
      return null;
    }
    final payload = exported['exported'] is Map
        ? Map<String, Object?>.from(exported['exported']! as Map)
        : exported;
    final content = payload['content'];
    if (exported['status'] == 'notRepresentable' ||
        exported['representable'] == false ||
        content is! String ||
        content.isEmpty) {
      if (mounted) {
        _set(() => _message = l10n.policyErrorExportNotRepresentable);
      }
      return null;
    }
    return content;
  }

  /// Exports [profile] as a safe portable JSON file.
  Future<void> _exportRoutingFile(RoutingProfile profile) async {
    final content = await _prepareSafeRoutingExport(profile);
    if (content == null || !mounted) return;
    await _saveFile('json', utf8.encode(content));
  }

  /// Resets [profile], showing local policy loss preview when applicable.
  Future<void> _resetRoutingWithPreview(RoutingProfile profile) async {
    var message = l10n.replaceEditsQuestion(profile.name);
    final control = _policyControl;
    if (profile.policy != null && control != null && !_policyUnsupported) {
      try {
        final preview = await control.resetRoutingProfilePreview(profile.id);
        final custom = preview['removedCustomRuleCount'] as int? ?? 0;
        final managed = preview['removedManagedBindingCount'] as int? ?? 0;
        if (custom > 0 || managed > 0) {
          message =
              '$message\n\n${l10n.policyResetPreviewDetails(profile.name, custom, managed)}';
        }
      } on Object catch (error) {
        if (_isPolicyUnsupported(error)) {
          _markPolicyUnsupported();
        } else {
          if (mounted) _set(() => _message = policyErrorMessage(error));
          return;
        }
      }
    }
    if (!mounted) return;
    if (await _confirmRouting(
      l10n.resetRoutingProfileQuestion,
      message,
      l10n.reset,
    )) {
      await _runRouting(
        () => widget.tunnelControl.resetRoutingProfile(profile.id),
        clearExplain: true,
      );
      await _refreshPolicyState();
    }
  }

  /// Shares [profile] via safe portable export across Copy, Save to file,
  /// and its QR code when the exported JSON fits one.
  Future<void> _shareRouting(RoutingProfile profile) async {
    final content = await _prepareSafeRoutingExport(profile);
    if (content == null || !mounted) return;
    Uint8List? png;
    var tooLarge = false;
    try {
      final shared = await widget.tunnelControl.qrCode(content);
      if (shared['png'] case final String data) {
        png = base64Decode(data);
      } else {
        tooLarge = true;
      }
    } on Object {
      // The JSON is still there to copy or save.
    }
    if (!mounted) return;
    await _showShared(l10n.shareRoutingProfile, content, [
      if (png != null) ...[
        Image.memory(
          png,
          width: 384,
          height: 384,
          semanticLabel: l10n.connectionQrCode,
        ),
        const SizedBox(height: 12),
      ] else if (tooLarge) ...[
        Text(l10n.configTooLargeForQr),
        const SizedBox(height: 12),
      ],
      Align(
        alignment: AlignmentDirectional.centerStart,
        child: Text(
          profile.name,
          style: Theme.of(context).textTheme.titleSmall,
        ),
      ),
      const SizedBox(height: 8),
      SelectableText(
        content,
        key: const Key('shared-routing-json'),
        style: elarniMonoStyle.copyWith(fontSize: 12),
      ),
    ], png: png);
  }

  /// Saves [bytes] as a file of [kind] where the user chooses. A cancelled
  /// save panel says nothing.
  Future<bool> _saveFile(String kind, Uint8List bytes) async {
    _set(() => _message = null);
    try {
      final saved = await widget.tunnelControl.saveFile(kind, bytes);
      if (saved && mounted) _set(() => _message = l10n.fileSaved);
      return saved;
    } on Object catch (error) {
      final code = error is PlatformException ? error.code : '';
      if (!const {'cancelled', 'operation_cancelled'}.contains(code) && mounted)
        _set(() => _message = l10n.fileNotSaved);
      return false;
    }
  }

  /// The share dialog: [content] above Close, buttons saving [text] and the
  /// QR code [png] to a file, and a button copying [text].
  Future<void> _showShared(
    String title,
    String text,
    List<Widget> content, {
    Uint8List? png,
  }) {
    String? error;
    return showDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) {
          Future<void> save(String kind, Uint8List bytes) async {
            if (error != null) update(() => error = null);
            if (await _saveFile(kind, bytes)) {
              if (context.mounted) Navigator.pop(context);
            } else if (context.mounted) {
              final failure = _takeDialogError();
              if (failure != null) update(() => error = failure);
            }
          }

          return AlertDialog(
            title: Text(title),
            scrollable: true,
            // The four actions stay on one row: they are wider than the QR code and the 480 limit.
            constraints: const BoxConstraints(minWidth: 280),
            content: SizedBox(
              width: 384,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  ...content,
                  if (error != null)
                    Align(
                      alignment: AlignmentDirectional.centerStart,
                      child: _dialogError(context, error!),
                    ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(l10n.close),
              ),
              OutlinedButton(
                key: const Key('shared-save-text'),
                onPressed: () => save('text', utf8.encode(text)),
                child: Text(l10n.saveToFile),
              ),
              if (png != null)
                OutlinedButton(
                  key: const Key('shared-save-qr'),
                  onPressed: () => save('png', png),
                  child: Text(l10n.saveQrImage),
                ),
              FilledButton(
                onPressed: () async {
                  if (error != null) update(() => error = null);
                  try {
                    await Clipboard.setData(ClipboardData(text: text));
                    if (context.mounted) Navigator.pop(context);
                    if (mounted) _set(() => _message = null);
                  } on Object {
                    if (context.mounted) {
                      update(() => error = l10n.copyDetailsFailed);
                    }
                  }
                },
                child: Text(l10n.copy),
              ),
            ],
          );
        },
      ),
    );
  }

  /// Opens Flutter's license page, with the notices desktop packages ship.
  void _openLicenses() {
    registerShippedNotices();
    final version = _systemInfo['appVersion'];
    showLicensePage(
      context: context,
      applicationName: 'Elarni',
      applicationVersion: version is String ? version : null,
    );
  }

  /// Asks for one server's IP type, with the choices Settings offers for the
  /// selected server.
  Future<void> _chooseNodeIPPreference(SubscriptionNode node) async {
    final current = node.ipPreference ?? 'default';
    final choice = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.serverIpType),
        scrollable: true,
        content: RadioGroup<String>(
          groupValue: current,
          // Any choice closes the picker; the selected row reports null.
          onChanged: (value) => Navigator.pop(context, value ?? current),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(ServerLocation.displayNameOf(node)),
              const SizedBox(height: 8),
              for (final (value, label) in [
                ('default', l10n.useAppDefault),
                ('automatic', l10n.automatic),
                ('ipv4', 'IPv4'),
                ('ipv6', 'IPv6'),
              ])
                ElarniRadioTile<String>(
                  key: ValueKey('server-ip-choice:$value'),
                  value: value,
                  title: label,
                  toggleable: true,
                ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(l10n.cancel),
          ),
        ],
      ),
    );
    if (!mounted || choice == null || choice == current || _busy) return;
    await _setNodeIPPreference(node.id, choice == 'default' ? null : choice);
  }

  Future<void> _editSubscriptionFetch(SubscriptionGroup group) async {
    final hosts = TextEditingController(text: group.fallbackHosts.join('\n'));
    final refresh = TextEditingController(
      text: group.fetchOptions['refreshHours'] ?? '',
    );
    final providerHours = group.metadata['updateIntervalHours'];
    final scheduleHours = providerHours is int
        ? providerHours
        : _settings.subscriptionAutoUpdateHours;
    final agent = TextEditingController(
      text: group.fetchOptions['userAgent'] ?? '',
    );
    final address = TextEditingController(
      text: group.fetchOptions['connectAddress'] ?? '',
    );
    final httpHost = TextEditingController(
      text: group.fetchOptions['httpHost'] ?? '',
    );
    final length = TextEditingController(
      text: group.fetchOptions['fragmentLength'] ?? '80-250',
    );
    final interval = TextEditingController(
      text: group.fetchOptions['fragmentInterval'] ?? '10-100',
    );
    var customRefresh = (group.fetchOptions['refreshHours'] ?? '').isNotEmpty;
    var fragment = (group.fetchOptions['fragmentLength'] ?? '').isNotEmpty;
    int advancedCount() =>
        (agent.text.trim().isNotEmpty ? 1 : 0) +
        (address.text.trim().isNotEmpty ? 1 : 0) +
        (httpHost.text.trim().isNotEmpty ? 1 : 0) +
        (fragment ? 1 : 0);
    var advancedOpen = advancedCount() > 0;
    String? error;
    Widget labelled(
      BuildContext ctx,
      String title,
      String help,
      TextField field,
    ) => Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        DefaultTextStyle.merge(
          style: elarniFieldLabelStyle(ctx),
          child: ElarniHelpLabel(title, help: help),
        ),
        const SizedBox(height: elarniFieldLabelGap),
        Semantics(label: title, child: field),
      ],
    );
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          constraints: const BoxConstraints(minWidth: 280, maxWidth: 508),
          title: Text(l10n.downloadOptions),
          content: SizedBox(
            width: 460,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    l10n.subscriptionRefresh,
                    style: elarniGroupStyle(context),
                  ),
                  RadioGroup<bool>(
                    groupValue: customRefresh,
                    onChanged: (value) {
                      if (value != null) update(() => customRefresh = value);
                    },
                    child: Column(
                      children: [
                        ElarniRadioTile<bool>(
                          key: const Key('subscription-refresh-default'),
                          value: false,
                          title: providerHours is int
                              ? l10n.providerSchedule
                              : l10n.appSchedule,
                          subtitle: l10n.everyHoursFull(scheduleHours),
                        ),
                        ElarniRadioTile<bool>(
                          key: const Key('subscription-refresh-own'),
                          value: true,
                          title: l10n.myOwn,
                        ),
                      ],
                    ),
                  ),
                  if (customRefresh)
                    Padding(
                      padding: const EdgeInsets.only(left: 36, top: 4),
                      child: ElarniField(
                        label: l10n.hoursRange,
                        child: TextField(
                          key: const Key('subscription-refresh-hours'),
                          controller: refresh,
                          keyboardType: TextInputType.number,
                        ),
                      ),
                    ),
                  const SizedBox(height: 14),
                  labelled(
                    context,
                    l10n.fallbackHosts,
                    l10n.fallbackHostsHelp,
                    TextField(
                      key: const Key('subscription-fallback-hosts'),
                      controller: hosts,
                      minLines: 3,
                      maxLines: 8,
                      maxLength: 2048,
                      buildCounter: _noCounter,
                      onChanged: (_) => update(() {}),
                      decoration: InputDecoration(
                        hintText: l10n.oneHostPerLine,
                      ),
                    ),
                  ),
                  if (hosts.text.trim().isNotEmpty) ...[
                    const SizedBox(height: 8),
                    _warningNote(context, Text(l10n.fallbackHostsTokenWarning)),
                  ],
                  const SizedBox(height: 16),
                  DecoratedBox(
                    decoration: BoxDecoration(
                      border: Border.all(
                        color: Theme.of(context).colorScheme.outlineVariant,
                      ),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        ListTile(
                          key: const Key('subscription-advanced'),
                          dense: true,
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: 12,
                            vertical: 2,
                          ),
                          onTap: () =>
                              update(() => advancedOpen = !advancedOpen),
                          title: Text(l10n.settingsAdvanced),
                          subtitle: Text(l10n.subscriptionAdvancedSubtitle),
                          trailing: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Container(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 8,
                                  vertical: 2,
                                ),
                                decoration: ShapeDecoration(
                                  color: Theme.of(
                                    context,
                                  ).colorScheme.surfaceContainerHighest,
                                  shape: const StadiumBorder(),
                                ),
                                child: Text(
                                  advancedCount() == 0
                                      ? l10n.noneSet
                                      : l10n.countSet(advancedCount()),
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: Theme.of(
                                      context,
                                    ).colorScheme.onSurfaceVariant,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 6),
                              Icon(
                                advancedOpen
                                    ? CupertinoIcons.chevron_down
                                    : CupertinoIcons.chevron_right,
                                size: 16,
                              ),
                            ],
                          ),
                        ),
                        if (advancedOpen) ...[
                          const Divider(height: 1),
                          Padding(
                            padding: const EdgeInsets.all(12),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                for (final (
                                  key,
                                  title,
                                  help,
                                  ctrl,
                                  limit,
                                  hint,
                                ) in [
                                  (
                                    'subscription-user-agent',
                                    l10n.userAgent,
                                    l10n.userAgentHelp,
                                    agent,
                                    256,
                                    l10n.appDefault,
                                  ),
                                  (
                                    'subscription-connect-address',
                                    l10n.connectAddress,
                                    l10n.connectAddressHelp,
                                    address,
                                    253,
                                    l10n.sameAsLink,
                                  ),
                                  (
                                    'subscription-http-host',
                                    l10n.httpHost,
                                    l10n.httpHostHelp,
                                    httpHost,
                                    253,
                                    l10n.sameAsLink,
                                  ),
                                ]) ...[
                                  labelled(
                                    context,
                                    title,
                                    help,
                                    TextField(
                                      key: Key(key),
                                      controller: ctrl,
                                      maxLength: limit,
                                      buildCounter: _noCounter,
                                      onChanged: (_) => update(() {}),
                                      decoration: InputDecoration(
                                        hintText: hint,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(height: 12),
                                ],
                                ElarniSwitchTile(
                                  contentPadding: EdgeInsets.zero,
                                  title: ElarniHelpLabel(
                                    l10n.fragmentClientHello,
                                    help: l10n.fragmentClientHelloHelp,
                                  ),
                                  value: fragment,
                                  onChanged: (value) =>
                                      update(() => fragment = value),
                                ),
                                if (fragment) ...[
                                  ElarniField(
                                    label: l10n.fragmentLengthBytes,
                                    child: TextField(
                                      controller: length,
                                      decoration: InputDecoration(
                                        helperText:
                                            l10n.fragmentLengthRangeHelp,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(height: 12),
                                  ElarniField(
                                    label: l10n.fragmentIntervalMs,
                                    child: TextField(
                                      controller: interval,
                                      decoration: InputDecoration(
                                        helperText:
                                            l10n.fragmentIntervalRangeHelp,
                                      ),
                                    ),
                                  ),
                                ],
                              ],
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                  if (error != null) ...[
                    const SizedBox(height: 12),
                    Text(
                      error!,
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                final values = hosts.text
                    .split('\n')
                    .map((host) => host.trim())
                    .where((host) => host.isNotEmpty)
                    .toSet()
                    .toList();
                final hours = customRefresh ? refresh.text.trim() : '';
                if (customRefresh &&
                    !RegExp(
                      r'^([1-9]|[1-9][0-9]|1[0-5][0-9]|16[0-8])$',
                    ).hasMatch(hours)) {
                  update(() => error = l10n.refreshWholeHours);
                } else if (values.length > 8 ||
                    !values.every(SubscriptionGroup.validFallbackHost) ||
                    [address.text.trim(), httpHost.text.trim()].any(
                      (host) =>
                          host.isNotEmpty &&
                          !SubscriptionGroup.validFallbackHost(host),
                    ) ||
                    fragment &&
                        !const TunnelSettings()
                            .copyWith(
                              fragmentPackets: 'tlshello',
                              fragmentLength: length.text.trim(),
                              fragmentInterval: interval.text.trim(),
                            )
                            .validFragmentation) {
                  update(() {
                    error = l10n.checkHostsAndRanges;
                    advancedOpen = true;
                  });
                } else {
                  final options = <String, Object?>{
                    'fallbackHosts': values,
                    // Omitted when empty: the saved options replace the old ones.
                    if (hours.isNotEmpty) 'refreshHours': hours,
                    if (agent.text.trim().isNotEmpty)
                      'userAgent': agent.text.trim(),
                    'connectAddress': address.text.trim(),
                    'httpHost': httpHost.text.trim(),
                    'fragmentLength': fragment ? length.text.trim() : '',
                    'fragmentInterval': fragment ? interval.text.trim() : '',
                  };
                  await _commitEditor(
                    context,
                    () => _saveSubscription(
                      () => widget.tunnelControl.updateSubscriptionFetchOptions(
                        group.id,
                        options,
                      ),
                      l10n.downloadOptionsNotSaved,
                    ),
                  );
                  if (context.mounted && _message != null)
                    update(() => error = _message);
                }
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    hosts.dispose();
    refresh.dispose();
    agent.dispose();
    address.dispose();
    httpHost.dispose();
    length.dispose();
    interval.dispose();
  }

  Future<void> _renameSubscription(SubscriptionGroup group) async {
    final controller = TextEditingController(text: group.name);
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: Text(l10n.renameSubscription),
          content: SizedBox(
            width: 360,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                ElarniField(
                  label: l10n.name,
                  child: TextField(
                    controller: controller,
                    autofocus: true,
                    maxLength: 256,
                    buildCounter: _noCounter,
                  ),
                ),
                if (error != null) _dialogError(context, error!),
              ],
            ),
          ),
          actions: <Widget>[
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                if (error != null) update(() => error = null);
                final name = controller.text;
                final saved = await _commitEditor(
                  context,
                  () => _saveSubscription(
                    () =>
                        widget.tunnelControl.renameSubscription(group.id, name),
                    l10n.renameFailed,
                  ),
                );
                if (saved == false && context.mounted) {
                  final failure = _takeDialogError();
                  if (failure != null) update(() => error = failure);
                }
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    controller.dispose();
  }

  Future<void> _renameNode(SubscriptionNode node) async {
    final controller = TextEditingController(text: node.name);
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          title: Text(l10n.renameServer),
          content: SizedBox(
            width: 360,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                ElarniField(
                  label: l10n.name,
                  child: TextField(
                    controller: controller,
                    autofocus: true,
                    maxLength: 256,
                    buildCounter: _noCounter,
                    decoration: InputDecoration(
                      // helperText keeps the muted helper colour in both themes.
                      helperText: l10n.emptyUsesProviderName,
                      helperMaxLines: 3,
                    ),
                  ),
                ),
                if (error != null) _dialogError(context, error!),
              ],
            ),
          ),
          actions: <Widget>[
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                if (error != null) update(() => error = null);
                final name = controller.text;
                final saved = await _commitEditor(
                  context,
                  () => _saveSubscription(
                    () => widget.tunnelControl.renameNode(node.id, name),
                    l10n.renameFailed,
                  ),
                );
                if (saved == false && context.mounted) {
                  final failure = _takeDialogError();
                  if (failure != null) update(() => error = failure);
                }
              },
              child: Text(l10n.save),
            ),
          ],
        ),
      ),
    );
    controller.dispose();
  }

  Future<void> _editNodeConfig(
    SubscriptionNode node,
    SubscriptionGroup group,
  ) async {
    final String config;
    _set(() {
      _busy = true;
      _message = null;
    });
    try {
      config = await widget.tunnelControl.nodeConfig(node.id);
    } on Object catch (error) {
      if (mounted)
        _set(
          () => _message = switch (error) {
            PlatformException(code: 'sharing_disabled') =>
              l10n.providerHidesConfig,
            PlatformException(code: 'sharing_refresh_required') =>
              l10n.refreshToShowConfig(group.name),
            _ => l10n.serverConfigUnavailable,
          },
        );
      return;
    } finally {
      if (mounted) _set(() => _busy = false);
    }
    if (!mounted) return;
    final controller = TextEditingController(text: config);
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          constraints: const BoxConstraints(minWidth: 280, maxWidth: 768),
          title: Text(ServerLocation.displayNameOf(node)),
          scrollable: true,
          content: SizedBox(
            width: 720,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                ElarniField(
                  label: 'Xray JSON',
                  child: TextField(
                    key: const Key('node-config-json'),
                    controller: controller,
                    maxLines: 22,
                    minLines: 12,
                    style: elarniMonoStyle.copyWith(fontSize: 13),
                  ),
                ),
                if (!group.isLocal) ...[
                  const SizedBox(height: 8),
                  Text(
                    l10n.nextRefreshReplacesEdits(group.name),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
                if (error != null) _dialogError(context, error!),
              ],
            ),
          ),
          actions: <Widget>[
            _EditorCancelButton(saving: _editorSaving),
            OutlinedButton(
              onPressed: () async {
                if (error != null) update(() => error = null);
                try {
                  await Clipboard.setData(ClipboardData(text: controller.text));
                } on Object {
                  if (context.mounted) {
                    update(() => error = l10n.copyConfigFailed);
                  }
                }
              },
              child: Text(l10n.copy),
            ),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                if (error != null) update(() => error = null);
                final content = controller.text;
                final saved = await _commitEditor(
                  context,
                  () => _saveSubscription(
                    () =>
                        widget.tunnelControl.updateNodeConfig(node.id, content),
                    l10n.configNotSaved,
                  ),
                );
                if (saved == false && context.mounted) {
                  final failure = _takeDialogError();
                  if (failure != null) update(() => error = failure);
                }
              },
              child: Text(l10n.validateAndSave),
            ),
          ],
        ),
      ),
    );
    controller.dispose();
  }

  // The per-app rules routed through one of the servers [ids], which a
  // delete or hide leaves without their server.
  List<String> _perAppRulesThrough(Iterable<String> ids) {
    final targets = {for (final id in ids) 'node:$id'};
    return [
      for (final MapEntry(:key, :value) in _settings.perAppTargets.entries)
        if (targets.contains(value)) key,
    ];
  }

  // A delete's question, and the apps it moves to the routing rules.
  Widget _deleteQuestion(String question, List<String> rules) => rules.isEmpty
      ? Text(question)
      : Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(question),
            const SizedBox(height: 12),
            Text(
              l10n.perAppTargetsFollowRouting(
                rules.map(perAppRuleName).toSet().join(', '),
              ),
            ),
          ],
        );

  // Before a delete takes the servers [ids], the per-app rules routed through
  // them follow the routing rules, or every later Connect would fail for a
  // server that no longer exists. A delete that fails gives them back.
  // [delete] runs with _busy held, which stays set from the move to the
  // restore: a Connect started in between would fail both of those.
  Future<bool> _deleteMovingApps(
    Iterable<String> ids,
    Future<bool> Function() delete,
  ) async {
    final rules = _perAppRulesThrough(ids);
    _set(() {
      _busy = true;
      _message = null;
    });
    try {
      if (rules.isEmpty) return await delete();
      final previous = _settings;
      final moved = previous.copyWith(
        perAppTargets: {
          ...previous.perAppTargets,
          for (final rule in rules) rule: 'routing',
        },
      );
      // A failed save says why, and nothing is deleted.
      if (!await _saveSettings(moved, held: true) || !mounted) return false;
      if (await delete()) return true;
      if (!mounted) return false;
      try {
        final restored = await widget.tunnelControl.updateTunnelSettings(
          previous,
        );
        if (mounted) {
          _set(() {
            _settings = restored;
            _dropSavedRouteChecks();
          });
          _configureMonitoring();
        }
      } on Object {
        if (!mounted) return false;
        await _refreshSettings();
        // After the delete's failure: the apps stay on the routing rules
        // although their server is still there.
        if (mounted)
          _set(() {
            final kept = l10n.perAppTargetsNotRestored(
              rules.map(perAppRuleName).toSet().join(', '),
            );
            _message = _message == null ? kept : '$_message $kept';
          });
      }
      return false;
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  // Why a delete or hide of the servers [ids] in [group] failed, in words
  // about it; without a group, why the delete of a whole subscription did.
  Future<String> _deleteFailedWhy(
    Object error, {
    SubscriptionGroup? group,
    Iterable<String> ids = const [],
  }) async {
    final hide = group != null && !group.isLocal;
    final failure = hide ? l10n.hideFailed : l10n.deleteFailed;
    final code = error is PlatformException ? error.code : '';
    // The desktop backend keeps the selected server and a subscription's
    // last one, and refuses a server already gone the same way. The window
    // offers none of these, so its list was out of date: the current one
    // says which it was, and is the one the user checks.
    if (code == 'invalid_profile' && group != null) {
      await _refreshSubscriptions();
      return ids.contains(_subscriptions.selectedNodeId)
          ? (hide ? l10n.hideSelectedRefused : l10n.deleteSelectedRefused)
          : (hide ? l10n.hideServersChanged : l10n.deleteServersChanged);
    }
    if (code.startsWith('policy_') ||
        code == 'revision_conflict' ||
        code == 'routing_export_not_representable') {
      return policyErrorMessage(error);
    }
    return switch (code) {
      'busy' => hide ? l10n.hideBusy : l10n.deleteBusy,
      // A Disconnect or a sleep stopped it, and its change was undone.
      'cancelled' ||
      'operation_cancelled' => hide ? l10n.hideCancelled : l10n.deleteCancelled,
      // A subscription already gone.
      'invalid_profile' => failure,
      _ => _failedWhy(error, failure),
    };
  }

  Future<
    ({
      bool proceed,
      Map<String, Object?>? policyResolution,
      int? expectedRevision,
    })?
  >
  _confirmPolicyDeleteImpact({
    required String title,
    required String question,
    required String confirmLabel,
    required List<Map<String, Object?>> mutations,
    required List<String> perAppNodeIds,
    Set<ServerRef> excludedServers = const {},
    String? excludedGroupId,
  }) async {
    final control = _policyControl;
    if (control == null || _policyUnsupported || mutations.isEmpty) return null;
    final Map<String, Object?> impact;
    try {
      impact = mutations.length == 1
          ? await control.routingPolicyImpact(mutations.single)
          : await control.routingPolicyBatchImpact(mutations);
    } on Object catch (error) {
      if (_isPolicyUnsupported(error)) {
        _markPolicyUnsupported();
        return null;
      }
      if (mounted) _set(() => _message = policyErrorMessage(error));
      return (proceed: false, policyResolution: null, expectedRevision: null);
    }
    final impactRevision = impact['revision'] as int?;
    final requiresResolution =
        impact['requiresResolution'] == true ||
        impact['blockingError'] == 'policy_group_in_use';
    final affectedProfiles = impact['affectedProfiles'] is List
        ? impact['affectedProfiles']! as List
        : const <Object?>[];
    final affectedGroups = impact['affectedGroups'] is List
        ? impact['affectedGroups']! as List
        : const <Object?>[];
    if (!requiresResolution &&
        affectedProfiles.isEmpty &&
        affectedGroups.isEmpty) {
      return null;
    }
    if (!mounted) {
      return (proceed: false, policyResolution: null, expectedRevision: null);
    }
    final resolution = await showPolicyImpactConfirmDialog(
      context,
      title: title,
      question: question,
      confirmLabel: confirmLabel,
      impact: impact,
      servers: policyServerOptionsFromSnapshot(_subscriptions),
      groups: _effectivePolicyGroups,
      profileNames: _routingProfileNames,
      perAppRules: _perAppRulesThrough(perAppNodeIds),
      excludedServers: excludedServers,
      excludedGroupId: excludedGroupId,
    );
    if (resolution == null) {
      return (proceed: false, policyResolution: null, expectedRevision: null);
    }
    return (
      proceed: true,
      policyResolution: resolution.isEmpty ? null : resolution,
      expectedRevision: impactRevision ?? _effectivePolicyRevision,
    );
  }

  Future<void> _deleteNode(
    SubscriptionNode node,
    SubscriptionGroup group,
  ) async {
    final ids = [node.id];
    final title = group.isLocal
        ? l10n.deleteServerQuestion
        : l10n.hideServerQuestion;
    final question = group.isLocal
        ? l10n.deleteNamedQuestion(node.name)
        : l10n.serverStaysHidden(node.name);
    final actionLabel = group.isLocal ? l10n.delete : l10n.hide;
    final impactResult = await _confirmPolicyDeleteImpact(
      title: title,
      question: question,
      confirmLabel: actionLabel,
      mutations: [
        {
          'kind': group.isLocal ? 'deleteServer' : 'hideServer',
          'server': {'subscriptionId': group.id, 'nodeId': node.id},
        },
      ],
      perAppNodeIds: ids,
      excludedServers: {ServerRef(subscriptionId: group.id, nodeId: node.id)},
    );
    if (!mounted) return;
    if (impactResult != null && !impactResult.proceed) return;
    if (impactResult == null) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          scrollable: true,
          content: _deleteQuestion(question, _perAppRulesThrough(ids)),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(l10n.cancel),
            ),
            ElarniDangerButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(actionLabel),
            ),
          ],
        ),
      );
      if (!mounted || confirmed != true) return;
    }
    if (_busy) return;
    final deleted = await _deleteMovingApps(
      ids,
      () => _saveSubscription(
        () => impactResult != null && _policyControl != null
            ? _policyControl!.deleteNodeWithPolicy(
                node.id,
                expectedRevision: impactResult.expectedRevision,
                policyResolution: impactResult.policyResolution,
              )
            : widget.tunnelControl.deleteNode(node.id),
        group.isLocal ? l10n.deleteFailed : l10n.hideFailed,
        why: (error) => _deleteFailedWhy(error, group: group, ids: ids),
        held: true,
      ),
    );
    if (deleted && impactResult != null && mounted) {
      await _refreshRouting();
      await _refreshPolicyState();
    }
  }

  Future<void> _deleteSelected(SubscriptionGroup group) async {
    final ids = [
      for (final node in group.nodes)
        if (_selectedServers.contains(node.id)) node.id,
    ];
    if (ids.isEmpty) return;
    final count = l10n.serverCount(ids.length);
    final title = group.isLocal
        ? l10n.deleteCountQuestion(count)
        : l10n.hideCountQuestion(count);
    final question = group.isLocal
        ? l10n.serversRemovedFrom(group.name)
        : l10n.serversStayHidden;
    final actionLabel = group.isLocal ? l10n.delete : l10n.hide;
    final impactResult = await _confirmPolicyDeleteImpact(
      title: title,
      question: question,
      confirmLabel: actionLabel,
      mutations: [
        for (final id in ids)
          {
            'kind': group.isLocal ? 'deleteServer' : 'hideServer',
            'server': {'subscriptionId': group.id, 'nodeId': id},
          },
      ],
      perAppNodeIds: ids,
      excludedServers: {
        for (final id in ids) ServerRef(subscriptionId: group.id, nodeId: id),
      },
    );
    if (!mounted) return;
    if (impactResult != null && !impactResult.proceed) return;
    if (impactResult == null) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          scrollable: true,
          content: _deleteQuestion(question, _perAppRulesThrough(ids)),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(l10n.cancel),
            ),
            ElarniDangerButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(actionLabel),
            ),
          ],
        ),
      );
      if (!mounted || confirmed != true) return;
    }
    if (_busy) return;
    if (await _deleteMovingApps(
          ids,
          () => _saveSubscription(
            () => impactResult != null && _policyControl != null
                ? _policyControl!.deleteNodesWithPolicy(
                    ids,
                    expectedRevision: impactResult.expectedRevision,
                    policyResolution: impactResult.policyResolution,
                  )
                : widget.tunnelControl.deleteNodes(ids),
            group.isLocal ? l10n.deleteFailed : l10n.hideFailed,
            why: (error) => _deleteFailedWhy(error, group: group, ids: ids),
            held: true,
          ),
        ) &&
        mounted) {
      _set(() {
        _selectingSubscription = null;
        _selectedServers.clear();
      });
      if (impactResult != null) {
        await _refreshRouting();
        await _refreshPolicyState();
      }
    }
  }

  /// Shows the chosen servers of a local group, which has no subscription
  /// link, as their share links, one per line in the group's order, with a
  /// QR code when they fit one.
  Future<void> _shareSelected(SubscriptionGroup group) async {
    final ids = [
      for (final node in group.nodes)
        if (_selectedServers.contains(node.id)) node.id,
    ];
    if (ids.isEmpty || _busy) return;
    _set(() {
      _busy = true;
      _message = null;
    });
    final String text;
    Uint8List? png;
    var tooLarge = false;
    try {
      text = await widget.tunnelControl.shareLinks(group.id, ids);
      try {
        final shared = await widget.tunnelControl.qrCode(text);
        if (shared['png'] case final String data) {
          png = base64Decode(data);
        } else {
          tooLarge = true;
        }
      } on Object {
        // The links are still there to copy or save.
      }
    } on Object catch (error) {
      if (mounted)
        _set(
          () => _message = switch (error) {
            PlatformException(
              code: 'no_share_link',
              details: final String name,
            ) =>
              l10n.serverHasNoShareLink(name),
            PlatformException(code: 'sharing_disabled') =>
              l10n.sharingDisabledByProvider,
            _ => l10n.sharingUnavailable,
          },
        );
      return;
    } finally {
      if (mounted) _set(() => _busy = false);
    }
    if (!mounted) return;
    await _showShared(l10n.shareServers, text, [
      if (png != null) ...[
        Image.memory(
          png,
          width: 384,
          height: 384,
          semanticLabel: l10n.connectionQrCode,
        ),
        const SizedBox(height: 12),
      ] else if (tooLarge) ...[
        Text(l10n.configTooLargeForQr),
        const SizedBox(height: 12),
      ],
      Align(
        alignment: AlignmentDirectional.centerStart,
        child: SelectableText(
          text,
          key: const Key('shared-links'),
          style: elarniMonoStyle.copyWith(fontSize: 12),
        ),
      ),
      const SizedBox(height: 12),
      Text(l10n.anyoneCanUseDetails),
    ], png: png);
  }

  Future<void> _resetDeviceID(SubscriptionGroup group) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.resetDeviceIdQuestion(group.name)),
        content: Text(l10n.deviceIdResetHelp(group.name)),
        actions: <Widget>[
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
    if (!mounted || confirmed != true || _busy) return;
    if (await _saveSubscription(
          () => widget.tunnelControl.resetSubscriptionDeviceID(group.id),
          l10n.deviceIdNotReset,
        ) &&
        mounted) {
      _set(
        () =>
            _deviceIDs.removeWhere((key, _) => key.startsWith('${group.id}|')),
      );
    }
  }

  Future<void> _showHiddenServers(SubscriptionGroup group) async {
    final id = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(l10n.hiddenServers),
        content: SizedBox(
          width: 360,
          child: ListView(
            shrinkWrap: true,
            children: [
              for (final node in group.hiddenNodes)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(node.name),
                  trailing: TextButton(
                    onPressed: () => Navigator.pop(context, node.id),
                    child: Text(l10n.showAgain),
                  ),
                ),
            ],
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(l10n.close),
          ),
        ],
      ),
    );
    if (!mounted || id == null || _busy) return;
    await _saveSubscription(
      () => widget.tunnelControl.showNode(id),
      l10n.showFailed,
    );
  }

  Future<void> _deleteSubscription(SubscriptionGroup group) async {
    final ids = [for (final node in group.nodes) node.id];
    final impactResult = await _confirmPolicyDeleteImpact(
      title: l10n.deleteSubscriptionQuestion,
      question: l10n.deleteSubscriptionNamedQuestion(group.name),
      confirmLabel: l10n.delete,
      mutations: [
        {'kind': 'removeSubscription', 'subscriptionId': group.id},
      ],
      perAppNodeIds: ids,
      excludedServers: {
        for (final node in group.nodes)
          ServerRef(subscriptionId: group.id, nodeId: node.id),
      },
    );
    if (!mounted) return;
    if (impactResult != null && !impactResult.proceed) return;
    if (impactResult == null) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(l10n.deleteSubscriptionQuestion),
          scrollable: true,
          content: _deleteQuestion(
            l10n.deleteSubscriptionNamedQuestion(group.name),
            _perAppRulesThrough(ids),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(l10n.cancel),
            ),
            ElarniDangerButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(l10n.delete),
            ),
          ],
        ),
      );
      if (!mounted || confirmed != true) return;
    }
    // A tray Connect may have started while the dialog was open.
    if (_busy) return;
    await _deleteMovingApps(ids, () async {
      try {
        final value = impactResult != null && _policyControl != null
            ? await _policyControl!.deleteSubscriptionWithPolicy(
                group.id,
                expectedRevision: impactResult.expectedRevision,
                policyResolution: impactResult.policyResolution,
              )
            : await widget.tunnelControl.deleteSubscription(group.id);
        if (mounted) _set(() => _applySnapshot(value));
        // Its routing profile and assignment go with it.
        await _refreshRouting();
        await _refreshPolicyState();
        await _refreshState();
        return true;
      } on Object catch (error) {
        if (!mounted) return false;
        final message = await _deleteFailedWhy(error);
        if (mounted) _set(() => _message = message);
        return false;
      }
    });
  }

  Future<void> _editRouting(RoutingProfile profile) async {
    _routingOpenEpoch++;
    final snapshot = _routing;
    final current = snapshot.profiles
        .where((p) => p.id == profile.id)
        .firstOrNull;
    if (current == null) return;
    final controller = TextEditingController(text: current.json);
    var titleName = current.name;
    var openedRevision = snapshot.revision;
    var hasPolicy = current.policy != null;
    String? error;
    var revisionConflict = false;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) => AlertDialog(
          constraints: const BoxConstraints(minWidth: 280, maxWidth: 768),
          title: Text(l10n.editNamed(titleName)),
          // The label above the field leaves it no height limit of its own.
          scrollable: true,
          content: SizedBox(
            width: 720,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (hasPolicy) ...[
                  _warningNote(context, Text(l10n.policyRawEditNotice)),
                  const SizedBox(height: 12),
                ],
                ElarniField(
                  label: l10n.happRoutingJson,
                  child: TextField(
                    controller: controller,
                    maxLines: 22,
                    minLines: 12,
                    style: elarniMonoStyle.copyWith(fontSize: 13),
                  ),
                ),
                if (error != null) _dialogError(context, error!),
                if (revisionConflict) ...[
                  const SizedBox(height: 8),
                  OutlinedButton(
                    key: const Key('routing-raw-reload'),
                    onPressed: () async {
                      final RoutingSnapshot snapshot;
                      try {
                        snapshot = await widget.tunnelControl.routingProfiles();
                      } on Object catch (e) {
                        if (context.mounted) {
                          update(() => error = policyErrorMessage(e));
                        }
                        return;
                      }
                      if (!mounted) return;
                      _set(() => _setRouting(snapshot));
                      final fresh = snapshot.profiles
                          .where((p) => p.id == current.id)
                          .firstOrNull;
                      if (!context.mounted || fresh == null) return;
                      unawaited(_refreshPolicyState());
                      update(() {
                        controller.text = fresh.json;
                        titleName = fresh.name;
                        openedRevision = snapshot.revision;
                        hasPolicy = fresh.policy != null;
                        error = null;
                        revisionConflict = false;
                      });
                    },
                    child: Text(l10n.policyReload),
                  ),
                ],
              ],
            ),
          ),
          actions: <Widget>[
            _EditorCancelButton(saving: _editorSaving),
            FilledButton(
              onPressed: () async {
                if (_busy) return;
                if (error != null || revisionConflict) {
                  update(() {
                    error = null;
                    revisionConflict = false;
                  });
                }
                final content = controller.text;
                String? directError;
                var conflict = false;
                final saved = await _commitEditor(context, () async {
                  final policyControl = _policyControl;
                  final usePolicyCheck =
                      policyControl != null &&
                      !_policyUnsupported &&
                      (hasPolicy ||
                          _routing.catalogVersion >= 2 ||
                          openedRevision > 0);
                  if (usePolicyCheck) {
                    try {
                      final value = await policyControl
                          .updateRoutingProfileWithPolicy(
                            profile.id,
                            content,
                            expectedRevision: openedRevision,
                          );
                      if (mounted) _set(() => _setRouting(value));
                      await _refreshPolicyState();
                      await _refreshState();
                      return true;
                    } on Object catch (e) {
                      if (_isPolicyUnsupported(e)) {
                        _markPolicyUnsupported();
                        if (!hasPolicy) {
                          return _runRouting(
                            () => widget.tunnelControl.updateRoutingProfile(
                              profile.id,
                              content,
                            ),
                          );
                        }
                        directError = l10n.policyErrorRuntimeUnsupported;
                        return false;
                      }
                      if (e is PlatformException &&
                          (e.code == 'policy_revision_conflict' ||
                              e.code == 'revision_conflict')) {
                        conflict = true;
                        directError = policyErrorMessage(e);
                        return false;
                      }
                      if (e is PlatformException &&
                          const {
                            'policy_invalid',
                            'policy_reference_missing',
                            'policy_conflict',
                            'policy_managed_source_missing',
                          }.contains(e.code)) {
                        if (!context.mounted) return false;
                        final discard = await _confirmRouting(
                          l10n.policyRawEditDiscardTitle,
                          l10n.policyRawEditDiscardBody(profile.name),
                          l10n.policyRawEditDiscardAction,
                        );
                        if (!discard || !mounted) return false;
                        try {
                          final value = await policyControl
                              .updateRoutingProfileWithPolicy(
                                profile.id,
                                content,
                                expectedRevision: openedRevision,
                                discardPolicy: true,
                              );
                          if (mounted) _set(() => _setRouting(value));
                          await _refreshPolicyState();
                          await _refreshState();
                          return true;
                        } on Object catch (e2) {
                          if (e2 is PlatformException &&
                              (e2.code == 'policy_revision_conflict' ||
                                  e2.code == 'revision_conflict')) {
                            conflict = true;
                          }
                          directError = policyErrorMessage(e2);
                          return false;
                        }
                      }
                      directError = policyErrorMessage(e);
                      return false;
                    }
                  }
                  if (hasPolicy) {
                    directError = l10n.policyErrorRuntimeUnsupported;
                    return false;
                  }
                  return _runRouting(
                    () => widget.tunnelControl.updateRoutingProfile(
                      profile.id,
                      content,
                    ),
                  );
                });
                if (saved == false && context.mounted) {
                  final failure = directError ?? _takeDialogError();
                  if (failure != null) {
                    update(() {
                      error = failure;
                      revisionConflict = conflict;
                    });
                  }
                }
              },
              child: Text(l10n.validateAndSave),
            ),
          ],
        ),
      ),
    );
    controller.dispose();
  }

  Future<RoutingPresetsData?> _loadRoutingPresets({required int open}) async {
    final cached = _explainClient.peekPresets();
    if (cached != null) return cached;
    try {
      final loaded = await _explainClient.routingPresets();
      if (!mounted || _routingOpenEpoch != open) return null;
      return loaded;
    } on Object {
      if (mounted && _routingOpenEpoch == open) {
        _set(() => _message = l10n.routingChangeFailed);
      }
      return null;
    }
  }

  Future<PolicyGroup?> _createPolicyGroup({
    int? expectedRevision,
    void Function(int revision)? onRevisionAdvanced,
  }) async {
    final control = _policyControl;
    if (control == null || _policyUnsupported) {
      if (mounted) _set(() => _message = l10n.policyErrorRuntimeUnsupported);
      return null;
    }
    final result = await showPolicyGroupEditor(
      context,
      servers: policyServerOptionsFromSnapshot(_subscriptions),
      expectedRevision: expectedRevision ?? _effectivePolicyRevision,
      onSave: ({
        required name,
        required strategy,
        required members,
        selectedMemberId,
        clearSelectedMember = false,
        required expectedRevision,
      }) async {
        final reply = await control.createPolicyGroup(
          name: name,
          strategy: strategy,
          members: members,
          selectedMemberId: selectedMemberId,
          expectedRevision: expectedRevision,
        );
        if (mounted) {
          _set(() {
            _policyGroupsOverride = reply.groups;
            _policyRevisionOverride = reply.revision;
          });
        }
        onRevisionAdvanced?.call(reply.revision);
        return (revision: reply.revision, group: reply.group);
      },
      onReload: () async {
        final reply = await control.policyGroups();
        if (mounted) {
          _set(() {
            _policyGroupsOverride = reply.groups;
            _policyRevisionOverride = reply.revision;
          });
        }
        return (revision: reply.revision, group: null);
      },
    );
    if (result != null) {
      await _refreshRouting();
      await _refreshPolicyState();
    }
    return result?.group;
  }

  Future<void> _editPolicyGroup(
    PolicyGroup group, {
    int? expectedRevision,
    void Function(int revision)? onRevisionAdvanced,
    bool rethrowErrors = false,
  }) async {
    final control = _policyControl;
    if (control == null || _policyUnsupported) {
      if (mounted) _set(() => _message = l10n.policyErrorRuntimeUnsupported);
      return;
    }
    final ({int revision, List<PolicyGroup> groups}) snapshot;
    try {
      snapshot = await control.policyGroups();
    } on Object catch (error) {
      if (_isPolicyUnsupported(error)) {
        _markPolicyUnsupported();
        if (mounted) _set(() => _message = l10n.policyErrorRuntimeUnsupported);
        return;
      }
      if (rethrowErrors) rethrow;
      if (mounted) _set(() => _message = policyErrorMessage(error));
      return;
    }
    if (!mounted) return;
    _set(() {
      _policyGroupsOverride = snapshot.groups;
      _policyRevisionOverride = snapshot.revision;
    });
    if (expectedRevision != null && snapshot.revision != expectedRevision) {
      if (rethrowErrors) {
        throw PlatformException(code: 'policy_revision_conflict');
      }
      if (mounted) {
        _set(() => _message = l10n.policyErrorRevisionConflict);
      }
      return;
    }
    final currentGroup = snapshot.groups
        .where((g) => g.id == group.id)
        .firstOrNull;
    if (currentGroup == null) return;
    final groupRevision = snapshot.revision;
    final result = await showPolicyGroupEditor(
      context,
      initial: currentGroup,
      servers: policyServerOptionsFromSnapshot(_subscriptions),
      expectedRevision: groupRevision,
      linkedProfileCount: _linkedGroupCounts[currentGroup.id] ?? 0,
      onSave: ({
        required name,
        required strategy,
        required members,
        selectedMemberId,
        clearSelectedMember = false,
        required expectedRevision,
      }) async {
        final reply = await control.updatePolicyGroup(
          currentGroup.id,
          name: name,
          strategy: strategy,
          members: members,
          selectedMemberId: selectedMemberId,
          clearSelectedMember: clearSelectedMember,
          expectedRevision: expectedRevision,
        );
        if (mounted) {
          _set(() {
            _policyGroupsOverride = reply.groups;
            _policyRevisionOverride = reply.revision;
          });
        }
        onRevisionAdvanced?.call(reply.revision);
        return (revision: reply.revision, group: reply.group);
      },
      onReload: () async {
        final reply = await control.policyGroups();
        if (mounted) {
          _set(() {
            _policyGroupsOverride = reply.groups;
            _policyRevisionOverride = reply.revision;
          });
        }
        final updated = reply.groups
            .where((g) => g.id == currentGroup.id)
            .firstOrNull;
        return (revision: reply.revision, group: updated);
      },
      onDelete: () => _deletePolicyGroup(
        currentGroup,
        expectedRevision: groupRevision,
        onRevisionAdvanced: onRevisionAdvanced,
      ),
    );
    if (result != null) {
      await _refreshRouting();
      await _refreshPolicyState();
    }
  }

  Future<bool> _deletePolicyGroup(
    PolicyGroup group, {
    int? expectedRevision,
    void Function(int revision)? onRevisionAdvanced,
  }) async {
    final control = _policyControl;
    if (control == null || _policyUnsupported) {
      if (mounted) _set(() => _message = l10n.policyErrorRuntimeUnsupported);
      return false;
    }
    final impactResult = await _confirmPolicyDeleteImpact(
      title: l10n.delete,
      question: l10n.deleteNamedQuestion(group.name),
      confirmLabel: l10n.delete,
      mutations: [
        {'kind': 'deleteGroup', 'groupId': group.id},
      ],
      perAppNodeIds: const [],
      excludedGroupId: group.id,
    );
    if (!mounted) return false;
    if (impactResult != null && !impactResult.proceed) return false;
    if (impactResult == null) {
      final ok = await _confirmRouting(
        l10n.delete,
        l10n.deleteNamedQuestion(group.name),
        l10n.delete,
      );
      if (!ok || !mounted) return false;
    }
    try {
      final reply = await control.deletePolicyGroup(
        group.id,
        expectedRevision:
            expectedRevision ??
            impactResult?.expectedRevision ??
            _effectivePolicyRevision,
        policyResolution: impactResult?.policyResolution,
      );
      if (mounted) {
        _set(() {
          _policyGroupsOverride = reply.groups;
          _policyRevisionOverride = reply.revision;
        });
      }
      onRevisionAdvanced?.call(reply.revision);
      await _refreshRouting();
      await _refreshPolicyState();
      return true;
    } on Object catch (error) {
      if (_isPolicyUnsupported(error)) _markPolicyUnsupported();
      if (mounted) _set(() => _message = policyErrorMessage(error));
      return false;
    }
  }

  Future<({Map<String, Object?> repair, List<PolicyGroup> groups, int revision})>
  _readConsistentRepairSnapshot(RoutingPolicyControl control) async {
    for (var attempt = 0; attempt < 3; attempt++) {
      final groupsReply = await control.policyGroups();
      final repair = await control.policyRepairState();
      final repairRev = repair['revision'];
      if (repairRev is! int || groupsReply.revision == repairRev) {
        return (
          repair: repair,
          groups: groupsReply.groups,
          revision: repairRev is int ? repairRev : groupsReply.revision,
        );
      }
    }
    throw PlatformException(code: 'policy_revision_conflict');
  }

  Future<void> _openPolicyRepair() async {
    final control = _policyControl;
    if (control == null || _policyUnsupported) {
      if (mounted) _set(() => _message = l10n.policyErrorRuntimeUnsupported);
      return;
    }
    Future<Map<String, Object?>> repairStateWithGroups() async {
      final consistent = await _readConsistentRepairSnapshot(control);
      if (mounted) {
        _set(() {
          _policyGroupsOverride = consistent.groups;
          _policyRevisionOverride = consistent.revision;
          _policyRepair = consistent.repair;
        });
      }
      unawaited(_refreshRouting());
      return {
        ...consistent.repair,
        'groups': consistent.groups,
      };
    }

    final ({
      Map<String, Object?> repair,
      List<PolicyGroup> groups,
      int revision,
    }) initial;
    try {
      initial = await _readConsistentRepairSnapshot(control);
    } on Object catch (error) {
      if (_isPolicyUnsupported(error)) {
        _markPolicyUnsupported();
        if (mounted) _set(() => _message = l10n.policyErrorRuntimeUnsupported);
        return;
      }
      if (mounted) _set(() => _message = policyErrorMessage(error));
      return;
    }
    if (!mounted || _policyUnsupported) return;
    _set(() {
      _policyGroupsOverride = initial.groups;
      _policyRevisionOverride = initial.revision;
      _policyRepair = initial.repair;
    });
    await showPolicyRepairDialog(
      context,
      repairState: initial.repair,
      servers: policyServerOptionsFromSnapshot(_subscriptions),
      groups: initial.groups,
      profileNames: _routingProfileNames,
      onConfirmTarget: (confirmation, expectedRevision) async {
        await control.confirmRoutingTarget(
          [confirmation],
          expectedRevision: expectedRevision,
        );
        return repairStateWithGroups();
      },
      onRepairRule: (item, replacement, expectedRevision) async {
        final profileId = item['profileId'] as String?;
        if (profileId == null || profileId.isEmpty) {
          throw PlatformException(code: 'policy_invalid');
        }
        final loaded = await control.routingPolicy(profileId);
        if (loaded.revision != expectedRevision) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        final current = loaded.policy;
        if (current == null) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        final ruleId = item['ruleId'] as String?;
        final sourceId = item['sourceId'] as String?;
        var matchedUnavailable = false;
        final nextRules = [
          for (final rule in current.rules)
            if ((ruleId != null && rule.kind == 'custom' && rule.id == ruleId) ||
                (sourceId != null &&
                    rule.kind == 'managed' &&
                    rule.sourceId == sourceId)) ...[
              (() {
                if (rule.target?.kind == 'unavailable') {
                  matchedUnavailable = true;
                }
                return PolicyRule(
                  kind: rule.kind,
                  id: rule.id,
                  action: rule.action,
                  sourceId: rule.sourceId,
                  domains: rule.domains,
                  ips: rule.ips,
                  target: replacement,
                );
              })(),
            ] else
              rule,
        ];
        if (!matchedUnavailable) {
          throw PlatformException(code: 'policy_revision_conflict');
        }
        await control.updateRoutingPolicy(
          profileId,
          RoutingPolicy(version: current.version, rules: nextRules),
          expectedRevision: expectedRevision,
        );
        return repairStateWithGroups();
      },
      onRepairGroup: (group, expectedRevision) async {
        await _editPolicyGroup(
          group,
          expectedRevision: expectedRevision,
          rethrowErrors: true,
        );
        return repairStateWithGroups();
      },
      onReload: repairStateWithGroups,
    );
  }

  Future<({String json, RoutingPolicy? policy})?> _reloadRoutingForEditor(
    RoutingEditorDraft draft,
    String profileId,
  ) async {
    final snapshot = await widget.tunnelControl.routingProfiles();
    if (!mounted) return null;
    _set(() => _setRouting(snapshot));
    final profile = snapshot.profiles
        .where((p) => p.id == profileId)
        .firstOrNull;
    if (profile == null) return null;
    // Capture json, policy, and revision from the same single RoutingSnapshot
    // so concurrent background updates can never mix an older profile with a
    // newer revision. Refresh auxiliary group/repair badges without touching
    // draft.openedRevision.
    draft.openedRevision = snapshot.revision;
    unawaited(_refreshPolicyState());
    return (json: profile.json, policy: profile.policy);
  }

  Future<bool> _saveRoutingEditorWithPolicy(
    _RoutingEditing editing,
    String content,
    RoutingPolicy? policy, {
    required bool policyOnly,
  }) async {
    if (editing.customDns) return _saveCustomDns(content);
    final control = _policyControl;
    final id = editing.id;
    final openedRevision = editing.draft.openedRevision;

    if (id == null) {
      if (policy != null) {
        if (control == null || _policyUnsupported) {
          throw PlatformException(code: 'unsupported_operation');
        }
        if (_busy) return false;
        _set(() {
          _busy = true;
          _message = null;
        });
        try {
          final created = await control.createRoutingProfileWithPolicy(
            content,
            policy: policy,
            expectedRevision: openedRevision,
          );
          if (mounted) {
            _set(() {
              _setRouting(created);
              if (created.createdId != null) {
                _viewedRoutingProfile = created.createdId;
              }
              _policyRevisionOverride = created.revision;
            });
          }
          editing.draft.openedRevision = created.revision;
          await _refreshPolicyState();
          await _refreshState();
          return true;
        } on MissingPluginException {
          _markPolicyUnsupported();
          throw PlatformException(code: 'unsupported_operation');
        } finally {
          if (mounted) _set(() => _busy = false);
        }
      }
      String? createdId;
      final ok = await _runRouting(() async {
        final value = await widget.tunnelControl.createRoutingProfile(content);
        createdId = value.createdId;
        return value;
      });
      if (!ok || createdId == null) return false;
      if (mounted) _set(() => _viewedRoutingProfile = createdId);
      return true;
    }

    // Legacy v1 edit (policy == null): preserve zero v2 migration while still
    // honoring revision conflict detection when running against catalog v2.
    if (policy == null) {
      if (control != null &&
          !_policyUnsupported &&
          (_routing.catalogVersion >= 2 || openedRevision > 0)) {
        if (_busy) return false;
        _set(() {
          _busy = true;
          _message = null;
        });
        try {
          final updated = await control.updateRoutingProfileWithPolicy(
            id,
            content,
            expectedRevision: openedRevision,
          );
          if (mounted) {
            _set(() {
              _setRouting(updated);
              _policyRevisionOverride = updated.revision;
            });
          }
          editing.draft.openedRevision = updated.revision;
          await _refreshState();
          return true;
        } on Object catch (error) {
          if (_isPolicyUnsupported(error)) {
            _markPolicyUnsupported();
            if (mounted) _set(() => _busy = false);
            return _runRouting(
              () => widget.tunnelControl.updateRoutingProfile(id, content),
            );
          }
          rethrow;
        } finally {
          if (mounted) _set(() => _busy = false);
        }
      }
      return _runRouting(
        () => widget.tunnelControl.updateRoutingProfile(id, content),
      );
    }

    if (control == null || _policyUnsupported) {
      throw PlatformException(code: 'unsupported_operation');
    }
    if (_busy) return false;
    _set(() {
      _busy = true;
      _message = null;
    });
    try {
      if (policyOnly) {
        final reply = await control.updateRoutingPolicy(
          id,
          policy,
          expectedRevision: openedRevision,
        );
        if (reply['revision'] case final int rev) {
          editing.draft.openedRevision = rev;
          if (mounted) _set(() => _policyRevisionOverride = rev);
        }
        await _refreshRouting();
      } else {
        // Atomic single-transaction combined portable-profile + policy update.
        final updated = await control.updateRoutingProfileWithPolicy(
          id,
          content,
          policy: policy,
          expectedRevision: openedRevision,
        );
        editing.draft.openedRevision = updated.revision;
        if (mounted) {
          _set(() {
            _setRouting(updated);
            _policyRevisionOverride = updated.revision;
          });
        }
      }
      await _refreshPolicyState();
      await _refreshState();
      return true;
    } on MissingPluginException {
      _markPolicyUnsupported();
      throw PlatformException(code: 'unsupported_operation');
    } on PlatformException {
      // Rethrow structured policy/catalog errors so RoutingEditor displays
      // the exact localized reason and Reload action on revision_conflict.
      rethrow;
    } finally {
      if (mounted) _set(() => _busy = false);
    }
  }

  /// Opens [profile]'s editor as a view of the Routing page; Cancel and Save
  /// go back to the view it was opened from. Without a profile it is the new
  /// one Settings > DNS offers: a draft with the defaults Android and iOS
  /// start from, which Save adds as one more profile and Cancel leaves
  /// unsaved.
  Future<void> _editStructuredRouting(
    RoutingProfile? profile, {
    int initialSection = 0,
  }) async {
    final open = ++_routingOpenEpoch;
    if (!await _leaveRoutingView() || !mounted || _routingOpenEpoch != open) {
      return;
    }
    final snapshot = _routing;
    final current = profile == null
        ? null
        : snapshot.profiles.where((p) => p.id == profile.id).firstOrNull;
    if (profile != null && current == null) return;
    final String initialJson;
    if (current != null) {
      initialJson = current.json;
    } else {
      final presets = await _loadRoutingPresets(open: open);
      if (presets == null || !mounted || _routingOpenEpoch != open) return;
      initialJson = jsonEncode(presets.profileDefaults);
    }
    final openedRevision =
        current != null ? snapshot.revision : _effectivePolicyRevision;
    unawaited(_refreshPolicyState());
    _set(() {
      _routingOpenEpoch++;
      final reopened = _page == DesktopPage.routing && _routingTab == 3;
      _routingEditing = (
        id: current?.id,
        name: current?.name ?? l10n.newRoutingProfile,
        json: initialJson,
        policy: current?.policy,
        section: initialSection,
        // Settings' Edit DNS goes back to Settings.
        from: reopened ? _routingEditing?.from ?? _page : _page,
        back: reopened ? _routingEditing?.back : _routingTab,
        draft: RoutingEditorDraft(openedRevision: openedRevision),
        customDns: false,
      );
      _page = DesktopPage.routing;
      _routingTab = 3;
      _routesNotice = null;
    });
  }

  /// Opens Custom DNS's editor as a view of the Routing page, as a profile's
  /// DNS opens: Settings > DNS's own resolvers for every server. Save stores
  /// them and chooses Custom DNS; Cancel and Save go back to the view it was
  /// opened from.
  Future<void> _editCustomDns() async {
    final open = ++_routingOpenEpoch;
    if (!await _leaveRoutingView() || !mounted || _routingOpenEpoch != open) {
      return;
    }
    final Map<String, Object?> initial;
    if (_settings.customDNS case final saved?) {
      initial = saved;
    } else {
      final presets = await _loadRoutingPresets(open: open);
      if (presets == null || !mounted || _routingOpenEpoch != open) return;
      initial = presets.customDnsDefaults;
    }
    _set(() {
      _routingOpenEpoch++;
      final reopened = _page == DesktopPage.routing && _routingTab == 3;
      _routingEditing = (
        id: null,
        name: l10n.customDns,
        json: jsonEncode(initial),
        policy: null,
        section: 1,
        from: reopened ? _routingEditing?.from ?? _page : _page,
        back: reopened ? _routingEditing?.back : _routingTab,
        draft: RoutingEditorDraft(),
        customDns: true,
      );
      _page = DesktopPage.routing;
      _routingTab = 3;
      _routesNotice = null;
    });
  }

  /// Custom DNS's Save: its fields, checked by the domain where they are
  /// saved, and the choice of them for every server, in one settings change.
  Future<bool> _saveCustomDns(String content) => _saveSettings(
    _settings.copyWith(
      customDNS: Map<String, Object?>.from(jsonDecode(content) as Map),
      profileDNSMode: 'custom',
      useDNSFromJSON: true,
    ),
  );

  Widget _routingEditor(_RoutingEditing editing) {
    final currentProfile = editing.id == null
        ? null
        : _routing.profiles.where((p) => p.id == editing.id).firstOrNull;
    final policyActive = _policyControl != null && !_policyUnsupported;
    void advanceIfContiguous(int rev) {
      if (rev == editing.draft.openedRevision + 1) {
        editing.draft.openedRevision = rev;
      }
    }

    return RoutingEditor(
      // Each opening starts from the profile as saved.
      key: ObjectKey(editing.draft),
      json: editing.json,
      explain: _explainClient,
      initialSection: editing.section,
      geofiles: currentProfile?.geofiles ?? const [],
      draft: editing.draft,
      serverCarriesUdp: _selectedNode?.protocol != 'HTTP',
      customDns: editing.customDns,
      // macOS's kill switch is Include all networks: no lookup reaches the
      // network's own resolver.
      systemDnsUnavailable: !widget.desktopCore && _settings.includeAllNetworks,
      systemDnsNotice: systemDnsUnavailableText(
        _automation['systemDnsUnavailable'],
      ),
      policyEnabled: !editing.customDns && policyActive,
      initialPolicy: editing.policy,
      servers: policyServerOptionsFromSnapshot(_subscriptions),
      policyGroups: _effectivePolicyGroups,
      linkedGroupCounts: _linkedGroupCounts,
      onCreateGroup: !policyActive
          ? null
          : () => _createPolicyGroup(
              expectedRevision: editing.draft.openedRevision,
              onRevisionAdvanced: advanceIfContiguous,
            ),
      onEditGroup: !policyActive
          ? null
          : (group) => _editPolicyGroup(
              group,
              onRevisionAdvanced: advanceIfContiguous,
            ),
      onDeleteGroup: !policyActive
          ? null
          : (group) async {
              await _deletePolicyGroup(
                group,
                expectedRevision: editing.draft.openedRevision,
                onRevisionAdvanced: advanceIfContiguous,
              );
            },
      runningSnapshotDiverged: _policyRepair['runningSnapshotDiverged'] == true,
      pendingRepairCount: _pendingRepairCount,
      onOpenRepair: !policyActive ? null : () => unawaited(_openPolicyRepair()),
      onReload: editing.id == null || !policyActive
          ? null
          : () => _reloadRoutingForEditor(editing.draft, editing.id!),
      onSaveWithPolicy: (content, policy, {required policyOnly}) =>
          _saveRoutingEditorWithPolicy(
            editing,
            content,
            policy,
            policyOnly: policyOnly,
          ),
      onClose: (_) => _set(() => _closeRoutingEditor(editing)),
    );
  }

  /// New profile's Create, or Save of the draft Settings > DNS opens: one more
  /// profile, which the Routing page then shows with Use for the subscription
  /// it shows; nothing is assigned. [created] gets the profile's ID.
  Future<bool> _createRouting(
    String content, {
    void Function(String id)? created,
  }) async {
    String? id;
    final saved = await _runRouting(() async {
      final value = await widget.tunnelControl.createRoutingProfile(content);
      id = value.createdId;
      return value;
    });
    if (saved && id != null) {
      created?.call(id!);
      if (mounted) _set(() => _viewedRoutingProfile = id);
    }
    return saved;
  }

  /// New profile: asks only for its name. Create adds a profile of the
  /// defaults under it, which the Routing page then shows; the page it was
  /// asked on stays. [edit] opens its rules next, for Rules' own Edit.
  Future<void> _nameNewRoutingProfile({bool edit = false}) async {
    final open = ++_routingOpenEpoch;
    final presets = await _loadRoutingPresets(open: open);
    if (presets == null || !mounted || _routingOpenEpoch != open) return;
    final defaults = presets.profileDefaults;
    final initial = defaults['Name'] is String
        ? defaults['Name']! as String
        : 'My routing';
    final controller = TextEditingController(text: initial)
      ..selection = TextSelection(baseOffset: 0, extentOffset: initial.length);
    // The profile this dialog made: a refresh may add others meanwhile.
    String? made;
    String? error;
    await _showEditorDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) {
          Future<void> create() async {
            final name = controller.text.trim();
            if (_busy || name.isEmpty) return;
            if (error != null) update(() => error = null);
            final saved = await _commitEditor(
              context,
              () => _createRouting(
                jsonEncode({...defaults, 'Name': name}),
                created: (id) => made = id,
              ),
            );
            if (saved == false && context.mounted) {
              final failure = _takeDialogError();
              if (failure != null) update(() => error = failure);
            }
          }

          return AlertDialog(
            title: Text(l10n.newRoutingProfile),
            content: SizedBox(
              width: 360,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  ElarniField(
                    label: l10n.profileName,
                    child: TextField(
                      key: const Key('routing-new-profile-name'),
                      controller: controller,
                      autofocus: true,
                      // The domain takes a name of at most 128 bytes.
                      inputFormatters: [
                        TextInputFormatter.withFunction(
                          (old, next) =>
                              utf8.encode(next.text.trim()).length > 128
                              ? old
                              : next,
                        ),
                      ],
                      onSubmitted: (_) => unawaited(create()),
                    ),
                  ),
                  if (error != null) _dialogError(context, error!),
                ],
              ),
            ),
            actions: <Widget>[
              _EditorCancelButton(saving: _editorSaving),
              ListenableBuilder(
                listenable: controller,
                builder: (context, _) => FilledButton(
                  key: const Key('routing-new-profile-create'),
                  onPressed: controller.text.trim().isEmpty
                      ? null
                      : () => unawaited(create()),
                  child: Text(l10n.create),
                ),
              ),
            ],
          );
        },
      ),
    );
    controller.dispose();
    if (!edit || !mounted) return;
    final created = _routing.profiles
        .where((profile) => profile.id == made)
        .firstOrNull;
    if (created != null) await _editStructuredRouting(created);
  }

  /// Shows what the editor [editing] was opened from: a Routing view, or
  /// Settings with Routing as it was.
  void _closeRoutingEditor(_RoutingEditing editing) {
    _routingOpenEpoch++;
    _routingTab = editing.back;
    _routingEditing = null;
    _page = editing.from;
  }

  /// The editor's Back: its changes not saved are asked about first.
  Future<void> _leaveRoutingEditor() async {
    final editing = _routingEditing;
    if (editing == null || !await _leaveRoutingView() || !mounted) return;
    if (identical(_routingEditing, editing)) {
      _set(() => _closeRoutingEditor(editing));
    }
  }

  Future<bool> _confirmRouting(
    String title,
    String message,
    String action,
  ) async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: Text(message),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(l10n.cancel),
            ),
            ElarniDangerButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(action),
            ),
          ],
        ),
      ) ==
      true;

  /// Asks whether to save the per-app edits that [summary] names before the
  /// page closes: true saves them, false drops them, null stays.
  Future<bool?> _askSavePerApp(String summary) => showDialog<bool>(
    context: context,
    builder: (context) => AlertDialog(
      // Wider than the theme lets it where its three buttons need it and the
      // window has room; the summary still wraps at the theme's width.
      constraints: const BoxConstraints(minWidth: 280),
      title: Text(l10n.perAppLeaveTitle),
      // Long app names can make it longer than the window.
      content: summary.isEmpty
          ? null
          : ConstrainedBox(
              // Less the dialog's content padding.
              constraints: const BoxConstraints(
                maxWidth: elarniDialogMaxWidth - 48,
              ),
              child: SingleChildScrollView(child: Text(summary)),
            ),
      actionsAlignment: MainAxisAlignment.spaceBetween,
      actions: <Widget>[
        TextButton(
          key: const Key('per-app-leave-stay'),
          onPressed: () => Navigator.pop(context),
          child: Text(l10n.perAppLeaveStay),
        ),
        // A Wrap would leave its spacing out of the width the dialog takes,
        // and the buttons would no longer fit one row.
        OverflowBar(
          spacing: 8,
          overflowAlignment: OverflowBarAlignment.end,
          children: [
            OutlinedButton(
              key: const Key('per-app-leave-discard'),
              onPressed: () => Navigator.pop(context, false),
              child: Text(l10n.perAppLeaveDiscard),
            ),
            FilledButton(
              key: const Key('per-app-leave-save'),
              onPressed: () => Navigator.pop(context, true),
              child: Text(l10n.save),
            ),
          ],
        ),
      ],
    ),
  );

  Future<void> _showRoutingDetails(String id) async {
    String? refreshError;
    await showDialog<void>(
      context: context,
      builder: (context) => StatefulBuilder(
        builder: (context, update) {
          final profile = _routing.profiles
              .where((profile) => profile.id == id)
              .firstOrNull;
          // A refresh or another window can remove the profile while open.
          if (profile == null)
            return AlertDialog(
              title: Text(l10n.routingProfileRemoved),
              content: Text(l10n.routingProfileGone),
              actions: <Widget>[
                TextButton(
                  onPressed: () => Navigator.pop(context),
                  child: Text(l10n.close),
                ),
              ],
            );
          // The stored message is English; without a known code it is all
          // there is (macOS, older catalogs).
          // Missing codes are named only in the message: the user needs
          // them to fix the profile, in whatever language it lists them.
          String failure(String? code, String message) =>
              (code == null || code == 'missing_geodata'
                  ? null
                  : failureText(code)) ??
              message;
          final managed = switch (_decodedProfile(profile.json)) {
            {'ManagedSources': final List sources} => sources.isNotEmpty,
            _ => false,
          };
          return AlertDialog(
            constraints: const BoxConstraints(minWidth: 280, maxWidth: 568),
            title: Text(profile.name),
            content: SizedBox(
              width: 520,
              child: SingleChildScrollView(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (refreshError != null)
                      Text(
                        refreshError!,
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    Text(
                      '${profile.fromSubscription ? l10n.subscriptionProfile : l10n.customProfile} · ${profile.edited ? l10n.profileEdited : l10n.originalVersion}',
                    ),
                    const SizedBox(height: 16),
                    Text(
                      l10n.routingDataStatus(
                        _geofileStatusLabel(profile.geofileStatus),
                      ),
                    ),
                    Text(
                      l10n.reductionStatus(
                        _reductionStatusLabel(profile.reductionStatus),
                      ),
                    ),
                    if (profile.skippedGeodata.isNotEmpty)
                      Text(
                        l10n.skippedGeodata(profile.skippedGeodata.join(', ')),
                      ),
                    if (profile.geofileError != null)
                      Text(
                        failure(
                          profile.geofileErrorCode,
                          profile.geofileError!,
                        ),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    if (profile.managedError != null)
                      Text(
                        l10n.managedListsError(
                          failure(
                            profile.managedErrorCode,
                            profile.managedError!,
                          ),
                        ),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                    for (final file in profile.geofiles) ...[
                      const SizedBox(height: 20),
                      const Divider(),
                      ListTile(
                        contentPadding: EdgeInsets.zero,
                        title: Text('${file['name']}'),
                        subtitle: Text(
                          l10n.geofileDetails(
                            _geofileBytes(file['bytes']),
                            _geofileBytes(file['originalBytes']),
                            _geofileTimestamp(file['updatedAt']),
                          ),
                        ),
                        trailing: IconButton(
                          tooltip: l10n.refreshNamed('${file['name']}'),
                          icon: const Icon(CupertinoIcons.arrow_clockwise),
                          onPressed: _busy
                              ? null
                              : () async {
                                  final result = _runRouting(
                                    () => widget.tunnelControl
                                        .refreshRoutingGeofiles(
                                          id,
                                          file: file['name'] as String,
                                        ),
                                    clearExplain: true,
                                  );
                                  update(() {});
                                  await result;
                                  if (context.mounted)
                                    update(() => refreshError = _message);
                                },
                        ),
                      ),
                      SelectableText(
                        '${file['source'] ?? ''}',
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: Text(l10n.close),
              ),
              if (managed)
                OutlinedButton(
                  key: ValueKey('routing-refresh-lists:$id'),
                  onPressed: _busy
                      ? null
                      : () async {
                          final result = _runRouting(
                            () => widget.tunnelControl.refreshManagedLists(id),
                          );
                          update(() {});
                          await result;
                          if (context.mounted)
                            update(() => refreshError = _message);
                        },
                  child: Text(l10n.refreshLists),
                ),
            ],
          );
        },
      ),
    );
  }

  /// A routing profile's JSON as an object; null when it is not one.
  Map<String, Object?>? _decodedProfile(String json) {
    try {
      return switch (jsonDecode(json)) {
        final Map<String, Object?> value => value,
        _ => null,
      };
    } on FormatException {
      return null;
    }
  }
}
