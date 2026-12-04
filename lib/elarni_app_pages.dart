part of 'elarni_app.dart';

typedef _CountryGroup = ({
  String key,
  ServerLocation? location,
  List<({SubscriptionNode node, SubscriptionGroup group})> nodes,
  bool selected,
  bool open,
});

/// [subscriptionFailures] in the interface language, and other refresh
/// failures: the short label, and the text with [provider] in place of "The
/// provider".
(String, String)? subscriptionFailureText(String code, String provider) =>
    switch (code) {
      'fetch_failed' => (l10n.failureFetch, l10n.failureFetchText),
      'dns_failed' => (l10n.failureDns, l10n.failureDnsText),
      'provider_unreachable' => (
        l10n.failureProviderUnreachable,
        l10n.failureProviderUnreachableText(provider),
      ),
      'provider_error' => (
        l10n.failureProviderError,
        l10n.failureProviderErrorText(provider),
      ),
      'rate_limited' => (
        l10n.failureRateLimited,
        l10n.failureRateLimitedText(provider),
      ),
      'subscription_denied' => (
        l10n.failureDenied,
        l10n.failureDeniedText(provider),
      ),
      'subscription_unavailable' => (
        l10n.failureLinkRemoved,
        l10n.failureLinkRemovedText(provider),
      ),
      'encrypted_feed' => (
        l10n.failureEncrypted,
        l10n.failureEncryptedText(provider),
      ),
      'unsupported_profile' => (
        l10n.failureUnsupported,
        l10n.failureUnsupportedText(provider),
      ),
      'unencrypted_server' => (
        l10n.failureUnencrypted,
        l10n.failureUnencryptedText(provider),
      ),
      'hwid_limit' => (
        l10n.statusDeviceLimit,
        l10n.failureDeviceLimitText(provider),
      ),
      'hwid_required' => (
        l10n.statusDeviceRequired,
        l10n.failureDeviceRequiredText(provider),
      ),
      _ => null,
    };

extension _HomePages on _ElarniHomeState {
  bool get _noTraffic =>
      _stateAvailable &&
      _state == TunnelState.connected &&
      _liveness == 'noTraffic';

  // Small probes pass, but the server's network cuts longer transfers off.
  bool get _stalled =>
      _stateAvailable &&
      _state == TunnelState.connected &&
      _liveness == 'stalled';

  String get _healthLabel {
    final label = _checkLabel;
    return _stateAvailable &&
            label.isNotEmpty &&
            _automation['enabled'] == true &&
            _automation['whitelistMode'] == true
        ? '$label\n${l10n.whitelistModeRussianFirst}'
        : label;
  }

  String get _checkLabel {
    if (!_stateAvailable)
      return _lastKnownState == null
          ? l10n.refreshStatusToCheck
          : l10n.lastKnownState(_lastKnownState!.name);
    if (_state != TunnelState.connected) return '';
    final currentCheck =
        _healthNodeId == _selectedNode?.id &&
        _healthRevision == _selectedNode?.revision;
    if (currentCheck && _health == 'checking') return l10n.checkingConnection;
    if (currentCheck && _health == 'unavailable')
      return l10n.connectionCheckUnavailable;
    if (currentCheck && _healthAt != null) {
      final time = MaterialLocalizations.of(
        context,
      ).formatTimeOfDay(TimeOfDay.fromDateTime(_healthAt!));
      final age = DateTime.now().difference(_healthAt!).inSeconds;
      final stale = age < 0 || age >= 90;
      return stale
          ? l10n.staleHttpCheckAt(time)
          : _health == 'passed'
          ? l10n.connectionCheckPassedAt(time)
          : l10n.connectionCheckFailedAt(time);
    }
    if (_noTraffic && _noTrafficAt != null) {
      final time = MaterialLocalizations.of(
        context,
      ).formatTimeOfDay(TimeOfDay.fromDateTime(_noTrafficAt!));
      return l10n.serverPassedNoTraffic(time);
    }
    if (_stalled) return l10n.serverCutsTransfersOff;
    if (_automation['enabled'] == true) {
      final status = _automation['status'];
      if (_automation['policySupported'] == false)
        return l10n.automaticTrafficChecksUnavailable;
      if (const {'healthy', 'recovered', 'selected'}.contains(status) &&
          _automation['healthNodeID'] == _selectedNode?.id &&
          _automation['healthAgeSeconds'] is num &&
          (_automation['healthAgeSeconds']! as num) < 90) {
        return l10n.latestAutomaticCheckPassed;
      }
      if (const {
        'healthFailure',
        'endpointFailure',
        'invalidTarget',
        'indeterminate',
        'exhausted',
        'exhaustedCandidates',
      }.contains(status)) {
        return l10n.automaticCheckFailed;
      }
      if (status == 'unsupportedPolicy') return l10n.automaticChecksUnavailable;
      if (status == 'replacing' || _automation['pendingRetry'] == true)
        return l10n.recoveryInProgress;
    }
    return _liveness == 'ok'
        ? l10n.trafficPassesThroughServer
        : l10n.connectionNotChecked;
  }

  List<SubscriptionGroup> _displayGroups() {
    final groups = _subscriptions.subscriptions
        .where(
          (group) =>
              _search.isEmpty ||
              group.name.toLowerCase().contains(_search) ||
              _displayNodes(group).isNotEmpty,
        )
        .toList();
    return [
      for (final group in groups)
        if (widget.desktop.pinned.contains(group.id)) group,
      for (final group in groups)
        if (!widget.desktop.pinned.contains(group.id)) group,
    ];
  }

  // State cannot change while a frame is built; a handler computes afresh.
  List<SubscriptionNode> _displayNodes(SubscriptionGroup group) =>
      SchedulerBinding.instance.schedulerPhase ==
          SchedulerPhase.persistentCallbacks
      ? _displayNodesMemo[group.id] ??= _filteredNodes(group)
      : _filteredNodes(group);

  List<SubscriptionNode> _filteredNodes(SubscriptionGroup group) {
    final nodes = group.nodes
        .where((node) => _nodeFilter != 'favorites' || node.favorite)
        .where(
          (node) =>
              _locationFilter == null || _locationKey(node) == _locationFilter,
        )
        .where(
          (node) =>
              _search.isEmpty ||
              group.name.toLowerCase().contains(_search) ||
              '${node.name} ${ServerLocation.fromName(node.name)?.name ?? ''} ${node.protocol} ${node.transport} ${node.security}'
                  .toLowerCase()
                  .contains(_search),
        )
        .toList();
    return _orderedNodes(group, nodes);
  }

  /// [nodes] of [group] in the saved order, favorites first when that is on.
  List<SubscriptionNode> _orderedNodes(
    SubscriptionGroup group,
    List<SubscriptionNode> nodes,
  ) {
    if (widget.desktop.sort != 'provider') {
      final positions = {
        for (var i = 0; i < group.nodes.length; i++) group.nodes[i].id: i,
      };
      nodes.sort((a, b) {
        final compared = widget.desktop.sort == 'latency'
            ? _nodeLatency(a.id).compareTo(_nodeLatency(b.id))
            : a.name.toLowerCase().compareTo(b.name.toLowerCase());
        return compared != 0
            ? compared
            : positions[a.id]!.compareTo(positions[b.id]!);
      });
    }
    return widget.desktop.favoritesFirst
        ? [
            ...nodes.where((node) => node.favorite),
            ...nodes.where((node) => !node.favorite),
          ]
        : nodes;
  }

  int _nodeLatency(String id) {
    final result = _pingResults[id];
    final value = result != null && _probeFresh(result)
        ? result.latencyMs
        : null;
    return value != null && value >= 0 ? value : 1 << 62;
  }

  String _probeDescription(PingResult result) {
    final age =
        (DateTime.now().millisecondsSinceEpoch / 1000 - result.timestamp)
            .floor();
    final scope = switch (result.protocol) {
      'tcp' => l10n.probeTcpEndpoint,
      'icmp' => l10n.probeIcmpEndpoint,
      'activeProxy' => l10n.probeActiveConnectionHttp,
      _ => l10n.probeProxyHttp,
    };
    return '$scope · ${age < 0
        ? l10n.timeUnavailable
        : age < 60
        ? l10n.secondsAgo(age)
        : l10n.minutesAgo(age ~/ 60)}${_probeFresh(result) ? '' : ' · ${l10n.stale}'}';
  }

  String _successDescription(SubscriptionNode node) {
    final date = DateTime.fromMillisecondsSinceEpoch(
      (node.lastSuccessAt! * 1000).round(),
    );
    final locale = MaterialLocalizations.of(context);
    final when =
        '${locale.formatShortDate(date)} ${locale.formatTimeOfDay(TimeOfDay.fromDateTime(date))}';
    return '${l10n.connectedAt(when)}'
        '${node.lastSuccessCurrent ? '' : ' · ${l10n.configurationChanged}'}';
  }

  String _riskMessage(SubscriptionRisk risk) => switch (risk) {
    SubscriptionRisk.cleartextHttp => l10n.riskCleartextHttp,
    SubscriptionRisk.loopbackTarget => l10n.riskLoopbackTarget,
    SubscriptionRisk.privateTarget => l10n.riskPrivateTarget,
  };

  String _subscriptionStatus(String status) => switch (status) {
    'approval_required' => l10n.statusApprovalRequired,
    'refresh_failed' => l10n.refreshFailed,
    'refreshing' => l10n.statusRefreshing,
    'pending' => l10n.notDownloadedYet,
    'device_required' => l10n.statusDeviceRequired,
    'device_limit' => l10n.statusDeviceLimit,
    'ready' => l10n.statusReady,
    _ => l10n.unavailable,
  };

  /// A failed download in words that name the provider, so its outages are not reported as app bugs.
  String _refreshFailure(SubscriptionGroup group, String code) =>
      subscriptionFailureText(code, group.name)?.$2 ??
      l10n.refreshFailedSentence;

  /// Failures only the provider can fix, which offer its support link.
  static const _providerFaults = {
    'provider_unreachable',
    'provider_error',
    'subscription_denied',
    'subscription_unavailable',
    'encrypted_feed',
    'hwid_required',
    'hwid_limit',
  };

  String? _shortExpiry(SubscriptionGroup group) {
    final expire = group.metadata['expire'];
    if (expire is! num || expire <= 0 || expire > 253402300799) return null;
    final date = DateTime.fromMillisecondsSinceEpoch(
      (expire * 1000).toInt(),
    ).toLocal();
    final day = _shortDay(date);
    return date.isBefore(DateTime.now())
        ? l10n.expiredOn(day)
        : l10n.expiresOn(day);
  }

  /// "28 Nov", with the year when it is not this one.
  static String _shortDay(DateTime date) {
    final months = l10n.shortMonths.split(' ');
    return '${date.day} ${months[date.month - 1]}'
        '${date.year == DateTime.now().year ? '' : ' ${date.year}'}';
  }

  /// [seconds] since the epoch as "28 Nov 09:12", or the time alone today.
  static String _dayAndTime(double seconds) {
    final date = DateTime.fromMillisecondsSinceEpoch((seconds * 1000).toInt());
    final now = DateTime.now();
    final time =
        '${date.hour.toString().padLeft(2, '0')}:'
        '${date.minute.toString().padLeft(2, '0')}';
    return date.year == now.year &&
            date.month == now.month &&
            date.day == now.day
        ? time
        : '${_shortDay(date)} $time';
  }

  /// How long ago [seconds] since the epoch was, in its largest whole unit.
  static String _ago(double seconds) {
    final age = max(
      0,
      (DateTime.now().millisecondsSinceEpoch / 1000 - seconds).floor(),
    );
    return age < 60
        ? l10n.secondsAgo(age)
        : age < Duration.secondsPerHour
        ? l10n.minutesAgo(age ~/ 60)
        : age < Duration.secondsPerDay
        ? l10n.hoursAgo(age ~/ Duration.secondsPerHour)
        : l10n.daysAgo(age ~/ Duration.secondsPerDay);
  }

  /// The last successful download, when the time is one a date can show.
  static double? _fetchedAt(SubscriptionGroup group) =>
      switch (group.lastSuccessfulFetch) {
        final double at when at.isFinite && at > 0 && at <= 253402300799 => at,
        _ => null,
      };

  /// The figures are from an earlier download than the last attempt.
  bool _staleDetails(SubscriptionGroup group) =>
      group.metadata.isNotEmpty &&
      (group.status != 'ready' || _failedRefreshes.containsKey(group.id));

  /// What the details panel has to say about [group] besides its figures.
  /// [account] is the live 3x-ui account reply when the panel is open (D-4).
  List<Widget> _detailNotices(
    SubscriptionGroup group, {
    Map<String, Object?> account = const {},
  }) {
    final info = group.metadata;
    final failed = _failedRefreshes.containsKey(group.id);
    final fetched = _fetchedAt(group);
    // Android stores the count as text.
    final skipped = switch (info['skippedServers']) {
      final num count => count.toInt(),
      final String count => int.tryParse(count),
      _ => null,
    };
    return [
      if (account['enabled'] == false)
        DetailNotice(
          icon: CupertinoIcons.person_crop_circle_badge_xmark,
          title: l10n.accountDisabledByProvider,
          warning: true,
        ),
      if (_staleDetails(group))
        DetailNotice(
          icon: CupertinoIcons.exclamationmark_triangle,
          title: failed || group.status == 'refresh_failed'
              ? l10n.refreshFailedLastReported
              : group.status == 'refreshing'
              ? l10n.refreshingLastReported
              : group.status == 'pending'
              ? l10n.notDownloadedYet
              : l10n.providerAttentionLastReported,
          body: fetched == null ? null : l10n.valuesFrom(_dayAndTime(fetched)),
          warning: true,
        ),
      // The stored text is English; its presence says which notice (H-10).
      if (info['directiveNotice'] is String)
        DetailNotice(
          icon: CupertinoIcons.speaker_2,
          title: l10n.providerNotice,
          body: l10n.unsupportedProviderDirectives,
        ),
      if (skipped != null && skipped > 0)
        DetailNotice(
          icon: CupertinoIcons.nosign,
          title: l10n.serversNotAdded,
          body: l10n.serversNotAddedText(
            skipped,
            switch (info['skippedKinds']) {
              final String kinds => kinds,
              _ => '',
            },
          ),
        ),
      if (info['dnsNotice'] is String)
        DetailNotice(
          icon: CupertinoIcons.globe,
          title: l10n.detailsDns,
          body: l10n.providerDnsNotice,
        ),
      if (info['hideSettings'] == true)
        DetailNotice(
          icon: CupertinoIcons.slider_horizontal_3,
          title: l10n.settings,
          body: l10n.providerAsksKeepSettings,
        ),
    ];
  }

  /// The provider's figures for the strip under the subscription picker.
  List<Widget> _subscriptionStripItems(SubscriptionGroup group) {
    final scheme = Theme.of(context).colorScheme;
    final info = group.metadata;
    final usage = SubscriptionUsage(info, DateTime.now());
    final warning = statusToneColors(context, StatusTone.warning).$1;
    final fetched = _fetchedAt(group);
    final stale = _staleDetails(group);
    Widget item(
      String id,
      IconData icon,
      String text, {
      Color? color,
      Widget? lead,
    }) => Row(
      key: Key('subscription-strip-$id'),
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 15, color: color ?? scheme.onSurfaceVariant),
        const SizedBox(width: 6),
        if (lead != null) ...[lead, const SizedBox(width: 8)],
        Text(
          text,
          style: TextStyle(fontSize: 13, color: color ?? scheme.onSurface),
        ),
      ],
    );
    final dataColor = usage.exhausted
        ? scheme.error
        : usage.nearlyUsed
        ? warning
        : null;
    return [
      if (usage.unlimitedData)
        item(
          'data',
          CupertinoIcons.arrow_up_arrow_down,
          [
            if (usage.used case final used?)
              l10n.amountUsed(SubscriptionUsage.bytes(used)),
            l10n.unlimited,
          ].join(' · '),
        )
      else if ((usage.used, usage.total) case (final used?, final total?))
        item(
          'data',
          CupertinoIcons.arrow_up_arrow_down,
          usage.exhausted
              ? l10n.dataExhausted
              : '${SubscriptionUsage.bytes(used)} '
                    '${l10n.ofTotal(SubscriptionUsage.bytes(total))}',
          color: dataColor,
          lead: SizedBox(
            width: 56,
            child: LinearProgressIndicator(
              key: const Key('subscription-strip-progress'),
              value: (used / total).clamp(0, 1).toDouble(),
              minHeight: 5,
              color: dataColor,
              semanticsLabel: l10n.usageData,
            ),
          ),
        )
      else if (usage.used case final used?)
        item(
          'data',
          CupertinoIcons.arrow_up_arrow_down,
          l10n.amountUsed(SubscriptionUsage.bytes(used)),
        ),
      if (usage.noExpiry)
        item('time', CupertinoIcons.calendar, l10n.noExpiry)
      else if (usage.expiresAt case final at?)
        item(
          'time',
          CupertinoIcons.calendar,
          usage.expired ? l10n.expiredDate(_shortDay(at)) : usage.time,
          color: usage.expired
              ? scheme.error
              : usage.expiringSoon
              ? warning
              : null,
        ),
      if (fetched != null)
        item(
          'updated',
          stale
              ? CupertinoIcons.exclamationmark_triangle
              : CupertinoIcons.clock,
          l10n.updatedAgo(_ago(fetched)),
          color: stale ? warning : scheme.onSurfaceVariant,
        ),
    ];
  }

  /// The subscription menu offers Details when the panel has something to show.
  bool _hasSubscriptionDetails(SubscriptionGroup group) =>
      !group.isLocal ||
      _detailNotices(group).isNotEmpty ||
      _subscriptionStripItems(group).isNotEmpty;

  /// The provider's figures at the top of the page, above a table that can be
  /// long, and the button that opens the rest.
  Widget? _subscriptionStrip(SubscriptionGroup group) {
    final items = _subscriptionStripItems(group);
    final notices = _detailNotices(group).length;
    // As _hasSubscriptionDetails, from the lists already built.
    if (group.isLocal && items.isEmpty && notices == 0) return null;
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      key: ValueKey('subscription-strip:${group.id}'),
      padding: const EdgeInsets.only(top: 8),
      child: Row(
        children: [
          Expanded(
            child: Wrap(
              spacing: 18,
              runSpacing: 8,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: items,
            ),
          ),
          const SizedBox(width: 8),
          // Its label, not its padding, lines up with the table's right edge.
          Transform.translate(
            offset: const Offset(12, 0),
            child: TextButton.icon(
              key: ValueKey('subscription-details:${group.id}'),
              style: TextButton.styleFrom(
                padding: const EdgeInsets.symmetric(horizontal: 12),
              ),
              onPressed: () => _openSubscriptionDetails(group),
              icon: const Icon(CupertinoIcons.sidebar_right, size: 16),
              label: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(l10n.details),
                  if (notices > 0) ...[
                    const SizedBox(width: 6),
                    DecoratedBox(
                      decoration: ShapeDecoration(
                        color: scheme.surfaceContainerHighest,
                        shape: const StadiumBorder(),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 6,
                          vertical: 1,
                        ),
                        child: Text(
                          '$notices',
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                            color: scheme.onSurface,
                          ),
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  void _openSubscriptionDetails(SubscriptionGroup group) =>
      _set(() => _detailsPanel = group.id);

  void _closeSubscriptionDetails() => _set(() => _detailsPanel = null);

  /// The subscription whose details panel is open over the page.
  SubscriptionGroup? get _detailsPanelGroup {
    final group = _shownGroup;
    return _page == DesktopPage.subscriptions &&
            group != null &&
            group.id == _detailsPanel
        ? group
        : null;
  }

  /// A text button at the end of a row whose label, not its padding, lines up
  /// with the values in the rows above and below.
  static Widget _edgeButton({
    required Key key,
    required VoidCallback? onPressed,
    required String label,
  }) => Transform.translate(
    offset: const Offset(8, 0),
    child: TextButton(
      key: key,
      style: TextButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 8),
        minimumSize: const Size(0, 36),
      ),
      onPressed: onPressed,
      child: Text(label),
    ),
  );

  Widget _panelRow(
    IconData icon,
    String label, {
    String? value,
    Color? valueColor,
    String? caption,
    Widget? trailing,
    List<Widget> actions = const [],
  }) {
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(
        children: [
          Icon(icon, size: 16, color: scheme.onSurfaceVariant),
          const SizedBox(width: 12),
          // The label keeps its width; the value takes the rest of the row,
          // against its right edge.
          ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 160),
            child: Text(label),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Align(
              alignment: AlignmentDirectional.centerEnd,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.end,
                children: [
                  if (value != null)
                    Text(
                      value,
                      textAlign: TextAlign.end,
                      style: TextStyle(color: valueColor ?? scheme.onSurface),
                    ),
                  ?trailing,
                  if (caption != null)
                    Text(
                      caption,
                      textAlign: TextAlign.end,
                      style: TextStyle(
                        fontSize: 12,
                        color: scheme.onSurfaceVariant,
                      ),
                    ),
                ],
              ),
            ),
          ),
          ...actions,
        ],
      ),
    );
  }

  /// The details panel over the Subscriptions page: the provider's figures,
  /// its notices, and the refresh interval and device ID the user can change.
  Widget _subscriptionDetailsOverlay(SubscriptionGroup group) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final info = group.metadata;
    final warning = statusToneColors(context, StatusTone.warning).$1;
    final fetched = _fetchedAt(group);
    Widget heading(String text) => Padding(
      padding: const EdgeInsets.only(top: 20, bottom: 6),
      child: Text(
        text.toUpperCase(),
        style: TextStyle(
          fontSize: 12,
          fontWeight: FontWeight.w600,
          letterSpacing: .5,
          color: scheme.onSurfaceVariant,
        ),
      ),
    );
    List<Widget> divided(List<Widget> rows) => [
      for (final (index, row) in rows.indexed) ...[
        if (index > 0) const Divider(height: 1),
        row,
      ],
    ];
    final updates = <Widget>[
      if (fetched != null)
        _panelRow(
          CupertinoIcons.clock,
          l10n.updated,
          value: _ago(fetched),
          valueColor: _staleDetails(group) ? warning : null,
          caption: _dayAndTime(fetched),
        ),
      if (!group.isLocal) ..._providerDetailRows(group),
    ];
    final dark = theme.brightness == Brightness.dark;
    final panel = Material(
      key: ValueKey('subscription-details-panel:${group.id}'),
      color: scheme.surface,
      surfaceTintColor: Colors.transparent,
      shape: Border(left: BorderSide(color: scheme.outlineVariant)),
      child: CallbackShortcuts(
        bindings: {
          const SingleActivator(LogicalKeyboardKey.escape):
              _closeSubscriptionDetails,
        },
        child: FocusScope(
          autofocus: true,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 12, 8, 0),
                child: Row(
                  children: [
                    Expanded(
                      child: Semantics(
                        header: true,
                        child: Text(
                          group.name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    ),
                    IconButton(
                      key: const Key('subscription-details-close'),
                      tooltip: l10n.close,
                      onPressed: _closeSubscriptionDetails,
                      icon: const Icon(CupertinoIcons.xmark, size: 18),
                    ),
                  ],
                ),
              ),
              Expanded(
                // Asked live when the details open and after each refresh (D-4).
                child: _LiveAccountInfo(
                  key: ValueKey(
                    'account-info:${group.id}|${group.lastSuccessfulFetch}',
                  ),
                  load: group.isLocal
                      ? null
                      : () =>
                            widget.tunnelControl.subscriptionAccountInfo(
                              group.id,
                            ),
                  builder: (context, account) {
                    // Display-only fallback: when the feed omitted traffic or
                    // expiry counters, show what the live account page reports.
                    final displayInfo = <String, Object?>{
                      ...info,
                      if (account['usage'] case final Map liveUsage)
                        for (final key in [
                          'upload',
                          'download',
                          'total',
                          'expire',
                        ])
                          if (info[key] == null && liveUsage[key] != null)
                            key: liveUsage[key],
                    };
                    final usage = SubscriptionUsage(
                      displayInfo,
                      DateTime.now(),
                    );
                    final dataColor = usage.exhausted
                        ? scheme.error
                        : usage.nearlyUsed
                        ? warning
                        : null;
                    final allowance = switch ((usage.used, usage.total)) {
                      (final used?, final total?) when !usage.unlimitedData =>
                        Padding(
                          padding: const EdgeInsets.only(top: 4, bottom: 12),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              Row(
                                crossAxisAlignment: CrossAxisAlignment.baseline,
                                textBaseline: TextBaseline.alphabetic,
                                children: [
                                  Text(
                                    SubscriptionUsage.bytes(used),
                                    style: const TextStyle(
                                      fontSize: 20,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                  const SizedBox(width: 6),
                                  Expanded(
                                    child: Text(
                                      l10n.ofTotal(
                                        SubscriptionUsage.bytes(total),
                                      ),
                                      style: TextStyle(
                                        color: scheme.onSurfaceVariant,
                                      ),
                                    ),
                                  ),
                                  Text(
                                    usage.data,
                                    style: TextStyle(
                                      fontSize: 12,
                                      color:
                                          dataColor ?? scheme.onSurfaceVariant,
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 8),
                              LinearProgressIndicator(
                                value: (used / total).clamp(0, 1).toDouble(),
                                minHeight: 6,
                                color: dataColor,
                                semanticsLabel: l10n.usageData,
                              ),
                            ],
                          ),
                        ),
                      _ => null,
                    };
                    final notices = _detailNotices(group, account: account);
                    final plan = <Widget>[
                      if (usage.unlimitedData)
                        _panelRow(
                          CupertinoIcons.arrow_up_arrow_down,
                          l10n.usageData,
                          value: switch (usage.used) {
                            final used? => l10n.amountUsed(
                              SubscriptionUsage.bytes(used),
                            ),
                            null => l10n.unlimited,
                          },
                          caption: usage.used == null ? null : l10n.unlimited,
                        )
                      else if (usage.total == null && usage.used != null)
                        _panelRow(
                          CupertinoIcons.arrow_up_arrow_down,
                          l10n.usageData,
                          value: l10n.amountUsed(
                            SubscriptionUsage.bytes(usage.used!),
                          ),
                        ),
                      if (usage.noExpiry)
                        _panelRow(
                          CupertinoIcons.calendar,
                          l10n.expires,
                          value: l10n.noExpiry,
                        )
                      else if (usage.expiresAt case final at?)
                        _panelRow(
                          CupertinoIcons.calendar,
                          usage.expired ? l10n.expired : l10n.expires,
                          value: _shortDay(at),
                          valueColor: usage.expired
                              ? scheme.error
                              : usage.expiringSoon
                              ? warning
                              : null,
                          caption: usage.expired
                              ? _ago(at.millisecondsSinceEpoch / 1000)
                              : usage.time,
                        ),
                      if (account['online'] case final bool online)
                        _panelRow(
                          CupertinoIcons.dot_radiowaves_left_right,
                          l10n.providerStatus,
                          trailing: StatusPill(
                            online ? l10n.online : l10n.offline,
                            tone: online ? StatusTone.good : StatusTone.bad,
                          ),
                        ),
                      if (info['routingEnabled'] == false)
                        _panelRow(
                          CupertinoIcons.arrow_branch,
                          l10n.providerRouting,
                          value: l10n.providerRoutingDisabled,
                        ),
                    ];
                    return SelectionArea(
                      child: ListView(
                        padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
                        children: [
                          if (allowance != null || plan.isNotEmpty) ...[
                            heading(l10n.detailsPlan),
                            ?allowance,
                            ...divided(plan),
                          ],
                          if (notices.isNotEmpty) ...[
                            heading(l10n.detailsNotices),
                            for (final (index, notice) in notices.indexed) ...[
                              if (index > 0) const SizedBox(height: 8),
                              notice,
                            ],
                          ],
                          if (updates.isNotEmpty) ...[
                            heading(l10n.detailsUpdatesDevice),
                            ...updates,
                          ],
                        ],
                      ),
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      ),
    );
    // Clipped: the shadow stays on the page, off the app's header.
    return ClipRect(
      child: Stack(
        children: [
          ModalBarrier(
            color: Colors.black.withValues(alpha: dark ? .38 : .18),
            semanticsLabel: l10n.close,
            onDismiss: _closeSubscriptionDetails,
          ),
          Align(
            alignment: Alignment.centerRight,
            child: LayoutBuilder(
              builder: (context, constraints) => SizedBox(
                width: min(400, constraints.maxWidth),
                height: constraints.maxHeight,
                child: TweenAnimationBuilder<double>(
                  tween: Tween(begin: 1, end: 0),
                  duration: MediaQuery.disableAnimationsOf(context)
                      ? Duration.zero
                      : const Duration(milliseconds: 160),
                  curve: Curves.easeOutCubic,
                  builder: (context, offset, child) => FractionalTranslation(
                    translation: Offset(offset, 0),
                    child: child,
                  ),
                  child: DecoratedBox(
                    decoration: BoxDecoration(
                      boxShadow: [
                        BoxShadow(
                          color: Colors.black.withValues(
                            alpha: dark ? .35 : .12,
                          ),
                          blurRadius: 24,
                        ),
                      ],
                    ),
                    child: panel,
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  /// The refresh interval and the device ID, which the user can change.
  List<Widget> _providerDetailRows(SubscriptionGroup group) {
    final scheme = Theme.of(context).colorScheme;
    final info = group.metadata;
    final (hours, caption) = switch ((
      int.tryParse(group.fetchOptions['refreshHours'] ?? ''),
      info['updateIntervalHours'],
    )) {
      (final int hours, _) => (hours, l10n.yourOverride),
      (_, final int hours) => (hours, l10n.setByYourProvider),
      _ => (_settings.subscriptionAutoUpdateHours, l10n.appSetting),
    };
    // The ID belongs to the origin the downloads go to, and a refresh or
    // another format can move the subscription to another one.
    final key =
        '${group.id}|${group.fetchOptions['httpHost'] ?? ''}|${group.format}|'
        '${group.lastSuccessfulFetch ?? ''}';
    _deviceIDs.removeWhere(
      (other, _) => other != key && other.startsWith('${group.id}|'),
    );
    final deviceID = _deviceIDs[key] ??=
        widget.tunnelControl.subscriptionDeviceID(group.id)
          // A failed lookup is not kept: the next time the page is drawn asks again.
          ..then<void>(
            (_) {},
            onError: (Object _) {
              _deviceIDs.remove(key);
            },
          );
    return [
      if (_fetchedAt(group) != null) const Divider(height: 1),
      _panelRow(
        CupertinoIcons.arrow_clockwise,
        l10n.refreshes,
        value: l10n.everyHours(hours),
        caption: caption,
        actions: [
          const SizedBox(width: 4),
          _edgeButton(
            key: ValueKey('change-refresh:${group.id}'),
            onPressed: _busy ? null : () => _editSubscriptionFetch(group),
            label: l10n.change,
          ),
        ],
      ),
      const Divider(height: 1),
      FutureBuilder<String>(
        future: deviceID,
        builder: (context, snapshot) {
          final id = snapshot.data;
          return _panelRow(
            CupertinoIcons.device_laptop,
            l10n.deviceId,
            // The ID copies itself: one control fewer at the row's end.
            trailing: Tooltip(
              message: l10n.copy,
              child: OutlinedButton(
                key: ValueKey('copy-device-id:${group.id}'),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(0, 30),
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                ),
                onPressed: id == null
                    ? null
                    : () => Clipboard.setData(ClipboardData(text: id)),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    // Large text shortens it; the copy holds the whole ID.
                    Flexible(
                      child: Text(
                        id == null
                            ? (snapshot.hasError
                                  ? l10n.unavailable
                                  : l10n.loading)
                            : '${id.substring(0, 8)}…${id.substring(id.length - 4)}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: id == null
                            ? null
                            : const TextStyle(
                                fontSize: 12.5,
                                fontFamily: 'monospace',
                                fontFamilyFallback: [
                                  'Menlo',
                                  'Consolas',
                                  'DejaVu Sans Mono',
                                ],
                              ),
                      ),
                    ),
                    if (id != null) ...[
                      const SizedBox(width: 6),
                      const Icon(CupertinoIcons.doc_on_doc, size: 13),
                    ],
                  ],
                ),
              ),
            ),
            caption: info['deviceRegistered'] == true
                ? l10n.registeredByProvider
                : null,
            actions: [
              const SizedBox(width: 4),
              _edgeButton(
                key: ValueKey('reset-device-id:${group.id}'),
                onPressed: _busy ? null : () => _resetDeviceID(group),
                label: l10n.reset,
              ),
            ],
          );
        },
      ),
      Padding(
        padding: const EdgeInsets.only(top: 12),
        child: Text(
          l10n.deviceIdHelp,
          style: TextStyle(fontSize: 12, color: scheme.onSurfaceVariant),
        ),
      ),
    ];
  }

  /// A search field as tall as the toolbar buttons beside it.
  static InputDecoration _searchDecoration() => InputDecoration(
    hintText: l10n.searchServers,
    prefixIcon: const Icon(CupertinoIcons.search, size: 19),
    prefixIconConstraints: const BoxConstraints(minWidth: 40, minHeight: 40),
    constraints: const BoxConstraints.tightFor(height: 40),
    contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
  );

  Widget _providerNotice(SubscriptionGroup group, {bool compact = false}) =>
      ProviderNotice(
        // Home and the Subscriptions page each remember their own notice.
        key: PageStorageKey(
          '${compact ? 'subscription-notice' : 'notice'}:${group.id}',
        ),
        group: group,
        compact: compact,
        onOpenLink: _busy ? null : () => _openProviderLink(group.id, 'banner'),
      );

  List<Widget> _routingItems() {
    final scheme = Theme.of(context).colorScheme;
    final subscriptions = {
      for (final group in _subscriptions.subscriptions) group.id: group.name,
    };
    final groups = <String?, List<RoutingProfile>>{};
    for (final profile in _routing.profiles) {
      final owner = subscriptions.containsKey(profile.providerSubscriptionId)
          ? profile.providerSubscriptionId
          : null;
      (groups[owner] ??= []).add(profile);
    }
    return [
      if (_routing.profiles.isEmpty)
        Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            children: [
              const Icon(CupertinoIcons.arrow_branch, size: 28),
              const SizedBox(height: 16),
              Text(l10n.noRoutingProfiles),
              const SizedBox(height: 8),
              Text(
                l10n.routingEmptyHelp,
                textAlign: TextAlign.center,
                style: TextStyle(color: scheme.onSurfaceVariant),
              ),
            ],
          ),
        ),
      for (final group in groups.entries)
        Padding(
          key: ValueKey('routing-group:${group.key ?? "unassociated"}'),
          padding: const EdgeInsets.only(top: 8, bottom: 8),
          child: ExpansionTile(
            key: PageStorageKey<String>(
              'routing-group-tile:${group.key ?? "unassociated"}',
            ),
            initiallyExpanded: true,
            tilePadding: const EdgeInsets.symmetric(horizontal: 20),
            shape: const Border(),
            collapsedShape: const Border(),
            expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
            title: Row(
              children: [
                Expanded(
                  child: Semantics(
                    header: true,
                    child: Text(
                      subscriptions[group.key] ?? l10n.otherProfiles,
                      style: const TextStyle(
                        fontSize: 17,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                ),
                Text(
                  l10n.profileCount(group.value.length),
                  style: TextStyle(
                    fontSize: 12,
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
            children: [
              for (final profile in group.value) ...[
                Padding(
                  key: ValueKey('routing:${profile.id}'),
                  padding: const EdgeInsets.fromLTRB(40, 2, 8, 2),
                  child: Row(
                    children: [
                      Expanded(
                        child: InkWell(
                          borderRadius: BorderRadius.circular(8),
                          onTap: _busy
                              ? null
                              : () => _editStructuredRouting(profile),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(vertical: 6),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Tooltip(
                                  message: profile.name,
                                  child: Text(
                                    profile.name,
                                    maxLines: 2,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 14,
                                      fontWeight: FontWeight.w500,
                                    ),
                                  ),
                                ),
                                const SizedBox(height: 2),
                                Text(
                                  profile.geofileError != null
                                      ? l10n.downloadNeedsAttention
                                      : profile.managedError != null
                                      ? l10n.managedListsNeedAttention
                                      : '${profile.fromSubscription ? l10n.profileFromSubscription : l10n.profileCustom}${profile.edited ? ' · ${l10n.profileEdited}' : ''}',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color:
                                        profile.geofileError != null ||
                                            profile.managedError != null
                                        ? scheme.error
                                        : scheme.onSurfaceVariant,
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                      Semantics(
                        label: l10n.enableProfile(profile.name),
                        child: Checkbox(
                          key: ValueKey('routing-enabled:${profile.id}'),
                          value: profile.enabled,
                          onChanged: _busy
                              ? null
                              : (enabled) => _runRouting(
                                  () => widget.tunnelControl
                                      .setRoutingProfileEnabled(
                                        profile.id,
                                        enabled!,
                                      ),
                                ),
                        ),
                      ),
                      PopupMenuButton<String>(
                        key: ValueKey('routing-actions:${profile.id}'),
                        tooltip: l10n.actionsFor(profile.name),
                        enabled: !_busy,
                        icon: const Icon(CupertinoIcons.ellipsis, size: 20),
                        itemBuilder: (_) => [
                          PopupMenuItem(
                            value: 'edit',
                            child: Text(l10n.editRoutingAndDns),
                          ),
                          PopupMenuItem(
                            value: 'details',
                            child: Text(l10n.profileDetails),
                          ),
                          PopupMenuItem(
                            value: 'refresh',
                            child: Text(l10n.refreshRoutingData),
                          ),
                          PopupMenuItem(
                            value: 'json',
                            child: Text(l10n.editJson),
                          ),
                          PopupMenuItem(
                            value: 'share',
                            child: Text(l10n.shareRoutingProfile),
                          ),
                          PopupMenuItem(
                            value: 'export',
                            child: Text(l10n.exportJson),
                          ),
                          PopupMenuItem(
                            value: 'duplicate',
                            child: Text(l10n.duplicate),
                          ),
                          if (profile.fromSubscription)
                            PopupMenuItem(
                              value: 'reset',
                              child: Text(l10n.resetToSubscriptionVersion),
                            ),
                          const PopupMenuDivider(),
                          PopupMenuItem(
                            value: 'delete',
                            child: Text(l10n.delete),
                          ),
                        ],
                        onSelected: (action) async {
                          switch (action) {
                            case 'edit':
                              _editStructuredRouting(profile);
                            case 'details':
                              _showRoutingDetails(profile.id);
                            case 'json':
                              _editRouting(profile);
                            case 'share':
                              _shareRouting(profile);
                            case 'export':
                              _saveFile('json', utf8.encode(profile.json));
                            case 'refresh':
                              _runRouting(
                                () => widget.tunnelControl
                                    .refreshRoutingGeofiles(profile.id),
                              );
                            case 'duplicate':
                              _runRouting(
                                () => widget.tunnelControl
                                    .duplicateRoutingProfile(profile.id),
                              );
                            case 'reset':
                              if (await _confirmRouting(
                                l10n.resetRoutingProfileQuestion,
                                l10n.replaceEditsQuestion(profile.name),
                                l10n.reset,
                              ))
                                _runRouting(
                                  () => widget.tunnelControl
                                      .resetRoutingProfile(profile.id),
                                );
                            case 'delete':
                              if (await _confirmRouting(
                                l10n.deleteRoutingProfileQuestion,
                                l10n.deleteProfileAndRulesQuestion(
                                  profile.name,
                                ),
                                l10n.delete,
                              ))
                                _runRouting(
                                  () => widget.tunnelControl
                                      .deleteRoutingProfile(profile.id),
                                );
                          }
                        },
                      ),
                    ],
                  ),
                ),
                const Padding(
                  padding: EdgeInsets.only(left: 40, right: 20),
                  child: Divider(),
                ),
              ],
            ],
          ),
        ),
    ];
  }

  SubscriptionGroup? get _selectedSubscription {
    for (final group in _subscriptions.subscriptions) {
      if (group.nodes.any((node) => node.id == _subscriptions.selectedNodeId))
        return group;
    }
    return null;
  }

  SubscriptionNode? get _selectedNode {
    for (final node in _selectedSubscription?.nodes ?? <SubscriptionNode>[]) {
      if (node.id == _subscriptions.selectedNodeId) return node;
    }
    return null;
  }

  // A notice above the connection control: amber warns, red reports a block.
  Widget _homeNotice(
    BuildContext context, {
    required String title,
    required String? body,
    required List<Widget> actions,
    bool severe = false,
    bool progress = false,
  }) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    final (foreground, background) = severe
        ? dark
              ? (const Color(0xfffca5a5), const Color(0xff492326))
              : (const Color(0xff991b1b), const Color(0xfffee2e2))
        : dark
        ? (const Color(0xfffde047), const Color(0xff453810))
        : (const Color(0xff854d0e), const Color(0xfffef9c3));
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
      child: Semantics(
        container: true,
        liveRegion: true,
        child: DecoratedBox(
          decoration: BoxDecoration(
            color: background,
            borderRadius: BorderRadius.circular(10),
          ),
          child: Padding(
            padding: const EdgeInsets.fromLTRB(14, 12, 14, 6),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: TextStyle(
                    color: foreground,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                if (body != null) ...[
                  const SizedBox(height: 2),
                  Text(body, style: TextStyle(color: foreground)),
                ],
                if (progress)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 6),
                    child: LinearProgressIndicator(
                      minHeight: 3,
                      color: foreground,
                      backgroundColor: foreground.withValues(alpha: .2),
                    ),
                  ),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 8,
                  children: [
                    for (final action in actions)
                      TextButtonTheme(
                        data: TextButtonThemeData(
                          style: TextButton.styleFrom(
                            foregroundColor: foreground,
                          ),
                        ),
                        child: action,
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  List<Widget> _homeNotices(BuildContext context) => [
    if (_blockingWithoutVPN)
      _homeNotice(
        context,
        title: l10n.trafficBlockedUntilReconnect,
        body: l10n.connectionStoppedUnexpectedlyShort,
        severe: true,
        actions: [
          TextButton(
            onPressed: _busy ? null : _connect,
            child: Text(l10n.reconnect),
          ),
          TextButton(
            // No helper holds System proxy mode's block: a disconnect gives
            // the proxy setting back.
            onPressed: _busy
                ? null
                : widget.desktopCore && _settings.systemProxy
                ? _disconnect
                : _repairTunnel,
            child: Text(l10n.liftBlock),
          ),
        ],
      ),
    if (_openLocalProxy &&
        !_loginNoticeHidden &&
        !widget.desktop.loginWarningDismissed)
      _homeNotice(
        context,
        title: l10n.localProxyWithoutLogin,
        body: l10n.anyProgramCanUseProxy,
        actions: [
          TextButton(
            onPressed: _busy ? null : _requireLogin,
            child: Text(l10n.requireLogin),
          ),
          TextButton(
            onPressed: () {
              _set(() => _loginNoticeHidden = true);
              if (widget.desktop.available)
                unawaited(
                  widget.desktop
                      .update(loginWarningDismissed: true)
                      .catchError((Object _) {}),
                );
            },
            child: Text(l10n.notNow),
          ),
        ],
      ),
    ?_updateNotice(context),
  ];

  Widget? _updateNotice(BuildContext context) {
    final desktop = widget.desktop, found = desktop.availableUpdate;
    final stage = desktop.updateStage, staged = desktop.updateVersion;
    // The VPN is on or coming up, so the update interrupts it.
    final reconnect =
        _stateAvailable &&
        const {
          TunnelState.connecting,
          TunnelState.connected,
          TunnelState.reconnecting,
          TunnelState.reasserting,
        }.contains(_state);
    final running = l10n.youHaveVersion('${_systemInfo['appVersion']}');
    Widget notNow(String version) => TextButton(
      onPressed: desktop.saving
          ? null
          : () => unawaited(
              desktop
                  .update(dismissedUpdate: version)
                  .catchError((Object _) {}),
            ),
      child: Text(l10n.notNow),
    );
    // Not now hides the version the notice names, whichever form it takes.
    Widget? notice(
      String version, {
      required String title,
      String? body,
      List<Widget> actions = const [],
      bool progress = false,
    }) => version == desktop.dismissedUpdate
        ? null
        : _homeNotice(
            context,
            title: title,
            body: body,
            // A running installer cannot be put off.
            actions: progress ? const [] : [...actions, notNow(version)],
            progress: progress,
          );
    if (staged != null && stage == UpdateStage.downloading)
      return notice(
        staged,
        title: l10n.updateAvailable(staged),
        body: l10n.updateDownloading,
      );
    if (staged != null && stage == UpdateStage.installing)
      return notice(
        staged,
        title: l10n.updateInstalling(staged),
        progress: true,
      );
    if (staged != null && stage == UpdateStage.installed)
      return notice(
        staged,
        title: l10n.updateInstalled(staged),
        body: l10n.updateRestartToUse,
        actions: [
          TextButton(
            onPressed: () =>
                unawaited(desktop.restartForUpdate(reconnect: reconnect)),
            child: Text(l10n.updateRestart),
          ),
        ],
      );
    final ready = stage == UpdateStage.ready && staged != null;
    if (ready ||
        // Not downloaded: automatic updates are off, or the network cut it.
        found != null &&
            stage == UpdateStage.none &&
            desktop.updateInstallable) {
      final version = ready ? staged : found!.version;
      return notice(
        version,
        title: ready
            ? l10n.updateReady(version)
            : l10n.updateAvailable(version),
        body: reconnect ? '$running ${l10n.updateReconnects}' : running,
        actions: [
          TextButton(
            onPressed: () =>
                unawaited(desktop.installUpdate(reconnect: reconnect)),
            child: Text(l10n.updateInstall),
          ),
        ],
      );
    }
    if (found == null) return null;
    return notice(
      found.version,
      title: l10n.updateAvailable(found.version),
      body: stage == UpdateStage.failed
          ? l10n.updateFailed(staged ?? found.version)
          : running,
      actions: [
        TextButton(
          onPressed: () => _openUpdateLink(found.url),
          child: Text(l10n.download),
        ),
      ],
    );
  }

  Widget _connectionControl(BuildContext context, {bool compact = false}) {
    final scheme = Theme.of(context).colorScheme;
    final iconSize = compact ? 80.0 : 108.0;
    final failed =
        _connectFailed ||
        _stateAvailable &&
            const {TunnelState.failed, TunnelState.invalid}.contains(_state);
    final warning = Theme.of(context).brightness == Brightness.dark
        ? const Color(0xfffde047)
        : const Color(0xff854d0e);
    final iconColor = failed
        ? scheme.error
        : _noTraffic || _stalled
        ? warning
        : scheme.onSurfaceVariant.withValues(alpha: .7);
    final disconnect =
        !_stateAvailable ||
        !_canConnect &&
            _state != TunnelState.disconnected &&
            _state != TunnelState.prepared;
    final label = disconnect ? l10n.disconnect : l10n.connect;
    final status = !_stateAvailable
        ? l10n.connectionStatusUnavailable
        : switch (_state) {
            TunnelState.disconnected => l10n.stateDisconnected,
            TunnelState.prepared => l10n.stateReadyToConnect,
            TunnelState.preparing => l10n.statePreparing,
            TunnelState.connecting => l10n.stateConnecting,
            TunnelState.connected =>
              _noTraffic
                  ? l10n.stateConnectedNoTraffic
                  : _stalled
                  ? l10n.stateConnectedStalled
                  : l10n.stateConnected,
            TunnelState.disconnecting => l10n.stateDisconnecting,
            TunnelState.reasserting ||
            TunnelState.reconnecting => l10n.stateReconnecting,
            TunnelState.invalid ||
            TunnelState.failed => l10n.stateConnectionFailed,
          };
    final group = _selectedSubscription;
    return Padding(
      padding: EdgeInsets.symmetric(
        horizontal: 28,
        vertical: compact ? 18 : 32,
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TweenAnimationBuilder<double>(
            tween: Tween(
              end:
                  !failed &&
                      !_noTraffic &&
                      !_stalled &&
                      _stateAvailable &&
                      _state == TunnelState.connected
                  ? 1.0
                  : 0.0,
            ),
            duration: MediaQuery.disableAnimationsOf(context)
                ? Duration.zero
                : const Duration(milliseconds: 400),
            builder: (context, progress, child) => Stack(
              alignment: Alignment.center,
              children: [
                TweenAnimationBuilder<Color?>(
                  tween: ColorTween(end: iconColor),
                  duration: MediaQuery.disableAnimationsOf(context)
                      ? Duration.zero
                      : const Duration(milliseconds: 400),
                  builder: (context, color, child) => Icon(
                    CupertinoIcons.antenna_radiowaves_left_right,
                    key: const Key('connection-icon'),
                    size: iconSize,
                    color: color,
                  ),
                ),
                ClipOval(
                  key: const Key('connection-green-reveal'),
                  clipper: _ConnectionRevealClipper(failed ? 0 : progress),
                  child: child,
                ),
              ],
            ),
            child: ExcludeSemantics(
              child: Icon(
                CupertinoIcons.antenna_radiowaves_left_right,
                size: iconSize,
                color: const Color(0xff24b83e),
              ),
            ),
          ),
          SizedBox(height: compact ? 12 : 18),
          Semantics(
            liveRegion: true,
            label: l10n.connectionStateSemantics(
              _stateAvailable ? _state.name : 'unavailable',
            ),
            child: Text(
              status,
              key: const Key('connection-state'),
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 18,
                fontWeight: FontWeight.w600,
                color: _noTraffic || _stalled ? warning : null,
              ),
            ),
          ),
          if (_healthLabel.isNotEmpty) ...[
            const SizedBox(height: 8),
            Semantics(
              liveRegion: true,
              child: Text(
                _healthLabel,
                key: const Key('connection-health'),
                textAlign: TextAlign.center,
                style: TextStyle(color: scheme.onSurfaceVariant),
              ),
            ),
          ],
          const SizedBox(height: 14),
          Text(
            _selectedNode == null
                ? l10n.chooseServer
                : ServerLocation.displayName(_selectedNode!.name),
            key: const Key('selected-server-name'),
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.headlineLarge?.copyWith(
              fontSize: compact ? 22 : 30,
              fontWeight: FontWeight.w600,
              letterSpacing: -.8,
            ),
          ),
          if (_selectedNode == null) ...[
            const SizedBox(height: 10),
            Text(
              l10n.selectServerToConnect,
              textAlign: TextAlign.center,
              style: TextStyle(color: scheme.onSurfaceVariant),
            ),
          ],
          if (widget.desktopCore && !_settings.xrayTunEnabled) ...[
            const SizedBox(height: 10),
            Text(
              _settings.systemProxy
                  ? l10n.systemProxyMode
                  : l10n.localProxyMode,
              style: TextStyle(color: scheme.onSurfaceVariant),
            ),
          ],
          const SizedBox(height: 28),
          SizedBox(
            width: 220,
            child: FilledButton(
              key: const Key('connection-toggle'),
              onPressed: _canConnect
                  ? _connect
                  : _canDisconnect
                  ? _disconnect
                  : null,
              style: FilledButton.styleFrom(
                padding: const EdgeInsets.symmetric(
                  horizontal: 20,
                  vertical: 15,
                ),
              ),
              child: Text(label, style: const TextStyle(fontSize: 16)),
            ),
          ),
          if (_stateAvailable && _state == TunnelState.connected)
            ValueListenableBuilder(
              valueListenable: _trafficRate,
              builder: (context, rate, _) => rate == null
                  ? const SizedBox.shrink()
                  : Padding(
                      padding: const EdgeInsets.only(top: 10),
                      child: Text(
                        l10n.trafficRates(
                          byteSize(rate.down),
                          byteSize(rate.up),
                        ),
                        key: const Key('traffic-rates'),
                        style: TextStyle(
                          color: scheme.onSurfaceVariant,
                          fontFeatures: const [FontFeature.tabularFigures()],
                        ),
                      ),
                    ),
            ),
          if (group != null) ...[
            const SizedBox(height: 24),
            SubscriptionSummary(
              group: group,
              refreshFailed: _failedRefreshes.containsKey(group.id),
              onOpen: () => _set(() {
                _shownSubscription = group.id;
                _page = DesktopPage.subscriptions;
              }),
            ),
            if (ProviderNotice.messages(group).isNotEmpty) ...[
              const SizedBox(height: 16),
              _providerNotice(group),
            ],
          ],
        ],
      ),
    );
  }

  Widget _serverRow(
    SubscriptionNode node,
    SubscriptionGroup group, {
    bool subscriptionView = false,
    bool selecting = false,
    bool flag = false,
    // Named where no subscription header stands above the row.
    bool subscription = false,
  }) {
    final scheme = Theme.of(context).colorScheme;
    final result = _pingResults[node.id];
    final exit = _exitResults[node.id]?.configurationRevision == node.revision
        ? _exitResults[node.id]
        : null;
    final exitCountry = exit == null
        ? null
        : ServerLocation.fromCode(exit.exitCountry!);
    final named = ServerLocation.fromName(node.name);
    final dark = Theme.of(context).brightness == Brightness.dark;
    void toggleSelected() => _set(() {
      if (!_selectedServers.remove(node.id)) _selectedServers.add(node.id);
    });
    final pingLabel = result != null
        ? '${l10n.latencyMs(result.latencyMs)}${_probeFresh(result) ? '' : ' · ${l10n.stale}'}'
        : _pingPending.contains(node.id)
        ? l10n.testing
        : _pingSkipped.contains(node.id)
        ? l10n.skipped
        : _pingUnavailable.containsKey(node.id)
        ? l10n.unavailable
        : l10n.ping;
    // Rename any server; remove any but the selected or last one. A
    // provider's server is hidden, so that its refresh keeps it out.
    Future<void> serverMenu(Offset position) async {
      if (_busy || _profileEditsDisabled) return;
      final action = await showMenu<String>(
        context: context,
        position: RelativeRect.fromLTRB(
          position.dx,
          position.dy,
          position.dx,
          position.dy,
        ),
        items: [
          PopupMenuItem(value: 'rename', child: Text(l10n.renameServer)),
          // A provider that hides its link hides its servers' links too.
          if (group.metadata['hideURL'] != true)
            PopupMenuItem(value: 'share', child: Text(l10n.shareServer)),
          // The backend refuses what a provider hides and configs that are
          // not Xray JSON.
          if (subscriptionView &&
              node.isVPN &&
              group.metadata['hideURL'] != true)
            PopupMenuItem(
              key: ValueKey('node-config:${node.id}'),
              value: 'config',
              child: Text(l10n.serverConfig),
            ),
          if (node.isVPN)
            PopupMenuItem(value: 'ip', child: Text(l10n.serverIpType)),
          if (node.isVPN)
            PopupMenuItem(
              key: ValueKey('check-exit:${node.id}'),
              value: 'exit',
              enabled: !_exitPending.contains(node.id),
              child: Text(l10n.checkExit),
            ),
          if (!node.selected && group.nodes.length > 1)
            PopupMenuItem(
              value: 'delete',
              child: Text(group.isLocal ? l10n.deleteServer : l10n.hideServer),
            ),
        ],
      );
      if (!mounted || _busy) return;
      if (action == 'rename') await _renameNode(node);
      if (action == 'share')
        await _shareSubscription(node.id, subscription: false);
      if (action == 'config') await _editNodeConfig(node, group);
      if (action == 'ip') await _chooseNodeIPPreference(node);
      if (action == 'exit') await _checkExit(node);
      if (action == 'delete') await _deleteNode(node, group);
    }

    // The actions button only where the name keeps room beside it: the split Home column can be 320 px.
    return LayoutBuilder(
      builder: (context, constraints) => Padding(
        padding: const EdgeInsets.symmetric(horizontal: 10),
        child: Material(
          color: node.selected
              ? scheme.primary.withValues(alpha: .14)
              : Colors.transparent,
          borderRadius: BorderRadius.circular(8),
          child: GestureDetector(
            onSecondaryTapUp: (details) => serverMenu(details.globalPosition),
            onLongPressStart: (details) => serverMenu(details.globalPosition),
            // A screen reader gets the long press on the row itself, below.
            excludeFromSemantics: true,
            child: Builder(
              builder: (row) {
                void rowMenu() {
                  final box = row.findRenderObject()! as RenderBox;
                  serverMenu(box.localToGlobal(box.size.center(Offset.zero)));
                }

                // The menu key, Shift+F10 and a screen reader's long press open it.
                return CallbackShortcuts(
                  bindings: {
                    for (final key in const [
                      SingleActivator(LogicalKeyboardKey.contextMenu),
                      SingleActivator(LogicalKeyboardKey.f10, shift: true),
                    ])
                      key: rowMenu,
                  },
                  child: Semantics(
                    onLongPress: rowMenu,
                    child: ListTile(
                      key: ValueKey('node:${node.id}'),
                      selected: node.selected,
                      selectedColor: scheme.onSurface,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(8),
                      ),
                      contentPadding: EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: subscriptionView ? 0 : 5,
                      ),
                      // Table rows stand closer than Home's list.
                      visualDensity: subscriptionView
                          ? const VisualDensity(vertical: -2)
                          : null,
                      leading: selecting
                          ? Checkbox(
                              key: ValueKey('select-node:${node.id}'),
                              semanticLabel: l10n.selectNamed(node.name),
                              value: _selectedServers.contains(node.id),
                              // The selected server cannot be hidden or deleted.
                              onChanged: node.selected
                                  ? null
                                  : (_) => toggleSelected(),
                            )
                          : subscriptionView
                          ? Tooltip(
                              message:
                                  ServerLocation.fromName(node.name)?.name ??
                                  l10n.unknownLocation,
                              child: LocationFlag(
                                location: ServerLocation.fromName(node.name),
                              ),
                            )
                          : IconButton(
                              key: ValueKey('favorite:${node.id}'),
                              tooltip: node.favorite
                                  ? l10n.removeFavorite
                                  : l10n.addFavorite,
                              isSelected: node.favorite,
                              onPressed: _busy
                                  ? null
                                  : () => _toggleFavorite(node),
                              icon: const Icon(CupertinoIcons.star, size: 19),
                              selectedIcon: const Icon(
                                CupertinoIcons.star_fill,
                                size: 19,
                              ),
                            ),
                      // A table row keeps its name on one line and marks
                      // the selected server beside it.
                      title: subscriptionView
                          ? Row(
                              children: [
                                Flexible(
                                  child: Text(
                                    ServerLocation.displayName(node.name),
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(fontSize: 16),
                                  ),
                                ),
                                if (node.selected)
                                  Padding(
                                    padding: const EdgeInsets.only(left: 8),
                                    child: Icon(
                                      CupertinoIcons.checkmark_circle_fill,
                                      key: const ValueKey('selected-server'),
                                      size: 17,
                                      color: scheme.primary,
                                    ),
                                  ),
                              ],
                            )
                          : flag && named != null
                          ? Row(
                              children: [
                                Flexible(
                                  child: Text(
                                    ServerLocation.displayName(node.name),
                                    style: const TextStyle(fontSize: 16),
                                    // A wrapped name keeps the flag beside it.
                                    textWidthBasis: TextWidthBasis.longestLine,
                                  ),
                                ),
                                const SizedBox(width: 9),
                                Tooltip(
                                  message: named.name,
                                  // Smaller than a group's flag, to sit in a line of text.
                                  child: SizedBox(
                                    width: 24,
                                    height: 17.6,
                                    child: FittedBox(
                                      child: LocationFlag(location: named),
                                    ),
                                  ),
                                ),
                              ],
                            )
                          : Text(
                              ServerLocation.displayName(node.name),
                              style: const TextStyle(fontSize: 16),
                            ),
                      subtitle: Padding(
                        padding: const EdgeInsets.only(top: 6),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: 8,
                              runSpacing: 4,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: [
                                ProtocolTag(node.protocol),
                                Text(
                                  subscription
                                      ? group.name
                                      : '${node.transport} · ${node.security}',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: scheme.onSurfaceVariant,
                                  ),
                                ),
                                if (exit != null ||
                                    _exitPending.contains(node.id) ||
                                    _exitFailed.contains(node.id))
                                  Text(
                                    exit != null
                                        ? l10n.exitAt(
                                            switch (exit.exitCountry!) {
                                              'XX' => l10n.unknownCountry,
                                              'T1' => 'Tor',
                                              final code =>
                                                exitCountry?.name ?? code,
                                            },
                                            exit.exitIP ?? '',
                                          )
                                        : _exitPending.contains(node.id)
                                        ? l10n.checkingExit
                                        : l10n.exitCheckFailed,
                                    style: TextStyle(
                                      fontSize: 12,
                                      color: scheme.onSurfaceVariant,
                                    ),
                                  ),
                              ],
                            ),
                            // A provider's label is not evidence; the trace is.
                            if (exitCountry != null &&
                                named != null &&
                                named.code != 'EU' &&
                                named.code != exitCountry.code)
                              Padding(
                                padding: const EdgeInsets.only(top: 4),
                                child: Text(
                                  l10n.exitMismatch(
                                    ServerLocation.displayName(node.name),
                                    named.name,
                                    exitCountry.name,
                                  ),
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: dark
                                        ? const Color(0xfffde047)
                                        : const Color(0xff854d0e),
                                  ),
                                ),
                              ),
                          ],
                        ),
                      ),
                      onTap: selecting
                          ? (node.selected ? null : toggleSelected)
                          : _profileEditsDisabled
                          ? null
                          : node.isVPN
                          ? () => _selectNode(node.id)
                          : () => _openTelegram(node.id),
                      trailing: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          // A table row's name keeps its room beside a long state.
                          ConstrainedBox(
                            constraints: BoxConstraints(
                              maxWidth:
                                  subscriptionView && constraints.maxWidth < 440
                                  ? 96
                                  : double.infinity,
                            ),
                            child: Tooltip(
                              message: node.isVPN
                                  ? [
                                      '${node.protocol} · ${node.transport} · ${node.security}',
                                      if (node.lastSuccessAt != null)
                                        _successDescription(node),
                                      if (result != null)
                                        _probeDescription(result),
                                      _pingSkipped.contains(node.id)
                                          ? l10n.unsupportedTest
                                          : l10n.testServerLatency,
                                    ].join('\n')
                                  : l10n.openInTelegram,
                              child: TextButton(
                                key: ValueKey('ping:${node.id}'),
                                onPressed:
                                    (_busy ||
                                        node.isVPN &&
                                            (_pinging || _pingCancelled))
                                    ? null
                                    : node.isVPN
                                    ? () => _pingNode(node.id)
                                    : () => _openTelegram(node.id),
                                style: TextButton.styleFrom(
                                  foregroundColor: scheme.onSurfaceVariant,
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 6,
                                  ),
                                  // Room for the actions button without narrowing the name.
                                  minimumSize: const Size(36, 40),
                                ),
                                child:
                                    node.isVPN &&
                                        result != null &&
                                        result.status == 'success' &&
                                        result.latencyMs >= 0 &&
                                        _probeFresh(result)
                                    ? LatencyBadge(result.latencyMs)
                                    : Text(
                                        node.isVPN ? pingLabel : l10n.open,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                      ),
                              ),
                            ),
                          ),
                          if (node.selected && !subscriptionView)
                            Icon(
                              CupertinoIcons.checkmark_circle_fill,
                              size: 18,
                              color: scheme.primary,
                            ),
                          if (subscriptionView && !selecting)
                            IconButton(
                              key: ValueKey('favorite:${node.id}'),
                              tooltip: node.favorite
                                  ? l10n.removeFavorite
                                  : l10n.addFavorite,
                              isSelected: node.favorite,
                              padding: EdgeInsets.zero,
                              constraints: const BoxConstraints(
                                minWidth: 32,
                                minHeight: 32,
                              ),
                              onPressed: _busy
                                  ? null
                                  : () => _toggleFavorite(node),
                              icon: const Icon(CupertinoIcons.star, size: 18),
                              selectedIcon: const Icon(
                                CupertinoIcons.star_fill,
                                size: 18,
                              ),
                            ),
                          // The same menu as a right click or long press, for those who never try one.
                          if (!selecting &&
                              (subscriptionView || constraints.maxWidth >= 360))
                            Builder(
                              builder: (button) => IconButton(
                                key: ValueKey('server-menu:${node.id}'),
                                tooltip: l10n.serverActions,
                                padding: EdgeInsets.zero,
                                constraints: const BoxConstraints(
                                  minWidth: 28,
                                  minHeight: 32,
                                ),
                                onPressed: _busy || _profileEditsDisabled
                                    ? null
                                    : () {
                                        final box =
                                            button.findRenderObject()!
                                                as RenderBox;
                                        serverMenu(
                                          box.localToGlobal(
                                            box.size.bottomLeft(Offset.zero),
                                          ),
                                        );
                                      },
                                icon: const Icon(
                                  CupertinoIcons.ellipsis_vertical,
                                  size: 18,
                                ),
                              ),
                            ),
                        ],
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
        ),
      ),
    );
  }

  // Elarni ships no servers, so a new install starts with where one comes from.
  Widget _gettingStarted(ColorScheme scheme) {
    Widget step(int number, String text, [Widget? actions]) => Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          CircleAvatar(
            radius: 12,
            backgroundColor: scheme.secondaryContainer,
            child: Text(
              '$number',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: scheme.onSecondaryContainer,
              ),
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Padding(
                  padding: const EdgeInsets.only(top: 2),
                  child: Text(text, style: const TextStyle(height: 1.45)),
                ),
                if (actions != null) ...[const SizedBox(height: 10), actions],
              ],
            ),
          ),
        ],
      ),
    );
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 28),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Semantics(
            header: true,
            child: Text(
              l10n.onboardingTitle,
              style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
            ),
          ),
          const SizedBox(height: 16),
          step(1, l10n.onboardingStep1),
          step(
            2,
            l10n.onboardingStep2,
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                for (final (source, label, icon) in [
                  (
                    'clipboard',
                    l10n.pasteLink,
                    CupertinoIcons.doc_on_clipboard,
                  ),
                  ('camera', l10n.scanQrCode, CupertinoIcons.viewfinder),
                  ('file', l10n.openFile, CupertinoIcons.doc),
                ])
                  OutlinedButton.icon(
                    key: Key('onboarding-$source'),
                    onPressed: _busy ? null : () => _importProfiles(source),
                    icon: Icon(icon, size: 18),
                    label: Text(label),
                  ),
              ],
            ),
          ),
          step(
            3,
            !widget.desktopCore
                ? l10n.onboardingStep3Mac
                : _settings.xrayTunEnabled
                ? l10n.onboardingStep3Vpn
                : l10n.onboardingStep3Proxy,
          ),
        ],
      ),
    );
  }

  Widget _serverSubscriptionHeader(
    SubscriptionGroup group, {
    required bool open,
  }) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      _serverSubscriptionTile(group, open: open),
      // The provider's message lines, such as the traffic left: text only.
      for (final notice in group.notices)
        Padding(
          padding: const EdgeInsets.fromLTRB(20, 0, 20, 4),
          child: Text(
            l10n.providerMessageLine(notice),
            style: TextStyle(
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            ),
          ),
        ),
    ],
  );

  Widget _serverSubscriptionTile(
    SubscriptionGroup group, {
    required bool open,
  }) => Semantics(
    expanded: open,
    child: ListTile(
      key: ValueKey('server-subscription:${group.id}'),
      contentPadding: const EdgeInsets.fromLTRB(20, 16, 20, 4),
      onTap: _search.isNotEmpty
          ? null
          : () {
              if (_toggleGroup(group.id))
                _pingOpened([
                  for (final country in _countryGroups(group))
                    if (country.open)
                      for (final entry in country.nodes) entry.node,
                ]);
            },
      title: Text(
        group.name,
        style: const TextStyle(fontWeight: FontWeight.w600),
      ),
      subtitle: Text(l10n.serverCount(group.nodes.length)),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (!group.isLocal)
            IconButton(
              key: ValueKey('refresh-subscription:${group.id}'),
              tooltip: l10n.refreshNamed(group.name),
              onPressed: _busy ? null : () => _refreshSubscription(group.id),
              icon: const Icon(CupertinoIcons.arrow_clockwise, size: 20),
            ),
          // Matches the country tiles' expansion arrow.
          Icon(open ? Icons.expand_less : Icons.expand_more),
        ],
      ),
    ),
  );

  /// Each country's servers in display order, and whether its group is open.
  List<_CountryGroup> _countryGroups(SubscriptionGroup? subscription) {
    final countries = <String, ServerLocation?>{};
    final byCountry =
        <String, List<({SubscriptionNode node, SubscriptionGroup group})>>{};
    for (final group
        in subscription == null ? _displayGroups() : [subscription]) {
      for (final node in _displayNodes(group)) {
        final location = ServerLocation.fromName(node.name);
        final code = location?.code ?? 'other';
        countries[code] = location;
        (byCountry[code] ??= []).add((node: node, group: group));
      }
    }
    final codes = countries.keys.toList()
      ..sort((a, b) {
        if (a == 'other') return 1;
        if (b == 'other') return -1;
        return countries[a]!.name.compareTo(countries[b]!.name);
      });
    return [
      for (final code in codes)
        _countryGroup(
          '${subscription?.id ?? ''}:$code',
          countries[code],
          byCountry[code]!,
        ),
    ];
  }

  _CountryGroup _countryGroup(
    String key,
    ServerLocation? location,
    List<({SubscriptionNode node, SubscriptionGroup group})> nodes,
  ) {
    _sortServers(nodes);
    final selected = nodes.any((entry) => entry.node.selected);
    return (
      key: key,
      location: location,
      nodes: nodes,
      selected: selected,
      open: _search.isNotEmpty || !_closedGroups.contains(key),
    );
  }

  /// The Home groups the user closed: a subscription's id, `<id>:<country>`
  /// for a country in it and `:<country>` for one in the By country list.
  Set<String> get _closedGroups =>
      _closedGroupsNow ?? widget.desktop.closedGroups;

  /// Opens or closes a Home group and remembers that; true when it opened.
  bool _toggleGroup(String key) {
    final ids = {for (final group in _subscriptions.subscriptions) group.id};
    final closed = {
      for (final other in _closedGroups)
        // A removed subscription's groups are forgotten.
        if (other.startsWith(':') || ids.contains(other.split(':').first))
          other,
    };
    final open = closed.remove(key);
    if (!open) closed.add(key);
    _set(() => _closedGroupsNow = closed);
    unawaited(widget.desktop.rememberClosedGroups(closed));
    return open;
  }

  /// Orders servers of several subscriptions as the sort menu says.
  void _sortServers(
    List<({SubscriptionNode node, SubscriptionGroup group})> nodes,
  ) {
    final positions = {
      for (var i = 0; i < nodes.length; i++) nodes[i].node.id: i,
    };
    if (widget.desktop.sort != 'provider') {
      nodes.sort((a, b) {
        final pinned = (widget.desktop.pinned.contains(a.group.id) ? 0 : 1)
            .compareTo(widget.desktop.pinned.contains(b.group.id) ? 0 : 1);
        if (pinned != 0) return pinned;
        final favorite = widget.desktop.favoritesFirst
            ? (a.node.favorite ? 0 : 1).compareTo(b.node.favorite ? 0 : 1)
            : 0;
        if (favorite != 0) return favorite;
        final compared = widget.desktop.sort == 'latency'
            ? _nodeLatency(a.node.id).compareTo(_nodeLatency(b.node.id))
            : a.node.name.toLowerCase().compareTo(b.node.name.toLowerCase());
        return compared != 0
            ? compared
            : positions[a.node.id]!.compareTo(positions[b.node.id]!);
      });
    }
  }

  /// The favorites of every subscription in one list: they are few and picked
  /// by name, so no subscription or country group stands between them.
  List<({SubscriptionNode node, SubscriptionGroup group})> _favoriteServers() {
    final servers = [
      for (final group in _displayGroups())
        for (final node in _displayNodes(group)) (node: node, group: group),
    ];
    _sortServers(servers);
    return servers;
  }

  /// The servers Home lists: those of its open groups.
  List<SubscriptionNode> _shownServers() => [
    if (_nodeFilter == 'favorites')
      for (final entry in _favoriteServers()) entry.node
    else
      for (final group in _nodeFilter == 'country' ? [null] : _displayGroups())
        if (group == null ||
            _search.isNotEmpty ||
            !_closedGroups.contains(group.id))
          for (final country in _countryGroups(group))
            if (country.open)
              for (final entry in country.nodes) entry.node,
  ];

  /// The servers a launch tests.
  List<String> _openServerIds() => [
    for (final node in _shownServers()) node.id,
  ];

  // Builders, so that a long list makes only the rows on screen.
  List<Widget Function()> _serverItems({SubscriptionGroup? subscription}) {
    final scheme = Theme.of(context).colorScheme;
    if (subscription == null && _subscriptions.subscriptions.isNotEmpty) {
      final groups = _displayGroups()
          .where(
            (group) =>
                _displayNodes(group).isNotEmpty ||
                (_nodeFilter == 'all' &&
                    _search.isEmpty &&
                    _locationFilter == null),
          )
          .toList();
      if (groups.isEmpty)
        return [
          () => Padding(
            padding: const EdgeInsets.all(28),
            child: Column(
              children: [
                Text(
                  _nodeFilter == 'favorites'
                      ? l10n.noFavoriteServers
                      : l10n.noMatchingServers,
                ),
                TextButton(
                  onPressed: () => _set(() {
                    _search = '';
                    _nodeSearch.clear();
                    _nodeFilter = 'all';
                    _locationFilter = null;
                  }),
                  child: Text(l10n.showAllServers),
                ),
              ],
            ),
          ),
        ];
      if (_nodeFilter == 'favorites')
        return [
          for (final entry in _favoriteServers())
            () => _serverRow(
              entry.node,
              entry.group,
              flag: true,
              subscription: true,
            ),
        ];
      // By country puts every subscription's servers under one country.
      if (_nodeFilter != 'country')
        return [
          for (final group in groups)
            // A search shows every match, so it opens closed subscriptions.
            if (_search.isNotEmpty || !_closedGroups.contains(group.id)) ...[
              () => _serverSubscriptionHeader(group, open: true),
              ..._serverItems(subscription: group),
            ] else
              () => _serverSubscriptionHeader(group, open: false),
        ];
    }
    final countries = _countryGroups(subscription);
    return [
      if (_subscriptions.subscriptions.isEmpty) () => _gettingStarted(scheme),
      if (countries.isEmpty &&
          _subscriptions.subscriptions.isNotEmpty &&
          // A feed of messages alone has no servers: its notices say why.
          !(subscription != null &&
              subscription.nodes.isEmpty &&
              subscription.notices.isNotEmpty))
        () => Padding(
          padding: const EdgeInsets.all(28),
          child: Column(
            children: [
              // A new or failed subscription has no servers to match yet.
              Text(
                _search.isEmpty && _nodeFilter == 'all'
                    ? l10n.noServersYet
                    : l10n.noMatchingServers,
              ),
              if (_search.isNotEmpty)
                TextButton(
                  onPressed: () => _set(() {
                    _nodeSearch.clear();
                    _search = '';
                  }),
                  child: Text(l10n.clearSearch),
                ),
            ],
          ),
        ),
      for (final country in countries) ...[
        () => _countryHeader(country),
        if (country.open) ...[
          for (final entry in country.nodes)
            () => country.selected
                ? ColoredBox(
                    color: scheme.primary.withValues(alpha: .08),
                    child: _serverRow(
                      entry.node,
                      entry.group,
                      subscription: subscription == null,
                    ),
                  )
                : _serverRow(
                    entry.node,
                    entry.group,
                    subscription: subscription == null,
                  ),
          () => Container(
            height: 8,
            decoration: BoxDecoration(
              color: country.selected
                  ? scheme.primary.withValues(alpha: .08)
                  : null,
              border: Border(bottom: BorderSide(color: scheme.outlineVariant)),
            ),
          ),
        ],
      ],
    ];
  }

  Widget _countryHeader(_CountryGroup country) {
    final scheme = Theme.of(context).colorScheme;
    int? lowestLatency;
    for (final entry in country.nodes) {
      final result = _pingResults[entry.node.id];
      if (entry.node.isVPN &&
          result != null &&
          result.status == 'success' &&
          _probeFresh(result) &&
          result.latencyMs >= 0 &&
          (lowestLatency == null || result.latencyMs < lowestLatency)) {
        lowestLatency = result.latencyMs;
      }
    }
    return Semantics(
      selected: country.selected,
      expanded: country.open,
      child: Material(
        key: ValueKey('country:${country.key}:$_search:$_nodeFilter'),
        color: country.selected
            ? scheme.primary.withValues(alpha: .08)
            : Colors.transparent,
        shape: country.open
            ? const Border()
            : Border(bottom: BorderSide(color: scheme.outlineVariant)),
        child: ListTile(
          contentPadding: const EdgeInsets.symmetric(
            horizontal: 20,
            vertical: 4,
          ),
          // A search shows every match, so its groups stay open.
          onTap: _search.isNotEmpty
              ? null
              : () {
                  if (_toggleGroup(country.key))
                    _pingOpened(country.nodes.map((entry) => entry.node));
                },
          leading: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              LocationFlag(location: country.location),
              if (lowestLatency != null) ...[
                const SizedBox(height: 4),
                LatencyBadge(
                  lowestLatency,
                  labelKey: ValueKey('country-ping:${country.key}'),
                  semanticsLabel: l10n.lowestLatencySemantics(lowestLatency),
                ),
              ],
            ],
          ),
          title: Text(
            country.location?.name ?? l10n.otherLocations,
            style: const TextStyle(fontWeight: FontWeight.w600),
          ),
          subtitle: Text(
            l10n.serverCount(country.nodes.length),
            style: TextStyle(fontSize: 12, color: scheme.onSurfaceVariant),
          ),
          trailing: Icon(country.open ? Icons.expand_less : Icons.expand_more),
        ),
      ),
    );
  }

  /// The three buttons beside the Subscriptions search share one line of a
  /// narrow window.
  static const _toolbarButtonPadding = EdgeInsets.symmetric(horizontal: 12);

  // A running test turns the button into one that cancels it. The
  // Subscriptions page names its button; Home has room for an icon only.
  Widget _pingAllButton({String? subscriptionId}) {
    final cancelKey = subscriptionId == null
        ? const Key('ping-cancel')
        : ValueKey('subscription-ping-cancel:$subscriptionId');
    final startKey = subscriptionId == null
        ? const Key('ping-all')
        : ValueKey('subscription-ping-all:$subscriptionId');
    final start =
        _pingControlsDisabled ||
            _pingProtocol == 'icmp' ||
            !_subscriptions.subscriptions.any(
              (group) =>
                  (subscriptionId == null || group.id == subscriptionId) &&
                  group.nodes.any((node) => node.isVPN),
            )
        ? null
        : () => _pingAllNodes(subscriptionId: subscriptionId);
    final startTip = _pingProtocol == 'icmp'
        ? l10n.useNodePingForIcmp
        : subscriptionId == null
        ? l10n.testAllNodes
        : l10n.testSubscriptionNodes;
    if (subscriptionId != null) {
      return _pinging
          ? Tooltip(
              message: l10n.cancelTests,
              child: OutlinedButton.icon(
                key: cancelKey,
                style: OutlinedButton.styleFrom(padding: _toolbarButtonPadding),
                onPressed: _busy ? null : _cancelPings,
                icon: const Icon(CupertinoIcons.stop_fill, size: 16),
                label: Text(l10n.cancel),
              ),
            )
          : Tooltip(
              message: startTip,
              child: OutlinedButton.icon(
                key: startKey,
                style: OutlinedButton.styleFrom(padding: _toolbarButtonPadding),
                onPressed: start,
                icon: const Icon(CupertinoIcons.gauge, size: 17),
                label: Text(l10n.testAll),
              ),
            );
    }
    return _pinging
        ? IconButton(
            key: cancelKey,
            tooltip: l10n.cancelTests,
            onPressed: _busy ? null : _cancelPings,
            icon: const Icon(CupertinoIcons.stop_fill, size: 20),
          )
        : IconButton(
            key: startKey,
            tooltip: startTip,
            onPressed: start,
            icon: const Icon(CupertinoIcons.gauge, size: 20),
          );
  }

  Widget _subscriptionActions(
    SubscriptionGroup group,
  ) => PopupMenuButton<String>(
    key: ValueKey('subscription-actions:${group.id}'),
    tooltip: l10n.subscriptionActions,
    icon: const Icon(CupertinoIcons.ellipsis),
    onSelected: (action) {
      // Item flags were read when the menu opened; a tray Connect may have started since.
      if (_busy && !const {'pin', 'details', 'routing'}.contains(action)) {
        return;
      }
      switch (action) {
        case 'select':
          _set(() {
            _selectingSubscription = group.id;
            _selectedServers.clear();
          });
        case 'details':
          _openSubscriptionDetails(group);
        case 'routing':
          _revealSubscriptionFooter();
        case 'pin':
          final pins = {...widget.desktop.pinned};
          if (!pins.remove(group.id)) pins.add(group.id);
          _saveDesktop(pinned: pins);
        case 'account':
        case 'support':
          _openProviderLink(group.id, action);
        case 'share':
          _shareSubscription(group.id);
        case 'download':
          _editSubscriptionFetch(group);
        case 'rename':
          _renameSubscription(group);
        case 'delete':
          _deleteSubscription(group);
        default:
          if (action.startsWith('format:')) {
            _refreshSubscription(group.id, format: action.substring(7));
          }
      }
    },
    itemBuilder: (context) => [
      // Hiding, deleting or sharing several servers at once.
      if (group.nodes.length > 1)
        PopupMenuItem(
          key: ValueKey('select-servers:${group.id}'),
          value: 'select',
          enabled: !_busy,
          child: Text(l10n.selectServers),
        ),
      // Details open a panel; the routing profile is under the table, which
      // can be long.
      if (_hasSubscriptionDetails(group))
        PopupMenuItem(value: 'details', child: Text(l10n.details)),
      PopupMenuItem(value: 'routing', child: Text(l10n.routingProfile)),
      const PopupMenuDivider(),
      if (widget.desktop.available)
        PopupMenuItem(
          value: 'pin',
          enabled: !widget.desktop.saving,
          child: Text(
            widget.desktop.pinned.contains(group.id)
                ? l10n.unpinSubscription
                : l10n.pinSubscription,
          ),
        ),
      for (final action in group.actions.where(
        (action) => action == 'account' || action == 'support',
      ))
        PopupMenuItem(
          value: action,
          enabled: !_busy,
          child: Text(
            action == 'account' ? l10n.accountDetails : l10n.providerSupport,
          ),
        ),
      if (!group.isLocal && group.metadata['hideURL'] != true)
        PopupMenuItem(
          value: 'share',
          enabled: !_busy,
          child: Text(l10n.shareSubscription),
        ),
      if (!group.isLocal)
        PopupMenuItem(
          value: 'download',
          enabled: !_busy,
          child: Text(l10n.downloadOptions),
        ),
      if (group.actions.any(
        (action) => const ['raw', 'json', 'clash'].contains(action),
      )) ...[
        const PopupMenuDivider(),
        PopupMenuItem(enabled: false, child: Text(l10n.subscriptionFormat)),
        PopupMenuItem(
          value: 'format:source',
          enabled: !_busy,
          child: Text(l10n.originalSubscription),
        ),
        for (final format in group.actions.where(
          (action) => const ['raw', 'json', 'clash'].contains(action),
        ))
          PopupMenuItem(
            value: 'format:$format',
            enabled: !_busy,
            child: Text(switch (format) {
              'json' => 'Xray JSON',
              'clash' => 'Clash YAML',
              _ => l10n.shareLinksFormat,
            }),
          ),
      ],
      const PopupMenuDivider(),
      PopupMenuItem(value: 'rename', enabled: !_busy, child: Text(l10n.rename)),
      PopupMenuItem(
        value: 'delete',
        enabled: !_profileEditsDisabled,
        child: Text(
          l10n.delete,
          style: TextStyle(color: Theme.of(context).colorScheme.error),
        ),
      ),
    ],
  );

  /// The subscription the Subscriptions page shows: the one chosen there or
  /// opened from Home, else the selected server's, else the first.
  SubscriptionGroup? get _shownGroup {
    final groups = _subscriptions.subscriptions;
    return groups
            .where((group) => group.id == _shownSubscription)
            .firstOrNull ??
        groups
            .where((group) => group.nodes.any((node) => node.selected))
            .firstOrNull ??
        groups.firstOrNull;
  }

  /// A subscription's server count and, when it is not simply ready, its state.
  String _subscriptionSummaryLine(SubscriptionGroup group) {
    final failure = _failedRefreshes[group.id];
    final status = failure != null
        ? [
            subscriptionFailureText(failure, group.name)?.$1 ??
                l10n.refreshFailed,
            ?_shortExpiry(group),
          ].join(' · ')
        : group.status == 'ready'
        ? null
        : _subscriptionStatus(group.status);
    return '${l10n.serverCount(group.nodes.length)}'
        '${status == null ? '' : ' · $status'}';
  }

  /// Brings the routing profile, which is under the table, into view.
  void _revealSubscriptionFooter() {
    void show({required bool retry}) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted) return;
        final footer = _subscriptionFooter.currentContext;
        if (footer != null) {
          // No further than needed; from its top when it is taller than the page.
          final taller =
              footer.size!.height >
              _subscriptionsScroll.position.viewportDimension;
          Scrollable.ensureVisible(
            footer,
            duration: const Duration(milliseconds: 200),
            alignmentPolicy: taller
                ? ScrollPositionAlignmentPolicy.explicit
                : ScrollPositionAlignmentPolicy.keepVisibleAtEnd,
          );
        } else if (retry && _subscriptionsScroll.hasClients) {
          // Under a long table they are not built until scrolled to.
          _subscriptionsScroll.jumpTo(
            _subscriptionsScroll.position.maxScrollExtent,
          );
          show(retry: false);
        }
      });
      WidgetsBinding.instance.ensureVisualUpdate();
    }

    show(retry: true);
  }

  /// The Subscriptions page under its title: one subscription, chosen in a
  /// menu, with its servers in a table.
  List<Widget> _subscriptionPage(
    SubscriptionGroup group, {
    required bool narrow,
  }) {
    final scheme = Theme.of(context).colorScheme;
    final search = _subscriptionSearches[group.id] ?? '';
    final nodes = _orderedNodes(group, [
      for (final node in group.nodes)
        if ((!_subscriptionFavorites || node.favorite) &&
            (search.isEmpty ||
                '${node.name} ${ServerLocation.fromName(node.name)?.name ?? ''} ${node.protocol} ${node.transport} ${node.security}'
                    .toLowerCase()
                    .contains(search)))
          node,
    ]);
    final selecting = _selectingSubscription == group.id;
    final selectedCount = group.nodes
        .where((node) => _selectedServers.contains(node.id))
        .length;
    final picker = ElarniSelect<String>(
      key: const Key('subscription-picker'),
      value: group.id,
      isExpanded: true,
      items: [
        for (final item in _subscriptions.subscriptions)
          DropdownMenuItem(
            value: item.id,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  item.name,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  _subscriptionSummaryLine(item),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12,
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
      ],
      onChanged: (id) => _set(() {
        _shownSubscription = id;
        _selectingSubscription = null;
        _selectedServers.clear();
        _detailsPanel = null;
      }),
    );
    final searchField = TextFormField(
      key: PageStorageKey('subscription-search:${group.id}'),
      initialValue: search,
      textAlignVertical: TextAlignVertical.center,
      decoration: _searchDecoration(),
      onChanged: (value) => _set(
        () => _subscriptionSearches[group.id] = value.trim().toLowerCase(),
      ),
    );
    final filters = [
      Semantics(
        selected: _subscriptionFavorites,
        child: OutlinedButton.icon(
          key: const Key('subscription-favorites'),
          style: OutlinedButton.styleFrom(
            padding: _toolbarButtonPadding,
            backgroundColor: _subscriptionFavorites
                ? scheme.primary.withValues(alpha: .14)
                : null,
          ),
          onPressed: () =>
              _set(() => _subscriptionFavorites = !_subscriptionFavorites),
          icon: Icon(
            _subscriptionFavorites
                ? CupertinoIcons.star_fill
                : CupertinoIcons.star,
            size: 16,
          ),
          label: Text(l10n.filterFavorites),
        ),
      ),
      if (widget.desktop.available) _serverSortMenu(labelled: true),
      _pingAllButton(subscriptionId: group.id),
    ];
    final selection = Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Semantics(
          liveRegion: true,
          child: Text(l10n.selectedCount(selectedCount)),
        ),
        TextButton(
          onPressed: () {
            final now = DateTime.now();
            _set(
              () => _selectedServers.addAll([
                for (final node in nodes)
                  if (!node.selected &&
                      node.isVPN &&
                      pingUnreachable(
                        result: _pingResults[node.id],
                        failure: _pingUnavailable[node.id],
                        revision: node.revision,
                        now: now,
                      ))
                    node.id,
              ]),
            );
          },
          child: Text(l10n.selectUnreachable),
        ),
        // A local group has no subscription link to share.
        if (group.isLocal)
          TextButton(
            key: ValueKey('share-servers:${group.id}'),
            onPressed: _busy || selectedCount == 0
                ? null
                : () => _shareSelected(group),
            child: Text(l10n.share),
          ),
        TextButton(
          // A subscription keeps at least one server.
          onPressed:
              _busy || selectedCount == 0 || selectedCount >= group.nodes.length
              ? null
              : () => _deleteSelected(group),
          child: Text(group.isLocal ? l10n.delete : l10n.hide),
        ),
        TextButton(
          onPressed: () => _set(() {
            _selectingSubscription = null;
            _selectedServers.clear();
          }),
          child: Text(l10n.cancel),
        ),
      ],
    );
    final columnStyle = TextStyle(fontSize: 12, color: scheme.onSurfaceVariant);
    return [
      Row(
        children: [
          Flexible(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: picker,
            ),
          ),
          const SizedBox(width: 4),
          if (_failedRefreshes.containsKey(group.id) &&
              group.actions.contains('support'))
            TextButton(
              key: ValueKey('subscription-support:${group.id}'),
              onPressed: _busy
                  ? null
                  : () => _openProviderLink(group.id, 'support'),
              child: Text(l10n.settingsGroupSupport),
            ),
          if (!group.isLocal)
            IconButton(
              key: ValueKey('refresh-subscription:${group.id}'),
              tooltip: l10n.refreshNamed(group.name),
              onPressed: _busy ? null : () => _refreshSubscription(group.id),
              icon: const Icon(CupertinoIcons.arrow_clockwise, size: 19),
            ),
          _subscriptionActions(group),
        ],
      ),
      ?_subscriptionStrip(group),
      if (ProviderNotice.messages(group).isNotEmpty) ...[
        const SizedBox(height: 12),
        _providerNotice(group, compact: true),
      ],
      const SizedBox(height: 12),
      if (selecting)
        selection
      else if (narrow) ...[
        searchField,
        const SizedBox(height: 8),
        Wrap(spacing: 8, runSpacing: 8, children: filters),
      ] else
        Row(
          children: [
            Expanded(child: searchField),
            for (final filter in filters) ...[const SizedBox(width: 8), filter],
          ],
        ),
      const SizedBox(height: 12),
      Card(
        key: ValueKey('subscription:${group.id}'),
        clipBehavior: Clip.antiAlias,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              // The latency heads the column left of the star and the menu, on
              // the edge of its text rather than of its button.
              padding: EdgeInsets.fromLTRB(24, 10, selecting ? 30 : 90, 10),
              child: Row(
                children: [
                  Expanded(child: Text(l10n.serverColumn, style: columnStyle)),
                  Text(l10n.latencyColumn, style: columnStyle),
                ],
              ),
            ),
            Divider(height: 1, color: scheme.outlineVariant),
            const SizedBox(height: 6),
            if (nodes.isEmpty)
              Padding(
                padding: const EdgeInsets.all(24),
                child: Text(
                  group.nodes.isEmpty
                      ? l10n.noServersInSubscription
                      : l10n.noMatchingServers,
                ),
              ),
            for (final node in nodes) ...[
              _serverRow(
                node,
                group,
                subscriptionView: true,
                selecting: selecting,
              ),
              for (final choice in node.groups)
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 20,
                    vertical: 8,
                  ),
                  child: ElarniSelect<String>(
                    key: ValueKey('${node.id}:${choice.name}'),
                    value: choice.selected,
                    isExpanded: true,
                    label: choice.name,
                    items: choice.options
                        .map(
                          (option) => DropdownMenuItem(
                            value: option,
                            child: Text(option),
                          ),
                        )
                        .toList(),
                    onChanged: _busy
                        ? null
                        : (value) {
                            if (value != null)
                              _selectProfileGroup(node.id, choice.name, value);
                          },
                  ),
                ),
            ],
            if (group.hiddenNodes.isNotEmpty)
              ListTile(
                key: ValueKey('hidden-servers:${group.id}'),
                contentPadding: const EdgeInsets.symmetric(horizontal: 24),
                leading: const Icon(CupertinoIcons.eye_slash, size: 19),
                title: Text(l10n.hiddenServersCount(group.hiddenNodes.length)),
                trailing: TextButton(
                  onPressed: _busy ? null : () => _showHiddenServers(group),
                  child: Text(l10n.showAgain),
                ),
              ),
            const SizedBox(height: 6),
          ],
        ),
      ),
      Padding(
        key: _subscriptionFooter,
        // Revealed from the menu, the picker keeps a margin to the window's edge.
        padding: const EdgeInsets.fromLTRB(0, 8, 0, 16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            LayoutBuilder(
              builder: (context, constraints) {
                final label = Text(
                  l10n.routingProfile,
                  style: TextStyle(color: scheme.onSurfaceVariant),
                );
                final picker = ElarniSelect<String>(
                  key: ValueKey('subscription-routing:${group.id}'),
                  value: _routing.assignments[group.id] ?? '',
                  isExpanded: true,
                  items: [
                    DropdownMenuItem(
                      value: '',
                      child: Text(l10n.noCustomRouting),
                    ),
                    for (final profile in _routing.profiles)
                      DropdownMenuItem(
                        value: profile.id,
                        child: Text(profile.name),
                      ),
                  ],
                  onChanged: _busy
                      ? null
                      : (value) => _runRouting(
                          () => widget.tunnelControl.assignRoutingProfile(
                            group.id,
                            value == null || value.isEmpty ? null : value,
                          ),
                        ),
                );
                if (constraints.maxWidth < 400 ||
                    MediaQuery.textScalerOf(context).scale(1) >= 1.5) {
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [label, const SizedBox(height: 6), picker],
                  );
                }
                return Row(
                  children: [
                    Expanded(child: label),
                    const SizedBox(width: 16),
                    Flexible(child: picker),
                  ],
                );
              },
            ),
            if (_routing.profiles.any(
              (profile) =>
                  profile.id == _routing.assignments[group.id] &&
                  profile.providerSubscriptionId == group.id,
            ))
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(
                  l10n.setByYourProvider,
                  textAlign: TextAlign.end,
                  style: TextStyle(
                    fontSize: 12,
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ),
          ],
        ),
      ),
    ];
  }

  /// The country a server's name names, or 'other' for none.
  static String _locationKey(SubscriptionNode node) =>
      ServerLocation.fromName(node.name)?.code ?? 'other';

  /// The countries of all servers by name, with servers without one last.
  List<String> _serverLocations() {
    final codes = {
      for (final group in _subscriptions.subscriptions)
        for (final node in group.nodes) _locationKey(node),
    }.toList();
    String name(String code) => ServerLocation.fromCode(code)?.name ?? code;
    return codes..sort((a, b) {
      if (a == 'other') return 1;
      if (b == 'other') return -1;
      return name(a).compareTo(name(b));
    });
  }

  /// The server Home last connected through, as iOS offers it: one whose
  /// configuration has not changed since, other than the selected one.
  SubscriptionNode? get _lastSuccessfulNode {
    SubscriptionNode? last;
    for (final group in _subscriptions.subscriptions) {
      for (final node in group.nodes) {
        final at = node.lastSuccessAt;
        if (at != null &&
            node.lastSuccessCurrent &&
            node.isVPN &&
            (last == null || at > last.lastSuccessAt!))
          last = node;
      }
    }
    return last == null || last.id == _subscriptions.selectedNodeId
        ? null
        : last;
  }

  // Home has room for an icon; the Subscriptions page names the order.
  Widget _serverSortMenu({bool labelled = false}) => PopupMenuButton<String>(
    key: Key(labelled ? 'subscription-sort' : 'server-sort'),
    tooltip: l10n.sortServers,
    enabled: !widget.desktop.saving,
    icon: labelled
        ? null
        : const Icon(CupertinoIcons.arrow_up_arrow_down, size: 20),
    // The menu button takes the click; the outline only draws it.
    child: !labelled
        ? null
        : ExcludeFocus(
            child: AbsorbPointer(
              child: OutlinedButton(
                style: OutlinedButton.styleFrom(padding: _toolbarButtonPadding),
                onPressed: widget.desktop.saving ? null : () {},
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(switch (widget.desktop.sort) {
                      'alphabet' => l10n.alphabetical,
                      'latency' => l10n.lowestLatency,
                      _ => l10n.providerOrder,
                    }),
                    const SizedBox(width: 8),
                    const Icon(CupertinoIcons.chevron_down, size: 14),
                  ],
                ),
              ),
            ),
          ),
    onSelected: (value) {
      // The menu was built from the preferences of the moment it opened.
      if (!widget.desktop.available || widget.desktop.saving) return;
      if (value == 'favoritesFirst') {
        _saveDesktop(favoritesFirst: !widget.desktop.favoritesFirst);
      } else if (value != widget.desktop.sort) {
        _saveDesktop(sort: value);
      }
    },
    itemBuilder: (context) => [
      // The orders Settings > General offers.
      for (final (value, label) in [
        ('provider', l10n.providerOrder),
        ('alphabet', l10n.alphabetical),
        ('latency', l10n.lowestLatency),
      ])
        CheckedPopupMenuItem(
          value: value,
          checked: widget.desktop.sort == value,
          child: Text(label),
        ),
      const PopupMenuDivider(),
      CheckedPopupMenuItem(
        value: 'favoritesFirst',
        checked: widget.desktop.favoritesFirst,
        child: Text(l10n.favoritesFirst),
      ),
    ],
  );

  Widget _serverLocationMenu() => PopupMenuButton<String>(
    key: const Key('server-location'),
    tooltip: l10n.serverLocation,
    icon: const Icon(CupertinoIcons.globe, size: 20),
    onSelected: (value) =>
        _set(() => _locationFilter = value == 'all' ? null : value),
    // Built when the menu opens: it reads every server's name.
    itemBuilder: (context) => [
      CheckedPopupMenuItem(
        value: 'all',
        checked: _locationFilter == null,
        child: Text(l10n.allLocations),
      ),
      const PopupMenuDivider(),
      for (final code in _serverLocations())
        CheckedPopupMenuItem(
          key: ValueKey('server-location:$code'),
          value: code,
          checked: _locationFilter == code,
          child: Row(
            children: [
              LocationFlag(location: ServerLocation.fromCode(code)),
              const SizedBox(width: 10),
              Flexible(
                child: Text(
                  ServerLocation.fromCode(code)?.name ?? l10n.otherLocations,
                ),
              ),
            ],
          ),
        ),
    ],
  );

  Widget _serverHeader() => Padding(
    padding: const EdgeInsets.fromLTRB(20, 20, 20, 12),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                l10n.servers,
                style: Theme.of(context).textTheme.titleLarge,
              ),
            ),
            if (widget.desktop.available) _serverSortMenu(),
            _serverLocationMenu(),
          ],
        ),
        const SizedBox(height: 16),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final entry in {
              'all': l10n.filterAll,
              'favorites': l10n.filterFavorites,
              'country': l10n.filterByCountry,
            }.entries)
              ChoiceChip(
                label: Text(entry.value),
                selected: _nodeFilter == entry.key,
                onSelected: (_) {
                  _set(() => _nodeFilter = entry.key);
                  // These lists show servers that the groups of All may hide,
                  // and opening a group is what tests a server.
                  if (entry.key == 'favorites' || entry.key == 'country')
                    _pingOpened(_shownServers());
                },
              ),
            if (_locationFilter case final location?)
              InputChip(
                key: const Key('server-location-chip'),
                avatar: LocationFlag(
                  location: ServerLocation.fromCode(location),
                ),
                label: Text(
                  ServerLocation.fromCode(location)?.name ??
                      l10n.otherLocations,
                ),
                onDeleted: () => _set(() => _locationFilter = null),
              ),
          ],
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: TextField(
                key: const Key('node-search'),
                controller: _nodeSearch,
                textAlignVertical: TextAlignVertical.center,
                decoration: _searchDecoration(),
                onChanged: (value) =>
                    _set(() => _search = value.trim().toLowerCase()),
              ),
            ),
            const SizedBox(width: 10),
            _pingAllButton(),
          ],
        ),
        if (_lastSuccessfulNode case final last?)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Tooltip(
              message: ServerLocation.displayName(last.name),
              child: TextButton.icon(
                key: const Key('use-last-successful'),
                onPressed: _profileEditsDisabled
                    ? null
                    : () => _selectNode(last.id),
                icon: const Icon(CupertinoIcons.clock, size: 18),
                label: Text(l10n.useLastSuccessfulServer),
              ),
            ),
          ),
      ],
    ),
  );

  Widget _homeContent(String memory, String activity) {
    final scheme = Theme.of(context).colorScheme;
    Widget monitoring() => Padding(
      padding: const EdgeInsets.all(24),
      child: Text(
        '${l10n.runtime}: ${_metrics['backend'] ?? 'disconnected'} · ${_metrics['state'] ?? 'unavailable'}\n$memory\n$activity',
        style: TextStyle(
          color: scheme.onSurfaceVariant,
          fontSize: 12,
          height: 1.5,
        ),
      ),
    );
    // Marking from Home catches the moment a problem shows.
    Widget recording() => Wrap(
      alignment: WrapAlignment.center,
      crossAxisAlignment: WrapCrossAlignment.center,
      spacing: 8,
      children: [
        Text(
          l10n.recordingConnectionDiagnostics,
          style: TextStyle(color: scheme.onSurfaceVariant, fontSize: 12),
        ),
        TextButton.icon(
          onPressed: _markRecording,
          icon: const Icon(Icons.flag_outlined, size: 18),
          label: Text(l10n.markProblem),
        ),
      ],
    );
    return LayoutBuilder(
      builder: (context, constraints) {
        final split =
            constraints.maxWidth >= 720 &&
            MediaQuery.textScalerOf(context).scale(1) < 1.5;
        if (!split) {
          final items = <Widget Function()>[
            for (final notice in _homeNotices(context)) () => notice,
            () => _connectionControl(context, compact: true),
            if (recordingBuild && _settings.recordDiagnostics) recording,
            if (_settings.monitoringEnabled) monitoring,
            () => const Divider(),
            () => _serverHeader(),
            ..._serverItems(),
            () => const SizedBox(height: 16),
          ];
          return ListView.builder(
            key: const ValueKey('home-list'),
            itemCount: items.length,
            itemBuilder: (context, index) => items[index](),
          );
        }
        final servers = _serverItems();
        final serverWidth = (constraints.maxWidth * .37).clamp(320.0, 410.0);
        return Row(
          children: [
            Expanded(
              child: LayoutBuilder(
                builder: (context, centerConstraints) => SingleChildScrollView(
                  key: const ValueKey('home-list'),
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      minHeight: centerConstraints.maxHeight,
                    ),
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        ..._homeNotices(context),
                        _connectionControl(context),
                        if (recordingBuild && _settings.recordDiagnostics)
                          recording(),
                        if (_settings.monitoringEnabled) monitoring(),
                      ],
                    ),
                  ),
                ),
              ),
            ),
            VerticalDivider(width: 1, color: scheme.outlineVariant),
            SizedBox(
              width: serverWidth,
              child: Column(
                children: [
                  _serverHeader(),
                  Expanded(
                    child: ListView.builder(
                      key: const ValueKey('servers-list'),
                      padding: const EdgeInsets.only(bottom: 16),
                      itemCount: servers.length,
                      itemBuilder: (context, index) => servers[index](),
                    ),
                  ),
                ],
              ),
            ),
          ],
        );
      },
    );
  }
}

/// Whether a 3x-ui subscription's account is on and online, as its account
/// page says when the details open: asked live and never stored, since both
/// change by the minute (D-4). Nothing for a provider without such a page or
/// when the question fails.
class _LiveAccountInfo extends StatefulWidget {
  const _LiveAccountInfo({
    super.key,
    required this.load,
    required this.builder,
  });

  final Future<Map<String, Object?>?> Function()? load;
  final Widget Function(BuildContext context, Map<String, Object?> account)
  builder;

  @override
  State<_LiveAccountInfo> createState() => _LiveAccountInfoState();
}

class _LiveAccountInfoState extends State<_LiveAccountInfo> {
  late final Future<Map<String, Object?>?>? _info = widget.load == null
      ? null
      : Future.sync(widget.load!).catchError((Object _) => null);

  @override
  Widget build(BuildContext context) {
    final info = _info;
    if (info == null) return widget.builder(context, const <String, Object?>{});
    return FutureBuilder<Map<String, Object?>?>(
      future: info,
      builder: (context, snapshot) =>
          widget.builder(context, snapshot.data ?? const <String, Object?>{}),
    );
  }
}
