part of 'elarni_app.dart';

typedef ServerEntry = ({SubscriptionNode node, SubscriptionGroup group});

typedef OrderedCountryGroup = ({
  String key,
  ServerLocation? location,
  List<ServerEntry> nodes,
});

typedef _CountryGroup = ({
  String key,
  ServerLocation? location,
  List<ServerEntry> nodes,
  bool selected,
  bool open,
});

/// Fresh non-negative latency in ms, or a sentinel after all finite latencies.
int serverLatencyScore(
  SubscriptionNode node,
  Map<String, PingResult> pingResults,
  DateTime now,
) {
  final result = pingResults[node.id];
  final value = result != null && probeFresh(result, node.revision, now)
      ? result.latencyMs
      : null;
  return value != null && value >= 0 ? value : 1 << 62;
}

/// Orders subscriptions with [pinned] ones first, preserving relative order.
List<SubscriptionGroup> orderSubscriptionGroups(
  Iterable<SubscriptionGroup> groups,
  Set<String> pinned,
) => [
  for (final group in groups)
    if (pinned.contains(group.id)) group,
  for (final group in groups)
    if (!pinned.contains(group.id)) group,
];

/// Orders [nodes] of a single [group] by [sort] and [favoritesFirst].
List<SubscriptionNode> orderSubscriptionNodes(
  SubscriptionGroup group,
  List<SubscriptionNode> nodes, {
  required String sort,
  required bool favoritesFirst,
  required int Function(SubscriptionNode node) latencyOf,
}) {
  final ordered = List<SubscriptionNode>.of(nodes);
  if (sort != 'provider') {
    final positions = {
      for (var i = 0; i < group.nodes.length; i++) group.nodes[i].id: i,
    };
    ordered.sort((a, b) {
      final compared = sort == 'latency'
          ? latencyOf(a).compareTo(latencyOf(b))
          : a.name.toLowerCase().compareTo(b.name.toLowerCase());
      return compared != 0
          ? compared
          : positions[a.id]!.compareTo(positions[b.id]!);
    });
  }
  return favoritesFirst
      ? [
          ...ordered.where((node) => node.favorite),
          ...ordered.where((node) => !node.favorite),
        ]
      : ordered;
}

/// Orders [entries] across subscriptions by pinned status, [favoritesFirst],
/// [sort], and stable input position.
void sortServerEntries(
  List<ServerEntry> entries, {
  required String sort,
  required bool favoritesFirst,
  required Set<String> pinned,
  required int Function(SubscriptionNode node) latencyOf,
}) {
  final positions = {
    for (var i = 0; i < entries.length; i++) entries[i].node.id: i,
  };
  if (sort != 'provider') {
    entries.sort((a, b) {
      final pinnedOrder = (pinned.contains(a.group.id) ? 0 : 1).compareTo(
        pinned.contains(b.group.id) ? 0 : 1,
      );
      if (pinnedOrder != 0) return pinnedOrder;
      final favoriteOrder = favoritesFirst
          ? (a.node.favorite ? 0 : 1).compareTo(b.node.favorite ? 0 : 1)
          : 0;
      if (favoriteOrder != 0) return favoriteOrder;
      final compared = sort == 'latency'
          ? latencyOf(a.node).compareTo(latencyOf(b.node))
          : a.node.name.toLowerCase().compareTo(b.node.name.toLowerCase());
      return compared != 0
          ? compared
          : positions[a.node.id]!.compareTo(positions[b.node.id]!);
    });
  }
}

/// Groups servers by country (`<owner>:<code>`, `"other"` last) and sorts each.
List<OrderedCountryGroup> groupServersByCountry(
  Iterable<SubscriptionGroup> groups, {
  required String owner,
  required List<SubscriptionNode> Function(SubscriptionGroup group) nodesOf,
  required String sort,
  required bool favoritesFirst,
  required Set<String> pinned,
  required int Function(SubscriptionNode node) latencyOf,
}) {
  final countries = <String, ServerLocation?>{};
  final byCountry = <String, List<ServerEntry>>{};
  for (final group in groups) {
    for (final node in nodesOf(group)) {
      final location = ServerLocation.of(node);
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
      () {
        final entries = byCountry[code]!;
        sortServerEntries(
          entries,
          sort: sort,
          favoritesFirst: favoritesFirst,
          pinned: pinned,
          latencyOf: latencyOf,
        );
        return (key: '$owner:$code', location: countries[code], nodes: entries);
      }(),
  ];
}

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
  // An exhausted group can recover in the same tunnel. Leave Disconnect available.
  bool get _groupExhausted =>
      _stateAvailable && _state == TunnelState.connected && _liveness == 'exhausted';

  // The configuration sends everything Direct, and the user did not choose it.
  bool get _serverUnused =>
      _stateAvailable &&
      _state == TunnelState.connected &&
      _serverUse == 'unused' &&
      !_groupExhausted;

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
            _state == TunnelState.connected &&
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
    if (_state != TunnelState.connected || _groupExhausted)
      // A failed connection's notice says it with the kill switch.
      return _internetBlocked && !_blockingWithoutVPN
          ? l10n.internetBlockedUntilConnected
          : '';
    if (_serverUnused) return l10n.sitesSeeYourRealAddress;
    final currentCheck =
        _healthNodeId == _runningNode?.id &&
        _healthRevision == _runningNode?.revision;
    if (currentCheck && _health == 'checking') return l10n.checkingConnection;
    if (currentCheck && _health == 'unavailable')
      return l10n.connectionCheckUnavailable;
    final unverified = currentCheck && _health == 'unverified';
    if (currentCheck && !unverified && _healthAt != null) {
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
      // macOS: `checksSupported` is false where the app checks no server itself
      // (routing rules), though recovery may be set up (`policySupported`).
      if (_automation['policySupported'] == false ||
          _automation['checksSupported'] == false)
        return l10n.automaticTrafficChecksUnavailable;
      if (const {'healthy', 'recovered', 'selected'}.contains(status) &&
          _automation['healthNodeID'] == _runningNode?.id &&
          _automation['healthAgeSeconds'] is num &&
          (_automation['healthAgeSeconds']! as num) < 90) {
        return _runningNode?.dnsTunnel == true
            ? l10n.dnsTunnelNotVerified
            : l10n.latestAutomaticCheckPassed;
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
    if (unverified) return l10n.dnsTunnelNotVerified;
    // Windows and Linux liveness names no outbound: it says nothing of a DNS
    // tunnel. macOS checks one through its own outbound or not at all, and the
    // window cannot tell which liveness it has, or why it has none.
    if (_runningNode?.dnsTunnel == true &&
        (_liveness == 'ok' || _liveness == null && !widget.desktopCore))
      return l10n.dnsTunnelNotVerified;
    return _liveness == 'ok'
        ? _serverUse == 'chosen'
              ? l10n.trafficDirectByYourRules
              : l10n.trafficPassesThroughServer
        : l10n.connectionNotChecked;
  }

  /// [node]'s transport summary: the DNS tunnel it is carried in, if any.
  static String _transportSummary(SubscriptionNode node) => [
    node.transport,
    node.security,
    if (node.dnsTunnel) l10n.dnsTunnel,
  ].join(' · ');

  List<SubscriptionGroup> _displayGroups() => orderSubscriptionGroups(
    _subscriptions.subscriptions.where(
      (group) =>
          _search.isEmpty ||
          group.name.toLowerCase().contains(_search) ||
          _displayNodes(group).isNotEmpty,
    ),
    widget.desktop.pinned,
  );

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
              '${node.name} ${ServerLocation.of(node)?.name ?? ''} ${node.protocol} ${node.transport} ${node.security}'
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
  ) => orderSubscriptionNodes(
    group,
    nodes,
    sort: widget.desktop.sort,
    favoritesFirst: widget.desktop.favoritesFirst,
    latencyOf: _nodeLatency,
  );

  int _nodeLatency(SubscriptionNode node) =>
      serverLatencyScore(node, _pingResults, DateTime.now());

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
    final usage = SubscriptionUsage(group.metadata, DateTime.now());
    if (usage.expiresAt == null) return null;
    final day = _shortDay(usage.expiresAt!);
    return usage.expired ? l10n.expiredOn(day) : l10n.expiresOn(day);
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
    final time = _clockTime(date);
    return date.year == now.year &&
            date.month == now.month &&
            date.day == now.day
        ? time
        : '${_shortDay(date)} $time';
  }

  static String _clockTime(DateTime date) =>
      '${date.hour.toString().padLeft(2, '0')}:'
      '${date.minute.toString().padLeft(2, '0')}';

  /// When a subscription moved: "21 Dec, 14:03", today too.
  static String _movedAt(double seconds) {
    final date = DateTime.fromMillisecondsSinceEpoch((seconds * 1000).toInt());
    return '${_shortDay(date)}, ${_clockTime(date)}';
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
    final (staleTitle, staleWarning) = staleFiguresNotice(
      group.status,
      refreshFailed: failed,
    );
    return [
      if (account['enabled'] == false)
        DetailNotice(
          icon: CupertinoIcons.person_crop_circle_badge_xmark,
          title: l10n.accountDisabledByProvider,
          warning: true,
        ),
      if (_staleDetails(group))
        DetailNotice(
          icon: switch ((staleWarning, group.status)) {
            (false, 'refreshing') => CupertinoIcons.arrow_2_circlepath,
            (false, _) => CupertinoIcons.info,
            _ => CupertinoIcons.exclamationmark_triangle,
          },
          title: staleTitle,
          body: fetched == null ? null : l10n.valuesFrom(_dayAndTime(fetched)),
          warning: staleWarning,
        ),
      // The stored text is English; its presence says which notice (H-10).
      if (info['directiveNotice'] is String)
        DetailNotice(
          icon: CupertinoIcons.speaker_2,
          title: l10n.providerNotice,
          body: l10n.unsupportedProviderDirectives,
        ),
      if (group.moved case final moved?)
        DetailNotice(
          icon: CupertinoIcons.link,
          title: l10n.subscriptionMovedTitle,
          body: '${_movedAt(moved.at)}: ${moved.from} → ${moved.to}',
        ),
      if (group.perApp case final offer?)
        DetailNotice(
          icon: CupertinoIcons.macwindow,
          title: l10n.perAppOfferTitle,
          body: _perAppOfferText(offer),
          action: TextButton(
            onPressed: () => unawaited(_reviewPerAppOffer(group)),
            child: Text(l10n.perAppOfferReview),
          ),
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

  /// A details panel row with a switch at its end, where the other rows have
  /// their value; the label takes the rest.
  Widget _panelSwitch(
    IconData icon,
    String label, {
    required String help,
    required bool value,
    required ValueChanged<bool>? onChanged,
    Key? key,
  }) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 8),
    child: Row(
      children: [
        Icon(
          icon,
          size: 16,
          color: Theme.of(context).colorScheme.onSurfaceVariant,
        ),
        const SizedBox(width: 12),
        Expanded(child: ElarniHelpLabel(label, help: help)),
        const SizedBox(width: 12),
        Semantics(
          label: label,
          child: ElarniSwitch(key: key, value: value, onChanged: onChanged),
        ),
      ],
    ),
  );

  /// The details panel over the Subscriptions page: the provider's figures,
  /// its notices, and the refresh interval and device ID the user can change.
  Widget _subscriptionDetailsOverlay(SubscriptionGroup group) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final info = group.metadata;
    final warning = statusToneColors(context, StatusTone.warning).$1;
    final fetched = _fetchedAt(group);
    Widget heading(String text, {String? help}) => Padding(
      padding: const EdgeInsets.only(top: 20, bottom: 6),
      child: DefaultTextStyle.merge(
        style: elarniGroupStyle(context),
        child: help == null ? Text(text) : ElarniHelpLabel(text, help: help),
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
                          style: elarniSectionStyle(context),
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
                            heading(
                              l10n.detailsUpdatesDevice,
                              help: group.isLocal ? null : l10n.deviceIdHelp,
                            ),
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
            color: ElarniPalette.shadow
                .of(Theme.of(context).brightness)
                .withValues(alpha: dark ? .38 : .18),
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
                          color: ElarniPalette.shadow
                              .of(Theme.of(context).brightness)
                              .withValues(alpha: dark ? .35 : .12),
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

  /// The refresh interval, whether the provider learns which device this is,
  /// and the device ID, which the user can change.
  List<Widget> _providerDetailRows(SubscriptionGroup group) {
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
    final sendsDevice = group.fetchOptions['deviceData'] != 'off';
    Future<String>? deviceID;
    if (sendsDevice) {
      deviceID = _deviceIDs[key] ??=
          widget.tunnelControl.subscriptionDeviceID(group.id)
            // A failed lookup is not kept: the next time the page is drawn asks again.
            ..then<void>(
              (_) {},
              onError: (Object _) {
                _deviceIDs.remove(key);
              },
            );
    }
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
            label: l10n.edit,
          ),
        ],
      ),
      const Divider(height: 1),
      _panelSwitch(
        CupertinoIcons.device_laptop,
        l10n.sendDeviceData,
        key: ValueKey('send-device-data:${group.id}'),
        help: l10n.sendDeviceDataHelp,
        value: sendsDevice,
        onChanged: _busy ? null : (send) => _setDeviceData(group, send),
      ),
      if (sendsDevice) const Divider(height: 1),
      if (sendsDevice) FutureBuilder<String>(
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
                style: elarniCompactButton(context),
                onPressed: id == null
                    ? null
                    : () => DesktopIntegration.copySecret(id),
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
                            : elarniMonoStyle.copyWith(fontSize: 12.5),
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
    ];
  }

  /// A search field as tall as the toolbar buttons beside it.
  static InputDecoration _searchDecoration() => InputDecoration(
    hintText: l10n.searchServers,
    prefixIcon: const Icon(CupertinoIcons.search, size: 18),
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

  /// Does what the Routing page's profile menu was asked to [profile].
  Future<void> _profileAction(
    RoutingProfile profile,
    ProfileAction action,
  ) async {
    final control = widget.tunnelControl;
    switch (action) {
      case ProfileAction.edit:
        _editStructuredRouting(profile);
      case ProfileAction.json:
        _editRouting(profile);
      case ProfileAction.details:
        _showRoutingDetails(profile.id);
      case ProfileAction.refresh:
        final managed = switch (_decodedProfile(profile.json)) {
          {'ManagedSources': final List sources} => sources.isNotEmpty,
          _ => false,
        };
        await _refreshRoutingData(profile.id, lists: managed);
      case ProfileAction.share:
        _shareRouting(profile);
      case ProfileAction.export:
        _saveFile('json', utf8.encode(profile.json));
      case ProfileAction.duplicate:
        if (await _runRouting(
              () => control.duplicateRoutingProfile(profile.id),
            ) &&
            mounted) {
          final targetId = _routing.duplicatedId;
          if (targetId != null &&
              _routing.profiles.any((other) => other.id == targetId)) {
            _set(() => _viewedRoutingProfile = targetId);
          }
        }
      case ProfileAction.enable || ProfileAction.disable:
        _runRouting(
          () => control.setRoutingProfileEnabled(
            profile.id,
            action == ProfileAction.enable,
          ),
        );
      case ProfileAction.reset:
        if (await _confirmRouting(
          l10n.resetRoutingProfileQuestion,
          l10n.replaceEditsQuestion(profile.name),
          l10n.reset,
        )) {
          if (!mounted) return;
          _runRouting(() => control.resetRoutingProfile(profile.id));
        }
      case ProfileAction.delete:
        if (await _confirmRouting(
          l10n.deleteRoutingProfileQuestion,
          l10n.deleteProfileAndRulesQuestion(profile.name),
          l10n.delete,
        )) {
          if (!mounted) return;
          _runRouting(() => control.deleteRoutingProfile(profile.id));
        }
    }
  }

  SubscriptionGroup? get _selectedSubscription {
    for (final group in _subscriptions.subscriptions) {
      if (group.nodes.any((node) => node.id == _subscriptions.selectedNodeId))
        return group;
    }
    return null;
  }

  SubscriptionNode? get _runningNode {
    if (_state == TunnelState.connected) {
      if (_automation['core'] case {'activeNodeID': final String id}) {
        return _findNode(id) ?? _selectedNode;
      }
    }
    return _selectedNode;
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
    Key? key,
    required String title,
    required String? body,
    required List<Widget> actions,
    bool severe = false,
    bool progress = false,
  }) {
    final (foreground, background) = statusToneColors(
      context,
      severe ? StatusTone.bad : StatusTone.warning,
    );
    return Padding(
      key: key,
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

  List<Widget> _homeNotices(BuildContext context) {
    final blockedGroup =
        _state == TunnelState.connected && _livePolicyGroups.isFresh
        ? _livePolicyGroups.groups.where((g) => g.state == 'blocked').firstOrNull
        : null;
    String blockedGroupLine(LivePolicyGroupStatus group) {
      final name = _effectivePolicyGroups
          .where((cfg) => cfg.id == group.id)
          .firstOrNull
          ?.name;
      final reason = policyGroupReasonText(group.reason);
      return '${name ?? l10n.policyTargetServerGroup}: '
          '${reason[0].toLowerCase()}${reason.substring(1)}';
    }

    return [
      if (blockedGroup != null)
        _homeNotice(
          context,
          title: l10n.policyTrafficIsBlocked,
          body: blockedGroupLine(blockedGroup),
          severe: true,
          actions: [
            TextButton(
              onPressed: () => unawaited(_openRoutingTab(null)),
              child: Text(l10n.routing),
            ),
          ],
        ),
      if (_state == TunnelState.connected &&
          _policyRepair['runningSnapshotDiverged'] == true)
        _homeNotice(
          context,
          title: l10n.policyUsingPreviousConfiguration,
          body: l10n.policyLiveUsingPreviousDetail,
          actions: [
            TextButton(
              onPressed: () => unawaited(_openRoutingTab(null)),
              child: Text(l10n.routing),
            ),
          ],
        ),
      if (_blockingWithoutVPN)
      _homeNotice(
        context,
        // Standard keeps the tunnel's routes, not every connection.
        title:
            !widget.desktopCore &&
                _settings.killSwitchLevel == KillSwitchLevel.standard
            ? l10n.trafficInRoutesBlockedUntilReconnect
            : l10n.trafficBlockedUntilReconnect,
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
    for (final group in _subscriptions.subscriptions)
      if (group.moved case final moved? when !moved.hidden)
        _homeNotice(
          context,
          key: ValueKey('subscription-moved:${group.id}'),
          title: l10n.subscriptionMovedTitle,
          body: '${group.name}: ${moved.from} → ${moved.to}',
          actions: [
            TextButton(
              onPressed: () => unawaited(_hideSubscriptionMove(group)),
              child: Text(l10n.hide),
            ),
          ],
        ),
    for (final group in _subscriptions.subscriptions)
      if (group.perApp case final offer?
          when !offer.hidden &&
              _settingsLoaded &&
              perAppOfferChanges(
                _perAppSettings,
                offer,
                windows: widget.windows,
              ))
        _homeNotice(
          context,
          key: ValueKey('subscription-per-app:${group.id}'),
          title: l10n.perAppOfferTitle,
          body: '${group.name}: ${_perAppOfferText(offer)}',
          actions: [
            TextButton(
              onPressed: () => unawaited(_reviewPerAppOffer(group)),
              child: Text(l10n.perAppOfferReview),
            ),
            TextButton(
              onPressed: () => unawaited(_hidePerAppOffer(group.id, offer)),
              child: Text(l10n.hide),
            ),
          ],
        ),
    ?_updateNotice(context),
    ?_resetSettingsNotice(context),
  ];
  }

  // Only names: nobody needs the old value, and it can hold a personal key.
  Widget? _resetSettingsNotice(BuildContext context) {
    final names = _settings.resetSettings;
    if (names == null) return null;
    // Two of them can be one row, such as the ports.
    final places = {for (final name in names) ?settingPlace(name)};
    final titles = places.map((place) => place.title).join(', ');
    return _homeNotice(
      context,
      title: switch (places.length) {
        0 => l10n.settingsReset,
        1 => l10n.settingReset(titles),
        _ => l10n.settingsResetNamed(titles),
      },
      body: null,
      actions: [
        TextButton(
          onPressed: () => unawaited(
            _openSetting(places.length == 1 ? places.single : null),
          ),
          child: Text(l10n.openSettings),
        ),
        TextButton(
          onPressed: _busy ? null : _hideResetSettings,
          child: Text(l10n.hide),
        ),
      ],
    );
  }

  // The VPN is on or coming up, so an update interrupts it.
  bool get _updateReconnects =>
      _stateAvailable &&
      const {
        TunnelState.connecting,
        TunnelState.connected,
        TunnelState.reconnecting,
        TunnelState.reasserting,
      }.contains(_state);

  void _openUpdateDownload(String url) {
    unawaited(widget.desktop.clearDismissedUpdate());
    unawaited(_openUpdateLink(url));
  }

  /// The update that Settings and the Home notice offer, in the form its stage
  /// gives it. Both read it here, so they cannot disagree.
  ({
    String version,
    String title,
    String? note,
    String? label,
    VoidCallback? onPressed,
    bool progress,
    bool showsRunning,
  })?
  get _updateOffer {
    final desktop = widget.desktop, found = desktop.availableUpdate;
    final stage = desktop.updateStage, staged = desktop.updateVersion;
    final reconnect = _updateReconnects;
    if (staged != null && stage == UpdateStage.downloading)
      return (
        version: staged,
        title: l10n.updateAvailable(staged),
        note: l10n.updateDownloading,
        label: null,
        onPressed: null,
        progress: false,
        showsRunning: false,
      );
    if (staged != null && stage == UpdateStage.installing)
      return (
        version: staged,
        title: l10n.updateInstalling(staged),
        note: null,
        label: null,
        onPressed: null,
        progress: true,
        showsRunning: false,
      );
    if (staged != null && stage == UpdateStage.installed)
      return (
        version: staged,
        title: l10n.updateInstalled(staged),
        note: l10n.updateRestartToUse,
        label: l10n.updateRestart,
        onPressed: () =>
            unawaited(desktop.restartForUpdate(reconnect: reconnect)),
        progress: false,
        showsRunning: false,
      );
    final ready = stage == UpdateStage.ready && staged != null;
    if (ready ||
        // Not downloaded: automatic updates are off, or the network cut it.
        found != null &&
            stage == UpdateStage.none &&
            desktop.updateInstallable) {
      final version = ready ? staged : found!.version;
      return (
        version: version,
        title: ready ? l10n.updateReady(version) : l10n.updateAvailable(version),
        note: reconnect ? l10n.updateReconnects : null,
        label: l10n.updateInstall,
        onPressed: () => unawaited(desktop.installUpdate(reconnect: reconnect)),
        progress: false,
        showsRunning: true,
      );
    }
    if (found == null) return null;
    final failed = stage == UpdateStage.failed;
    return (
      version: found.version,
      title: l10n.updateAvailable(found.version),
      note: failed ? l10n.updateFailed(staged ?? found.version) : null,
      label: l10n.download,
      onPressed: () => _openUpdateDownload(found.url),
      progress: false,
      showsRunning: !failed,
    );
  }

  /// Settings > General > Updates row for an available, staged, or installed
  /// update, shown even after "Not now" so the user is never locked out.
  Widget? _settingsUpdateTile(BuildContext context) {
    final offer = _updateOffer;
    if (offer == null) return null;
    const key = Key('settings-update-action');
    final title = Text(offer.title);
    final subtitle = offer.progress
        ? const Padding(
            padding: EdgeInsets.only(top: 6),
            child: LinearProgressIndicator(minHeight: 3),
          )
        : offer.note == null
        ? null
        : Text(offer.note!);
    final label = offer.label, onPressed = offer.onPressed;
    return label == null
        ? ListTile(key: key, title: title, subtitle: subtitle)
        : ElarniSelectTile(
            key: key,
            title: title,
            subtitle: subtitle,
            onTap: onPressed,
            trailing: FilledButton(onPressed: onPressed, child: Text(label)),
          );
  }

  Widget? _updateNotice(BuildContext context) {
    final desktop = widget.desktop, offer = _updateOffer;
    // Not now hides the version the notice names, whichever form it takes.
    if (offer == null || offer.version == desktop.dismissedUpdate) return null;
    final running = '${_systemInfo['appVersion'] ?? ''}'.trim();
    final body = [
      if (offer.showsRunning && running.isNotEmpty) l10n.youHaveVersion(running),
      ?offer.note,
    ].join(' ');
    return _homeNotice(
      context,
      title: offer.title,
      body: body.isEmpty ? null : body,
      actions: [
        if (offer.label case final label?)
          TextButton(onPressed: offer.onPressed, child: Text(label)),
        // A running installer cannot be put off.
        if (!offer.progress)
          TextButton(
            onPressed: desktop.saving
                ? null
                : () => unawaited(
                    desktop
                        .update(dismissedUpdate: offer.version)
                        .catchError((Object _) {}),
                  ),
            child: Text(l10n.notNow),
          ),
      ],
      progress: offer.progress,
    );
  }

  Widget _connectionControl(BuildContext context, {bool compact = false}) {
    final scheme = Theme.of(context).colorScheme;
    final iconSize = compact ? 80.0 : 108.0;
    final failed =
        _groupExhausted ||
        _connectFailed ||
        _stateAvailable &&
            const {TunnelState.failed, TunnelState.invalid}.contains(_state);
    final warning = statusToneColors(context, StatusTone.warning).$1;
    final warned = _serverUnused || _noTraffic || _stalled;
    final iconColor = failed
        ? scheme.error
        : warned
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
            TunnelState.connected when _groupExhausted => l10n.stateConnectionFailed,
            TunnelState.connected =>
              _serverUnused
                  ? l10n.stateConnectedServerNotUsed
                  : _noTraffic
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
                      !warned &&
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
                color: ElarniPalette.connected.of(
                  Theme.of(context).brightness,
                ),
              ),
            ),
          ),
          SizedBox(height: compact ? 12 : 18),
          Semantics(
            liveRegion: true,
            label: l10n.connectionStateSemantics(
              _groupExhausted ? 'failed' : _stateAvailable ? _state.name : 'unavailable',
            ),
            child: Text(
              status,
              key: const Key('connection-state'),
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 18,
                fontWeight: FontWeight.w600,
                color: warned ? warning : null,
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
            _runningNode == null
                ? l10n.chooseServer
                : ServerLocation.displayNameOf(_runningNode!),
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
                _routingOpenEpoch++;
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
    final exitProblem = _exitProblems[node.id];
    final exitCountry = exit == null
        ? null
        : ServerLocation.fromCode(exit.exitCountry!);
    final named = ServerLocation.of(node);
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
    Widget favorite({bool compact = false}) => IconButton(
      key: ValueKey('favorite:${node.id}'),
      tooltip: node.favorite ? l10n.removeFavorite : l10n.addFavorite,
      isSelected: node.favorite,
      padding: compact ? EdgeInsets.zero : null,
      constraints: compact
          ? const BoxConstraints(minWidth: 32, minHeight: 32)
          : null,
      onPressed: _busy ? null : () => _toggleFavorite(node),
      icon: const Icon(CupertinoIcons.star, size: 18),
      selectedIcon: const Icon(CupertinoIcons.star_fill, size: 18),
    );
    // Rename any server; remove any but the selected or last one. A
    // provider's server is hidden, so that its refresh keeps it out.
    Future<void> serverMenu(Offset position) async {
      if (_busy) return;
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
              child: Text(
                group.isLocal ? l10n.deleteServer : l10n.hideServer,
                style: group.isLocal
                    ? TextStyle(color: Theme.of(context).colorScheme.error)
                    : null,
              ),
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
              ? elarniSelectedColors(context).fill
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
                              message: named?.name ?? l10n.unknownLocation,
                              child: LocationFlag(location: named),
                            )
                          : favorite(),
                      // A table row keeps its name on one line and marks
                      // the selected server beside it.
                      title: subscriptionView
                          ? Row(
                              children: [
                                Flexible(
                                  child: Text(
                                    ServerLocation.displayNameOf(node),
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
                                      size: 18,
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
                                    ServerLocation.displayNameOf(node),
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
                              ServerLocation.displayNameOf(node),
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
                                      : _transportSummary(node),
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: scheme.onSurfaceVariant,
                                  ),
                                ),
                                if (exit != null ||
                                    _exitPending.contains(node.id) ||
                                    exitProblem?.revision == node.revision)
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
                                        : exitProblem?.refused == true
                                        ? l10n.pingDnsTunnelUnsupported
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
                                    ServerLocation.displayNameOf(node),
                                    named.name,
                                    exitCountry.name,
                                  ),
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: statusToneColors(
                                      context,
                                      StatusTone.warning,
                                    ).$1,
                                  ),
                                ),
                              ),
                          ],
                        ),
                      ),
                      onTap: selecting
                          ? (node.selected ? null : toggleSelected)
                          : _busy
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
                                      '${node.protocol} · ${_transportSummary(node)}',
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
                                ),
                                child:
                                    node.isVPN &&
                                        result != null &&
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
                            favorite(compact: true),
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
                                onPressed: _busy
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
              style: elarniSectionStyle(context),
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
                  ('url', l10n.enterSubscriptionUrl, CupertinoIcons.link),
                  ('server', l10n.newServer, CupertinoIcons.add),
                  (
                    'clipboard',
                    l10n.importFromClipboard,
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
              icon: const Icon(CupertinoIcons.arrow_clockwise, size: 18),
            ),
          // Matches the country tiles' expansion arrow.
          Icon(
            open ? CupertinoIcons.chevron_up : CupertinoIcons.chevron_down,
          ),
        ],
      ),
    ),
  );

  /// Each country's servers in display order, and whether its group is open.
  List<_CountryGroup> _countryGroups(SubscriptionGroup? subscription) => [
    for (final group in groupServersByCountry(
      subscription == null ? _displayGroups() : [subscription],
      owner: subscription?.id ?? '',
      nodesOf: _displayNodes,
      sort: widget.desktop.sort,
      favoritesFirst: widget.desktop.favoritesFirst,
      pinned: widget.desktop.pinned,
      latencyOf: _nodeLatency,
    ))
      (
        key: group.key,
        location: group.location,
        nodes: group.nodes,
        selected: group.nodes.any((entry) => entry.node.selected),
        open: _search.isNotEmpty || !_closedGroups.contains(group.key),
      ),
  ];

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
  void _sortServers(List<ServerEntry> nodes) => sortServerEntries(
    nodes,
    sort: widget.desktop.sort,
    favoritesFirst: widget.desktop.favoritesFirst,
    pinned: widget.desktop.pinned,
    latencyOf: _nodeLatency,
  );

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
                  _nodeFilter == 'favorites' &&
                          !_subscriptions.subscriptions.any(
                            (group) => group.nodes.any((node) => node.favorite),
                          )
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
            () => Container(
              color: country.selected
                  ? scheme.primary.withValues(alpha: .08)
                  : null,
              child: _serverRow(
                entry.node,
                entry.group,
                subscription: subscription == null,
              ),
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
          _probeFresh(result) &&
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
          trailing: Icon(
            country.open
                ? CupertinoIcons.chevron_up
                : CupertinoIcons.chevron_down,
          ),
        ),
      ),
    );
  }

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
                onPressed: _busy ? null : _cancelPings,
                icon: const Icon(CupertinoIcons.stop_fill, size: 16),
                label: Text(l10n.cancel),
              ),
            )
          : Tooltip(
              message: startTip,
              child: OutlinedButton.icon(
                key: startKey,
                onPressed: start,
                icon: const Icon(CupertinoIcons.gauge, size: 18),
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
            icon: const Icon(CupertinoIcons.gauge, size: 18),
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
          _saveDesktop(widget.desktop.update(pinned: pins));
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
            action == 'account' ? l10n.accountDetails : l10n.contactProvider,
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
        enabled: !_busy,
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
    void show({double? from}) {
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
        } else if (_subscriptionsScroll.hasClients) {
          // Not built until scrolled to. The end is an estimate while rows
          // above it were never laid out, so go on until it stops moving.
          final position = _subscriptionsScroll.position;
          if (position.pixels == from) return;
          final here = position.pixels;
          position.jumpTo(position.maxScrollExtent);
          show(from: here);
        }
      });
      WidgetsBinding.instance.ensureVisualUpdate();
    }

    show();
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
                '${node.name} ${ServerLocation.of(node)?.name ?? ''} ${node.protocol} ${node.transport} ${node.security}'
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
    final noServers = group.nodes.isEmpty;
    final searchField = TextFormField(
      key: PageStorageKey('subscription-search:${group.id}'),
      initialValue: search,
      enabled: !noServers,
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
            backgroundColor: _subscriptionFavorites
                ? elarniSelectedColors(context).fill
                : null,
          ),
          onPressed: noServers
              ? null
              : () =>
                    _set(() => _subscriptionFavorites = !_subscriptionFavorites),
          icon: Icon(
            _subscriptionFavorites
                ? CupertinoIcons.star_fill
                : CupertinoIcons.star,
            size: 18,
          ),
          label: Text(l10n.filterFavorites),
        ),
      ),
      if (widget.desktop.available)
        _serverSortMenu(labelled: true, enabled: !noServers),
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
              child: Text(l10n.contactProvider),
            ),
          if (!group.isLocal)
            IconButton(
              key: ValueKey('refresh-subscription:${group.id}'),
              tooltip: l10n.refreshNamed(group.name),
              onPressed: _busy ? null : () => _refreshSubscription(group.id),
              icon: const Icon(CupertinoIcons.arrow_clockwise, size: 18),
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
      ElarniSliverCard(
        key: ValueKey('subscription:${group.id}'),
        slivers: [
          SliverToBoxAdapter(
            child: Column(
              key: ValueKey('subscription-columns:${group.id}'),
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Opacity(
                  opacity: noServers ? 0.45 : 1,
                  child: Padding(
                    // The latency heads the column left of the star and the menu, on
                    // the edge of its text rather than of its button.
                    padding: EdgeInsets.fromLTRB(24, 10, selecting ? 30 : 90, 10),
                    child: Row(
                      children: [
                        Expanded(
                          child: Text(l10n.serverColumn, style: columnStyle),
                        ),
                        Text(l10n.latencyColumn, style: columnStyle),
                      ],
                    ),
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
              ],
            ),
          ),
          // The card counts as one item of the page, whatever is on screen.
          SliverList.builder(
            addSemanticIndexes: false,
            itemCount: nodes.length,
            itemBuilder: (context, index) => ElarniTableRow(
              index: index,
              key: ValueKey('row:${nodes[index].id}'),
              child: _subscriptionRow(nodes[index], group, selecting: selecting),
            ),
          ),
          ElarniLateSliver(
            sliver: SliverToBoxAdapter(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (group.hiddenNodes.isNotEmpty)
                    ListTile(
                      key: ValueKey('hidden-servers:${group.id}'),
                      contentPadding: const EdgeInsets.symmetric(horizontal: 24),
                      leading: const Icon(CupertinoIcons.eye_slash, size: 19),
                      title: Text(
                        l10n.hiddenServersCount(group.hiddenNodes.length),
                      ),
                      trailing: TextButton(
                        onPressed: _busy ? null : () => _showHiddenServers(group),
                        child: Text(l10n.showAgain),
                      ),
                    ),
                  const SizedBox(height: 6),
                ],
              ),
            ),
          ),
        ],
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
                // Nothing to choose yet: New profile makes the first one.
                final picker = _routing.profiles.isEmpty
                    ? Align(
                        alignment: AlignmentDirectional.centerEnd,
                        child: OutlinedButton.icon(
                          key: ValueKey('subscription-new-routing:${group.id}'),
                          onPressed: _busy
                              ? null
                              : () => unawaited(_nameNewRoutingProfile()),
                          icon: const Icon(CupertinoIcons.add, size: 16),
                          label: Text(l10n.newRoutingProfile),
                        ),
                      )
                    : ElarniSelect<String>(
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
                  onChanged: _busy || _routing.profiles.isEmpty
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

  /// A server in the table, with a picker under it for each group to choose in.
  Widget _subscriptionRow(
    SubscriptionNode node,
    SubscriptionGroup group, {
    required bool selecting,
  }) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      _serverRow(node, group, subscriptionView: true, selecting: selecting),
      for (final choice in node.groups)
        if (choice.isManualSelect)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 8),
            child: ElarniSelect<String>(
              key: ValueKey('${node.id}:${choice.name}'),
              value: choice.selected,
              isExpanded: true,
              label: choice.name,
              items: choice.options
                  .map(
                    (option) =>
                        DropdownMenuItem(value: option, child: Text(option)),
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
  );

  /// The country a server's name names, or 'other' for none.
  static String _locationKey(SubscriptionNode node) =>
      ServerLocation.of(node)?.code ?? 'other';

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
  Widget _serverSortMenu({bool labelled = false, bool enabled = true}) =>
      PopupMenuButton<String>(
        key: Key(labelled ? 'subscription-sort' : 'server-sort'),
        tooltip: l10n.sortServers,
        enabled: enabled && !widget.desktop.saving,
        icon: labelled
            ? null
            : const Icon(CupertinoIcons.arrow_up_arrow_down, size: 20),
        // The menu button takes the click; the outline only draws it.
        child: !labelled
            ? null
            : ExcludeFocus(
                child: AbsorbPointer(
                  child: OutlinedButton(
                    onPressed: !enabled || widget.desktop.saving ? null : () {},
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
        _saveDesktop(
          widget.desktop.update(favoritesFirst: !widget.desktop.favoritesFirst),
        );
      } else if (value != widget.desktop.sort) {
        _saveDesktop(widget.desktop.update(sort: value));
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

  Widget _serverLocationMenu({bool enabled = true}) => PopupMenuButton<String>(
    key: const Key('server-location'),
    tooltip: l10n.serverLocation,
    enabled: enabled,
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

  Widget _serverHeader() {
    final empty = _subscriptions.subscriptions.isEmpty;
    return Padding(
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
              // The Subscriptions page's button, where the servers are used.
              if (_subscriptions.subscriptions.any((group) => !group.isLocal))
                IconButton(
                  key: const Key('home-refresh-all-subscriptions'),
                  tooltip: l10n.refreshAllSubscriptions,
                  onPressed: _busy || _refreshingAll
                      ? null
                      : _refreshAllSubscriptions,
                  icon: const Icon(CupertinoIcons.arrow_clockwise, size: 20),
                ),
              if (widget.desktop.available) _serverSortMenu(enabled: !empty),
              _serverLocationMenu(enabled: !empty),
            ],
          ),
          const SizedBox(height: 16),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              SegmentSwitch<String>(
                keyPrefix: 'server-filter',
                segments: [
                  (value: 'all', label: l10n.filterAll),
                  (value: 'favorites', label: l10n.filterFavorites),
                  (value: 'country', label: l10n.filterByCountry),
                ],
                selected: _nodeFilter,
                disabled: empty ? const {'all', 'favorites', 'country'} : const {},
                reselect: true,
                onSelected: (value) {
                  _set(() => _nodeFilter = value);
                  // These lists show servers that the groups of All may hide,
                  // and opening a group is what tests a server.
                  if (value == 'favorites' || value == 'country')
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
                  enabled: !empty,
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
                message: ServerLocation.displayNameOf(last),
                child: TextButton.icon(
                  key: const Key('use-last-successful'),
                  onPressed: _busy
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
  }

  /// What the core runs and uses, on Home while monitoring is on.
  String _monitoringText(Map<String, Object?> metrics) {
    final counters = Map<String, Object?>.from(
      metrics['counters'] as Map? ?? const <String, Object?>{},
    );
    String megabytes(Object? value) =>
        (((value as num?)?.toDouble() ?? 0) / (1024 * 1024)).toStringAsFixed(1);
    final xrayMetrics = {'xrayTun', 'xrayProxy'}.contains(metrics['backend']);
    final memoryLimit = _settings.memoryLimitMB == 0
        ? l10n.memoryLimitAutomatic
        : l10n.megabytesValue(megabytes(counters['memoryLimitBytes']));
    final extensionMemory = l10n.extensionMemory(
      megabytes(metrics['extensionMemoryBytes']),
    );
    final memory = xrayMetrics
        ? '${l10n.xrayHeap(megabytes(counters['heapAllocBytes']), memoryLimit)}${widget.desktopCore ? ' ${l10n.softLimit}' : ' · $extensionMemory'}'
        : extensionMemory;
    final sessions = l10n.sessionsSummary(
      counters['activeTcpSessions'] ?? 0,
      counters['activeUdpSessions'] ?? 0,
    );
    final activity = xrayMetrics
        ? '${l10n.trafficSummary(counters['uplinkBytes'] ?? 0, counters['downlinkBytes'] ?? 0)} · $sessions'
        : '${l10n.packetsSummary(counters['packetsIn'] ?? 0, counters['packetsOut'] ?? 0)} · $sessions';
    final backend = switch (metrics['backend']) {
      null || 'none' => l10n.stateDisconnected,
      'xrayTun' || 'nativeTun2Proxy' => l10n.systemWideVpn,
      'xrayProxy' =>
        _settings.systemProxy ? l10n.systemProxy : l10n.localProxyOnly,
      final other => '$other',
    };
    final state = _connectionStateLabel(metrics['state']);
    return '${l10n.runtime}: $backend · $state\n$memory\n$activity';
  }

  Widget _homeContent() {
    final scheme = Theme.of(context).colorScheme;
    Widget monitoring() => Padding(
      padding: const EdgeInsets.all(24),
      child: ValueListenableBuilder(
        valueListenable: _metrics,
        builder: (context, metrics, _) => Text(
          _monitoringText(metrics),
          style: TextStyle(
            color: scheme.onSurfaceVariant,
            fontSize: 12,
            height: 1.5,
          ),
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
          icon: const Icon(CupertinoIcons.flag, size: 18),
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
            itemBuilder: (context, index) =>
                ElarniRowTicker(child: items[index]()),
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
                      itemBuilder: (context, index) =>
                          ElarniRowTicker(child: servers[index]()),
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
