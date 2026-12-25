import 'dart:async';
import 'dart:convert';

import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'elarni_widgets.dart';
import 'latest_request.dart';
import 'per_app_routing.dart' show perAppRuleName, rulePath, serverLabels;
import 'routing_explain.dart';
import 'routing_policy.dart';
import 'routing_rule_text.dart';
import 'strings.dart';
import 'tunnel_channel.dart';

export 'routing_explain.dart' show RuleAction;

/// The group's name, as the interface writes it.
String actionName(RuleAction action) => ruleActionName(action);

/// The group's prefix in a profile's keys: BlockSites, DirectIp.
String ruleKey(RuleAction action) => switch (action) {
  RuleAction.block => 'Block',
  RuleAction.direct => 'Direct',
  RuleAction.proxy => 'Proxy',
};

/// The rows of the Apps step: the listed [apps] grouped by [target], the
/// list's own default first ("routing" in Only selected, "direct" in Bypass
/// selected), then each other target in the order of its first app, and the
/// target of the apps outside the list last, marked [others]. A row with no
/// app is left out, all but the last, which holds All other apps.
List<({String target, List<String> apps, bool others})> appLanes(
  String mode,
  List<String> apps,
  String Function(String) target,
) {
  final bypass = mode == 'bypass';
  final lanes = <String, List<String>>{bypass ? 'direct' : 'routing': []};
  for (final app in apps) {
    (lanes[target(app)] ??= []).add(app);
  }
  final last = bypass ? 'routing' : 'direct';
  final outside = lanes.remove(last) ?? <String>[];
  return [
    for (final MapEntry(:key, :value) in lanes.entries)
      if (value.isNotEmpty) (target: key, apps: value, others: false),
    (target: last, apps: outside, others: true),
  ];
}

/// The line between the Apps and Rules steps: which apps go on to the rules,
/// from the names of the listed apps that follow the rules ([followers]) and
/// of those that do not ([leavers]); and, in Only selected, that other apps
/// do not.
({String lead, String? rest}) appForkText(
  String mode, {
  required List<String> followers,
  required List<String> leavers,
}) {
  if (mode == 'bypass') {
    return (
      lead: switch (leavers.length) {
        0 => l10n.routingForkAll,
        <= 3 => l10n.routingForkExcept(leavers.join(', ')),
        final count => l10n.routingForkExceptCount(count),
      },
      rest: null,
    );
  }
  if (followers.isEmpty) return (lead: l10n.routingForkNone, rest: null);
  return (
    lead: followers.length <= 3
        ? l10n.routingForkOnly(followers.length, followers.join(', '))
        : l10n.routingForkOnlyCount(followers.length),
    rest: l10n.routingForkOthersStop,
  );
}

/// The Routing page: the checks a connection passes, in the order Elarni
/// makes them, each with the way to change it.
/// What the menu beside the profile picker does to the profile shown.
enum ProfileAction {
  edit,
  json,
  details,
  refresh,
  share,
  export,
  duplicate,
  enable,
  disable,
  reset,
  delete,
}

class RoutingOverview extends StatefulWidget {
  const RoutingOverview({
    super.key,
    required this.settings,
    required this.desktopCore,
    this.linux = false,
    this.systemDnsNotice,
    required this.profiles,
    required this.assignedId,
    required this.subscriptionName,
    required this.servers,
    required this.enabled,
    required this.onEditNetworkRoutes,
    required this.onEditApps,
    required this.onEditProfile,
    this.onNewProfile,
    this.onCustomDns,
    required this.onAssign,
    required this.explain,
    this.files,
    this.checkSettle = const Duration(milliseconds: 150),
    this.viewedId,
    this.onView,
    this.onProfileAction,
    this.subscriptions = const {},
    this.usedBy = const {},
    this.serverCarriesUdp = true,
    this.serverRouting = false,
    this.serverRestDirect = false,
    this.notice,
    this.connected = false,
    this.policyGroups = const [],
    this.policyServers = const [],
    this.policyRevision,
    this.livePolicyGroups,
    this.runningSnapshotDiverged = false,
    this.directSources,
    this.strictKillSwitch,
    this.onSwitchToStandard,
    this.onSelectPolicyMember,
    this.onCheckPolicyGroup,
    this.onRefreshLiveGroups,
  });

  /// The settings as saved, with network route checkboxes flipped and not
  /// saved yet, and per-app routing as its tab shows it.
  final TunnelSettings settings;
  final bool desktopCore;
  final bool linux;

  /// Why the running tunnel's System DNS cannot ask the network (Windows
  /// VPN); null while it can.
  final String? systemDnsNotice;
  final List<RoutingProfile> profiles;

  /// The profile the chosen server's subscription uses, or null.
  final String? assignedId;

  /// The chosen server's subscription; null when no server is chosen.
  final String? subscriptionName;

  /// The servers per-app targets may name, as (ID, name, subscription name,
  /// protocol).
  final List<(String, String, String, String)> servers;

  /// Whether profiles can be assigned and edited; the steps' pages open
  /// either way.
  final bool enabled;
  final VoidCallback onEditNetworkRoutes, onEditApps;
  final void Function(RoutingProfile profile, {int section}) onEditProfile;

  /// New profile: asks for its name and adds it; `edit` opens its rules next.
  final void Function({bool edit})? onNewProfile;

  /// Opens Settings > DNS's Custom DNS, whose Save chooses it for every server.
  final VoidCallback? onCustomDns;

  /// Gives the chosen server's subscription a profile, turning it on when
  /// it is off.
  final ValueChanged<String?> onAssign;

  /// The profile the page shows when it is not the one [assignedId] names;
  /// null shows that one. [onView] picks it: looking does not assign; null
  /// goes back to what the subscription runs.
  final String? viewedId;
  final ValueChanged<String?>? onView;

  /// Does what the menu beside the picker was asked to the profile shown.
  final void Function(RoutingProfile profile, ProfileAction action)?
  onProfileAction;

  /// The subscriptions' names by ID, in their order: the picker lists the
  /// profiles of each under its name, then the others.
  final Map<String, String> subscriptions;

  /// The names of the subscriptions each profile is assigned to, by ID.
  final Map<String, List<String>> usedBy;

  /// Async explanation client backed by `elarni-domain`.
  final RoutingExplainClient explain;

  /// Original geofile paths for the shown profile; defaults to the active
  /// profile's [GeoFilePaths.fromProfile].
  final GeoFilePaths? files;

  /// Debounce before sending site/address checks; tests inject [Duration.zero].
  final Duration checkSettle;

  /// Whether the chosen server carries UDP; an HTTP server does not.
  final bool serverCarriesUdp;

  /// Whether the chosen server is a full Xray configuration: with no profile
  /// running, its own routing decides what the steps above do not.
  final bool serverRouting;

  /// Whether that configuration sends Direct what none of its rules takes.
  final bool serverRestDirect;

  /// What the page says over the steps about the kill switch, or null.
  final Widget? notice;

  /// Whether the tunnel is currently connected.
  final bool connected;

  /// Shared policy groups available in the catalog.
  final List<PolicyGroup> policyGroups;

  /// Secret-free server metadata passed to policy-aware Rust explain calls.
  final List<ExplainServerMeta> policyServers;

  /// Current catalog revision for catalog-level optimistic concurrency checks.
  final int? policyRevision;

  /// Strictly validated live runtime snapshot for policy groups.
  final LivePolicyGroupsSnapshot? livePolicyGroups;

  /// Whether the running tunnel is still using an older configuration snapshot.
  final bool runningSnapshotDiverged;

  /// Optional Rust `directSources` findings surfaced on the overview.
  final List<DirectSource>? directSources;

  /// Whether Kill Switch is Strict (`true`) vs Standard (`false`); defaults to
  /// `settings.killSwitchLevel == KillSwitchLevel.strict`.
  final bool? strictKillSwitch;
  final VoidCallback? onSwitchToStandard;

  /// Live manual group switch callback (concurrency-guarded on both catalog
  /// revision and live runtime manifest revision).
  final Future<void> Function(
    String groupId,
    String memberId, {
    required String session,
    required int expectedRevision,
    int? expectedLiveRevision,
    required int expectedGroupGeneration,
    required String requestId,
  })?
  onSelectPolicyMember;

  /// Live coalesced check callback for `fallback` / `url-test` groups.
  final Future<void> Function(
    String groupId, {
    required String session,
    required int expectedRevision,
    required int expectedGroupGeneration,
  })?
  onCheckPolicyGroup;

  /// Refreshes the live policy group snapshot without reconnecting.
  final Future<void> Function()? onRefreshLiveGroups;

  @override
  State<RoutingOverview> createState() => _RoutingOverviewState();
}

/// What the check field found, one answer: the first rule of the Apps list it
/// names; whether it is a word (an app or a service, not a site); the first
/// rule named like the word; where the site or address it names stops; and
/// the step the path stops at.
typedef _Found = ({
  String? app,
  bool word,
  bool pending,
  bool unreadable,
  bool siteErrorKept,
  ({RuleAction action, String rule})? named,
  ({PolicyRuleHit hit, String name})? policyNamed,
  ({int step, RoutingCheckData check})? site,
  ({int step, PolicyCheckData check})? policySite,
  int? step,
});

class _RoutingOverviewState extends State<RoutingOverview> {
  TunnelSettings get settings => widget.settings;
  bool get desktopCore => widget.desktopCore;
  String? get _systemDnsNotice {
    if (!desktopCore && settings.includeAllNetworks) return l10n.dnsSystemStrict;
    return widget.systemDnsNotice;
  }
  List<RoutingProfile> get profiles => widget.profiles;
  String? get assignedId => widget.assignedId;
  String? get subscriptionName => widget.subscriptionName;
  List<(String, String, String, String)> get servers => widget.servers;
  bool get enabled => widget.enabled;
  bool get serverCarriesUdp => widget.serverCarriesUdp;

  /// The site or address the path is checked for.
  final _check = TextEditingController();
  late final _overview = LatestRequest<RoutingOverviewData>(settle: Duration.zero)
    ..addListener(_onAsyncChanged);
  late final _policyOverview = LatestRequest<PolicyOverviewData>(
    settle: Duration.zero,
  )..addListener(_onAsyncChanged);
  late LatestRequest<RoutingCheckData> _checkRequest =
      LatestRequest<RoutingCheckData>(settle: widget.checkSettle)
        ..addListener(_onAsyncChanged);
  late LatestRequest<PolicyCheckData> _policyCheckRequest =
      LatestRequest<PolicyCheckData>(settle: widget.checkSettle)
        ..addListener(_onAsyncChanged);

  final _liveActionBusy = <String>{};
  final _liveGroupErrors = <String, String>{};
  var _liveRequestSeq = 0;

  bool get _usePolicyExplain => _active?.policy != null;

  bool get _usingPreviousConfig =>
      widget.runningSnapshotDiverged ||
      _policyOverview.value?.runtime?.usingPreviousConfig == true;

  bool get _hasOverviewError =>
      _usePolicyExplain ? _policyOverview.error != null : _overview.error != null;

  bool get _isOverviewPending =>
      _usePolicyExplain ? _policyOverview.pending : _overview.pending;

  // Picker rule counts learned from the client cache or completed overviews.
  final _pickerCounts = <(RoutingExplainClient, String), int>{};
  final _pickerRequested = <(RoutingExplainClient, String)>{};

  @override
  void initState() {
    super.initState();
    _syncOverview(notify: false);
    _syncPickerCounts();
  }

  @override
  void didUpdateWidget(RoutingOverview oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.checkSettle != oldWidget.checkSettle) {
      _checkRequest
        ..removeListener(_onAsyncChanged)
        ..dispose();
      _checkRequest = LatestRequest<RoutingCheckData>(settle: widget.checkSettle)
        ..addListener(_onAsyncChanged);
      _policyCheckRequest
        ..removeListener(_onAsyncChanged)
        ..dispose();
      _policyCheckRequest = LatestRequest<PolicyCheckData>(
        settle: widget.checkSettle,
      )..addListener(_onAsyncChanged);
    }
    _syncOverview(notify: false);
    _syncPickerCounts();
    _syncCheck(notify: false);
  }

  @override
  void dispose() {
    _overview
      ..removeListener(_onAsyncChanged)
      ..dispose();
    _policyOverview
      ..removeListener(_onAsyncChanged)
      ..dispose();
    _checkRequest
      ..removeListener(_onAsyncChanged)
      ..dispose();
    _policyCheckRequest
      ..removeListener(_onAsyncChanged)
      ..dispose();
    _check.dispose();
    super.dispose();
  }

  void _onAsyncChanged() {
    if (_active case final active?) {
      final count = _usePolicyExplain
          ? _policyOverview.value?.ruleCount
          : _overview.value?.ruleCount;
      if (count != null) {
        _pickerCounts[(widget.explain, active.json)] = count;
      }
    }
    if (mounted) setState(() {});
  }

  GeoFilePaths get _activeFiles => switch (_active) {
    final active? => widget.files ?? GeoFilePaths.fromProfile(active),
    null => GeoFilePaths.none,
  };

  Map<String, Object?>? get _runtimeExplainSnapshot =>
      widget.connected && !_viewing
      ? widget.livePolicyGroups?.explained(
          usingPreviousConfig: widget.runningSnapshotDiverged,
        )
      : null;

  Map<String, Object?> _policyExplainBasePayload(RoutingProfile active) =>
      policyRoutingOverviewPayload(
        profile: active.json,
        policy: active.policy?.toMap(),
        servers: widget.policyServers,
        groups: [for (final g in widget.policyGroups) g.toMap()],
        managedLists: {
          for (final MapEntry(:key, :value) in active.managedLists.entries)
            key: ManagedListInput.ready(
              domains: value,
              revision: active.managedRevisions[key],
            ),
        },
        files: _activeFiles,
        defaultProxy: DefaultProxyMeta(
          kind: _serverRouting
              ? DefaultProxyKind.providerProfile
              : DefaultProxyKind.node,
          carriesUdp: serverCarriesUdp,
        ),
        serverCarriesUdp: serverCarriesUdp,
        systemDnsUnavailable: _systemDnsNotice != null,
        runtimeSnapshot: _runtimeExplainSnapshot,
      );

  void _syncOverview({required bool notify}) {
    final active = _active;
    if (active == null) {
      _overview.clear(notify: notify);
      _policyOverview.clear(notify: notify);
      return;
    }
    final client = widget.explain, files = _activeFiles;
    if (active.policy != null) {
      _overview.clear(notify: false);
      final payload = _policyExplainBasePayload(active);
      final key = (
        client,
        client.cacheEpoch,
        active.id,
        active.json,
        active.policy,
        files,
        serverCarriesUdp,
        _systemDnsNotice != null,
        widget.policyGroups.length,
        widget.policyServers.length,
        payload.toString(),
      );
      final cached = client.peekPolicyOverview(payload);
      if (cached != null) {
        _pickerCounts[(client, active.json)] = cached.ruleCount;
        return _policyOverview.resolve(key, cached, notify: notify);
      }
      return _policyOverview.ask(
        key,
        () => client.policyRoutingOverview(payload),
        notify: notify,
      );
    }
    _policyOverview.clear(notify: false);
    final key = (client, client.cacheEpoch, active.json, files, serverCarriesUdp);
    final cached = client.peekOverview(
      profile: active.json, files: files, serverCarriesUdp: serverCarriesUdp,
    );
    if (cached != null) {
      _pickerCounts[(client, active.json)] = cached.ruleCount;
      return _overview.resolve(key, cached, notify: notify);
    }
    _overview.ask(
      key,
      () => client.routingOverview(
        profile: active.json, files: files, serverCarriesUdp: serverCarriesUdp,
      ),
      notify: notify,
    );
  }

  void _syncPickerCounts() {
    final client = widget.explain, activeJson = _active?.json;
    final current = {for (final p in profiles) (client, p.json)};
    _pickerCounts.removeWhere((k, _) => !current.contains(k));
    _pickerRequested.removeWhere((k) => !current.contains(k));
    for (final profile in profiles) {
      if (profile.json == activeJson) continue;
      final key = (client, profile.json);
      if (_pickerCounts.containsKey(key) || _pickerRequested.contains(key)) continue;
      final cached = client.peekOverview(profile: profile.json, files: GeoFilePaths.none);
      if (cached != null) {
        _pickerCounts[key] = cached.ruleCount;
        continue;
      }
      _pickerRequested.add(key);
      final json = profile.json;
      unawaited(
        client.routingOverview(profile: json, files: GeoFilePaths.none).then(
          (overview) {
            if (mounted && identical(widget.explain, client) &&
                profiles.any((p) => p.json == json) &&
                _pickerCounts[key] != overview.ruleCount) {
              setState(() => _pickerCounts[key] = overview.ruleCount);
            }
          },
          onError: (Object _, StackTrace _) {},
        ),
      );
    }
  }

  int? _ruleCountOf(RoutingProfile profile) {
    if (_active case final active?
        when active.json == profile.json && _overview.value != null) {
      return _overview.value!.ruleCount;
    }
    final key = (widget.explain, profile.json);
    return _pickerCounts[key] ??
        switch (widget.explain.peekOverview(profile: profile.json, files: GeoFilePaths.none)) {
          final cached? => _pickerCounts[key] = cached.ruleCount,
          null => null,
        };
  }

  void _syncCheck({required bool notify}) {
    final text = _check.text.trim();
    final app = text.isEmpty ? null : _namedApps(text).firstOrNull;
    final word = !RegExp(r'[.:/\\]').hasMatch(text);
    final listed = settings.xrayTunEnabled && app != null && _appTarget(app) != 'routing';
    if (text.isEmpty || word || listed) {
      _checkRequest.clear(notify: notify);
      _policyCheckRequest.clear(notify: notify);
      return;
    }
    final client = widget.explain, active = _active, profile = active?.json, files = _activeFiles;
    if (desktopCore && !settings.xrayTunEnabled) {
      if (active?.policy != null) {
        _checkRequest.clear(notify: false);
        final payload = {
          ..._policyExplainBasePayload(active!),
          'target': text,
        };
        final key = (client, client.cacheEpoch, text, null, payload.toString());
        final cached = client.peekPolicyCheck(payload);
        if (cached != null) return _policyCheckRequest.resolve(key, cached, notify: notify);
        return _policyCheckRequest.ask(
          key,
          () => client.policyRoutingCheck(payload),
          notify: notify,
        );
      }
      _policyCheckRequest.clear(notify: false);
      final key = (client, client.cacheEpoch, profile, files, text, null);
      final cached = client.peekCheck(profile: profile, files: files, target: text);
      if (cached != null) return _checkRequest.resolve(key, cached, notify: notify);
      return _checkRequest.ask(
        key,
        () => client.routingCheck(profile: profile, files: files, target: text),
        notify: notify,
      );
    }
    final platform = desktopCore ? (widget.linux ? 'linux' : 'windows') : 'macos';
    final included = settings.includedRoutes;
    final excluded = settings.excludedRoutes;
    final includeAll = settings.includeAllNetworks;
    final blockWithoutVpn = settings.blockWithoutVPN;
    final hideVpnIcon = settings.hideVPNIcon;
    final routeKey = jsonEncode(
      routePlanPayload(
        platform: platform,
        includedRoutes: included,
        excludedRoutes: excluded,
        includeAllNetworks: includeAll,
        blockWithoutVpn: blockWithoutVpn,
        hideVpnIcon: hideVpnIcon,
      ),
    );
    final cachedPlan = client.peekRoutePlan(
      platform: platform,
      includedRoutes: included,
      excludedRoutes: excluded,
      includeAllNetworks: includeAll,
      blockWithoutVpn: blockWithoutVpn,
      hideVpnIcon: hideVpnIcon,
    );
    if (active?.policy != null) {
      _checkRequest.clear(notify: false);
      final basePayload = _policyExplainBasePayload(active!);
      final key = (client, client.cacheEpoch, text, routeKey, basePayload.toString());
      if (cachedPlan != null) {
        final routes = cachedPlan.ok ? cachedPlan.preview : null;
        final payload = {
          ...basePayload,
          'target': text,
          if (routes != null) 'routes': routes.toMap(),
        };
        final cached = client.peekPolicyCheck(payload);
        if (cached != null) return _policyCheckRequest.resolve(key, cached, notify: notify);
        return _policyCheckRequest.ask(
          key,
          () => client.policyRoutingCheck(payload),
          notify: notify,
        );
      }
      return _policyCheckRequest.ask(
        key,
        () async {
          final plan = await client.routePlan(
            platform: platform,
            includedRoutes: included,
            excludedRoutes: excluded,
            includeAllNetworks: includeAll,
            blockWithoutVpn: blockWithoutVpn,
            hideVpnIcon: hideVpnIcon,
          );
          final routes = plan.ok ? plan.preview : null;
          return client.policyRoutingCheck({
            ...basePayload,
            'target': text,
            if (routes != null) 'routes': routes.toMap(),
          });
        },
        notify: notify,
      );
    }
    _policyCheckRequest.clear(notify: false);
    final key = (client, client.cacheEpoch, profile, files, text, routeKey);
    if (cachedPlan != null) {
      final routes = cachedPlan.ok ? cachedPlan.preview : null;
      final cached = client.peekCheck(
        profile: profile,
        files: files,
        target: text,
        routes: routes,
      );
      if (cached != null) return _checkRequest.resolve(key, cached, notify: notify);
      return _checkRequest.ask(
        key,
        () => client.routingCheck(
          profile: profile,
          files: files,
          target: text,
          routes: routes,
        ),
        notify: notify,
      );
    }
    _checkRequest.ask(
      key,
      () async {
        final plan = await client.routePlan(
          platform: platform,
          includedRoutes: included,
          excludedRoutes: excluded,
          includeAllNetworks: includeAll,
          blockWithoutVpn: blockWithoutVpn,
          hideVpnIcon: hideVpnIcon,
        );
        return client.routingCheck(
          profile: profile,
          files: files,
          target: text,
          routes: plan.ok ? plan.preview : null,
        );
      },
      notify: notify,
    );
  }

  RoutingProfile? get _assigned =>
      profiles.where((profile) => profile.id == assignedId).firstOrNull;

  /// The profile on the page: the one picked to look at, else the one the
  /// chosen server's subscription runs.
  RoutingProfile? get _shown =>
      profiles.where((profile) => profile.id == widget.viewedId).firstOrNull ??
      _assigned;

  /// Whether the page shows a profile the subscription does not run.
  bool get _viewing =>
      subscriptionName != null && _shown != null && _shown!.id != assignedId;

  RoutingProfile? get _active => switch (_shown) {
    final profile? when profile.enabled => profile,
    _ => null,
  };

  /// Whether the chosen server is a full Xray configuration whose own routing
  /// graph decides any connection delegated to Proxy (with or without a
  /// profile running).
  bool get _serverRouting => widget.serverRouting;

  /// Tag for [action]: when the chosen server is a full Xray configuration,
  /// Proxy delegates into its own routing graph instead of guaranteeing a
  /// proxy hop; explicit Block and Direct still apply as shown.
  Widget _outcomeTag(RuleAction action, {Key? serverKey}) =>
      _serverRouting && action == RuleAction.proxy
      ? _Chip(key: serverKey, label: l10n.routingServerRules)
      : RuleOutcome(action);

  @override
  Widget build(BuildContext context) {
    final active = _active;
    final shown = _shown;
    final noProfiles = profiles.isEmpty;
    final profileInactive = active == null;
    final overview = active == null || _usePolicyExplain ? null : _overview.value;
    final policyOverview = active == null || !_usePolicyExplain
        ? null
        : _policyOverview.value;
    final found = _find(overview, policyOverview);
    final step = found?.step;
    final app = found?.app;
    // An app the list does not have stops at Other apps.
    final others = step == 2 && app == null;
    // While the Apps list is in use the path forks after it: steps 3 and 4
    // are only for the apps that go on.
    final listed = settings.xrayTunEnabled && _appList;
    final serverDecidesRest = _usePolicyExplain && policyOverview != null
        ? policyOverview.fallback.kind == ExplainTargetKind.proxy &&
              (policyOverview.fallback.defaultProxyKind ==
                      DefaultProxyKind.providerProfile ||
                  _serverRouting)
        : _serverRouting && (overview == null || overview.proxyFallback);
    final serverRestDirect = widget.serverRestDirect && serverDecidesRest;
    final hasAnyOverview = _usePolicyExplain
        ? policyOverview != null
        : overview != null;
    final path = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        AnimatedOpacity(
          opacity: noProfiles && _check.text.trim().isEmpty ? _Card.faded : 1,
          duration: _Card.fading,
          child: _checkField(context, overview, policyOverview, found),
        ),
        ?_liveGroupsSection(context, policyOverview),
        _Step(
          key: const Key('routing-step-network'),
          number: 1,
          stop: step == 1,
          dim: step != null ? step != 1 : noProfiles,
          title: l10n.networkRoutes,
          help: l10n.networkRoutesHelp,
          onEdit: widget.onEditNetworkRoutes,
          editKey: const Key('routing-edit-network'),
          showEdit: true,
          children: [_networkRoutes(context)],
        ),
        _Step(
          key: const Key('routing-step-apps'),
          number: 2,
          stop: step == 2,
          // The app the check names is marked in it.
          dim: step != null ? step != 2 && app == null : noProfiles,
          title: l10n.routingStepApps,
          badge: listed ? _appsMode(context) : null,
          accent: listed,
          onEdit: widget.onEditApps,
          editKey: const Key('routing-edit-apps'),
          showEdit: true,
          children: [
            _apps(context, [if (app != null) app], others: others),
          ],
        ),
        if (listed) _appFork(dim: step == 1 || step == 2),
        _Step(
          key: const Key('routing-step-rules'),
          number: 3,
          stop: step == 3,
          dim: step != null ? step != 3 : profileInactive,
          accent: listed,
          title: l10n.routingStepRules,
          subtitle: subscriptionName == null || _viewing
              ? null
              : l10n.routingForSubscription(subscriptionName!),
          // A turned-off profile can still be edited before it is turned on;
          // with none shown, the rules are a new profile's, named first.
          onEdit: !enabled
              ? null
              : shown != null
              ? () => widget.onEditProfile(shown)
              : switch (widget.onNewProfile) {
                  final create? => () => create(edit: true),
                  null => null,
                },
          editKey: const Key('routing-edit-rules'),
          showEdit: shown != null || widget.onNewProfile != null,
          children: _usePolicyExplain
              ? _policyRules(context, policyOverview, found)
              : _rules(
                  context,
                  overview,
                  step == 3 ? _marked(found!) : const {},
                ),
        ),
        _Step(
          key: const Key('routing-step-other'),
          number: 4,
          stop: step == 4,
          dim: step != null ? step != 4 : profileInactive,
          title: l10n.routingStepOther,
          accent: listed,
          last: true,
          compact: true,
          trailing: active != null && !hasAnyOverview
              ? null
              : serverRestDirect
              ? const RuleOutcome(RuleAction.direct)
              : _usePolicyExplain && policyOverview != null
              ? _explainTargetTag(
                  context,
                  policyOverview.fallback,
                  serverKey: const Key('routing-server-rules'),
                )
              : _outcomeTag(
                  overview == null || overview.proxyFallback
                      ? RuleAction.proxy
                      : RuleAction.direct,
                  serverKey: const Key('routing-server-rules'),
                ),
          children: [
            if (active != null && !hasAnyOverview)
              Text(
                _isOverviewPending ? l10n.checkReading : l10n.checkUnreadable,
                style: _subtle(context),
              )
            else if (serverRestDirect)
              Text(
                l10n.routingServerRules,
                key: const Key('routing-server-rules'),
                style: _subtle(context),
              ),
          ],
        ),
      ],
    );
    final side = _dns(
      active,
      overview,
      policyOverview,
      dim: profileInactive || step != null,
    );
    return LayoutBuilder(
      builder: (context, constraints) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (profiles.isEmpty)
            _noProfiles(context)
          else ...[
            _profileBar(context),
            ?_problemNote(context),
            ?_viewingStrip(context),
          ],
          ?_divergedBanner(context),
          if (widget.notice case final notice?)
            Padding(padding: const EdgeInsets.only(top: 10), child: notice)
          else
            ?_directSourcesBanner(context),
          const SizedBox(height: 16),
          if (constraints.maxWidth >= 760)
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(child: path),
                const SizedBox(width: 16),
                SizedBox(width: 280, child: side),
              ],
            )
          else ...[
            path,
            const SizedBox(height: 4),
            side,
          ],
        ],
      ),
    );
  }

  Widget _networkRoutes(BuildContext context) {
    if (desktopCore && !settings.xrayTunEnabled) {
      return Text(
        l10n.networkRoutesInMode(l10n.systemWideVpn),
        style: _subtle(context),
      );
    }
    final all =
        settings.includeAllNetworks ||
        settings.blockWithoutVPN ||
        settings.includedRoutes.toSet().containsAll(['0.0.0.0/0', '::/0']);
    if (all && settings.excludedRoutes.isEmpty) {
      return Text(l10n.networkRoutesAll, style: _subtle(context));
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          '${l10n.includedRoutes}: '
          '${all ? l10n.networkRoutesAllAddresses : _join(settings.includedRoutes)}',
          style: _subtle(context),
        ),
        Text(
          '${l10n.excludedRoutes}: '
          '${settings.excludedRoutes.isEmpty ? l10n.none : _join(settings.excludedRoutes)}',
          style: _subtle(context),
        ),
      ],
    );
  }

  /// What the check field holds, as one answer: the step the path stops at
  /// is 2 for the first listed app it names when that app has a route of its
  /// own, else the site's. A word without a dot is an app or a service, not
  /// a site: a connection never names a host "telegram", and the rules would
  /// answer for that name alone. It stops at step 3 when a rule is named like
  /// it. Null when the field is empty.
  _Found? _find(
    RoutingOverviewData? overview,
    PolicyOverviewData? policyOverview,
  ) {
    final text = _check.text.trim();
    if (text.isEmpty) return null;
    final app = _namedApps(text).firstOrNull;
    final word = !RegExp(r'[.:/\\]').hasMatch(text);
    final tun = settings.xrayTunEnabled;
    _Found found({
      bool pending = false,
      bool unreadable = false,
      bool siteErrorKept = false,
      ({RuleAction action, String rule})? named,
      ({PolicyRuleHit hit, String name})? policyNamed,
      ({int step, RoutingCheckData check})? site,
      ({int step, PolicyCheckData check})? policySite,
      int? step,
    }) => (
      app: app,
      word: word,
      pending: pending,
      unreadable: unreadable,
      siteErrorKept: siteErrorKept,
      named: named,
      policyNamed: policyNamed,
      site: site,
      policySite: policySite,
      step: step,
    );
    // Prioritize an explicit Step-2 Per-App target verdict over site-overview
    // errors while keeping any site-overview error visible.
    if (tun && app != null && _appTarget(app) != 'routing') {
      return found(step: 2, siteErrorKept: _active != null && _hasOverviewError);
    }
    if (word) {
      if (_active != null && _isOverviewPending) {
        if (tun && app != null) return found(step: 2);
        return found(pending: true);
      }
      if (_active != null && _hasOverviewError) {
        // Explicit Step-2 Per-App verdict (including apps set to follow rules
        // or unlisted apps in proxyOnly mode) stays visible alongside site error.
        if (tun && app != null) return found(siteErrorKept: true);
        if (tun && _appList && settings.perAppMode == 'proxyOnly') {
          return found(step: 2, siteErrorKept: true);
        }
        return found(unreadable: true);
      }
      final named = _namedRule(overview, text);
      final policyNamed = _namedPolicyRule(policyOverview, text);
      final anyNamed = named != null || policyNamed != null;
      // Only listed apps use the VPN: other apps go directly.
      final otherApp =
          tun && app == null && !anyNamed && _appList && settings.perAppMode == 'proxyOnly';
      return found(
        named: named,
        policyNamed: policyNamed,
        step: otherApp ? 2 : anyNamed ? 3 : null,
      );
    }
    if (_usePolicyExplain) {
      if (_policyCheckRequest.pending) return found(pending: true);
      if (_policyCheckRequest.error != null) return found(unreadable: true);
      final check = _policyCheckRequest.value;
      if (check == null || check.target == null) return found();
      final step = check.outsideVpn ? 1 : check.hit == null ? 4 : 3;
      return found(policySite: (step: step, check: check), step: step);
    }
    if (_checkRequest.pending) return found(pending: true);
    if (_checkRequest.error != null) return found(unreadable: true);
    final check = _checkRequest.value;
    if (check == null || check.target == null) return found();
    final step = check.outsideVpn ? 1 : check.hit == null ? 4 : 3;
    return found(site: (step: step, check: check), step: step);
  }

  /// The first rule of [overview] whose name or value holds [word]: a list's
  /// code or name ("telegram", "YouTube"), or a site ("tiktok.com"), in the
  /// order the groups are checked. Inverted rules name what they leave out.
  ({RuleAction action, String rule})? _namedRule(
    RoutingOverviewData? overview,
    String word,
  ) {
    if (overview == null) return null;
    final query = word.toLowerCase();
    for (final group in overview.groups) {
      for (final rule in group.rules) {
        if (_isNamed(rule, query)) {
          return (action: group.action, rule: rule.text);
        }
      }
    }
    // Downloaded lists come after every rule above.
    for (final list in overview.managed) {
      if (managedListName(list.url).toLowerCase().contains(query)) {
        return (action: list.action, rule: list.url);
      }
    }
    return null;
  }

  static final _rulePrefix = RegExp(
    r'^(geosite|geoip|domain|full|keyword|regexp|ext:[^:]*):',
    caseSensitive: false,
  );

  static bool _isNamed(RuleView rule, String query) =>
      !rule.inverted &&
      (rule.text.replaceFirst(_rulePrefix, '').toLowerCase().contains(query) ||
          ruleViewName(rule).toLowerCase().contains(query));

  /// [_namedRule] for a profile with per-rule targets, where the downloaded
  /// lists have places of their own among the rules.
  ({PolicyRuleHit hit, String name})? _namedPolicyRule(
    PolicyOverviewData? overview,
    String word,
  ) {
    if (overview == null) return null;
    final query = word.toLowerCase();
    for (final rule in overview.rules) {
      for (final matcher in rule.matchers) {
        final view = matcher.toRuleView();
        if (_isNamed(view, query)) {
          return (
            hit: PolicyRuleHit(
              ruleId: rule.id,
              origin: rule.origin,
              target: rule.target,
              field: matcher.field,
              matcher: matcher.text,
              normalizedMatcher: matcher.normalized,
            ),
            name: ruleViewName(view),
          );
        }
      }
      if (rule.origin.url case final url?
          when managedListName(url).toLowerCase().contains(query)) {
        return (
          hit: PolicyRuleHit(
            ruleId: rule.id,
            origin: rule.origin,
            target: rule.target,
            field: RuleField.sites,
            matcher: url,
            normalizedMatcher: url,
          ),
          name: managedListName(url),
        );
      }
    }
    return null;
  }

  /// The rule the path marks: the one a site stops at, or the one named like
  /// a word.
  Map<RuleAction, Set<String>> _marked(_Found found) => {
    if (found.named case final named?) named.action: {named.rule},
    if (found.site?.check.hit case final hit?) hit.action: {hit.rule},
  };

  /// Whether per-app routing has a list of apps, in use or not.
  bool get _appList =>
      (settings.perAppMode == 'bypass' || settings.perAppMode == 'proxyOnly') &&
      settings.perAppProcesses.isNotEmpty;

  /// The rules of the Apps list that [text] names: by the app's name or
  /// file, or, when it holds a slash, by its path.
  List<String> _namedApps(String text) {
    if (!_appList) return const [];
    String plain(String value) => value.toLowerCase().replaceAll('\\', '/');
    final query = plain(text);
    final byPath = query.contains('/');
    return [
      for (final rule in settings.perAppProcesses)
        if (byPath
            ? plain(rulePath(rule)).contains(query)
            : [
                perAppRuleName(rule),
                rulePath(rule)
                    .split(RegExp(r'[/\\]'))
                    .lastWhere((part) => part.isNotEmpty, orElse: () => rule),
              ].any((name) => name.toLowerCase().contains(query)))
          rule,
    ];
  }

  /// Where the Apps list sends [rule]'s connections: "direct", "block",
  /// "routing", "node:<id>" or "proxy:<url>".
  String _appTarget(String rule) => switch (settings.perAppTargets[rule]) {
    final value? when value.isNotEmpty => value,
    _ => settings.perAppMode == 'bypass' ? 'direct' : 'routing',
  };

  /// A target's words, as an app's chip shows them.
  String _targetLabel(String value) => switch (value) {
    'direct' => l10n.targetDirect,
    'block' => l10n.targetBlock,
    'routing' => l10n.targetFollowRouting,
    final value when value.startsWith('proxy:') => l10n.targetLocalProxy(
      Uri.tryParse(value.substring(6))?.authority ?? value.substring(6),
    ),
    // A chip names the server alone: "Discord.exe · DE-1".
    final value when value.startsWith('node:') =>
      serverLabels(servers)[value.substring(5)] ?? l10n.targetMissingServer,
    _ => value,
  };

  /// A target as a tag: Direct and Block as the rules show them; a server or
  /// a local proxy by its name, in the proxy colours.
  Widget _targetTag(BuildContext context, String target) {
    if (target == 'direct') return const RuleOutcome(RuleAction.direct);
    if (target == 'block') return const RuleOutcome(RuleAction.block);
    final scheme = Theme.of(context).colorScheme;
    return _Tag(
      label: _targetLabel(target),
      icon: CupertinoIcons.lock,
      background: scheme.primaryContainer,
      foreground: scheme.onPrimaryContainer,
    );
  }

  /// The field above the path that checks a site, an address or an app, and
  /// where the path stops for it.
  Widget _checkField(
    BuildContext context,
    RoutingOverviewData? overview,
    PolicyOverviewData? policyOverview,
    _Found? found,
  ) {
    final stop = found?.site;
    final policyStop = found?.policySite;
    final subtle = _subtle(context).copyWith(fontSize: 12.5);
    final text = _check.text.trim();
    void clear() => setState(() {
      _check.clear();
      _syncCheck(notify: false);
    });
    final check = stop?.check;
    final policyCheck = policyStop?.check;
    final tun = settings.xrayTunEnabled;
    // Whether earlier rules take all of the named rule, not some; null when
    // they take none.
    final policyNamed = found?.policyNamed?.hit;
    final namedTaken = policyNamed != null
        ? policyOverview
              ?.overlapFor(
                policyNamed.ruleId,
                policyNamed.field,
                policyNamed.normalizedMatcher,
              )
              ?.never
        : found?.named == null
        ? null
        : overview?.overlap(found!.named!.action, found.named!.rule)?.never;
    final hasCustomPerAppTargets =
        tun &&
        _appList &&
        settings.perAppProcesses.any((p) => _appTarget(p) != 'routing');
    // The check gives one answer with one tag: where the path stops.
    final lines = <Widget>[
      if (found?.app case final app? when !tun)
        Text(
          desktopCore
              ? l10n.checkAppOff(perAppRuleName(app), l10n.systemWideVpn)
              : l10n.perAppNeedsXrayTun,
          style: subtle,
        ),
      if (found != null) ?_answer(context, found, overview, policyOverview, subtle),
      if (found != null && found.siteErrorKept)
        Text(
          l10n.policyCheckSiteErrorKept,
          key: const Key('routing-check-site-error'),
          style: subtle.copyWith(
            color: ElarniPalette.danger.of(Theme.of(context).brightness),
          ),
        ),
      if (namedTaken != null)
        Text(
          namedTaken
              ? l10n.checkNamedRuleOverridden
              : l10n.checkNamedRulePartial,
          style: subtle,
        ),
      if (found != null &&
          found.word &&
          !found.pending &&
          !found.unreadable &&
          found.step == null)
        Text(l10n.checkAppTypeSite, style: subtle),
      // Policy-aware check details (blocked reason, overlaps, unchecked, DNS).
      if (policyCheck != null && !policyCheck.outsideVpn)
        ..._policyCheckDetails(context, policyCheck, policyOverview, subtle),
      // Legacy check details.
      if (check != null && !check.outsideVpn) ...[
        if (check.note case final note?)
          Text(
            note == CheckNote.addressNext
                ? l10n.checkAddressNext
                : l10n.checkAddressFirst,
            style: subtle,
          ),
        if (check.unchecked.isNotEmpty)
          Text(
            l10n.checkUnchecked(
              check.unchecked
                  .map((rule) => overviewRuleName(overview, rule))
                  .join(', '),
            ),
            style: subtle,
          ),
        // How the name is looked up, apart from where it goes; Settings'
        // own DNS replaces the profile's.
        if (check.dns case final dns? when dns.fixed != null || (settings.useDNSFromJSON && dns.resolvers.isNotEmpty))
          Text(
            checkDnsText(dns, overview?.dns, systemDnsUnavailable: _systemDnsNotice != null),
            key: const Key('routing-check-dns'),
            style: subtle,
          ),
      ],
      if ((stop != null && stop.step != 1 ||
              policyStop != null && policyStop.step != 1 ||
              (found?.named ?? found?.policyNamed) != null &&
                  found?.app == null) &&
          tun &&
          _appList) ...[
        if (settings.perAppMode == 'proxyOnly')
          Text(
            hasCustomPerAppTargets
                ? l10n.policyCheckPerAppOverlapProxyOnly
                : l10n.checkOnlyListedApps,
            key: const Key('routing-check-per-app-overlap'),
            style: subtle,
          )
        else if (hasCustomPerAppTargets)
          Text(
            l10n.policyCheckPerAppOverlapBypass,
            key: const Key('routing-check-per-app-overlap'),
            style: subtle,
          ),
      ],
    ];
    return Padding(
      padding: const EdgeInsetsDirectional.only(
        start: _Step._number + _Step._gap,
        bottom: 12,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          CallbackShortcuts(
            bindings: {const SingleActivator(LogicalKeyboardKey.escape): clear},
            child: TextField(
              key: const Key('routing-check'),
              controller: _check,
              decoration: InputDecoration(
                hintText: l10n.routingCheckHintApps,
                prefixIcon: const Icon(CupertinoIcons.search, size: 18),
                prefixIconConstraints: const BoxConstraints(
                  minWidth: 36,
                  minHeight: 36,
                ),
                suffixIcon: text.isEmpty
                    ? null
                    : IconButton(
                        key: const Key('routing-check-clear'),
                        tooltip: l10n.clearCheck,
                        iconSize: 16,
                        onPressed: clear,
                        icon: const Icon(CupertinoIcons.xmark),
                      ),
              ),
              onChanged: (_) => setState(() => _syncCheck(notify: false)),
            ),
          ),
          if (lines.isNotEmpty)
            Container(
              key: const Key('routing-check-box'),
              margin: const EdgeInsets.only(top: 8),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.surfaceContainerLow,
                borderRadius: BorderRadius.circular(10),
              ),
              child: DefaultTextStyle.merge(
                style: const TextStyle(fontSize: 13, height: 1.4),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 3,
                  children: lines,
                ),
              ),
            ),
        ],
      ),
    );
  }

  /// The check's answer: where the path stops for what [found] names, as
  /// one line with one tag, or what it found when nothing stops it. Null
  /// when the line above already says it all.
  Widget? _answer(
    BuildContext context,
    _Found found,
    RoutingOverviewData? overview,
    PolicyOverviewData? policyOverview,
    TextStyle subtle,
  ) {
    const key = Key('routing-check-result');
    // The tag sits in the line, so a long rule name runs on after it.
    Widget stops(
      int step,
      Widget? tag,
      String rest, {
      bool uncertain = false,
      String? lead,
    }) => Text.rich(
      key: key,
      TextSpan(
        children: [
          TextSpan(
            text:
                '${lead ?? (uncertain ? l10n.checkMayStopAt(step) : l10n.checkStopsAt(step))} ',
          ),
          if (tag != null) ...[
            WidgetSpan(alignment: PlaceholderAlignment.middle, child: tag),
            const TextSpan(text: ' '),
          ],
          TextSpan(text: rest),
        ],
      ),
    );
    if (found.pending) return Text(l10n.checkReading, style: subtle);
    if (found.unreadable) return Text(l10n.checkUnreadable, style: subtle);
    final text = _check.text.trim();
    final app = found.app;
    final tun = settings.xrayTunEnabled;
    if (found.step == 2) {
      return app == null
          ? stops(
              2,
              _targetTag(context, 'direct'),
              l10n.checkNotListedOwn(text),
            )
          : stops(
              2,
              _targetTag(context, _appTarget(app)),
              l10n.checkAppListed(perAppRuleName(app)),
            );
    }
    if (found.named case final named?) {
      // A word search finds a rule by name rather than simulating a specific
      // host connection; earlier rules may still override some or all of it.
      return stops(
        3,
        _outcomeTag(named.action),
        '${overviewRuleName(overview, named.rule, action: named.action)}.',
        lead: l10n.checkNamedRule(3),
      );
    }
    if (found.policyNamed case (:final hit, :final name)) {
      return stops(
        3,
        _explainTargetTag(context, hit.target),
        '$name.',
        lead: l10n.checkNamedRule(3),
      );
    }
    if (found.policySite case final stop?) {
      if (stop.step == 1) return stops(1, null, l10n.checkOutsideVpn);
      final decision = stop.check.decision;
      final hit = stop.check.hit;
      final target = decision?.target ?? hit?.target ?? policyOverview?.fallback;
      final tag = target == null ? null : _explainTargetTag(context, target);
      final providerHandled =
          target?.kind == ExplainTargetKind.proxy &&
          (target?.defaultProxyKind == DefaultProxyKind.providerProfile ||
              _serverRouting);
      final rest = hit == null
          ? (providerHandled ? '' : l10n.checkStopsNoRule)
          : '${l10n.checkBy(hit.matcher)}.';
      return stops(stop.step, tag, rest, uncertain: stop.check.uncertain);
    }
    if (found.site case final stop?) {
      if (stop.step == 1) return stops(1, null, l10n.checkOutsideVpn);
      final hit = stop.check.hit;
      final fallback = overview == null || overview.proxyFallback
          ? RuleAction.proxy
          : RuleAction.direct;
      final action = stop.check.action ?? hit?.action ?? fallback;
      final providerHandled = _serverRouting && action == RuleAction.proxy;
      return stops(
        stop.step,
        _outcomeTag(action),
        hit == null
            ? (providerHandled ? '' : l10n.checkStopsNoRule)
            : '${l10n.checkBy(overviewRuleName(overview, hit.rule, action: hit.action))}.',
        uncertain: stop.check.uncertain,
      );
    }
    // A listed app outside the VPN mode is named in the line above.
    if (app != null) {
      return tun
          ? Text(key: key, l10n.checkAppFollows(perAppRuleName(app)))
          : null;
    }
    if (found.word) {
      return Text(
        key: key,
        tun && _appList
            ? l10n.checkNothingNamed(text)
            : l10n.checkNoNamedRules(text),
      );
    }
    return Text(
      _appList ? l10n.checkInvalidApps : l10n.checkInvalid,
      style: subtle,
    );
  }

  static String _join(List<String> items) => items.length <= 3
      ? items.join(', ')
      : l10n.routingMore(items.take(2).join(', '), items.length - 2);

  Widget _apps(
    BuildContext context,
    List<String> marked, {
    bool others = false,
  }) {
    if (!settings.xrayTunEnabled) {
      return Text(
        desktopCore
            ? l10n.perAppNeedsVpnMode(l10n.systemWideVpn)
            : l10n.perAppNeedsXrayTun,
        style: _subtle(context),
      );
    }
    final mode = settings.perAppMode;
    if (mode != 'bypass' && mode != 'proxyOnly' ||
        settings.perAppProcesses.isEmpty) {
      return Text(l10n.perAppAllFollowRules, style: _subtle(context));
    }
    // A row per target, as the rules step has a row per action.
    const shown = 6;
    final scheme = Theme.of(context).colorScheme;
    final lanes = appLanes(mode, settings.perAppProcesses, _appTarget);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (final (index, lane) in lanes.indexed) ...[
          if (index > 0) const Divider(height: 1),
          Padding(
            key: ValueKey('routing-apps-lane:${lane.target}'),
            padding: const EdgeInsets.symmetric(vertical: 8),
            child: _TagRow(
              // Wide enough for By the rules, so the rows' chips line up;
              // a server's long name is cut short and said in a tooltip.
              minTag: 128,
              maxTag: 220,
              tag: lane.target == 'routing'
                  ? _Tag(
                      label: l10n.routingByRules,
                      icon: CupertinoIcons.arrow_down,
                      background: scheme.surfaceContainerHighest,
                      foreground: scheme.onSurface,
                    )
                  : Tooltip(
                      message: _targetLabel(lane.target),
                      child: _targetTag(context, lane.target),
                    ),
              chips: [
                for (final rule in lane.apps.take(shown))
                  _Chip(
                    key: ValueKey('routing-overview-app:$rule'),
                    label: perAppRuleName(rule),
                    tooltip: rule,
                    ring: marked.contains(rule),
                    wrap: true,
                  ),
                if (lane.apps.length > shown)
                  _Chip(
                    key: ValueKey('routing-apps-more:${lane.target}'),
                    label: l10n.routingMoreApps(lane.apps.length - shown),
                    tooltip: lane.apps
                        .skip(shown)
                        .take(40)
                        .map(perAppRuleName)
                        .join('\n'),
                    ring: lane.apps.skip(shown).any(marked.contains),
                    wrap: true,
                  ),
                if (lane.others)
                  _Chip(
                    key: const Key('routing-overview-other-apps'),
                    label: l10n.allOtherApps,
                    ring: others,
                    wrap: true,
                  ),
              ],
            ),
          ),
        ],
      ],
    );
  }

  /// Beside the Apps step's title while its list is in use: the mode, and
  /// how many apps the list names.
  Widget _appsMode(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final mode = settings.perAppMode == 'bypass'
        ? l10n.perAppBypassSelected
        : l10n.perAppOnlySelected;
    return _Tag(
      key: const Key('routing-apps-mode'),
      label: '$mode · ${settings.perAppProcesses.length}',
      icon: CupertinoIcons.circle_fill,
      background: scheme.primary.withValues(alpha: 0.16),
      foreground: scheme.primary,
    );
  }

  /// The fork after the Apps step: which apps go on to the rules.
  Widget _appFork({required bool dim}) {
    final apps = settings.perAppProcesses;
    final (:lead, :rest) = appForkText(
      settings.perAppMode,
      followers: [
        for (final rule in apps)
          if (_appTarget(rule) == 'routing') perAppRuleName(rule),
      ],
      leavers: [
        for (final rule in apps)
          if (_appTarget(rule) != 'routing') perAppRuleName(rule),
      ],
    );
    return _AppFork(
      key: const Key('routing-apps-fork'),
      lead: lead,
      rest: rest,
      dim: dim,
    );
  }

  /// No profile yet: where one comes from, in place of the picker.
  Widget _noProfiles(BuildContext context) => Row(
    key: const Key('routing-no-profiles'),
    children: [
      Icon(
        CupertinoIcons.arrow_branch,
        size: 20,
        color: Theme.of(context).colorScheme.onSurfaceVariant,
      ),
      const SizedBox(width: 12),
      Expanded(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              l10n.noRoutingProfiles,
              style: const TextStyle(fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 2),
            Text(l10n.routingEmptyHelp, style: _subtle(context)),
          ],
        ),
      ),
      if (widget.onNewProfile case final create?) ...[
        const SizedBox(width: 12),
        _newProfileButton(() => create()),
      ],
    ],
  );

  Widget _newProfileButton(VoidCallback create) => OutlinedButton.icon(
    key: const Key('routing-new-profile'),
    onPressed: enabled ? create : null,
    icon: const Icon(CupertinoIcons.add, size: 16),
    label: Text(l10n.newRoutingProfile),
  );

  /// The picker and, for the profile shown, a switch that turns it on or
  /// off, a refresh of its lists and a menu of what else can be done to it,
  /// as the Subscriptions page has them.
  Widget _profileBar(BuildContext context) {
    final shown = _shown;
    final act = widget.onProfileAction;
    final controls = [
      if (shown != null && act != null) ...[
        _enabledSwitch(context, shown, act),
        IconButton(
          key: const Key('routing-refresh-profile'),
          tooltip: l10n.refreshRoutingData,
          onPressed: enabled ? () => act(shown, ProfileAction.refresh) : null,
          icon: const Icon(CupertinoIcons.arrow_clockwise, size: 19),
        ),
        _profileMenu(context, shown, act),
      ],
      if (widget.onNewProfile case final create?)
        IconButton(
          key: const Key('routing-new-profile'),
          tooltip: l10n.newRoutingProfile,
          onPressed: enabled ? () => create() : null,
          icon: const Icon(CupertinoIcons.add, size: 19),
        ),
    ];
    return LayoutBuilder(
      builder: (context, constraints) =>
          // Narrow, the picker takes its own row so the name stays readable.
          constraints.maxWidth < 640
          ? Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _picker(context),
                if (controls.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.end,
                      children: controls,
                    ),
                  ),
              ],
            )
          : Row(
              children: [
                Flexible(
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 420),
                    child: _picker(context),
                  ),
                ),
                if (controls.isNotEmpty) const SizedBox(width: 8),
                ...controls,
              ],
            ),
    );
  }

  /// Turns the shown profile on or off; off, its rules apply nowhere.
  Widget _enabledSwitch(
    BuildContext context,
    RoutingProfile profile,
    void Function(RoutingProfile, ProfileAction) act,
  ) {
    final on = profile.enabled;
    final toggle = enabled
        ? () => act(profile, on ? ProfileAction.disable : ProfileAction.enable)
        : null;
    final label = on ? l10n.turnOffProfile : l10n.turnOnProfile;
    return MergeSemantics(
      child: Tooltip(
        message: label,
        child: InkWell(
          key: const Key('routing-profile-enabled'),
          borderRadius: BorderRadius.circular(8),
          onTap: toggle,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
            child: ElarniSwitch(
              value: on,
              onChanged: toggle == null ? null : (_) => toggle(),
            ),
          ),
        ),
      ),
    );
  }

  static const _unassignAction = Object();

  Widget _profileMenu(
    BuildContext context,
    RoutingProfile profile,
    void Function(RoutingProfile, ProfileAction) act,
  ) {
    PopupMenuItem<Object> item(
      Object action,
      String label, {
      Key? key,
      bool danger = false,
    }) => PopupMenuItem<Object>(
      key: key,
      value: action,
      child: Text(
        label,
        style: danger
            ? TextStyle(color: Theme.of(context).colorScheme.error)
            : null,
      ),
    );
    return PopupMenuButton<Object>(
      key: ValueKey('routing-actions:${profile.id}'),
      tooltip: l10n.actionsFor(profile.name),
      enabled: enabled,
      icon: const Icon(CupertinoIcons.ellipsis),
      itemBuilder: (_) => [
        item(ProfileAction.edit, l10n.editRoutingAndDns),
        item(ProfileAction.json, l10n.editJson),
        item(ProfileAction.details, l10n.profileDetails),
        if (subscriptionName != null && profile.id == assignedId) ...[
          const PopupMenuDivider(),
          item(
            _unassignAction,
            l10n.routingStopUsingFor(subscriptionName!),
            key: const Key('routing-unassign-profile'),
          ),
        ],
        const PopupMenuDivider(),
        item(ProfileAction.share, l10n.shareRoutingProfile),
        item(ProfileAction.export, l10n.exportJson),
        item(ProfileAction.duplicate, l10n.duplicate),
        if (profile.fromSubscription) ...[
          const PopupMenuDivider(),
          item(ProfileAction.reset, l10n.resetToSubscriptionVersion),
        ],
        const PopupMenuDivider(),
        item(ProfileAction.delete, l10n.delete, danger: true),
      ],
      onSelected: (action) {
        if (identical(action, _unassignAction)) {
          widget.onAssign(null);
        } else {
          act(profile, action as ProfileAction);
        }
      },
    );
  }

  /// Why a profile's lists may be out of date, or null when they are not.
  String? _problem(RoutingProfile profile) => profile.geofileError != null
      ? l10n.downloadNeedsAttention
      : profile.managedError != null
      ? l10n.managedListsNeedAttention
      : null;

  /// Under the picker when the shown profile's lists failed to download:
  /// what failed, with the refresh that fixes it and the details that say
  /// which file.
  Widget? _problemNote(BuildContext context) {
    final shown = _shown;
    final problem = shown == null ? null : _problem(shown);
    if (shown == null || problem == null) return null;
    final (foreground, background) = statusToneColors(context, StatusTone.bad);
    final act = widget.onProfileAction;
    final style = TextButton.styleFrom(
      foregroundColor: foreground,
      visualDensity: VisualDensity.compact,
    );
    return Container(
      key: const Key('routing-profile-problem'),
      margin: const EdgeInsets.only(top: 10),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
      decoration: BoxDecoration(
        color: background,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Wrap(
        spacing: 12,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text(
            problem,
            style: TextStyle(
              color: foreground,
              fontWeight: FontWeight.w600,
            ),
          ),
          if (act != null) ...[
            if (shown.geofileError != null || shown.managedError != null)
              TextButton(
                style: style,
                onPressed: enabled
                    ? () => act(shown, ProfileAction.refresh)
                    : null,
                child: Text(l10n.refreshRoutingData),
              ),
            TextButton(
              style: style,
              onPressed: () => act(shown, ProfileAction.details),
              child: Text(l10n.profileDetails),
            ),
          ],
        ],
      ),
    );
  }

  /// The profile picker over the page, as the Subscriptions page picks a
  /// subscription: it picks the profile shown, and marks the one the chosen
  /// server's subscription runs. Each subscription's profiles are listed
  /// under its name, then the others, when there is more than one list.
  Widget _picker(BuildContext context) {
    final owned = <String?, List<RoutingProfile>>{};
    for (final profile in profiles) {
      final owner = profile.providerSubscriptionId;
      (owned[widget.subscriptions.containsKey(owner) ? owner : null] ??= [])
          .add(profile);
    }
    final groups = [
      for (final MapEntry(:key, :value) in widget.subscriptions.entries)
        if (owned[key] case final list?) (value, list),
      if (owned[null] case final list?) (l10n.otherProfiles, list),
    ];
    final scheme = Theme.of(context).colorScheme;
    return ElarniSelect<String>(
      key: const Key('routing-profile-picker'),
      value: _shown?.id,
      // What is wrong with the profile shown is said under the picker.
      selectedChild: switch (_shown) {
        final shown? => _profileItem(context, shown, problem: false),
        null => null,
      },
      isExpanded: true,
      hint: Text(
        subscriptionName == null
            ? l10n.routingViewProfileHint
            : l10n.noCustomRouting,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
      items: [
        for (final (index, (title, list)) in groups.indexed) ...[
          if (groups.length > 1)
            DropdownMenuItem(
              // No profile ID starts with a NUL.
              value: '\u0000group:$index',
              enabled: false,
              child: Semantics(
                header: true,
                child: Text(
                  title,
                  key: ValueKey('routing-picker-group:$index'),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: scheme.onSurfaceVariant,
                  ),
                ),
              ),
            ),
          for (final profile in list)
            DropdownMenuItem(
              value: profile.id,
              child: KeyedSubtree(
                key: ValueKey('routing-picker-item:${profile.id}'),
                child: _profileItem(context, profile),
              ),
            ),
        ],
      ],
      onChanged: widget.onView == null
          ? null
          : (id) {
              if (id != null) widget.onView!(id);
            },
    );
  }

  /// A profile as the picker shows it: its name; where it is from, its
  /// rules and where it is used, or what is wrong with it unless [problem]
  /// is false; and In use on the one the subscription runs.
  Widget _profileItem(
    BuildContext context,
    RoutingProfile profile, {
    bool problem = true,
  }) {
    final scheme = Theme.of(context).colorScheme;
    final ruleCount = _ruleCountOf(profile);
    final assigned = subscriptionName != null && profile.id == assignedId;
    // A turned-off profile runs for no one, assigned or not.
    final inUse = assigned && profile.enabled;
    // In use says it for the chosen server's subscription.
    final used = [
      for (final name in widget.usedBy[profile.id] ?? const <String>[])
        if (!inUse || name != subscriptionName) name,
    ];
    final line = [
      profile.fromSubscription
          ? l10n.profileFromSubscription
          : l10n.profileCustom,
      if (profile.edited) l10n.profileEdited,
      if (ruleCount != null) l10n.profileRuleCount(ruleCount),
      // The assigned one says it in its tag.
      if (!profile.enabled) ...[
        if (!assigned) l10n.profileTurnedOff,
      ] else if (used.isNotEmpty)
        l10n.profileUsedFor(_join(used))
      else if (!inUse)
        l10n.profileNotUsed,
    ].join(' · ');
    final wrong = problem ? _problem(profile) : null;
    return Row(
      children: [
        Expanded(
          // A turned-off profile is listed dimmed.
          child: Opacity(
            opacity: profile.enabled ? 1 : .55,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  profile.name,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontSize: 15,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  wrong ?? line,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12,
                    color: wrong != null
                        ? scheme.error
                        : scheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
        ),
        if (inUse) ...[
          const SizedBox(width: 8),
          _Tag(
            label: l10n.profileInUse,
            icon: CupertinoIcons.checkmark_circle_fill,
            background: scheme.primaryContainer,
            foreground: scheme.onPrimaryContainer,
          ),
        ] else if (assigned) ...[
          const SizedBox(width: 8),
          Builder(
            builder: (context) {
              final (foreground, background) = statusToneColors(
                context,
                StatusTone.warning,
              );
              return _Tag(
                key: const Key('routing-profile-off-tag'),
                label: l10n.profileOff,
                background: background,
                foreground: foreground,
              );
            },
          ),
        ],
      ],
    );
  }

  /// Under the picker while it shows a profile the subscription does not
  /// run: which one runs, and a button that gives the subscription this one.
  Widget? _viewingStrip(BuildContext context) {
    if (!_viewing) return null;
    final shown = _shown!;
    final scheme = Theme.of(context).colorScheme;
    return Container(
      key: const Key('routing-viewing'),
      margin: const EdgeInsets.only(top: 10),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHighest.withValues(alpha: .5),
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Padding(
                padding: const EdgeInsets.only(top: 1),
                child: Icon(
                  CupertinoIcons.info_circle,
                  size: 18,
                  color: scheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(switch (_assigned) {
                  final active? when active.enabled => l10n.routingViewing(
                    shown.name,
                    subscriptionName!,
                    active.name,
                  ),
                  final off? => l10n.routingViewingOff(
                    shown.name,
                    subscriptionName!,
                    off.name,
                  ),
                  null => l10n.routingViewingNone(shown.name, subscriptionName!),
                }, style: TextStyle(color: scheme.onSurface)),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              FilledButton.tonal(
                key: const Key('routing-use-profile'),
                onPressed: enabled ? () => widget.onAssign(shown.id) : null,
                // A turned-off profile would run for no one: using it turns it on.
                child: Text(
                  shown.enabled
                      ? l10n.routingUseFor(subscriptionName!)
                      : l10n.routingTurnOnAndUseFor(subscriptionName!),
                ),
              ),
              if (widget.onView case final view?)
                TextButton(
                  key: const Key('routing-view-current'),
                  onPressed: () => view(null),
                  child: Text(l10n.routingBackToCurrent),
                ),
            ],
          ),
        ],
      ),
    );
  }

  List<Widget> _rules(
    BuildContext context,
    RoutingOverviewData? overview,
    Map<RuleAction, Set<String>> marked,
  ) {
    final shown = _shown;
    if (shown == null && subscriptionName == null) {
      return [Text(l10n.routingNoServer, style: _subtle(context))];
    }
    if (shown == null) {
      return [Text(l10n.routingNoProfile, style: _subtle(context))];
    }
    if (!shown.enabled) {
      return [
        Text(l10n.routingProfileOff(shown.name), style: _subtle(context)),
      ];
    }
    // A part of the path fades while a check stops elsewhere.
    bool dim(RuleAction action, Iterable<String> held) =>
        marked.isNotEmpty &&
        !held.any((rule) => marked[action]?.contains(rule) ?? false);
    // Runs of downloaded lists that go the same way, in the profile's order.
    final runs = <({RuleAction action, List<String> urls})>[];
    for (final list in overview?.managed ?? const <ManagedListView>[]) {
      if (runs.lastOrNull case final run? when run.action == list.action) {
        run.urls.add(list.url);
      } else {
        runs.add((action: list.action, urls: [list.url]));
      }
    }
    return [
      if (overview == null)
        Text(
          _overview.pending ? l10n.checkReading : l10n.checkUnreadable,
          style: _subtle(context),
        )
      else ...[
        if (overview.groups.isEmpty && overview.managed.isEmpty)
          Text(l10n.routingProfileEmpty, style: _subtle(context)),
        for (final (index, group) in overview.groups.indexed) ...[
          if (index > 0) const Divider(height: 1),
          _Lane(
            key: Key('routing-lane-${group.action.name}'),
            group: group,
            overview: overview,
            ring: marked[group.action] ?? const {},
            dim: dim(group.action, group.rules.map((rule) => rule.text)),
          ),
        ],
        // The core checks them after every rule above.
        if (runs.isNotEmpty)
          Column(
            key: const Key('routing-managed-lists'),
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (overview.groups.isNotEmpty) const Divider(height: 1),
              Padding(
                padding: const EdgeInsets.only(top: 10, bottom: 2),
                child: Text(
                  l10n.routingManagedSection,
                  style: _subtle(
                    context,
                  ).copyWith(fontSize: 12, fontWeight: FontWeight.w600),
                ),
              ),
              for (final run in runs)
                AnimatedOpacity(
                  opacity: dim(run.action, run.urls) ? 0.38 : 1,
                  duration: const Duration(milliseconds: 150),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 6),
                    child: _TagRow(
                      tag: RuleOutcome(run.action),
                      chips: () {
                        final seen = <String, int>{};
                        return [
                          for (final url in run.urls)
                            _Chip(
                              key: ValueKey(
                                _uniqueKey('routing-overview-list:$url', seen),
                              ),
                              label: managedListName(url),
                              tooltip: url,
                              ring: marked[run.action]?.contains(url) ?? false,
                            ),
                        ];
                      }(),
                    ),
                  ),
                ),
            ],
          ),
        // How a name meets the network lists matters only when there are any.
        if (overview.networkNote case final strategy?)
          Padding(
            key: const Key('routing-network-matching'),
            padding: const EdgeInsets.only(top: 4, bottom: 2),
            child: DefaultTextStyle.merge(
              style: _subtle(context).copyWith(fontSize: 12.5),
              child: ElarniHelpLabel(
                networkNoteText(strategy),
                help: l10n.routingNetworkHelp(
                  l10n.resolveDomainsForRouting,
                  l10n.settingsAdvanced,
                ),
              ),
            ),
          ),
      ],
    ];
  }

  Widget _dns(
    RoutingProfile? active,
    RoutingOverviewData? overview,
    PolicyOverviewData? policyOverview, {
    required bool dim,
  }) {
    final custom = settings.profileDNSMode == 'custom';
    final shown = _shown;
    return _DnsPanel(
      key: const Key('routing-dns-panel'),
      fromProfile: settings.useDNSFromJSON && !custom,
      custom: custom ? settings.customDNS ?? const {} : null,
      systemDnsNotice: _systemDnsNotice,
      hasProfile: active != null,
      dns: overview?.dns,
      policyDns: policyOverview?.dns,
      pending: active != null && _isOverviewPending,
      dim: dim,
      // A turned-off profile's DNS can be edited before it is turned on.
      onEditProfile:
          shown != null && enabled && settings.useDNSFromJSON && !custom
          ? () => widget.onEditProfile(shown, section: 1)
          : null,
      onCustomDns: enabled ? widget.onCustomDns : null,
    );
  }

  String _explainTargetText(ExplainTarget target) => switch (target.kind) {
    ExplainTargetKind.block => l10n.ruleGroupBlock,
    ExplainTargetKind.direct => l10n.ruleGroupDirect,
    ExplainTargetKind.proxy =>
      target.defaultProxyKind == DefaultProxyKind.providerProfile ||
              _serverRouting
          ? l10n.routingServerRules
          : (target.label ?? l10n.policyDefaultProxy),
    ExplainTargetKind.server =>
      target.blocked
          ? '${target.label ?? l10n.policyTargetMissingServer} · ${l10n.policyTrafficIsBlocked}'
          : (target.label ?? l10n.policyTargetMissingServer),
    ExplainTargetKind.group =>
      target.blocked
          ? l10n.policyGroupBlockedShort(
              target.name ?? l10n.policyTargetServerGroup,
            )
          : target.activeMember?.label != null
          ? l10n.connectionPolicyGroupExit(
              target.name ?? l10n.policyTargetServerGroup,
              target.activeMember!.label!,
            )
          : (target.name ?? l10n.policyTargetServerGroup),
    ExplainTargetKind.unavailable =>
      '${policyUnavailableReasonText(target.reason)} · ${l10n.policyTrafficIsBlocked}',
  };

  Widget _explainTargetTag(
    BuildContext context,
    ExplainTarget target, {
    Key? serverKey,
  }) {
    final brightness = Theme.of(context).brightness;
    final scheme = Theme.of(context).colorScheme;
    switch (target.kind) {
      case ExplainTargetKind.block:
        return const RuleOutcome(RuleAction.block);
      case ExplainTargetKind.direct:
        return const RuleOutcome(RuleAction.direct);
      case ExplainTargetKind.proxy:
        if (target.defaultProxyKind == DefaultProxyKind.providerProfile ||
            _serverRouting) {
          return _Chip(key: serverKey, label: l10n.routingServerRules);
        }
        return const RuleOutcome(RuleAction.proxy);
      case ExplainTargetKind.server:
        return _Tag(
          key: serverKey,
          label: _explainTargetText(target),
          icon: target.blocked
              ? CupertinoIcons.exclamationmark_triangle
              : CupertinoIcons.globe,
          background: target.blocked
              ? ElarniPalette.dangerBackground.of(brightness)
              : scheme.primaryContainer,
          foreground: target.blocked
              ? ElarniPalette.danger.of(brightness)
              : scheme.onPrimaryContainer,
        );
      case ExplainTargetKind.group:
        final degraded =
            target.groupState == ExplainGroupState.degraded ||
            target.groupState == ExplainGroupState.checking;
        return _Tag(
          key: serverKey,
          label: _explainTargetText(target),
          icon: target.blocked
              ? CupertinoIcons.exclamationmark_triangle
              : CupertinoIcons.layers_alt,
          background: target.blocked
              ? ElarniPalette.dangerBackground.of(brightness)
              : degraded
              ? ElarniPalette.warningBackground.of(brightness)
              : scheme.primaryContainer,
          foreground: target.blocked
              ? ElarniPalette.danger.of(brightness)
              : degraded
              ? ElarniPalette.warning.of(brightness)
              : scheme.onPrimaryContainer,
        );
      case ExplainTargetKind.unavailable:
        return _Tag(
          key: serverKey,
          label: _explainTargetText(target),
          icon: CupertinoIcons.exclamationmark_triangle,
          background: ElarniPalette.dangerBackground.of(brightness),
          foreground: ElarniPalette.danger.of(brightness),
        );
    }
  }

  String _originLabel(ExplainOrigin origin) => switch (origin.kind) {
    ExplainOriginKind.builtin => l10n.policyRuleOriginBuiltin,
    ExplainOriginKind.custom => l10n.policyRuleOriginCustom,
    ExplainOriginKind.managed => l10n.policyRuleOriginManaged,
    ExplainOriginKind.fallback => l10n.routingStepOther,
  };

  List<Widget> _policyRules(
    BuildContext context,
    PolicyOverviewData? policyOverview,
    _Found? found,
  ) {
    final shown = _shown;
    if (shown == null && subscriptionName == null) {
      return [Text(l10n.routingNoServer, style: _subtle(context))];
    }
    if (shown == null) {
      return [Text(l10n.routingNoProfile, style: _subtle(context))];
    }
    if (!shown.enabled) {
      return [
        Text(l10n.routingProfileOff(shown.name), style: _subtle(context)),
      ];
    }
    if (policyOverview == null) {
      return [
        Text(
          _policyOverview.pending ? l10n.checkReading : l10n.checkUnreadable,
          style: _subtle(context),
        ),
      ];
    }
    if (policyOverview.rules.isEmpty) {
      return [Text(l10n.routingProfileEmpty, style: _subtle(context))];
    }
    final hit = found?.policySite?.check.hit ?? found?.policyNamed?.hit;
    final brightness = Theme.of(context).brightness;
    final subtle = _subtle(context).copyWith(fontSize: 12);
    return [
      for (final (index, rule) in policyOverview.rules.indexed) ...[
        if (index > 0) const Divider(height: 1),
        AnimatedOpacity(
          opacity: hit != null && hit.ruleId != rule.id ? 0.38 : 1,
          duration: const Duration(milliseconds: 150),
          child: Padding(
            key: ValueKey('routing-policy-rule:${rule.id}'),
            padding: const EdgeInsets.symmetric(vertical: 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    _explainTargetTag(context, rule.target),
                    Text(_originLabel(rule.origin), style: subtle),
                  ],
                ),
                if (rule.target.blocked &&
                    rule.target.kind == ExplainTargetKind.group)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      policyGroupReasonText(rule.target.reason),
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: ElarniPalette.danger.of(brightness),
                      ),
                    ),
                  ),
                if (rule.matchers.isNotEmpty) ...[
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final matcher in rule.matchers)
                        _policyMatcherChip(
                          context,
                          matcher,
                          overlap: policyOverview.overlapFor(
                            rule.id,
                            matcher.field,
                            matcher.normalized,
                          ),
                          ring:
                              hit != null &&
                              hit.ruleId == rule.id &&
                              hit.normalizedMatcher == matcher.normalized,
                        ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
      if (policyOverview.networkNote case final strategy?)
        Padding(
          key: const Key('routing-network-matching'),
          padding: const EdgeInsets.only(top: 4, bottom: 2),
          child: DefaultTextStyle.merge(
            style: _subtle(context).copyWith(fontSize: 12.5),
            child: ElarniHelpLabel(
              networkNoteText(strategy),
              help: l10n.routingNetworkHelp(
                l10n.resolveDomainsForRouting,
                l10n.settingsAdvanced,
              ),
            ),
          ),
        ),
    ];
  }

  Widget _policyMatcherChip(
    BuildContext context,
    PolicyMatcherView matcher, {
    PolicyOverlapView? overlap,
    bool ring = false,
  }) {
    final brightness = Theme.of(context).brightness;
    final label = ruleViewName(matcher.toRuleView());
    String? tooltip;
    if (overlap != null) {
      final ex = overlap.examples.firstOrNull;
      final earlier = ex == null ? overlap.matcher : ex.matcher;
      tooltip = switch (overlap.kind) {
        OverlapKind.identicalTextDifferentTarget =>
          l10n.policyOverlapConflict(earlier),
        OverlapKind.shadowed => l10n.policyOverlapShadowed(earlier),
        OverlapKind.duplicateSameTarget => l10n.policyOverlapDuplicate(earlier),
      };
    }
    return _Chip(
      label: label,
      tooltip: tooltip ?? matcher.text,
      ring: ring,
      muted: overlap?.never == true,
      badgeColor: overlap == null
          ? null
          : overlap.kind == OverlapKind.identicalTextDifferentTarget
          ? ElarniPalette.danger.of(brightness)
          : ElarniPalette.warning.of(brightness),
    );
  }

  List<Widget> _policyCheckDetails(
    BuildContext context,
    PolicyCheckData check,
    PolicyOverviewData? overview,
    TextStyle subtle,
  ) {
    final brightness = Theme.of(context).brightness;
    final out = <Widget>[];
    final decision = check.decision;
    if (decision != null && decision.blocked) {
      out.add(
        Text(
          decision.target.kind == ExplainTargetKind.group
              ? policyGroupReasonText(decision.blockedReason)
              : policyUnavailableReasonText(decision.blockedReason),
          key: const Key('routing-check-blocked-reason'),
          style: subtle.copyWith(
            color: ElarniPalette.danger.of(brightness),
            fontWeight: FontWeight.w600,
          ),
        ),
      );
    } else if (decision?.actualChoice case final choice?
        when choice.kind == ExplainChoiceKind.groupMember &&
            choice.member?.label != null) {
      out.add(
        Text(
          l10n.policyLiveActiveLabel(choice.member!.label!),
          key: const Key('routing-check-active-member'),
          style: subtle,
        ),
      );
    }
    if (check.alsoMatch.isNotEmpty) {
      final parts = [
        for (final alt in check.alsoMatch.take(3))
          '${alt.matcher} (${_explainTargetText(alt.target)})',
      ];
      out.add(
        Text(
          l10n.policyCheckAlsoMatches(parts.join(', ')),
          key: const Key('routing-check-overlaps'),
          style: subtle,
        ),
      );
    }
    if (check.note case final note?) {
      out.add(
        Text(
          note == CheckNote.addressNext
              ? l10n.checkAddressNext
              : l10n.checkAddressFirst,
          style: subtle,
        ),
      );
    }
    if (check.unchecked.isNotEmpty) {
      out.add(
        Text(
          l10n.checkUnchecked(
            [for (final u in check.unchecked) u.matcher].join(', '),
          ),
          style: subtle,
        ),
      );
    }
    if (check.dns case final dns?) {
      final dnsText = _policyCheckDnsText(dns, overview?.dns);
      if (dnsText != null) {
        out.add(
          Text(dnsText, key: const Key('routing-check-dns'), style: subtle),
        );
      }
    }
    return out;
  }

  String? _policyCheckDnsText(PolicyDnsCheckView dns, PolicyDnsOverview? ov) {
    final names = [
      if (ov != null)
        for (final i in dns.resolvers)
          if (i >= 0 && i < ov.resolvers.length)
            ov.resolvers[i].host.nonEmpty ?? ov.resolvers[i].address,
    ];
    return switch (dns.path) {
      DnsResolutionPath.fixedHost when dns.fixed != null =>
        l10n.policyDnsPathFixed(dns.fixed!.name, dns.fixed!.address),
      DnsResolutionPath.fakeDns => l10n.policyDnsPathFake,
      DnsResolutionPath.pinnedToTarget when dns.pinnedTarget != null =>
        l10n.policyDnsPathPinned(_explainTargetText(dns.pinnedTarget!)),
      DnsResolutionPath.preliminaryPrimaryRemote => l10n.policyDnsPathPreliminary,
      DnsResolutionPath.blocked => l10n.policyDnsPathBlocked,
      DnsResolutionPath.systemThenResolvers
          when dns.system != null &&
              !dns.systemSuppressed &&
              !dns.systemDisabledByStrict &&
              _systemDnsNotice == null =>
        names.isEmpty
            ? null
            : l10n.checkDnsSystem(dns.system!, names.join(', ')),
      _ => names.isEmpty ? null : l10n.checkDnsResolvers(names.join(', ')),
    };
  }

  Widget? _divergedBanner(BuildContext context) {
    if (!_usingPreviousConfig) return null;
    final brightness = Theme.of(context).brightness;
    return Container(
      key: const Key('routing-running-diverged'),
      margin: const EdgeInsets.only(top: 10),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: ElarniPalette.warningBackground.of(brightness),
        border: Border.all(
          color: ElarniPalette.warning.of(brightness).withValues(alpha: 0.45),
        ),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            CupertinoIcons.exclamationmark_triangle,
            size: 18,
            color: ElarniPalette.warning.of(brightness),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.policyUsingPreviousConfiguration,
                  style: TextStyle(
                    fontWeight: FontWeight.w600,
                    color: ElarniPalette.warning.of(brightness),
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  l10n.policyLiveUsingPreviousDetail,
                  style: TextStyle(
                    fontSize: 12.5,
                    color: ElarniPalette.text.of(brightness),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget? _directSourcesBanner(BuildContext context) {
    final sources = widget.directSources;
    if (sources == null || sources.isEmpty) return null;
    final strict =
        widget.strictKillSwitch ??
        settings.killSwitchLevel == KillSwitchLevel.strict;
    if (!strict &&
        widget.strictKillSwitch == null &&
        settings.killSwitchLevel == KillSwitchLevel.off) {
      return null;
    }
    final brightness = Theme.of(context).brightness;
    final fg = strict
        ? ElarniPalette.warning.of(brightness)
        : ElarniPalette.info.of(brightness);
    final bg = strict
        ? ElarniPalette.warningBackground.of(brightness)
        : ElarniPalette.infoBackground.of(brightness);
    final userNames = [
      for (final s in sources)
        if (s.id != DirectSourceId.profileOwn) _directSourceText(s),
    ];
    final profileOwn = [
      for (final s in sources)
        if (s.id == DirectSourceId.profileOwn) _directSourceText(s),
    ];
    final allNames = [for (final s in sources) _directSourceText(s)].join(', ');
    return Container(
      key: Key(
        strict
            ? 'routing-direct-sources-strict'
            : 'routing-direct-sources-standard',
      ),
      margin: const EdgeInsets.only(top: 10),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: bg,
        border: Border.all(color: fg.withValues(alpha: 0.4)),
        borderRadius: BorderRadius.circular(10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(
                strict
                    ? CupertinoIcons.exclamationmark_triangle
                    : CupertinoIcons.info_circle,
                size: 18,
                color: fg,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      strict
                          ? l10n.strictDirectWarningTitle
                          : l10n.directSourcesStandardTitle,
                      style: TextStyle(fontWeight: FontWeight.w600, color: fg),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      strict
                          ? l10n.strictDirectWarningBody(allNames)
                          : l10n.directSourcesStandardBody(allNames),
                      style: TextStyle(
                        fontSize: 12.5,
                        color: ElarniPalette.text.of(brightness),
                      ),
                    ),
                    if (userNames.isNotEmpty)
                      Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: Text(
                          '${l10n.directSourcesUserLabel}: ${userNames.join(', ')}',
                          key: const Key('direct-sources-user'),
                          style: TextStyle(
                            fontSize: 12,
                            color: ElarniPalette.secondary.of(brightness),
                          ),
                        ),
                      ),
                    if (profileOwn.isNotEmpty)
                      Padding(
                        padding: const EdgeInsets.only(top: 2),
                        child: Text(
                          '${l10n.directSourcesProfileOwnLabel}: ${profileOwn.join(', ')}',
                          key: const Key('direct-sources-profile-own'),
                          style: TextStyle(
                            fontSize: 12,
                            color: ElarniPalette.secondary.of(brightness),
                          ),
                        ),
                      ),
                    if (hasPossibleDirectSource(sources))
                      Padding(
                        padding: const EdgeInsets.only(top: 2),
                        child: Text(
                          l10n.directSourcesPossibleLoopbackNote,
                          key: const Key('direct-sources-possible-note'),
                          style: TextStyle(
                            fontSize: 12,
                            color: ElarniPalette.secondary.of(brightness),
                          ),
                        ),
                      ),
                  ],
                ),
              ),
            ],
          ),
          if (strict && widget.onSwitchToStandard != null)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: OutlinedButton(
                key: const Key('routing-direct-switch-standard'),
                onPressed: enabled ? widget.onSwitchToStandard : null,
                child: Text(l10n.switchToStandard),
              ),
            ),
        ],
      ),
    );
  }

  String _directSourceText(DirectSource source) {
    final name = switch (source.id) {
      DirectSourceId.rules => l10n.directSourceRules,
      DirectSourceId.defaultRoute => l10n.directSourceDefaultRoute,
      DirectSourceId.dns => SettingsCategory.dns.label,
      DirectSourceId.perApp => l10n.directSourcePerApp,
      DirectSourceId.profileOwn => l10n.directSourceProfileOwn,
    };
    return source.certainty == DirectCertainty.possible
        ? l10n.directSourcePossibly(name)
        : name;
  }

  Widget? _liveGroupsSection(
    BuildContext context,
    PolicyOverviewData? policyOverview,
  ) {
    final snap = widget.livePolicyGroups;
    final groups = widget.policyGroups;
    final hasLive = snap != null && !snap.isInactive;
    if (groups.isEmpty && !hasLive) return null;
    final brightness = Theme.of(context).brightness;
    final subtle = _subtle(context).copyWith(fontSize: 12.5);
    final namesByNode = serverLabels(servers);
    final canRefresh =
        widget.connected && !_viewing && widget.onRefreshLiveGroups != null;

    Future<void> triggerSelect(
      PolicyGroup group,
      String memberId,
      LivePolicyGroupStatus live,
    ) async {
      final session = snap?.session;
      final liveRev = snap?.revision;
      final onSelect = widget.onSelectPolicyMember;
      if (session == null || liveRev == null || onSelect == null) return;
      final catalogRev = widget.policyRevision ?? liveRev;
      final reqId = 'live-select-${++_liveRequestSeq}-${group.id}-$memberId';
      setState(() {
        _liveActionBusy.add(group.id);
        _liveGroupErrors.remove(group.id);
      });
      try {
        await onSelect(
          group.id,
          memberId,
          session: session,
          expectedRevision: catalogRev,
          expectedLiveRevision: liveRev,
          expectedGroupGeneration: live.generation,
          requestId: reqId,
        );
      } on Object catch (error) {
        if (mounted) {
          setState(() => _liveGroupErrors[group.id] = policyErrorMessage(error));
        }
      } finally {
        if (mounted) setState(() => _liveActionBusy.remove(group.id));
      }
    }

    Future<void> triggerCheck(
      PolicyGroup group,
      LivePolicyGroupStatus live,
    ) async {
      final session = snap?.session;
      final rev = snap?.revision;
      final onCheck = widget.onCheckPolicyGroup;
      if (session == null || rev == null || onCheck == null) return;
      setState(() {
        _liveActionBusy.add(group.id);
        _liveGroupErrors.remove(group.id);
      });
      try {
        await onCheck(
          group.id,
          session: session,
          expectedRevision: rev,
          expectedGroupGeneration: live.generation,
        );
      } on Object catch (error) {
        if (mounted) {
          setState(() => _liveGroupErrors[group.id] = policyErrorMessage(error));
        }
      } finally {
        if (mounted) setState(() => _liveActionBusy.remove(group.id));
      }
    }

    return Padding(
      padding: const EdgeInsetsDirectional.only(
        start: _Step._number + _Step._gap,
        bottom: 12,
      ),
      child: _Panel(
        key: const Key('routing-live-groups'),
        title: l10n.policyServerGroups,
        dim: false,
        children: [
          if (_viewing)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(
                l10n.policyLivePreviewDisabled,
                key: const Key('routing-live-preview-note'),
                style: subtle,
              ),
            ),
          if (widget.connected && !_viewing && (snap != null && (snap.isUnknown || snap.isStale)))
            Container(
              key: const Key('routing-live-status-banner'),
              margin: const EdgeInsets.only(bottom: 8),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: snap.isUnknown
                    ? ElarniPalette.dangerBackground.of(brightness)
                    : ElarniPalette.warningBackground.of(brightness),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      snap.isUnknown
                          ? l10n.policyLiveSnapshotUnknown
                          : l10n.policyLiveSnapshotStale,
                      style: TextStyle(
                        fontSize: 12.5,
                        color: snap.isUnknown
                            ? ElarniPalette.danger.of(brightness)
                            : ElarniPalette.warning.of(brightness),
                      ),
                    ),
                  ),
                  if (canRefresh)
                    TextButton(
                      key: const Key('routing-live-refresh'),
                      onPressed: () => unawaited(widget.onRefreshLiveGroups!()),
                      child: Text(l10n.policyLiveRefresh),
                    ),
                ],
              ),
            ),
          for (final (index, group) in groups.indexed) ...[
            if (index > 0) const SizedBox(height: 8),
            _liveGroupCard(
              context,
              group: group,
              live: !_viewing ? snap?.groupById(group.id) : null,
              snap: snap,
              namesByNode: namesByNode,
              onSelect: triggerSelect,
              onCheck: triggerCheck,
            ),
          ],
        ],
      ),
    );
  }

  Widget _liveGroupCard(
    BuildContext context, {
    required PolicyGroup group,
    required LivePolicyGroupStatus? live,
    required LivePolicyGroupsSnapshot? snap,
    required Map<String, String> namesByNode,
    required Future<void> Function(
      PolicyGroup group,
      String memberId,
      LivePolicyGroupStatus live,
    )
    onSelect,
    required Future<void> Function(
      PolicyGroup group,
      LivePolicyGroupStatus live,
    )
    onCheck,
  }) {
    final brightness = Theme.of(context).brightness;
    final scheme = Theme.of(context).colorScheme;
    final busy = _liveActionBusy.contains(group.id);
    final unknownLive =
        widget.connected && !_viewing && (snap == null || snap.isUnknown);
    final effectiveState = unknownLive
        ? 'unknown'
        : group.isRepairBlocked
        ? 'blocked'
        : live?.state ?? 'inactive';
    final canControl =
        widget.connected &&
        !_viewing &&
        _assigned != null &&
        _assigned!.enabled &&
        !_usingPreviousConfig &&
        snap != null &&
        snap.isFresh &&
        snap.session != null &&
        snap.revision != null &&
        live != null &&
        live.state != 'blocked' &&
        !group.isRepairBlocked &&
        enabled &&
        !busy;

    final (stateLabel, stateFg, stateBg) = switch (effectiveState) {
      'ready' => (
        l10n.policyLiveStateReady,
        ElarniPalette.good.of(brightness),
        ElarniPalette.goodBackground.of(brightness),
      ),
      'degraded' => (
        l10n.policyLiveStateDegraded,
        ElarniPalette.warning.of(brightness),
        ElarniPalette.warningBackground.of(brightness),
      ),
      'checking' => (
        l10n.policyLiveStateChecking,
        ElarniPalette.warning.of(brightness),
        ElarniPalette.warningBackground.of(brightness),
      ),
      'blocked' => (
        l10n.policyLiveStateBlocked,
        ElarniPalette.danger.of(brightness),
        ElarniPalette.dangerBackground.of(brightness),
      ),
      'unknown' => (
        l10n.policyLiveStateUnknown,
        ElarniPalette.danger.of(brightness),
        ElarniPalette.dangerBackground.of(brightness),
      ),
      _ => (
        l10n.policyLiveStateInactive,
        ElarniPalette.secondary.of(brightness),
        ElarniPalette.page.of(brightness),
      ),
    };

    String memberLabel(PolicyGroupMember m) =>
        namesByNode[m.server.nodeId] ?? l10n.policyTargetMissingServer;

    final liveMembersById = {
      if (live != null)
        for (final lm in live.members)
          if (lm.id != null) lm.id!: lm,
    };

    String? activeLine;
    if (unknownLive) {
      activeLine = l10n.policyLiveActiveLabel(l10n.policyLiveStateUnknown);
    } else if (effectiveState == 'blocked') {
      activeLine = null;
    } else if (live != null && live.activeSlot != null) {
      final activeLive = live.activeMember;
      final activeCfg = group.members
          .where(
            (m) =>
                (live.activeMemberId != null && m.id == live.activeMemberId) ||
                (activeLive?.id != null && m.id == activeLive!.id),
          )
          .firstOrNull;
      final label = activeCfg != null
          ? memberLabel(activeCfg)
          : l10n.policyLiveStateUnknown;
      final ms = activeLive?.latencyMs;
      activeLine = ms != null
          ? '${l10n.policyLiveActiveLabel(label)} · ${l10n.policyLiveLatencyMs(ms)}'
          : l10n.policyLiveActiveLabel(label);
    } else if (!widget.connected &&
        group.strategy == 'select' &&
        group.selectedMemberId != null) {
      final saved = group.members
          .where((m) => m.id == group.selectedMemberId)
          .firstOrNull;
      if (saved != null) {
        activeLine = l10n.policyLiveSavedChoice(memberLabel(saved));
      }
    }

    final isAuto =
        group.strategy == 'fallback' ||
        group.strategy == 'url-test';
    final error = _liveGroupErrors[group.id];

    return Container(
      key: ValueKey('routing-live-group:${group.id}'),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: ElarniPalette.raised.of(brightness),
        border: Border.all(
          color: effectiveState == 'blocked'
              ? ElarniPalette.danger.of(brightness).withValues(alpha: 0.45)
              : ElarniPalette.border.of(brightness),
        ),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Wrap(
                  spacing: 8,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text(group.name, style: elarniGroupStyle(context)),
                    Text(
                      policyStrategyLabel(group.strategy),
                      style: _subtle(context).copyWith(fontSize: 12),
                    ),
                    _Tag(
                      key: ValueKey('routing-live-state:${group.id}'),
                      label: stateLabel,
                      background: stateBg,
                      foreground: stateFg,
                    ),
                  ],
                ),
              ),
              if (isAuto && widget.onCheckPolicyGroup != null)
                OutlinedButton(
                  key: ValueKey('routing-live-check:${group.id}'),
                  onPressed:
                      canControl && live.state != 'checking'
                          ? () => unawaited(onCheck(group, live))
                          : null,
                  child: Text(
                    busy || live?.state == 'checking'
                        ? l10n.policyLiveChecking
                        : l10n.policyLiveCheckNow,
                  ),
                ),
            ],
          ),
          if (effectiveState == 'blocked')
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(
                policyGroupReasonText(
                  (live?.state == 'blocked' ? live?.reason : null) ??
                      group.blockedReason ??
                      (group.members.isEmpty ? 'empty_group' : null),
                ),
                key: ValueKey('routing-live-blocked:${group.id}'),
                style: TextStyle(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w600,
                  color: ElarniPalette.danger.of(brightness),
                ),
              ),
            )
          else if (activeLine != null)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                activeLine,
                key: ValueKey('routing-live-active:${group.id}'),
                style: TextStyle(
                  fontSize: 12.5,
                  color: ElarniPalette.text.of(brightness),
                ),
              ),
            ),
          if (effectiveState == 'degraded' &&
              live?.reason == 'higher_priority_unavailable')
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                l10n.policyGroupReasonHigherPriority,
                key: ValueKey('routing-live-degraded:${group.id}'),
                style: TextStyle(
                  fontSize: 12.5,
                  color: ElarniPalette.warning.of(brightness),
                ),
              ),
            ),
          if (group.members.isNotEmpty) ...[
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final (idx, member) in group.members.indexed)
                  () {
                    final lm =
                        liveMembersById[member.id] ??
                        (live != null && idx < live.members.length
                            ? live.members.where((x) => x.slot == idx).firstOrNull
                            : null);
                    final isActive =
                        !unknownLive &&
                        live != null &&
                        lm != null &&
                        lm.state == 'active';
                    final isUnavailable = lm?.state == 'unavailable';
                    final ms = lm?.latencyMs;
                    final label = ms != null
                        ? '${memberLabel(member)} · ${l10n.policyLiveLatencyMs(ms)}'
                        : memberLabel(member);
                    if (group.strategy == 'select') {
                      final canPick =
                          canControl &&
                          widget.onSelectPolicyMember != null &&
                          !isUnavailable &&
                          !isActive;
                      return ChoiceChip(
                        key: ValueKey(
                          'routing-live-select:${group.id}:${member.id}',
                        ),
                        label: Text(label),
                        selected: isActive,
                        onSelected: canPick
                            ? (_) => unawaited(onSelect(group, member.id, live))
                            : null,
                        selectedColor: scheme.primaryContainer,
                        labelStyle: TextStyle(
                          fontSize: 12.5,
                          color: isActive
                              ? scheme.onPrimaryContainer
                              : isUnavailable
                              ? ElarniPalette.danger.of(brightness)
                              : ElarniPalette.text.of(brightness),
                        ),
                      );
                    }
                    return _Chip(
                      key: ValueKey(
                        'routing-live-member:${group.id}:${member.id}',
                      ),
                      label: label,
                      ring: isActive,
                      muted: isUnavailable,
                      badgeColor: isUnavailable
                          ? ElarniPalette.danger.of(brightness)
                          : isActive
                          ? ElarniPalette.good.of(brightness)
                          : null,
                    );
                  }(),
              ],
            ),
          ],
          if (error != null)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(
                error,
                key: ValueKey('routing-live-error:${group.id}'),
                style: TextStyle(
                  fontSize: 12,
                  color: ElarniPalette.danger.of(brightness),
                ),
              ),
            ),
        ],
      ),
    );
  }
}

/// The profile's DNS: one fact a row, with where each resolver's own
/// lookups go.
class _DnsPanel extends StatefulWidget {
  const _DnsPanel({
    super.key,
    required this.fromProfile,
    required this.custom,
    required this.systemDnsNotice,
    required this.hasProfile,
    required this.dns,
    this.policyDns,
    required this.pending,
    required this.dim,
    required this.onEditProfile,
    required this.onCustomDns,
  });

  /// Whether the DNS is the profile's; Settings > DNS can set its own.
  final bool fromProfile;
  final String? systemDnsNotice;

  /// Custom DNS's fields while Settings > DNS chooses it, else null.
  final Map<String, Object?>? custom;

  /// Whether an enabled profile is shown.
  final bool hasProfile;
  final DnsView? dns;
  final PolicyDnsOverview? policyDns;
  final bool pending;
  final bool dim;

  /// The shown profile's DNS, which the profile has whether or not it is on.
  final VoidCallback? onEditProfile;

  /// Settings > DNS's own resolvers, for every server, apart from any profile.
  final VoidCallback? onCustomDns;

  @override
  State<_DnsPanel> createState() => _DnsPanelState();
}

class _DnsPanelState extends State<_DnsPanel> {
  var _showHosts = false;

  @override
  Widget build(BuildContext context) {
    final subtle = _subtle(context);
    final small = subtle.copyWith(fontSize: 12);
    final dns = widget.dns;
    final policyDns = widget.policyDns;
    String resolver(ResolverView resolver) => resolver.type == DnsType.doH
        ? '${resolver.host.nonEmpty ?? resolver.address} · DoH'
        : '${resolver.address} · UDP';
    String policyResolver(PolicyResolverView resolver) => switch (resolver.type) {
      PolicyDnsType.doH => '${resolver.host.nonEmpty ?? resolver.address} · DoH',
      PolicyDnsType.doU => '${resolver.address} · UDP',
      PolicyDnsType.tcp => '${resolver.host.nonEmpty ?? resolver.address} · TCP',
    };
    Widget row(String label, Widget value, {Key? key}) => Padding(
      key: key,
      padding: const EdgeInsets.only(top: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.baseline,
        textBaseline: TextBaseline.alphabetic,
        children: [
          SizedBox(width: 72, child: Text(label, style: subtle)),
          Expanded(child: value),
        ],
      ),
    );
    final List<Widget> children;
    if (widget.custom case final custom?) {
      children = [
        Text(l10n.routingDnsCustom, style: subtle),
        if (custom.isNotEmpty)
          row(
            l10n.routingDnsLookups,
            Text(customDnsSummary(custom), key: const Key('routing-dns-custom-summary')),
          ),
      ];
    } else if (!widget.fromProfile) {
      children = [Text(l10n.routingDnsFromSettings, style: subtle)];
    } else if (!widget.hasProfile) {
      children = [Text(l10n.routingDnsNoProfile, style: subtle)];
    } else if (policyDns != null) {
      final pServers = policyDns.resolvers;
      final hosts = policyDns.hosts;
      final brightness = Theme.of(context).brightness;
      children = [
        if (policyDns.system case final sys?)
          row(
            l10n.dnsSystemTitle,
            Column(
              key: const Key('routing-dns-system'),
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  _RoutingOverviewState._join(sys),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                Text(
                  policyDns.systemDisabledByStrict
                      ? l10n.dnsSystemStrict
                      : (widget.systemDnsNotice ?? l10n.dnsSystemOnly),
                  style: small,
                ),
              ],
            ),
          ),
        if (policyDns.systemSuppressedCount > 0)
          Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Text(
              l10n.policyDnsSystemSuppressed(policyDns.systemSuppressedCount),
              key: const Key('routing-dns-suppressed'),
              style: small.copyWith(color: ElarniPalette.warning.of(brightness)),
            ),
          ),
        row(
          l10n.routingDnsLookups,
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final (index, server) in pServers.indexed) ...[
                if (index > 0) const SizedBox(height: 4),
                Row(
                  key: Key('routing-dns-server-$index'),
                  children: [
                    Expanded(
                      child: Text(
                        policyResolver(server),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    if (server.route case final route?) ...[
                      const SizedBox(width: 6),
                      if (route.kind == ExplainTargetKind.block)
                        const RuleOutcome(RuleAction.block, compact: true)
                      else if (route.kind == ExplainTargetKind.direct)
                        const RuleOutcome(RuleAction.direct, compact: true)
                      else if (route.kind == ExplainTargetKind.proxy)
                        const RuleOutcome(RuleAction.proxy, compact: true)
                      else
                        _Tag(
                          label: route.name ?? route.label ?? l10n.policyTargetServer,
                          background: route.blocked
                              ? ElarniPalette.dangerBackground.of(brightness)
                              : Theme.of(context).colorScheme.primaryContainer,
                          foreground: route.blocked
                              ? ElarniPalette.danger.of(brightness)
                              : Theme.of(context).colorScheme.onPrimaryContainer,
                        ),
                    ],
                  ],
                ),
              ],
            ],
          ),
        ),
        if (policyDns.preliminaryLookupPossible)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Text(
              l10n.policyDnsPreliminaryNote,
              key: const Key('routing-dns-preliminary'),
              style: small,
            ),
          ),
        if (hosts.isNotEmpty)
          row(
            l10n.routingDnsFixed,
            Text(l10n.routingSitesCount(hosts.length, '${hosts.length}')),
          ),
        row(
          l10n.routingDnsFake,
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: ElarniHelpLabel(
              policyDns.fakeDns ? l10n.switchOn : l10n.off,
              help: l10n.fakeDnsHelp,
            ),
          ),
          key: const Key('routing-dns-fake'),
        ),
      ];
    } else if (dns == null) {
      children = [Text(widget.pending ? l10n.checkReading : l10n.checkUnreadable, style: subtle)];
    } else {
      final servers = dns.resolvers;
      final hosts = dns.hosts;
      // What a resolver is asked for, under its address.
      String? caption(int index) {
        final server = servers[index];
        switch (server.answers) {
          case ResolverAnswers.none:
            return l10n.routingDnsNoSites;
          case ResolverAnswers.sites:
            final names = [
              for (final site in server.sites) ruleViewName(site),
              for (final url in server.lists) managedListName(url),
            ];
            return names.isEmpty
                ? null
                : l10n.routingDnsFor(_RoutingOverviewState._join(names));
          case ResolverAnswers.all:
            // The first asked for every name needs no note; a later one
            // stands in for those before it.
            final earlier = servers
                .take(index)
                .where((item) => item.answers == ResolverAnswers.all)
                .length;
            return switch (earlier) {
              0 => null,
              1 => l10n.routingDnsSecond,
              _ => l10n.routingDnsLater,
            };
        }
      }

      children = [
        if (dns.system case final names?)
          row(
            l10n.dnsSystemTitle,
            Column(
              key: const Key('routing-dns-system'),
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  _RoutingOverviewState._join(names),
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
                Text(widget.systemDnsNotice ?? l10n.dnsSystemOnly, style: small),
              ],
            ),
          ),
        row(
          l10n.routingDnsLookups,
          Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              for (final (index, server) in servers.indexed) ...[
                if (index > 0) const SizedBox(height: 4),
                Row(
                  key: Key('routing-dns-server-$index'),
                  children: [
                    Expanded(
                      child: Text(
                        resolver(server),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    if (server.route case final route?) ...[
                      const SizedBox(width: 6),
                      RuleOutcome(route, compact: true),
                    ],
                  ],
                ),
                if (caption(index) case final text?)
                  Text(
                    text,
                    key: Key('routing-dns-caption-$index'),
                    style: small,
                  ),
              ],
            ],
          ),
        ),
        if (hosts.isNotEmpty) ...[
          row(
            l10n.routingDnsFixed,
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: InkWell(
                key: const Key('routing-dns-hosts'),
                borderRadius: BorderRadius.circular(4),
                onTap: () => setState(() => _showHosts = !_showHosts),
                child: Semantics(
                  expanded: _showHosts,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        l10n.routingSitesCount(hosts.length, '${hosts.length}'),
                      ),
                      Icon(
                        _showHosts
                            ? CupertinoIcons.chevron_up
                            : CupertinoIcons.chevron_down,
                        size: 18,
                        color: subtle.color,
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ),
          if (_showHosts) ...[
            for (final host in hosts.take(8))
              Padding(
                padding: const EdgeInsets.only(top: 2),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        host.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(host.address, style: subtle),
                  ],
                ),
              ),
            if (hosts.length > 8)
              Text(l10n.routingMoreHosts(hosts.length - 8), style: small),
          ],
        ],
        row(
          l10n.routingDnsFake,
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: ElarniHelpLabel(
              dns.fakeDns ? l10n.switchOn : l10n.off,
              help: l10n.fakeDnsHelp,
            ),
          ),
          key: const Key('routing-dns-fake'),
        ),
      ];
    }
    // Every state has a way on: the profile's DNS while a profile supplies
    // it, and Custom DNS, which is the app's, apart from any profile.
    final actions = [
      if (widget.onEditProfile case final edit?)
        OutlinedButton(
          key: const Key('routing-dns-edit-profile'),
          onPressed: edit,
          child: Text(l10n.editProfileDns),
        ),
      if (widget.onCustomDns case final custom?)
        OutlinedButton(
          key: const Key('routing-dns-custom'),
          onPressed: custom,
          child: Text(l10n.customDns),
        ),
    ];
    return _Panel(
      title: SettingsCategory.dns.label,
      dim: widget.dim,
      children: [
        ...children,
        if (actions.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 10),
            child: Wrap(spacing: 8, runSpacing: 6, children: actions),
          ),
      ],
    );
  }
}

/// Custom DNS's resolvers in a line: each one's address and kind, as the
/// Routing page's DNS panel names them.
String customDnsSummary(Map<String, Object?> fields) {
  String resolver(String role) {
    final doh = fields['${role}DNSType'] == 'DoH';
    final host = doh
        ? Uri.tryParse('${fields['${role}DNSDomain'] ?? ''}')?.host ?? ''
        : '';
    final address = host.isEmpty ? '${fields['${role}DNSIP'] ?? ''}' : host;
    return '$address · ${doh ? 'DoH' : 'UDP'}';
  }

  return {resolver('Remote'), resolver('Domestic')}.join(', ');
}

TextStyle _subtle(BuildContext context) =>
    TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant);

String _uniqueKey(String base, Map<String, int> seen) {
  final count = (seen[base] ?? 0) + 1;
  seen[base] = count;
  return count == 1 ? base : '$base#$count';
}

extension on String {
  String? get nonEmpty => isEmpty ? null : this;
}

/// One check of the path: its number on the line that joins the checks, and
/// a card with what it does.
class _Step extends StatelessWidget {
  const _Step({
    super.key,
    required this.number,
    required this.title,
    required this.children,
    this.help,
    this.subtitle,
    this.badge,
    this.trailing,
    this.onEdit,
    this.editKey,
    this.showEdit = false,
    this.last = false,
    this.compact = false,
    this.stop = false,
    this.dim = false,
    this.accent = false,
  });

  final int number;
  final String title;
  final String? help, subtitle;

  /// After the title, before the subtitle.
  final Widget? badge;
  final Widget? trailing;
  final VoidCallback? onEdit;
  final Key? editKey;

  /// Whether the step has an Edit button; it is off while [onEdit] is null.
  final bool showEdit;
  final bool last;

  /// Whether the title row holds no button or picker, and is lower.
  final bool compact;

  /// Whether a checked connection stops here, or passes it by.
  final bool stop, dim;

  /// Whether the step is on the path only some apps take: its number and
  /// its line to the next step are in the accent colour.
  final bool accent;
  final List<Widget> children;

  // The title row's least height, and the card's padding above it.
  static const _row = 40.0, _compactRow = 24.0, _cardTop = 10.0;

  // The number's place: its width, the gap to the card, and how far the
  // card's content starts inside it (its border and padding).
  static const _number = 30.0, _gap = 10.0, _cardInset = 15.0;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final row = compact ? _compactRow : _row;
    final rtl = Directionality.of(context) == TextDirection.rtl;
    final shift = _cardInset + _gap;
    // A step a checked connection passes by fades, all but its Edit button,
    // which still works and stays readable.
    Widget fade(Widget child) => AnimatedOpacity(
      opacity: dim ? _Card.faded : 1,
      duration: _Card.fading,
      child: child,
    );
    // Drawn in the title row, outside the card, so it is centred on the row
    // whatever the row's height.
    final circle = SizedBox(
      width: 0,
      height: _number,
      child: OverflowBox(
        minWidth: _number,
        maxWidth: _number,
        alignment: AlignmentDirectional.centerEnd,
        child: Transform.translate(
          offset: Offset(rtl ? shift : -shift, 0),
          child: Container(
            width: _number,
            height: _number,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: stop
                  ? scheme.primary
                  : accent
                  ? scheme.primaryContainer
                  : scheme.surfaceContainerHighest,
              border: accent && !stop
                  ? Border.all(color: scheme.primary, width: 2)
                  : null,
              shape: BoxShape.circle,
            ),
            child: Text(
              '$number',
              style: TextStyle(
                fontWeight: FontWeight.w700,
                color: stop
                    ? scheme.onPrimary
                    : accent
                    ? scheme.onPrimaryContainer
                    : null,
              ),
            ),
          ),
        ),
      ),
    );
    return Stack(
      clipBehavior: Clip.none,
      children: [
        // The line runs from under this number to under the next, which are
        // drawn over it; both sit about this far down their step.
        if (!last)
          PositionedDirectional(
            start: _number / 2 - 1,
            top: 31,
            bottom: -31,
            child: _StepLine(accent: accent),
          ),
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const SizedBox(width: _number + _gap),
            Expanded(
              child: Padding(
                padding: EdgeInsets.only(bottom: last ? 0 : 12),
                child: _Card(
                  dim: dim,
                  children: [
                    ConstrainedBox(
                      constraints: BoxConstraints(minHeight: row),
                      child: Row(
                        children: [
                          fade(circle),
                          Expanded(
                            // The subtitle goes under the title when the row
                            // has no room for both.
                            child: fade(
                              Wrap(
                                spacing: 10,
                                crossAxisAlignment: WrapCrossAlignment.end,
                                children: [
                                  Semantics(
                                    header: true,
                                    child: DefaultTextStyle.merge(
                                      style: elarniSectionStyle(context),
                                      child: help == null
                                          ? Text(title)
                                          : ElarniHelpLabel(title, help: help!),
                                    ),
                                  ),
                                  ?badge,
                                  if (subtitle != null)
                                    Padding(
                                      padding: const EdgeInsets.only(bottom: 1),
                                      child: Text(
                                        subtitle!,
                                        style: _subtle(context),
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ),
                          if (trailing != null) ...[
                            const SizedBox(width: 10),
                            fade(trailing!),
                          ],
                          if (showEdit)
                            Padding(
                              padding: const EdgeInsetsDirectional.only(
                                start: 8,
                              ),
                              child: OutlinedButton(
                                key: editKey,
                                style: compact
                                    ? elarniCompactButton(context)
                                    : null,
                                onPressed: onEdit,
                                child: Text(l10n.edit),
                              ),
                            ),
                        ],
                      ),
                    ),
                    if (children.isNotEmpty) const SizedBox(height: 4),
                    for (final child in children) fade(child),
                  ],
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }
}

class _StepLine extends StatelessWidget {
  const _StepLine({this.accent = false});

  final bool accent;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      width: 2,
      color: accent ? scheme.primary : scheme.outlineVariant,
    );
  }
}

/// On the path between the Apps and Rules steps while the Apps list is in
/// use: a dot on the line, and which apps go on to the rules.
class _AppFork extends StatelessWidget {
  const _AppFork({
    super.key,
    required this.lead,
    this.rest,
    this.dim = false,
  });

  final String lead;

  /// A quieter sentence after [lead].
  final String? rest;

  /// Whether a checked connection stops before it.
  final bool dim;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Stack(
      clipBehavior: Clip.none,
      children: [
        // From the top of the row to the next step's number, under it.
        const PositionedDirectional(
          start: _Step._number / 2 - 1,
          top: 0,
          bottom: -31,
          child: _StepLine(accent: true),
        ),
        Padding(
          padding: const EdgeInsets.only(bottom: 12),
          child: AnimatedOpacity(
            opacity: dim ? _Card.faded : 1,
            duration: _Card.fading,
            child: Row(
              children: [
                SizedBox(
                  width: _Step._number + _Step._gap,
                  child: Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: Padding(
                      padding: const EdgeInsetsDirectional.only(
                        start: _Step._number / 2 - 6,
                      ),
                      child: Container(
                        width: 12,
                        height: 12,
                        decoration: BoxDecoration(
                          color: scheme.primary,
                          shape: BoxShape.circle,
                        ),
                      ),
                    ),
                  ),
                ),
                Expanded(
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 7,
                    ),
                    decoration: BoxDecoration(
                      color: scheme.primary.withValues(alpha: 0.08),
                      border: Border.all(
                        color: scheme.primary.withValues(alpha: 0.45),
                      ),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Text.rich(
                      TextSpan(
                        text: lead,
                        style: TextStyle(color: scheme.onSurface),
                        children: [
                          if (rest != null)
                            TextSpan(
                              text: ' $rest',
                              style: TextStyle(color: scheme.onSurfaceVariant),
                            ),
                        ],
                      ),
                      style: const TextStyle(fontSize: 13.5),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _Card extends StatelessWidget {
  const _Card({required this.children, this.dim = false});

  final List<Widget> children;

  /// Whether a checked connection passes it by: its border fades. Its
  /// contents fade on their own, so a control in it can stay readable.
  final bool dim;

  static const faded = 0.38;
  static const fading = Duration(milliseconds: 150);

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final border = scheme.outlineVariant;
    return TweenAnimationBuilder<double>(
      tween: Tween(end: dim ? faded : 1),
      duration: fading,
      builder: (context, opacity, child) => Material(
        color: scheme.surface,
        shape: RoundedRectangleBorder(
          side: BorderSide(
            color: border.withValues(alpha: border.a * opacity),
          ),
          borderRadius: BorderRadius.circular(10),
        ),
        child: Padding(
          padding: const EdgeInsets.fromLTRB(14, _Step._cardTop, 14, 10),
          child: child,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: children,
      ),
    );
  }
}

class _Panel extends StatelessWidget {
  const _Panel({
    super.key,
    required this.title,
    required this.children,
    this.dim = false,
  });

  final String title;
  final List<Widget> children;
  final bool dim;

  @override
  Widget build(BuildContext context) {
    Widget fade(Widget child) => AnimatedOpacity(
      opacity: dim ? _Card.faded : 1,
      duration: _Card.fading,
      child: child,
    );
    return _Card(
      dim: dim,
      children: [
        Row(
          children: [
            Expanded(
              child: fade(
                Semantics(
                  header: true,
                  child: Text(title, style: elarniSectionStyle(context)),
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 6),
        fade(
          DefaultTextStyle.merge(
            style: const TextStyle(fontSize: 13, height: 1.45),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: children,
            ),
          ),
        ),
      ],
    );
  }
}

/// A rule group: its action, then its lists and rules, each list by name.
/// Rules that name single sites or addresses share one chip when there are
/// more than three of them.
class _Lane extends StatelessWidget {
  const _Lane({
    super.key,
    required this.group,
    required this.overview,
    this.ring = const {},
    this.dim = false,
  });

  final RuleGroupView group;
  final RoutingOverviewData overview;

  /// The rules a check marks: the one a connection stops at, or those named
  /// like a word.
  final Set<String> ring;

  /// Whether a checked connection stops in another group: this one fades.
  final bool dim;

  @override
  Widget build(BuildContext context) {
    final overlapsByRule = <String, OverlapView>{};
    for (final item in overview.overlaps ?? const <OverlapView>[]) {
      if (item.action == group.action) {
        overlapsByRule.putIfAbsent(item.rule, () => item);
      }
    }
    final seen = <String, int>{};
    ValueKey<String> chipKey(String text) =>
        ValueKey(_uniqueKey('routing-overview-chip:$text', seen));
    final named = <Widget>[];
    final single = <(String, String)>[];
    for (final rule in group.rules) {
      final (:name, :size) = ruleViewText(rule);
      if (size == null && rule.label.kind != RuleLabelKind.tld) {
        single.add((name, rule.text));
      } else {
        named.add(
          _Chip(
            key: chipKey(rule.text),
            label: name,
            detail: size,
            tooltip: rule.text,
            overlap: overlapsByRule[rule.text],
            overview: overview,
            ring: ring.contains(rule.text),
          ),
        );
      }
    }
    Widget chip((String, String) item) => _Chip(
      key: chipKey(item.$2),
      label: item.$1,
      overlap: overlapsByRule[item.$2],
      overview: overview,
      ring: ring.contains(item.$2),
    );
    // Many single sites fold into one chip, all but those a check marks or
    // an earlier group takes: they keep their own, by name.
    final folded = single.length <= 3
        ? const <(String, String)>[]
        : [
            for (final item in single)
              if (!ring.contains(item.$2) && overlapsByRule[item.$2] == null)
                item,
          ];
    final foldedSet = folded.toSet();
    return AnimatedOpacity(
      opacity: dim ? 0.38 : 1,
      duration: const Duration(milliseconds: 150),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: _TagRow(
          tag: RuleOutcome(group.action),
          chips: [
            ...named,
            for (final item in single)
              if (!foldedSet.contains(item)) chip(item),
            if (folded.length == 1)
              chip(folded.single)
            else if (folded.isNotEmpty)
              _Chip(
                key: ValueKey('routing-overview-more:${group.action.name}'),
                label: l10n.routingMore(folded.first.$1, folded.length - 1),
                tooltip: folded.take(40).map((item) => item.$1).join('\n'),
              ),
          ],
        ),
      ),
    );
  }
}

class _Chip extends StatelessWidget {
  const _Chip({
    super.key,
    required this.label,
    this.detail,
    this.tooltip,
    this.overlap,
    this.overview,
    this.ring = false,
    this.wrap = false,
    this.muted = false,
    this.badgeColor,
  });

  final String label;

  /// What a list holds, after its name in a quieter colour.
  final String? detail;
  final String? tooltip;

  /// What groups checked earlier take of its rule.
  final OverlapView? overlap;
  final RoutingOverviewData? overview;

  /// Whether a checked connection stops at it.
  final bool ring;
  final bool wrap;
  final bool muted;
  final Color? badgeColor;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final chip = Opacity(
      opacity: muted ? ElarniPalette.disabledOpacity : 1,
      child: Container(
        height: wrap ? null : _chipHeight,
        constraints: wrap ? const BoxConstraints(minHeight: _chipHeight) : null,
        padding: EdgeInsets.symmetric(horizontal: 9, vertical: wrap ? 4 : 0),
        decoration: BoxDecoration(
          color: scheme.surfaceContainerLow,
          border: Border.all(
            color: ring
                ? scheme.primary
                : badgeColor != null
                ? badgeColor!.withValues(alpha: 0.5)
                : overlap != null
                ? statusToneColors(
                    context,
                    StatusTone.warning,
                  ).$1.withValues(alpha: 0.45)
                : scheme.outlineVariant,
            width: ring ? 2 : 1,
          ),
          borderRadius: BorderRadius.circular(6),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (badgeColor != null) ...[
              Container(
                width: 6,
                height: 6,
                decoration: BoxDecoration(
                  color: badgeColor,
                  shape: BoxShape.circle,
                ),
              ),
              const SizedBox(width: 5),
            ],
            // A name wider than the card ends in "…".
            Flexible(
              child: Text.rich(
                TextSpan(
                  text: label,
                  children: [
                    if (detail != null)
                      TextSpan(
                        text: ' · $detail',
                        style: TextStyle(color: scheme.onSurfaceVariant),
                      ),
                  ],
                ),
                maxLines: wrap ? null : 1,
                overflow: wrap ? TextOverflow.clip : TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 12.5),
              ),
            ),
            if (overlap != null) ...[
              const SizedBox(width: 6),
              OverlapBadge.view(overlap!),
            ],
          ],
        ),
      ),
    );
    final words = overlap == null
        ? null
        : overlapText(
            overlap!,
            ruleNameOf: (action, rule) =>
                overviewRuleLabel(overview, rule, action: action),
          );
    final message = [
      if (tooltip != null && tooltip != label) tooltip!,
      if (words != null) [words.heading, ...words.lines].join('\n'),
    ].join('\n\n');
    return message.isEmpty ? chip : Tooltip(message: message, child: chip);
  }
}

/// Where a rule group, or everything else, sends a connection: a word with
/// its colour, so the colour is never the only sign.
/// A pill that says where matching traffic goes.
class RuleOutcome extends StatelessWidget {
  const RuleOutcome(this.action, {super.key, this.compact = false});

  final RuleAction action;

  /// A smaller tag without its icon, beside a line of text.
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final brightness = Theme.of(context).brightness;
    // The same three colors on every accent and platform.
    final (label, icon, background, foreground) = switch (action) {
      RuleAction.block => (
        actionName(action),
        CupertinoIcons.nosign,
        ElarniPalette.dangerBackground,
        ElarniPalette.danger,
      ),
      RuleAction.direct => (
        actionName(action),
        CupertinoIcons.arrow_right,
        ElarniPalette.infoBackground,
        ElarniPalette.info,
      ),
      RuleAction.proxy => (
        actionName(action),
        CupertinoIcons.lock,
        ElarniPalette.goodBackground,
        ElarniPalette.good,
      ),
    };
    return _Tag(
      label: label,
      icon: compact ? null : icon,
      background: background.of(brightness),
      foreground: foreground.of(brightness),
      compact: compact,
    );
  }
}

/// On a rule's chip: how many of its sites or networks a group checked
/// earlier takes, or that it never applies.
class OverlapBadge extends StatelessWidget {
  OverlapBadge.view(OverlapView overlap, {super.key})
    : never = overlap.never,
      taken = overlap.taken;

  final bool never;
  final int taken;

  @override
  Widget build(BuildContext context) {
    final (foreground, background) = statusToneColors(
      context,
      StatusTone.warning,
    );
    return Semantics(
      label: never ? l10n.overlapNeverShort : l10n.overlapLabel(taken),
      child: ExcludeSemantics(
        child: Container(
          height: 16,
          padding: const EdgeInsets.symmetric(horizontal: 5),
          decoration: BoxDecoration(
            color: background,
            borderRadius: BorderRadius.circular(99),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                CupertinoIcons.exclamationmark_triangle_fill,
                size: 10,
                color: foreground,
              ),
              const SizedBox(width: 3),
              Text(
                never ? l10n.overlapNeverShort : '$taken',
                style: TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                  color: foreground,
                  height: 1.1,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// A rounded word in its colours, with an optional icon before it.
class _Tag extends StatelessWidget {
  const _Tag({
    super.key,
    required this.label,
    required this.background,
    required this.foreground,
    this.icon,
    this.compact = false,
  });

  final String label;
  final IconData? icon;
  final Color background, foreground;
  final bool compact;

  @override
  Widget build(BuildContext context) => Container(
    height: compact ? 18 : 20,
    padding: EdgeInsetsDirectional.fromSTEB(icon == null ? 8 : 7, 0, 8, 0),
    // As wide as its word wherever it is, a Wrap or a row.
    decoration: BoxDecoration(
      color: background,
      borderRadius: BorderRadius.circular(99),
    ),
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (icon != null) ...[
          Icon(icon, size: 12, color: foreground),
          const SizedBox(width: 4),
        ],
        // A name wider than its column ends in "…".
        Flexible(
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: compact ? 11.5 : 12,
              fontWeight: FontWeight.w600,
              color: foreground,
              height: 1.2,
            ),
          ),
        ),
      ],
    ),
  );
}

/// A row of tags or chips: its [tag] in a column of its own, as wide as the
/// longest word of the rows around it allows, beside the [chips]. The tag is
/// centred on the first row of chips.
class _TagRow extends StatelessWidget {
  const _TagRow({
    required this.tag,
    required this.chips,
    this.minTag = 96,
    this.maxTag = double.infinity,
  });

  final Widget tag;
  final List<Widget> chips;

  /// The tag column's least and greatest width; a tag wider than the
  /// greatest is cut short.
  final double minTag, maxTag;

  @override
  Widget build(BuildContext context) => Row(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      // Chips line up across rows; a longer word pushes them along.
      ConstrainedBox(
        constraints: BoxConstraints(minWidth: minTag, maxWidth: maxTag),
        child: SizedBox(
          height: _chipHeight,
          child: Align(
            alignment: AlignmentDirectional.centerStart,
            widthFactor: 1,
            child: Padding(
              padding: const EdgeInsetsDirectional.only(end: 10),
              child: tag,
            ),
          ),
        ),
      ),
      Expanded(child: Wrap(spacing: 6, runSpacing: 6, children: chips)),
    ],
  );
}

const _chipHeight = 26.0;
