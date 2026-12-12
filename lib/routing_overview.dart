import 'dart:async';
import 'dart:convert';

import 'package:flutter/cupertino.dart' show CupertinoIcons;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'country_names.dart';
import 'elarni_widgets.dart';
import 'geodata.dart' show ListKind;
import 'latest_request.dart';
import 'per_app_routing.dart' show perAppRuleName, rulePath, serverLabels;
import 'routing_explain.dart' hide ListKind, RuleHit;
import 'routing_rule_text.dart';
import 'rule_check.dart' show Overlap, isInvertedRule;
import 'strings.dart';
import 'tunnel_channel.dart';

export 'routing_explain.dart' show RuleAction;
export 'rule_check.dart' show resolverRoute;

/// The group's name, as the interface writes it.
String actionName(RuleAction action) => ruleActionName(action);

/// The group's prefix in a profile's keys: BlockSites, DirectIp.
String ruleKey(RuleAction action) => switch (action) {
  RuleAction.block => 'Block',
  RuleAction.direct => 'Direct',
  RuleAction.proxy => 'Proxy',
};

/// One rule group: the sites and addresses it matches, and the managed domain
/// lists that add to it.
typedef RuleGroup = ({RuleAction action, List<String> sites, List<String> ips});

/// A downloaded list of a routing profile: its link and where its sites go.
typedef ManagedList = ({RuleAction action, String url});

/// A resolver of a routing profile: "DoH" with its URL, or "DoU" with its IP.
typedef ProfileResolver = ({String type, String address});

/// A routing profile as the overview reads it, with the fields, aliases and
/// defaults native decode_routing uses (native/elarni-domain/src/routing.rs).
final class RoutingRules {
  const RoutingRules._({
    required this.groups,
    required this.managed,
    required this.proxyFallback,
    required this.remoteDns,
    required this.domesticDns,
    required this.directDnsDomains,
    required this.directDnsLists,
    required this.hosts,
    required this.fakeDns,
    required this.domainStrategy,
  });

  /// The rule groups in the order they run; one with no rules is left out.
  final List<RuleGroup> groups;

  /// The downloaded lists that route sites, in the profile's order: the core
  /// checks them after every rule of [groups] (merge_managed_routing in
  /// native/elarni-domain/src/routing.rs).
  final List<ManagedList> managed;

  /// Whether a connection no rule takes goes to the server.
  final bool proxyFallback;
  final ProfileResolver? remoteDns, domesticDns;

  /// The domains the direct resolver answers; null when it answers none of
  /// its own and is asked after the remote one.
  final List<String>? directDnsDomains;
  final List<String> directDnsLists;
  final Map<String, String> hosts;
  final bool fakeDns;
  final String domainStrategy;

  static const _orders = {
    'block-direct-proxy',
    'block-proxy-direct',
    'direct-block-proxy',
    'direct-proxy-block',
    'proxy-block-direct',
    'proxy-direct-block',
  };

  /// The profile [json] holds; null when it is not a profile's JSON object.
  static RoutingRules? tryParse(String json) {
    final Object? value;
    try {
      value = jsonDecode(json);
    } on FormatException {
      return null;
    }
    if (value is! Map) return null;
    final profile = Map<String, Object?>.from(value);
    String text(String key, [String? alias]) =>
        '${profile[key] ?? (alias == null ? null : profile[alias]) ?? ''}'
            .trim();
    bool flag(String key, {required bool fallback}) {
      final value = profile[key];
      return value == null ? fallback : '$value'.toLowerCase() == 'true';
    }

    List<String> list(String key) => [
      if (profile[key] case final List items)
        for (final item in items)
          if (item is String && item.trim().isNotEmpty) item.trim(),
    ];
    final managed = <ManagedList>[];
    final dnsLists = <String>[];
    if (profile['ManagedSources'] case final List sources) {
      for (final source in sources) {
        if (source case {
          'url': final String url,
          'destination': final String to,
        } when url.isNotEmpty) {
          switch (to.toLowerCase()) {
            case 'dns':
              dnsLists.add(url);
            case final name
                when RuleAction.values.any((action) => action.name == name):
              managed.add((action: RuleAction.values.byName(name), url: url));
          }
        }
      }
    }
    final order = text('RouteOrder').toLowerCase();
    final groups = <RuleGroup>[
      for (final name
          in (_orders.contains(order) ? order : 'block-proxy-direct').split(
            '-',
          ))
        (
          action: RuleAction.values.byName(name),
          sites: list('${ruleKey(RuleAction.values.byName(name))}Sites'),
          ips: list('${ruleKey(RuleAction.values.byName(name))}Ip'),
        ),
    ];
    ProfileResolver? resolver(String role) {
      final type = text('${role}DNSType').toLowerCase() == 'dou'
          ? 'DoU'
          : 'DoH';
      final ip = switch (text('${role}DNSIP', '${role}DNSIp')) {
        '' => text('${role}Dns'),
        final ip => ip,
      };
      final address = type == 'DoH' ? text('${role}DNSDomain') : ip;
      return address.isEmpty && ip.isEmpty
          ? null
          : (type: type, address: address.isEmpty ? ip : address);
    }

    return RoutingRules._(
      groups: [
        for (final group in groups)
          if (group.sites.isNotEmpty || group.ips.isNotEmpty) group,
      ],
      managed: managed,
      proxyFallback: flag('GlobalProxy', fallback: true),
      remoteDns: resolver('Remote'),
      domesticDns: resolver('Domestic'),
      directDnsDomains: profile['DomesticDNSDomains'] is List
          ? list('DomesticDNSDomains')
          : null,
      directDnsLists: dnsLists,
      hosts: {
        if (profile['DnsHosts'] case final Map hosts)
          for (final MapEntry(:key, :value) in hosts.entries) '$key': '$value',
      },
      fakeDns:
          flag('FakeDNS', fallback: false) || flag('FakeDns', fallback: false),
      domainStrategy: switch (text('DomainStrategy')) {
        '' => 'IPIfNonMatch',
        final strategy => strategy,
      },
    );
  }
}

/// A readable name for a routing [rule]: a list's name, with what kind of
/// list it is and its code ("geosite:youtube") to look its size up by; else
/// the site or address as written. Names are made up only where their meaning
/// is fixed: the rule's own form ("domain:ru"), country codes, the local
/// network, and how well-known services write their names. Any other list is
/// named by its code, which in the common list files is the list's name.
({String label, ListKind? kind, String? code}) ruleLabel(String rule) {
  final text = rule.trim();
  final body = text.replaceFirst(RegExp('^!+'), '');
  final leadingBang = body.length != text.length;
  final colon = body.indexOf(':');
  final prefix = colon < 0 ? '' : body.substring(0, colon).toLowerCase();
  final rawValue = colon < 0 ? body : body.substring(colon + 1);
  final code = rawValue.toLowerCase();
  switch (prefix) {
    case 'geosite' when !leadingBang:
      return (
        label: code == 'private' ? l10n.localNetwork : _brands[code] ?? rawValue,
        kind: ListKind.sites,
        code: 'geosite:$code',
      );
    case 'geoip':
      final cleanValue = rawValue.replaceFirst(RegExp('^!+'), '');
      final cleanCode = cleanValue.toLowerCase();
      // Geoip files name a country's networks by its two-letter code.
      final country = RegExp(r'^[a-z]{2}$').hasMatch(cleanCode)
          ? countryName(cleanCode)
          : null;
      final base = cleanCode == 'private'
          ? l10n.localNetwork
          : country ?? _brands[cleanCode] ?? cleanValue;
      return (
        label: isInvertedRule(text) ? l10n.routingOutside(base) : base,
        kind: ListKind.networks,
        code: 'geoip:$cleanCode',
      );
    case 'domain' when !leadingBang && !rawValue.contains('.') && rawValue.isNotEmpty:
      return (label: l10n.allTldSites(code), kind: null, code: null);
    case 'domain' || 'full' when !leadingBang:
      return (label: rawValue, kind: null, code: null);
    default:
      return (label: rule, kind: null, code: null);
  }
}

/// How a chip shows [rule]: its name, and for a list what it holds, with its
/// size when [counts] has the list.
({String name, String? size}) ruleText(
  String rule, [
  Map<String, int> counts = const {},
]) {
  final label = ruleLabel(rule);
  final count = counts[label.code];
  final size = switch (label.kind) {
    null => null,
    ListKind.sites when count != null => l10n.routingSitesCount(
      count,
      l10n.routingEntryCount(count),
    ),
    ListKind.networks when count != null => l10n.routingNetworksCount(
      count,
      l10n.routingEntryCount(count),
    ),
    ListKind.sites => l10n.routingSitesKind,
    ListKind.networks => l10n.routingNetworksKind,
  };
  return (name: label.label, size: size);
}

/// How a rule reads in a chip or a line: its name, with a list's size.
String ruleName(String rule, [Map<String, int> counts = const {}]) =>
    switch (ruleText(rule, counts)) {
      (:final name, size: null) => name,
      (:final name, size: final size?) => l10n.routingListLabel(name, size),
    };

/// Codes of the common lists (v2fly domain-list-community and the lists made
/// from it) that name one service.
const _brands = {
  'amazon': 'Amazon',
  'apple': 'Apple',
  'cloudflare': 'Cloudflare',
  'discord': 'Discord',
  'epicgames': 'Epic Games',
  'escapefromtarkov': 'Escape from Tarkov',
  'facebook': 'Facebook',
  'faceit': 'FACEIT',
  'github': 'GitHub',
  'google': 'Google',
  'google-deepmind': 'Google DeepMind',
  'google-play': 'Google Play',
  'instagram': 'Instagram',
  'microsoft': 'Microsoft',
  'netflix': 'Netflix',
  'openai': 'OpenAI',
  'pinterest': 'Pinterest',
  'riot': 'Riot Games',
  'spotify': 'Spotify',
  'steam': 'Steam',
  'telegram': 'Telegram',
  'tiktok': 'TikTok',
  'twitch': 'Twitch',
  'twitter': 'X (Twitter)',
  'whatsapp': 'WhatsApp',
  'youtube': 'YouTube',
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
  });

  /// The settings as saved, with network route checkboxes flipped and not
  /// saved yet, and per-app routing as its tab shows it.
  final TunnelSettings settings;
  final bool desktopCore;
  final bool linux;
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

  /// New profile: an empty draft whose Save adds one more profile.
  final VoidCallback? onNewProfile;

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
  ({RuleAction action, String rule})? named,
  ({int step, RoutingCheckData check})? site,
  int? step,
});

class _RoutingOverviewState extends State<RoutingOverview> {
  TunnelSettings get settings => widget.settings;
  bool get desktopCore => widget.desktopCore;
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
  late LatestRequest<RoutingCheckData> _checkRequest =
      LatestRequest<RoutingCheckData>(settle: widget.checkSettle)
        ..addListener(_onAsyncChanged);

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
    _checkRequest
      ..removeListener(_onAsyncChanged)
      ..dispose();
    _check.dispose();
    super.dispose();
  }

  void _onAsyncChanged() {
    if (_active case final active? when _overview.value != null) {
      _pickerCounts[(widget.explain, active.json)] = _overview.value!.ruleCount;
    }
    if (mounted) setState(() {});
  }

  GeoFilePaths get _activeFiles => switch (_active) {
    final active? => widget.files ?? GeoFilePaths.fromProfile(active),
    null => GeoFilePaths.none,
  };

  void _syncOverview({required bool notify}) {
    final active = _active;
    if (active == null) return _overview.clear(notify: notify);
    final client = widget.explain, files = _activeFiles;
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
    if (text.isEmpty || word || listed) return _checkRequest.clear(notify: notify);
    final client = widget.explain, profile = _active?.json, files = _activeFiles;
    final routes = effectiveRoutes(settings, desktopCore: desktopCore, linux: widget.linux);
    final key = (client, client.cacheEpoch, profile, files, text, routes);
    final cached = client.peekCheck(profile: profile, files: files, target: text, routes: routes);
    if (cached != null) return _checkRequest.resolve(key, cached, notify: notify);
    _checkRequest.ask(
      key,
      () => client.routingCheck(profile: profile, files: files, target: text, routes: routes),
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
    final overview = active == null ? null : _overview.value;
    final found = _find(overview);
    final step = found?.step;
    final app = found?.app;
    // An app the list does not have stops at Other apps.
    final others = step == 2 && app == null;
    // While the Apps list is in use the path forks after it: steps 3 and 4
    // are only for the apps that go on.
    final listed = settings.xrayTunEnabled && _appList;
    final path = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        AnimatedOpacity(
          opacity: noProfiles && _check.text.trim().isEmpty ? _Card.faded : 1,
          duration: _Card.fading,
          child: _checkField(context, overview, found),
        ),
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
          // with none shown, the rules are a new profile's.
          onEdit: !enabled
              ? null
              : shown != null
              ? () => widget.onEditProfile(shown)
              : widget.onNewProfile,
          editKey: const Key('routing-edit-rules'),
          showEdit: shown != null || widget.onNewProfile != null,
          children: _rules(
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
          trailing: active != null && overview == null ? null : _outcomeTag(
            overview == null || overview.proxyFallback
                ? RuleAction.proxy
                : RuleAction.direct,
            serverKey: const Key('routing-server-rules'),
          ),
          children: [
            if (active != null && overview == null)
              Text(_overview.pending ? l10n.checkReading : l10n.checkUnreadable, style: _subtle(context)),
          ],
        ),
      ],
    );
    final side = _dns(active, overview, dim: profileInactive || step != null);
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
  _Found? _find(RoutingOverviewData? overview) {
    final text = _check.text.trim();
    if (text.isEmpty) return null;
    final app = _namedApps(text).firstOrNull;
    final word = !RegExp(r'[.:/\\]').hasMatch(text);
    final tun = settings.xrayTunEnabled;
    _Found found({
      bool pending = false,
      bool unreadable = false,
      ({RuleAction action, String rule})? named,
      ({int step, RoutingCheckData check})? site,
      int? step,
    }) => (
      app: app,
      word: word,
      pending: pending,
      unreadable: unreadable,
      named: named,
      site: site,
      step: step,
    );
    // A listed app first, then a rule named like the word, then the word as
    // an app the list leaves out.
    if (tun && app != null && _appTarget(app) != 'routing') return found(step: 2);
    if (word) {
      if (_active != null && _overview.pending) return found(pending: true);
      if (_active != null && _overview.error != null) return found(unreadable: true);
      final named = _namedRule(overview, text);
      // Only listed apps use the VPN: other apps go directly.
      final otherApp =
          tun && app == null && named == null && _appList && settings.perAppMode == 'proxyOnly';
      return found(named: named, step: otherApp ? 2 : named != null ? 3 : null);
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
    final prefix = RegExp(
      r'^(geosite|geoip|domain|full|keyword|regexp|ext:[^:]*):',
      caseSensitive: false,
    );
    for (final group in overview.groups) {
      for (final rule in group.rules) {
        if (!rule.inverted &&
            (rule.text.replaceFirst(prefix, '').toLowerCase().contains(query) ||
                ruleViewName(rule).toLowerCase().contains(query))) {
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
    _Found? found,
  ) {
    final stop = found?.site;
    final subtle = _subtle(context).copyWith(fontSize: 12.5);
    final text = _check.text.trim();
    void clear() => setState(() {
      _check.clear();
      _syncCheck(notify: false);
    });
    final check = stop?.check;
    final tun = settings.xrayTunEnabled;
    final namedOverlap = found?.named == null
        ? null
        : overview?.overlap(found!.named!.action, found.named!.rule);
    // The check gives one answer with one tag: where the path stops.
    final lines = <Widget>[
      if (found?.app case final app? when !tun)
        Text(
          desktopCore
              ? l10n.checkAppOff(perAppRuleName(app), l10n.systemWideVpn)
              : l10n.perAppNeedsXrayTun,
          style: subtle,
        ),
      if (found != null) ?_answer(context, found, overview, subtle),
      if (namedOverlap != null)
        Text(
          namedOverlap.never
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
      // What may change the answer: the address checked next, lists not
      // read yet, and apps the rules never see.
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
      ],
      if ((stop != null && stop.step != 1 ||
              found?.named != null && found?.app == null) &&
          tun &&
          _appList &&
          settings.perAppMode == 'proxyOnly')
        Text(l10n.checkOnlyListedApps, style: subtle),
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
        _newProfileButton(create),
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
          onPressed: enabled ? create : null,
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
    RoutingOverviewData? overview, {
    required bool dim,
  }) {
    final custom = settings.profileDNSMode == 'custom';
    final shown = _shown;
    return _DnsPanel(
      key: const Key('routing-dns-panel'),
      fromProfile: settings.useDNSFromJSON && !custom,
      custom: custom ? settings.customDNS ?? const {} : null,
      hasProfile: active != null,
      dns: overview?.dns,
      pending: active != null && _overview.pending,
      dim: dim,
      // A turned-off profile's DNS can be edited before it is turned on.
      onEditProfile:
          shown != null && enabled && settings.useDNSFromJSON && !custom
          ? () => widget.onEditProfile(shown, section: 1)
          : null,
      onCustomDns: enabled ? widget.onCustomDns : null,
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
    required this.hasProfile,
    required this.dns,
    required this.pending,
    required this.dim,
    required this.onEditProfile,
    required this.onCustomDns,
  });

  /// Whether the DNS is the profile's; Settings > DNS can set its own.
  final bool fromProfile;

  /// Custom DNS's fields while Settings > DNS chooses it, else null.
  final Map<String, Object?>? custom;

  /// Whether an enabled profile is shown.
  final bool hasProfile;
  final DnsView? dns;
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
    String resolver(ResolverView resolver) => resolver.type == DnsType.doH
        ? '${resolver.host.nonEmpty ?? resolver.address} · DoH'
        : '${resolver.address} · UDP';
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
    } else if (dns == null) {
      children = [Text(widget.pending ? l10n.checkReading : l10n.checkUnreadable, style: subtle)];
    } else {
      final servers = dns.resolvers;
      final second = dns.second;
      final directNames = [
        for (final site in second?.sites ?? const <RuleView>[])
          ruleViewName(site),
        for (final url in second?.lists ?? const <String>[])
          managedListName(url),
      ];
      final hosts = dns.hosts;
      children = [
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
                if (index == 1 && directNames.isNotEmpty)
                  Text(
                    l10n.routingDnsFor(
                      _RoutingOverviewState._join(directNames),
                    ),
                    style: small,
                  ),
              ],
              // A site list set but empty leaves it no site, and the core
              // skips it as a fallback too (compiler.rs skipFallback).
              if (second != null && second.answers != SecondAnswers.sites)
                Text(
                  second.answers == SecondAnswers.fallback
                      ? l10n.routingDnsSecond
                      : l10n.routingDnsNoSites,
                  key: const Key('routing-dns-second'),
                  style: small,
                ),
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

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final chip = Container(
      height: wrap ? null : _chipHeight,
      constraints: wrap ? const BoxConstraints(minHeight: _chipHeight) : null,
      padding: EdgeInsets.symmetric(horizontal: 9, vertical: wrap ? 4 : 0),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerLow,
        border: Border.all(
          color: ring
              ? scheme.primary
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
    final scheme = Theme.of(context).colorScheme;
    final (label, icon, background, foreground) = switch (action) {
      RuleAction.block => (
        actionName(action),
        CupertinoIcons.nosign,
        scheme.errorContainer,
        scheme.onErrorContainer,
      ),
      RuleAction.direct => (
        actionName(action),
        CupertinoIcons.arrow_right,
        scheme.tertiaryContainer,
        scheme.onTertiaryContainer,
      ),
      RuleAction.proxy => (
        actionName(action),
        CupertinoIcons.lock,
        scheme.primaryContainer,
        scheme.onPrimaryContainer,
      ),
    };
    return _Tag(
      label: label,
      icon: compact ? null : icon,
      background: background,
      foreground: foreground,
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

  // Legacy constructor kept for routing_rules_editor.dart until PR 4a.
  OverlapBadge(Overlap overlap, {super.key})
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

/// What a group checked earlier takes of a rule: a heading, then each
/// example with where it goes and by which rule.
({String heading, List<String> lines}) overlapWords(Overlap overlap) => (
  heading: overlap.never
      ? l10n.overlapNever
      : overlap.sites
      ? l10n.overlapSites(overlap.taken)
      : l10n.overlapNetworks(overlap.taken),
  lines: [
    for (final example in overlap.examples)
      l10n.overlapExample(
        example.item,
        actionName(example.hit.action),
        ruleLabel(example.hit.rule).label,
      ),
    if (overlap.taken > overlap.examples.length)
      l10n.overlapMore(overlap.taken - overlap.examples.length),
  ],
);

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
