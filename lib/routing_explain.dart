import 'dart:async';
import 'dart:collection';
import 'dart:convert';

import 'platform_services.dart' show PlatformException;
import 'routing_policy.dart' show PolicyTarget, RoutingPolicy;
import 'tunnel_channel.dart' show RoutingProfile;

/// The most resolvers a profile lists (`MAX_DNS_LOOKUPS` in
/// `native/elarni-domain/src/routing.rs`).
const maxDnsLookups = 4;

/// The most names the network's own resolver is asked for first
/// (`MAX_SYSTEM_DNS_NAMES`).
const maxSystemDnsNames = 1024;

/// Pure-Dart transport interface and wire DTOs for `elarni-domain`'s routing
/// explanation and DNS editor operations (`routing_explain.rs`, `dns_editor.rs`).
/// Pure-Dart transport interface and wire DTOs for `elarni-domain`'s routing
/// explanation and presets operations (`native/elarni-domain/src/routing_explain.rs`,
/// `routing.rs`).
/// Pure-Dart transport interface and wire DTOs for `elarni-domain`'s routing
/// explanation and draft operations (`routing_explain.rs`, `routing_draft.rs`).
abstract interface class RoutingExplain {
  Future<RoutingOverviewData> routingOverview({
    required String profile,
    GeoFilePaths files = GeoFilePaths.none,
    bool serverCarriesUdp = true,
  });
  Future<RoutingCheckData> routingCheck({
    String? profile,
    GeoFilePaths files = GeoFilePaths.none,
    required String target,
    NetworkRoutes? routes,
  });
  Future<RoutingListsData> routingLists([
    GeoFilePaths files = GeoFilePaths.none,
  ]);

  /// A list rule's size and first [limit] entries; `null` when [rule] does not
  /// name a geofile list (`not_a_list_rule`).
  Future<RoutingEntriesData?> routingEntries(
    GeoFilePaths files,
    String rule, {
    int limit = 4,
  });
  Future<RuleMeaning> routingDescribe(
    String rule, [
    GeoFilePaths files = GeoFilePaths.none,
  ]);
  Future<RoutePlanData> routePlan({
    required String platform,
    required List<String> includedRoutes,
    List<String> excludedRoutes = const [],
    bool includeAllNetworks = false,
    bool blockWithoutVpn = false,
    bool hideVpnIcon = false,
    bool keepDiscovery = false,
    bool enforceRoutes = false,
  });
  Future<DnsDraftData> dnsDraft({
    required Map<String, Object?> profile,
    List<String>? managedListIds,
  });
  Future<DnsComposeData> dnsCompose(DnsComposeInput input);
  Future<RoutingPresetsData> routingPresets();
  Future<RoutingDraftNormalizeData> routingDraftNormalize(
    Map<String, Object?> profile,
  );
  Future<RoutingDraftDescribeData> routingDraftDescribe({
    required RoutingDraftState before,
    required RoutingDraftState after,
  });
  Future<RoutingDraftUndoData> routingDraftUndo({
    required RoutingDraftState before,
    required RoutingDraftState after,
    required String changeId,
  });
  Future<RoutingDraftMatchPendingData> routingDraftMatchPending({
    required List<PendingResolverRow> previous,
    required List<PendingResolverRow> next,
  });
}

/// Optional policy-aware (`policyVersion: 1`) extension to [RoutingExplain].
abstract interface class PolicyRoutingExplain implements RoutingExplain {
  Future<PolicyOverviewData> policyRoutingOverview(Map<String, Object?> payload);
  Future<PolicyCheckData> policyRoutingCheck(Map<String, Object?> payload);
}

const int policyExplainVersion = 1;

Map<String, Object?> routingOverviewPayload({
  required String profile,
  GeoFilePaths files = GeoFilePaths.none,
  bool serverCarriesUdp = true,
}) => {'profile': profile, 'files': files.toMap(), 'serverCarriesUdp': serverCarriesUdp};

Map<String, Object?> routingCheckPayload({
  String? profile,
  GeoFilePaths files = GeoFilePaths.none,
  required String target,
  NetworkRoutes? routes,
}) => {
  if (profile != null) 'profile': profile,
  'files': files.toMap(),
  'target': target,
  if (routes != null) 'routes': routes.toMap(),
};

Map<String, Object?> routingListsPayload([GeoFilePaths files = GeoFilePaths.none]) =>
    {'files': files.toMap()};

Map<String, Object?> routingEntriesPayload(GeoFilePaths files, String rule, {int limit = 4}) =>
    {'files': files.toMap(), 'rule': rule, 'limit': limit};

Map<String, Object?> routingDescribePayload(String rule, [GeoFilePaths files = GeoFilePaths.none]) =>
    {'rule': rule, 'files': files.toMap()};

Map<String, Object?> routePlanPayload({
  required String platform,
  required List<String> includedRoutes,
  List<String> excludedRoutes = const [],
  bool includeAllNetworks = false,
  bool blockWithoutVpn = false,
  bool hideVpnIcon = false,
  bool keepDiscovery = false,
  bool enforceRoutes = false,
}) => {
  'platform': platform,
  'includedRoutes': includedRoutes,
  'excludedRoutes': excludedRoutes,
  'includeAllNetworks': includeAllNetworks,
  'blockWithoutVpn': blockWithoutVpn,
  'hideVpnIcon': hideVpnIcon,
  'keepDiscovery': keepDiscovery,
  'enforceRoutes': enforceRoutes,
};

Map<String, Object?> dnsDraftPayload({
  required Map<String, Object?> profile,
  List<String>? managedListIds,
}) => {
  'profile': profile,
  if (managedListIds != null) 'managedListIds': managedListIds,
};

Map<String, Object?> routingDraftNormalizePayload(Map<String, Object?> profile) =>
    {'op': 'normalize', 'profile': profile};

/// What the routing editor compares: a profile and, once it has one, its policy.
typedef RoutingDraftState = ({
  Map<String, Object?> profile,
  RoutingPolicy? policy,
});

Map<String, Object?> _draftPairPayload(
  String op,
  RoutingDraftState before,
  RoutingDraftState after,
) => {
  'op': op,
  'before': before.profile,
  'after': after.profile,
  if (before.policy case final policy?) 'beforePolicy': policy.toMap(),
  if (after.policy case final policy?) 'afterPolicy': policy.toMap(),
};

Map<String, Object?> routingDraftDescribePayload({
  required RoutingDraftState before,
  required RoutingDraftState after,
  int? offset,
  int? limit,
}) => {
  ..._draftPairPayload('describe', before, after),
  if (limit != null) 'limit': limit,
  if (limit != null && offset != null) 'offset': offset,
};

Map<String, Object?> routingDraftUndoPayload({
  required RoutingDraftState before,
  required RoutingDraftState after,
  required String changeId,
}) => {..._draftPairPayload('undo', before, after), 'changeId': changeId};

Map<String, Object?> routingDraftMatchPendingPayload({
  required List<PendingResolverRow> previous,
  required List<PendingResolverRow> next,
}) => {
  'op': 'matchPending',
  'previous': [for (final row in previous) row.toMap()],
  'next': [for (final row in next) row.toMap()],
};

/// Where the selected server's traffic goes Direct (`directSources` in
/// `native/elarni-domain/src/direct_sources.rs`), in the domain's order.
enum DirectSourceId { rules, defaultRoute, dns, perApp, profileOwn }

enum DirectCertainty { certain, possible }

final class DirectSource extends _Value {
  const DirectSource(this.id, this.certainty);
  final DirectSourceId id;
  final DirectCertainty certainty;
  @override
  List<Object?> get _props => [id, certainty];
}

/// The sources of a `directSources` reply (empty: nothing goes Direct), or
/// null when it is not known: another schemaVersion, an unsupported
/// policyVersion, an unknown certainty or a reply that is not one. A source
/// this version does not know is left out.
List<DirectSource>? decodeDirectSources(Object? reply) {
  try {
    final map = _asMap(reply, 'directSources');
    map.checkSchema('directSources');
    if (map.containsKey('policyVersion') && map['policyVersion'] != policyExplainVersion) {
      return null;
    }
    final sources = <DirectSource>[];
    for (final item in map.objs('sources')) {
      final certainty = item.en('certainty', DirectCertainty.values);
      final id = DirectSourceId.values.asNameMap()[item.str('id')];
      if (id != null) sources.add(DirectSource(id, certainty));
    }
    return sources;
  } on FormatException {
    return null;
  }
}

bool hasUserDirectSources(List<DirectSource> sources) =>
    sources.any((s) => s.id != DirectSourceId.profileOwn);

bool hasProfileOwnDirectSource(List<DirectSource> sources) =>
    sources.any((s) => s.id == DirectSourceId.profileOwn);

bool hasPossibleDirectSource(List<DirectSource> sources) =>
    sources.any((s) => s.certainty == DirectCertainty.possible);

abstract class _Value {
  const _Value();
  List<Object?> get _props;
  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other.runtimeType == runtimeType && _eq(_props, (other as _Value)._props);
  @override
  int get hashCode => Object.hash(runtimeType, _hash(_props));
}

/// Paths of a profile's full original geofiles (`GeoFiles` in Rust).
final class GeoFilePaths extends _Value {
  const GeoFilePaths({this.sites, this.networks});
  static const none = GeoFilePaths();

  static String? original(List<Map<String, Object?>> geofiles, String name) {
    for (final file in geofiles) {
      if (file['name'] == name &&
          file['original'] is String &&
          (file['original']! as String).isNotEmpty) {
        return file['original']! as String;
      }
    }
    return null;
  }

  factory GeoFilePaths.fromGeofiles(List<Map<String, Object?>> geofiles) =>
      GeoFilePaths(
        sites: original(geofiles, 'geosite'),
        networks: original(geofiles, 'geoip'),
      );

  factory GeoFilePaths.fromProfile(RoutingProfile profile) =>
      GeoFilePaths.fromGeofiles(profile.geofiles);

  final String? sites, networks;
  bool get isEmpty =>
      (sites == null || sites!.isEmpty) && (networks == null || networks!.isEmpty);

  Map<String, Object?> toMap() => {
    if (sites != null && sites!.isNotEmpty) 'sites': sites,
    if (networks != null && networks!.isNotEmpty) 'networks': networks,
  };

  @override
  List<Object?> get _props => [
    sites?.isEmpty == true ? null : sites,
    networks?.isEmpty == true ? null : networks,
  ];
}

/// Effective VPN network routes passed to `routingCheck` (`NetworkRoutes`).
final class NetworkRoutes extends _Value {
  const NetworkRoutes({
    this.included = const [],
    this.excluded = const [],
    this.includeAll = false,
  });
  final List<String> included, excluded;
  final bool includeAll;

  Map<String, Object?> toMap() =>
      {'included': included, 'excluded': excluded, 'includeAll': includeAll};

  @override
  List<Object?> get _props => [included, excluded, includeAll];
}

/// `routePlan` v1 response (`RoutePlanResponse` in `native/elarni-domain/src/cidr.rs`).
final class RoutePlanData extends _Value {
  const RoutePlanData({
    required this.ok,
    this.error,
    required this.canonicalIncluded,
    required this.canonicalExcluded,
    required this.hasEffectiveRoutes,
    required this.routesIpv6,
    required this.requiredRoutes,
    this.preview,
    required this.installed,
  });

  factory RoutePlanData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutePlanData');
    final ok = m.flag('ok');
    final previewMap = m.objOrNull('preview');
    if (ok && previewMap == null) {
      throw const FormatException('Expected preview when RoutePlanData.ok is true.');
    }
    return RoutePlanData(
      ok: ok,
      error: m.strOrNull('error'),
      canonicalIncluded: m.strs('canonicalIncluded'),
      canonicalExcluded: m.strs('canonicalExcluded'),
      hasEffectiveRoutes: m.flag('hasEffectiveRoutes'),
      routesIpv6: m.flag('routesIpv6'),
      requiredRoutes: m.strs('requiredRoutes'),
      preview: previewMap == null
          ? null
          : NetworkRoutes(
              included: previewMap.strs('included'),
              excluded: previewMap.strs('excluded'),
              includeAll: previewMap.flag('includeAll'),
            ),
      installed: m.strs('installed'),
    );
  }

  final bool ok, hasEffectiveRoutes, routesIpv6;
  final String? error;
  final List<String> canonicalIncluded, canonicalExcluded, requiredRoutes, installed;
  final NetworkRoutes? preview;

  @override
  List<Object?> get _props => [
    ok,
    error,
    canonicalIncluded,
    canonicalExcluded,
    hasEffectiveRoutes,
    routesIpv6,
    requiredRoutes,
    preview,
    installed,
  ];
}

/// Decodes a `routePlan` v1 reply, validating `schemaVersion == 1` and shape.
RoutePlanData decodeRoutePlan(Object? reply) =>
    RoutePlanData.fromMap(_asMap(reply, 'routePlan'));

enum RuleAction { block, direct, proxy }
enum RuleField { sites, ips }
enum ListKind { sites, networks }
enum DomainStrategy { asIs, ipIfNonMatch, ipOnDemand }
enum DnsType { doH, doU }
/// Which names a resolver is asked for: every name no resolver has as its own,
/// in turn; its own sites only; or none (its site list is set but empty).
enum ResolverAnswers { all, sites, none }
enum CheckNote { addressNext, addressFirst }
enum ListState { read, missing, unread }
enum RuleLabelKind { private, brand, country, list, tld, site, raw }
enum RuleMeaningForm {
  managedList, list, extFile, notNetwork, network, address,
  regexp, tld, domain, full, keyword, dotless, plain,
}

typedef RuleLabel = ({RuleLabelKind kind, String value});
typedef RuleListView = ({ListKind kind, String code, int? count});
typedef RuleView = ({
  String text,
  RuleField field,
  RuleLabel label,
  RuleListView? list,
  bool inverted,
  bool plain,
});
typedef ManagedListView = ({RuleAction action, String url});
/// A fixed address: a name, or "*." and a suffix ([wildcard]), and the
/// address it answers.
typedef HostView = ({String name, String address, bool wildcard});
typedef OverlapExampleView = ({String item, RuleAction action, String rule});
typedef RuleHit = ({RuleAction action, String rule});

RuleLabel _label(Map<String, Object?> m) =>
    (kind: m.en('kind', RuleLabelKind.values), value: m.str('value'));
RuleHit _hit(Map<String, Object?> m) =>
    (action: m.en('action', RuleAction.values), rule: m.str('rule'));

RuleView _ruleView(Map<String, Object?> m) {
  final list = m.objOrNull('list');
  return (
    text: m.str('text'),
    field: m.en('field', RuleField.values),
    label: _label(m.obj('label')),
    list: list == null
        ? null
        : (kind: list.en('kind', ListKind.values), code: list.str('code'), count: list.intOrNull('count')),
    inverted: m.flag('inverted'),
    plain: m.flag('plain'),
  );
}

HostView _hostView(Map<String, Object?> m) =>
    (name: m.str('name'), address: m.str('address'), wildcard: m.flag('wildcard'));

final class RuleGroupView extends _Value {
  const RuleGroupView({required this.action, required this.rules});
  factory RuleGroupView.fromMap(Map<String, Object?> m) => RuleGroupView(
    action: m.en('action', RuleAction.values),
    rules: [for (final item in m.objs('rules')) _ruleView(item)],
  );
  final RuleAction action;
  final List<RuleView> rules;
  @override
  List<Object?> get _props => [action, rules];
}

/// A resolver, in the order the profile's resolvers are asked.
final class ResolverView extends _Value {
  const ResolverView({
    required this.type,
    required this.address,
    required this.host,
    required this.route,
    required this.forced,
    required this.answers,
    this.sites = const [],
    this.lists = const [],
  });
  factory ResolverView.fromMap(Map<String, Object?> m) => ResolverView(
    type: _dnsType(m['type']),
    address: m.str('address'),
    host: m.str('host'),
    route: m['route'] == null ? null : m.en('route', RuleAction.values),
    forced: m.flag('forced'),
    answers: m.en('answers', ResolverAnswers.values),
    sites: [for (final item in m.objs('sites')) _ruleView(item)],
    lists: m.strs('lists'),
  );
  final DnsType type;

  /// A DoH URL or a DoU address; [host] is what to show.
  final String address, host;

  /// Where its own lookups go; null while that cannot be told.
  final RuleAction? route;

  /// The compiler sends its lookups through the server whatever the rules say.
  final bool forced;
  final ResolverAnswers answers;

  /// Its site rules and its downloaded DNS lists' links.
  final List<RuleView> sites;
  final List<String> lists;
  @override
  List<Object?> get _props => [type, address, host, route, forced, answers, sites, lists];
}

final class DnsView extends _Value {
  const DnsView({required this.resolvers, this.system, required this.hosts, required this.fakeDns});
  factory DnsView.fromMap(Map<String, Object?> m) => DnsView(
    resolvers: [for (final item in m.objs('resolvers')) ResolverView.fromMap(item)],
    system: m.objOrNull('system')?.strs('names'),
    hosts: [for (final item in m.objs('hosts')) _hostView(item)],
    fakeDns: m.flag('fakeDns'),
  );
  final List<ResolverView> resolvers;

  /// The names the network's own resolver is asked for first (System DNS);
  /// null when it is asked for none.
  final List<String>? system;
  final List<HostView> hosts;
  final bool fakeDns;
  @override
  List<Object?> get _props => [resolvers, system, hosts, fakeDns];
}

/// How a profile's DNS answers a name, without asking anyone (`DnsCheckView`).
final class DnsCheckView extends _Value {
  const DnsCheckView({
    this.fixed,
    this.system,
    required this.fake,
    required this.resolvers,
    required this.uncertain,
  });
  factory DnsCheckView.fromMap(Map<String, Object?> m) => DnsCheckView(
    fixed: m.objOrNull('fixed') == null ? null : _hostView(m.obj('fixed')),
    system: m['system'] == null ? null : m.str('system'),
    fake: m.flag('fake'),
    resolvers: [
      for (final item in m.arr('resolvers'))
        item is int ? item : throw const FormatException('Expected int in resolvers'),
    ],
    uncertain: m.flag('uncertain'),
  );

  /// The fixed address that answers it: nothing below is asked.
  final HostView? fixed;

  /// The System DNS name that covers it: the network is asked first, and the
  /// resolvers only when it has no answer.
  final String? system;

  /// Fake DNS gives apps an address of its own first.
  final bool fake;

  /// The resolvers asked when nothing above answers, by their index in the
  /// overview's list, in order.
  final List<int> resolvers;

  /// A list the check cannot read could change [resolvers].
  final bool uncertain;
  @override
  List<Object?> get _props => [fixed, system, fake, resolvers, uncertain];
}

final class OverlapView extends _Value {
  const OverlapView({
    required this.action,
    required this.rule,
    required this.sites,
    required this.taken,
    required this.whole,
    required this.checked,
    required this.complete,
    required this.never,
    required this.examples,
  });
  factory OverlapView.fromMap(Map<String, Object?> m) => OverlapView(
    action: m.en('action', RuleAction.values),
    rule: m.str('rule'),
    sites: m.flag('sites'),
    taken: m.numInt('taken'),
    whole: m.numInt('whole'),
    checked: m.numInt('checked'),
    complete: m.flag('complete'),
    never: m.flag('never'),
    examples: [
      for (final item in m.objs('examples'))
        (item: item.str('item'), action: item.en('action', RuleAction.values), rule: item.str('rule')),
    ],
  );
  final RuleAction action;
  final String rule;
  final bool sites, complete, never;
  final int taken, whole, checked;
  final List<OverlapExampleView> examples;
  @override
  List<Object?> get _props => [action, rule, sites, taken, whole, checked, complete, never, examples];
}

/// `routingOverview` response (`OverviewResponse`).
final class RoutingOverviewData extends _Value {
  const RoutingOverviewData({
    required this.groups,
    required this.managed,
    required this.proxyFallback,
    required this.domainStrategy,
    required this.networkNote,
    required this.dns,
    required this.overlaps,
  });

  factory RoutingOverviewData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingOverviewData');
    return RoutingOverviewData(
      groups: [for (final item in m.objs('groups')) RuleGroupView.fromMap(item)],
      managed: [
        for (final item in m.objs('managed'))
          (action: item.en('action', RuleAction.values), url: item.str('url')),
      ],
      proxyFallback: m.flag('proxyFallback'),
      domainStrategy: _domainStrategy(m['domainStrategy']),
      networkNote: m['networkNote'] == null ? null : _domainStrategy(m['networkNote']),
      dns: DnsView.fromMap(m.obj('dns')),
      overlaps: m['overlaps'] == null
          ? null
          : [for (final item in m.objs('overlaps')) OverlapView.fromMap(item)],
    );
  }

  final List<RuleGroupView> groups;
  final List<ManagedListView> managed;
  final bool proxyFallback;
  final DomainStrategy domainStrategy;
  final DomainStrategy? networkNote;
  final DnsView dns;
  final List<OverlapView>? overlaps;

  int get ruleCount =>
      groups.fold(0, (n, group) => n + group.rules.length) + managed.length;

  OverlapView? overlap(RuleAction action, String rule) {
    for (final item in overlaps ?? const <OverlapView>[]) {
      if (item.action == action && item.rule == rule) return item;
    }
    return null;
  }

  @override
  List<Object?> get _props => [groups, managed, proxyFallback, domainStrategy, networkNote, dns, overlaps];
}

/// Checked site name or IP address (`Target` in Rust).
final class CheckTarget extends _Value {
  const CheckTarget.name(String this.name) : address = null;
  const CheckTarget.address(String this.address) : name = null;

  factory CheckTarget.fromMap(Map<String, Object?> m) {
    final hasName = m.containsKey('name'), hasAddr = m.containsKey('address');
    if (hasName == hasAddr) throw const FormatException('CheckTarget must have name or address.');
    return hasName ? CheckTarget.name(m.str('name')) : CheckTarget.address(m.str('address'));
  }

  final String? name, address;
  bool get isAddress => address != null;
  String get text => (name ?? address)!;
  @override
  List<Object?> get _props => [name, address];
}

/// `routingCheck` response (`CheckResponse`).
final class RoutingCheckData extends _Value {
  const RoutingCheckData({
    required this.target,
    required this.outsideVpn,
    required this.action,
    required this.hit,
    required this.alsoMatch,
    required this.unchecked,
    required this.note,
    required this.uncertain,
    this.dns,
  });

  factory RoutingCheckData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingCheckData');
    return RoutingCheckData(
      target: m.objOrNull('target') == null ? null : CheckTarget.fromMap(m.obj('target')),
      outsideVpn: m.flag('outsideVpn'),
      action: m['action'] == null ? null : m.en('action', RuleAction.values),
      hit: m.objOrNull('hit') == null ? null : _hit(m.obj('hit')),
      alsoMatch: [for (final item in m.objs('alsoMatch')) _hit(item)],
      unchecked: m.strs('unchecked'),
      note: m['note'] == null ? null : m.en('note', CheckNote.values),
      uncertain: m.flag('uncertain'),
      dns: m.objOrNull('dns') == null ? null : DnsCheckView.fromMap(m.obj('dns')),
    );
  }

  /// How the profile's DNS answers the name, apart from where its
  /// connection goes; null for an address.
  final DnsCheckView? dns;
  final CheckTarget? target;
  final bool outsideVpn, uncertain;
  final RuleAction? action;
  final RuleHit? hit;
  final List<RuleHit> alsoMatch;
  final List<String> unchecked;
  final CheckNote? note;
  @override
  List<Object?> get _props => [target, outsideVpn, action, hit, alsoMatch, unchecked, note, uncertain, dns];
}

final class RuleListItem extends _Value {
  const RuleListItem({
    required this.rule, required this.code, required this.label,
    required this.count, required this.attributes,
  });
  factory RuleListItem.fromMap(Map<String, Object?> m) => RuleListItem(
    rule: m.str('rule'),
    code: m.str('code'),
    label: _label(m.obj('label')),
    count: m.numInt('count'),
    attributes: m.strs('attributes'),
  );
  final String rule, code;
  final RuleLabel label;
  final int count;
  final List<String> attributes;
  @override
  List<Object?> get _props => [rule, code, label, count, attributes];
}

/// `routingLists` response (`ListsResponse`).
final class RoutingListsData extends _Value {
  const RoutingListsData({required this.sites, required this.networks});
  factory RoutingListsData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingListsData');
    List<RuleListItem>? items(String k) =>
        m[k] == null ? null : [for (final item in m.objs(k)) RuleListItem.fromMap(item)];
    return RoutingListsData(sites: items('sites'), networks: items('networks'));
  }
  final List<RuleListItem>? sites, networks;
  @override
  List<Object?> get _props => [sites, networks];
}

/// `routingEntries` response (`EntriesResponse`).
final class RoutingEntriesData extends _Value {
  const RoutingEntriesData.unread()
    : unread = true, kind = null, code = null, inverted = false,
      missing = false, count = 0, examples = const [];

  const RoutingEntriesData({
    required ListKind this.kind, required String this.code, required this.inverted,
    required this.missing, required this.count, required this.examples,
  }) : unread = false;

  factory RoutingEntriesData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingEntriesData');
    if (m.containsKey('unread')) {
      if (m.flag('unread')) return const RoutingEntriesData.unread();
      throw const FormatException('RoutingEntriesData.unread must be true.');
    }
    return RoutingEntriesData(
      kind: m.en('kind', ListKind.values),
      code: m.str('code'),
      inverted: m.flag('inverted'),
      missing: m.flag('missing'),
      count: m.numInt('count'),
      examples: m.strs('examples'),
    );
  }

  final bool unread, inverted, missing;
  final ListKind? kind;
  final String? code;
  final int count;
  final List<String> examples;
  @override
  List<Object?> get _props => [unread, kind, code, inverted, missing, count, examples];
}

/// `routingDescribe` response (`RuleMeaning` in Rust, tagged by `form`).
final class RuleMeaning extends _Value {
  const RuleMeaning({
    required this.form, this.url, this.matchMode, this.kind, this.code,
    this.inverted, this.state, this.count, this.examples = const [],
    this.file, this.network, this.address, this.valid, this.pattern,
    this.tld, this.domain, this.name, this.keyword, this.value, this.text, this.suggestion,
  });

  factory RuleMeaning.fromMap(Map<String, Object?> m) {
    m.checkSchema('RuleMeaning');
    final form = m.en('form', RuleMeaningForm.values);
    return switch (form) {
      RuleMeaningForm.managedList => RuleMeaning(form: form, url: m.str('url'), matchMode: m.str('matchMode')),
      RuleMeaningForm.list => RuleMeaning(
        form: form, kind: m.en('kind', ListKind.values), code: m.str('code'),
        inverted: m.flag('inverted'), state: m.en('state', ListState.values),
        count: m.intOrNull('count'), examples: m.strs('examples'),
      ),
      RuleMeaningForm.extFile => RuleMeaning(form: form, file: m.str('file'), kind: m.en('kind', ListKind.values)),
      RuleMeaningForm.notNetwork || RuleMeaningForm.network =>
        RuleMeaning(form: form, network: m.str('network'), valid: m.flag('valid')),
      RuleMeaningForm.address => RuleMeaning(form: form, address: m.str('address'), valid: m.flag('valid')),
      RuleMeaningForm.regexp => RuleMeaning(form: form, pattern: m.str('pattern')),
      RuleMeaningForm.tld => RuleMeaning(form: form, tld: m.str('tld')),
      RuleMeaningForm.domain => RuleMeaning(form: form, domain: m.str('domain')),
      RuleMeaningForm.full => RuleMeaning(form: form, name: m.str('name')),
      RuleMeaningForm.keyword => RuleMeaning(form: form, keyword: m.str('keyword')),
      RuleMeaningForm.dotless => RuleMeaning(form: form, value: m.str('value')),
      RuleMeaningForm.plain => RuleMeaning(form: form, text: m.str('text'), suggestion: m.strOrNull('suggestion')),
    };
  }

  final RuleMeaningForm form;
  final String? url, matchMode, code, file, network, address, pattern, tld;
  final String? domain, name, keyword, value, text, suggestion;
  final ListKind? kind;
  final bool? inverted, valid;
  final ListState? state;
  final int? count;
  final List<String> examples;

  /// Whether the rule belongs in a group's network field (`*Ip`).
  bool get isNetwork => switch (form) {
    RuleMeaningForm.notNetwork || RuleMeaningForm.network || RuleMeaningForm.address => true,
    RuleMeaningForm.list || RuleMeaningForm.extFile => kind == ListKind.networks,
    _ => false,
  };

  /// Whether this is an address or network rule that the compiler refuses.
  bool get invalidAddress => switch (form) {
    RuleMeaningForm.notNetwork || RuleMeaningForm.network || RuleMeaningForm.address => valid == false,
    _ => false,
  };

  @override
  List<Object?> get _props => [
    form, url, matchMode, kind, code, inverted, state, count, examples,
    file, network, address, valid, pattern, tld, domain, name, keyword, value, text, suggestion,
  ];
}

/// One ordered resolver row in a `dnsDraft` / `dnsCompose` exchange (`DraftRow`).
final class DnsDraftRow extends _Value {
  const DnsDraftRow({
    required this.id, this.type, this.url = '', this.ip = '', this.domains, this.lists = const [],
  });
  factory DnsDraftRow.fromMap(Map<String, Object?> m) => DnsDraftRow(
    id: m.str('id'), type: m.strOrNull('type'), url: m.str('url'), ip: m.str('ip'),
    domains: m['domains'] == null ? null : m.strs('domains'), lists: m.strs('lists'),
  );
  final String id, url, ip;
  final String? type;
  final List<String>? domains;
  final List<String> lists;
  bool get general => domains == null;
  Map<String, Object?> toMap() => {
    if (id.isNotEmpty) 'id': id,
    if (type != null) 'type': type,
    if (url.isNotEmpty) 'url': url,
    if (ip.isNotEmpty) 'ip': ip,
    if (domains != null) 'domains': domains,
    if (lists.isNotEmpty) 'lists': lists,
  };
  @override
  List<Object?> get _props => [id, type, url, ip, domains, lists];
}

/// One fixed host entry in a `dnsDraft` / `dnsCompose` exchange (`DnsHostEntry`).
final class DnsHostRow extends _Value {
  const DnsHostRow({required this.host, required this.address});
  factory DnsHostRow.fromMap(Map<String, Object?> m) =>
      DnsHostRow(host: m.str('host'), address: m.str('address'));
  final String host, address;
  Map<String, Object?> toMap() => {'host': host, 'address': address};
  @override
  List<Object?> get _props => [host, address];
}

/// `dnsDraft` response (`native/elarni-domain/src/dns_editor.rs`).
final class DnsDraftData extends _Value {
  const DnsDraftData({
    required this.rows, required this.placedRows, required this.system, required this.hosts,
    required this.importedHosts, required this.fakeDns, required this.domesticDomainsAbsent,
    required this.implicitOwnerId, required this.unsupported,
  });
  factory DnsDraftData.fromMap(Map<String, Object?> m) {
    m.checkSchema('DnsDraftData');
    return DnsDraftData(
      rows: [for (final item in m.objs('rows')) DnsDraftRow.fromMap(item)],
      placedRows: [for (final item in m.objs('placedRows')) DnsDraftRow.fromMap(item)],
      system: m['system'] == null ? null : m.strs('system'),
      hosts: [for (final item in m.objs('hosts')) DnsHostRow.fromMap(item)],
      importedHosts: m.strs('importedHosts'),
      fakeDns: m.flag('fakeDns'),
      domesticDomainsAbsent: m.flag('domesticDomainsAbsent'),
      implicitOwnerId: m.strOrNull('implicitOwnerId'),
      unsupported: m.flag('unsupported'),
    );
  }
  final List<DnsDraftRow> rows, placedRows;
  final List<String>? system;
  final List<DnsHostRow> hosts;
  final List<String> importedHosts;
  final bool fakeDns, domesticDomainsAbsent, unsupported;
  final String? implicitOwnerId;
  @override
  List<Object?> get _props => [
    rows, placedRows, system, hosts, importedHosts,
    fakeDns, domesticDomainsAbsent, implicitOwnerId, unsupported,
  ];
}

/// One validation issue returned by `dnsCompose` (`DnsIssue`).
final class DnsComposeIssue extends _Value {
  const DnsComposeIssue({required this.code, this.rowIndex, this.value});
  factory DnsComposeIssue.fromMap(Map<String, Object?> m) => DnsComposeIssue(
    code: m.str('code'), rowIndex: m.intOrNull('rowIndex'), value: m.strOrNull('value'),
  );
  final String code;
  final int? rowIndex;
  final String? value;
  @override
  List<Object?> get _props => [code, rowIndex, value];
}

/// `dnsCompose` request payload (`DnsComposeRequest`).
final class DnsComposeInput extends _Value {
  const DnsComposeInput({
    required this.original, required this.rows, this.system, this.hosts, this.importedHosts,
    this.fakeDns, this.managedListIds, this.domesticDomainsAbsent = false,
    this.implicitOwnerId, this.unsupported = false, this.customDns = false,
    this.previewPatch = false, this.deduplicateSystem = false,
  });
  final Map<String, Object?> original;
  final List<DnsDraftRow> rows;
  final List<String>? system, importedHosts, managedListIds;
  final List<DnsHostRow>? hosts;
  final bool? fakeDns;
  final String? implicitOwnerId;
  final bool domesticDomainsAbsent, unsupported, customDns, previewPatch, deduplicateSystem;
  Map<String, Object?> toMap() => {
    'original': original,
    'rows': [for (final row in rows) row.toMap()],
    if (system != null) 'system': system,
    if (hosts != null) 'hosts': [for (final host in hosts!) host.toMap()],
    if (importedHosts != null) 'importedHosts': importedHosts,
    if (fakeDns != null) 'fakeDns': fakeDns,
    if (managedListIds != null) 'managedListIds': managedListIds,
    if (domesticDomainsAbsent) 'domesticDomainsAbsent': true,
    if (implicitOwnerId != null) 'implicitOwnerId': implicitOwnerId,
    if (unsupported) 'unsupported': true,
    if (customDns) 'customDns': true,
    if (previewPatch) 'previewPatch': true,
    if (deduplicateSystem) 'deduplicateSystem': true,
  };
  @override
  List<Object?> get _props => [
    original, rows, system, hosts, importedHosts, fakeDns, managedListIds,
    domesticDomainsAbsent, implicitOwnerId, unsupported, customDns, previewPatch, deduplicateSystem,
  ];
}

/// `dnsCompose` response (`native/elarni-domain/src/dns_editor.rs`).
final class DnsComposeData extends _Value {
  const DnsComposeData({
    required this.ok, required this.issues, required this.placedRows, required this.set,
    required this.remove, this.previewSet = const {}, this.previewRemove = const [],
    this.normalizedSystem,
  });
  factory DnsComposeData.fromMap(Map<String, Object?> m) {
    m.checkSchema('DnsComposeData');
    return DnsComposeData(
      ok: m.flag('ok'),
      issues: [for (final item in m.objs('issues')) DnsComposeIssue.fromMap(item)],
      placedRows: [for (final item in m.objs('placedRows')) DnsDraftRow.fromMap(item)],
      set: _deepMap(m.obj('set'), 'set'),
      remove: m.strs('remove'),
      previewSet: m['previewSet'] == null ? const {} : _deepMap(m.obj('previewSet'), 'previewSet'),
      previewRemove: m['previewRemove'] == null ? const [] : m.strs('previewRemove'),
      normalizedSystem: m['normalizedSystem'] == null ? null : m.strs('normalizedSystem'),
    );
  }
  final bool ok;
  final List<DnsComposeIssue> issues;
  final List<DnsDraftRow> placedRows;
  final Map<String, Object?> set, previewSet;
  final List<String> remove, previewRemove;
  final List<String>? normalizedSystem;
  @override
  List<Object?> get _props => [
    ok, issues, placedRows, set, remove, previewSet, previewRemove, normalizedSystem,
  ];
}

/// Applies a canonical `dnsCompose` patch onto [profile], removing keys in
/// [remove], deep-cloning values in [set], and leaving unrelated provider keys
/// (and already-equal entries' key order) untouched.
void applyDnsPatch(
  Map<String, dynamic> profile,
  Map<String, Object?> set,
  List<String> remove,
) {
  for (final key in remove) {
    profile.remove(key);
  }
  for (final MapEntry(:key, :value) in set.entries) {
    if (profile.containsKey(key) && _eq(profile[key], value)) continue;
    profile[key] = _cloneJson(value);
  }
}

/// `routingPresets` v1 response: canonical site presets and default profile /
/// Custom DNS maps owned by `elarni-domain`.
final class RoutingPresetsData extends _Value {
  const RoutingPresetsData({
    required this.russianSites,
    required this.profileDefaults,
    required this.customDnsDefaults,
    required this.customDnsFields,
  });

  factory RoutingPresetsData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingPresetsData');
    final presets = m.obj('presets');
    final russianSites = presets.strs('russianSites');
    if (russianSites.isEmpty || russianSites.any((site) => site.isEmpty)) {
      throw const FormatException('Expected non-empty russianSites.');
    }
    final defaults = m.obj('defaults');
    final profileDefaults = defaults.obj('profile');
    final customDnsDefaults = defaults.obj('customDns');
    final customDnsFields = defaults.strs('customDnsFields');
    if (customDnsFields.isEmpty || customDnsFields.any((field) => field.isEmpty)) {
      throw const FormatException('Expected non-empty customDnsFields.');
    }
    return RoutingPresetsData(
      russianSites: List<String>.unmodifiable(russianSites),
      profileDefaults: Map<String, Object?>.unmodifiable(profileDefaults),
      customDnsDefaults: Map<String, Object?>.unmodifiable(customDnsDefaults),
      customDnsFields: List<String>.unmodifiable(customDnsFields),
    );
  }

  final List<String> russianSites;
  final Map<String, Object?> profileDefaults;
  final Map<String, Object?> customDnsDefaults;
  final List<String> customDnsFields;

  @override
  List<Object?> get _props => [russianSites, profileDefaults, customDnsDefaults, customDnsFields];
}

/// Discriminator of a single change returned by `routingDraft` `op: "describe"`
/// (`ChangeDetail` in `native/elarni-domain/src/routing_draft.rs`).
enum RoutingDraftChangeKind {
  ruleAdded,
  ruleMoved,
  ruleRemoved,
  sourceAdded,
  sourceMoved,
  sourceEdited,
  sourceRemoved,
  managedSourcesOrder,
  customAdded,
  customMoved,
  customEdited,
  customRemoved,
  ruleOrder,
  order,
  fallback,
  setting,
}

/// `routingDraft` `op: "normalize"` response (`NormalizeResponse`).
final class RoutingDraftNormalizeData extends _Value {
  const RoutingDraftNormalizeData({
    required this.profile,
    required this.routeOrder,
    required this.proxyFallback,
  });

  factory RoutingDraftNormalizeData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingDraftNormalizeData');
    return RoutingDraftNormalizeData(
      profile: _deepMap(m.obj('profile'), 'profile'),
      routeOrder: _routeOrderList(m, 'routeOrder'),
      proxyFallback: m['proxyFallback'] == null ? null : m.flag('proxyFallback'),
    );
  }

  final Map<String, Object?> profile;
  final List<RuleAction> routeOrder;
  final bool? proxyFallback;

  Map<String, dynamic> cloneProfile() => _deepMap(profile, 'profile');

  RoutingDraftNormalizeData _clone() => RoutingDraftNormalizeData(
    profile: _deepMap(profile, 'profile'),
    routeOrder: List<RuleAction>.unmodifiable(routeOrder),
    proxyFallback: proxyFallback,
  );

  @override
  List<Object?> get _props => [profile, routeOrder, proxyFallback];
}

/// One change returned by `routingDraft` `op: "describe"` (`RoutingChange`).
final class RoutingDraftChange extends _Value {
  const RoutingDraftChange({
    required this.id,
    required this.sign,
    required this.kind,
    this.rule,
    this.network,
    this.sourceId,
    this.host,
    this.from,
    this.to,
    this.fromTarget,
    this.toTarget,
    this.matchers = const [],
    this.orderHosts = const [],
    this.order = const [],
    this.proxy,
    this.settingId,
    this.rawKey = false,
  });

  factory RoutingDraftChange.fromMap(Map<String, Object?> m) {
    final id = m.str('id');
    final sign = m.str('sign');
    final kind = m.en('kind', RoutingDraftChangeKind.values);
    return switch (kind) {
      RoutingDraftChangeKind.ruleAdded => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        rule: m.str('rule'),
        to: m.en('to', RuleAction.values).name,
        network: m.flag('network'),
      ),
      RoutingDraftChangeKind.ruleMoved => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        rule: m.str('rule'),
        from: m.en('from', RuleAction.values).name,
        to: m.en('to', RuleAction.values).name,
        network: m.flag('network'),
      ),
      RoutingDraftChangeKind.ruleRemoved => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        rule: m.str('rule'),
        from: m.en('from', RuleAction.values).name,
        network: m.flag('network'),
      ),
      RoutingDraftChangeKind.sourceAdded => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        sourceId: m.str('sourceId'),
        host: m.str('host'),
        to: _sourceDest(m, 'to'),
        toTarget: _localTarget(m, 'toTarget'),
      ),
      RoutingDraftChangeKind.sourceMoved => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        sourceId: m.str('sourceId'),
        host: m.str('host'),
        from: _sourceDest(m, 'from'),
        to: _sourceDest(m, 'to'),
        fromTarget: _localTarget(m, 'fromTarget'),
        toTarget: _localTarget(m, 'toTarget'),
      ),
      RoutingDraftChangeKind.sourceEdited => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        sourceId: m.str('sourceId'),
        host: m.str('host'),
      ),
      RoutingDraftChangeKind.sourceRemoved => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        sourceId: m.str('sourceId'),
        host: m.str('host'),
        from: _sourceDest(m, 'from'),
        fromTarget: _localTarget(m, 'fromTarget'),
      ),
      RoutingDraftChangeKind.managedSourcesOrder => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        orderHosts: m.strs('orderHosts'),
      ),
      RoutingDraftChangeKind.customAdded ||
      RoutingDraftChangeKind.customMoved ||
      RoutingDraftChangeKind.customEdited ||
      RoutingDraftChangeKind.customRemoved => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        matchers: m.strs('matchers'),
        from: m['from'] == null ? null : m.en('from', RuleAction.values).name,
        to: m['to'] == null ? null : m.en('to', RuleAction.values).name,
        fromTarget: _localTarget(m, 'fromTarget'),
        toTarget: _localTarget(m, 'toTarget'),
      ),
      RoutingDraftChangeKind.ruleOrder => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
      ),
      RoutingDraftChangeKind.order => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        order: _routeOrderList(m, 'order'),
      ),
      RoutingDraftChangeKind.fallback => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        proxy: m.flag('proxy'),
      ),
      RoutingDraftChangeKind.setting => RoutingDraftChange(
        id: id,
        sign: sign,
        kind: kind,
        settingId: m.str('settingId'),
        rawKey: m['rawKey'] == null ? false : m.flag('rawKey'),
      ),
    };
  }

  final String id, sign;
  final RoutingDraftChangeKind kind;
  final String? rule, sourceId, host, from, to, settingId;
  final bool? network, proxy;

  /// The server or group behind [from] or [to], which name what the profile itself can say.
  final PolicyTarget? fromTarget, toTarget;

  /// The domains and addresses a custom rule goes by.
  final List<String> matchers;
  final List<String> orderHosts;
  final List<RuleAction> order;
  final bool rawKey;

  @override
  List<Object?> get _props => [
    id, sign, kind, rule, network, sourceId, host, from, to,
    fromTarget, toTarget, matchers, orderHosts, order, proxy, settingId, rawKey,
  ];
}

/// `routingDraft` `op: "describe"` response (`DescribeResponse`).
final class RoutingDraftDescribeData extends _Value {
  const RoutingDraftDescribeData({required this.changes});

  factory RoutingDraftDescribeData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingDraftDescribeData');
    return RoutingDraftDescribeData(
      changes: [for (final item in m.objs('changes')) RoutingDraftChange.fromMap(item)],
    );
  }

  final List<RoutingDraftChange> changes;

  @override
  List<Object?> get _props => [changes];
}

/// One bounded page of `routingDraft` `op: "describe"` when `limit` is passed.
final class RoutingDraftDescribePage extends _Value {
  const RoutingDraftDescribePage({
    required this.changes,
    required this.total,
    required this.hasMore,
  });

  factory RoutingDraftDescribePage.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingDraftDescribePage');
    final total = m.numInt('total');
    if (total < 0) {
      throw const FormatException('RoutingDraftDescribePage: negative total');
    }
    return RoutingDraftDescribePage(
      changes: [for (final item in m.objs('changes')) RoutingDraftChange.fromMap(item)],
      total: total,
      hasMore: m.flag('hasMore'),
    );
  }

  final List<RoutingDraftChange> changes;
  final int total;
  final bool hasMore;

  @override
  List<Object?> get _props => [changes, total, hasMore];
}

/// `routingDraft` `op: "undo"` response (`UndoResponse`).
final class RoutingDraftUndoData extends _Value {
  const RoutingDraftUndoData({required this.profile, this.policy});

  factory RoutingDraftUndoData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingDraftUndoData');
    return RoutingDraftUndoData(
      profile: _deepMap(m.obj('profile'), 'profile'),
      policy: m['policy'] == null
          ? null
          : RoutingPolicy.fromMap(_deepMap(m.obj('policy'), 'policy')),
    );
  }

  final Map<String, Object?> profile;
  final RoutingPolicy? policy;

  Map<String, dynamic> cloneProfile() => _deepMap(profile, 'profile');

  RoutingDraftUndoData _clone() => RoutingDraftUndoData(
    profile: _deepMap(profile, 'profile'),
    policy: policy,
  );

  @override
  List<Object?> get _props => [profile, policy?.toMap()];
}

/// Resolver row descriptor passed to `routingDraft` `op: "matchPending"`
/// (`PendingResolverRow` in `native/elarni-domain/src/routing_draft.rs`).
final class PendingResolverRow extends _Value {
  const PendingResolverRow({
    this.type,
    this.ip = '',
    this.url = '',
    this.domains,
    this.lists = const [],
  });

  factory PendingResolverRow.fromMap(Map<String, Object?> m) => PendingResolverRow(
    type: m.strOrNull('type'),
    ip: m.strOrNull('ip') ?? '',
    url: m.strOrNull('url') ?? '',
    domains: m['domains'] == null ? null : m.strs('domains'),
    lists: m['lists'] == null ? const [] : m.strs('lists'),
  );

  final String? type;
  final String ip, url;
  final List<String>? domains;
  final List<String> lists;

  Map<String, Object?> toMap() => {
    'type': type,
    'ip': ip,
    'url': url,
    'domains': domains,
    'lists': lists,
  };

  @override
  List<Object?> get _props => [type, ip, url, domains, lists];
}

/// `routingDraft` `op: "matchPending"` response (`MatchPendingResponse`).
final class RoutingDraftMatchPendingData extends _Value {
  const RoutingDraftMatchPendingData({required this.matches});

  factory RoutingDraftMatchPendingData.fromMap(Map<String, Object?> m) {
    m.checkSchema('RoutingDraftMatchPendingData');
    return RoutingDraftMatchPendingData(
      matches: [
        for (final item in m.arr('matches'))
          item == null
              ? null
              : item is int && item >= 0
              ? item
              : throw const FormatException('Expected non-negative int or null in matches'),
      ],
    );
  }

  final List<int?> matches;

  @override
  List<Object?> get _props => [matches];
}

sealed class _CachedExplain {
  const _CachedExplain();
}

final class _CachedExplainValue extends _CachedExplain {
  const _CachedExplainValue(this.value);
  final Object? value;
}

final class _CachedExplainError extends _CachedExplain {
  const _CachedExplainError(this.error, this.stackTrace);
  final PlatformException error;
  final StackTrace stackTrace;
}

/// App-lifetime wrapper over [RoutingExplain] with an LRU cache (default 32),
/// synchronous `peek*` lookups, in-flight deduplication, single-flight FIFO
/// execution, and per-key caching of `invalid_routing` (never caching
/// `native_unavailable` or unexpected failures).
final class RoutingExplainClient implements RoutingExplain {
  RoutingExplainClient(this._backend, {this.capacity = 32}) : assert(capacity >= 0);

  final RoutingExplain _backend;
  final int capacity;

  final LinkedHashMap<String, _CachedExplain> _cache = LinkedHashMap();
  final Map<String, Future<Object?>> _inFlight = {};
  final Queue<void Function()> _queue = Queue();
  var _running = false;
  var _cacheEpoch = 0;

  /// Monotonic counter incremented on [clearCache], so consumers keyed on
  /// request inputs can re-query after geofiles refresh at the same path.
  int get cacheEpoch => _cacheEpoch;

  /// Clears cached answers (for example after geofiles refresh) while keeping
  /// any running native call serialized ahead of later ones.
  void clearCache() {
    _cacheEpoch++;
    _cache.clear();
    _inFlight.clear();
  }

  RoutingOverviewData? peekOverview({
    required String profile,
    GeoFilePaths files = GeoFilePaths.none,
    bool serverCarriesUdp = true,
  }) => _peek<RoutingOverviewData>(
    'routingOverview',
    routingOverviewPayload(profile: profile, files: files, serverCarriesUdp: serverCarriesUdp),
  );

  RoutingCheckData? peekCheck({
    String? profile,
    GeoFilePaths files = GeoFilePaths.none,
    required String target,
    NetworkRoutes? routes,
  }) => _peek<RoutingCheckData>(
    'routingCheck',
    routingCheckPayload(profile: profile, files: files, target: target, routes: routes),
  );

  RoutingListsData? peekLists([GeoFilePaths files = GeoFilePaths.none]) =>
      _peek<RoutingListsData>('routingLists', routingListsPayload(files));

  RoutingEntriesData? peekEntries(GeoFilePaths files, String rule, {int limit = 4}) =>
      _peek<RoutingEntriesData>('routingEntries', routingEntriesPayload(files, rule, limit: limit));

  RuleMeaning? peekDescribe(String rule, [GeoFilePaths files = GeoFilePaths.none]) =>
      _peek<RuleMeaning>('routingDescribe', routingDescribePayload(rule, files));

  RoutePlanData? peekRoutePlan({
    required String platform,
    required List<String> includedRoutes,
    List<String> excludedRoutes = const [],
    bool includeAllNetworks = false,
    bool blockWithoutVpn = false,
    bool hideVpnIcon = false,
    bool keepDiscovery = false,
    bool enforceRoutes = false,
  }) => _peek<RoutePlanData>(
    'routePlan',
    routePlanPayload(
      platform: platform,
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      includeAllNetworks: includeAllNetworks,
      blockWithoutVpn: blockWithoutVpn,
      hideVpnIcon: hideVpnIcon,
      keepDiscovery: keepDiscovery,
      enforceRoutes: enforceRoutes,
    ),
  );

  DnsDraftData? peekDnsDraft({
    required Map<String, Object?> profile,
    List<String>? managedListIds,
  }) => _peek<DnsDraftData>(
    'dnsDraft',
    dnsDraftPayload(profile: profile, managedListIds: managedListIds),
  );

  DnsComposeData? peekDnsCompose(DnsComposeInput input) =>
      _peek<DnsComposeData>('dnsCompose', input.toMap());
  RoutingPresetsData? peekPresets() =>
      _peek<RoutingPresetsData>('routingPresets', const {});
  RoutingDraftNormalizeData? peekDraftNormalize(Map<String, Object?> profile) =>
      _peek<RoutingDraftNormalizeData>('routingDraft', routingDraftNormalizePayload(profile))?._clone();

  RoutingDraftDescribeData? peekDraftDescribe({
    required RoutingDraftState before,
    required RoutingDraftState after,
  }) => _peek<RoutingDraftDescribeData>(
    'routingDraft',
    routingDraftDescribePayload(before: before, after: after),
  );

  RoutingDraftUndoData? peekDraftUndo({
    required RoutingDraftState before,
    required RoutingDraftState after,
    required String changeId,
  }) => _peek<RoutingDraftUndoData>(
    'routingDraft',
    routingDraftUndoPayload(before: before, after: after, changeId: changeId),
  )?._clone();

  RoutingDraftMatchPendingData? peekDraftMatchPending({
    required List<PendingResolverRow> previous,
    required List<PendingResolverRow> next,
  }) => _peek<RoutingDraftMatchPendingData>(
    'routingDraft',
    routingDraftMatchPendingPayload(previous: previous, next: next),
  );

  /// Whether the underlying explain backend supports `policyVersion: 1` requests.
  bool get supportsPolicy => _backend is PolicyRoutingExplain;

  PolicyOverviewData? peekPolicyOverview(Map<String, Object?> payload) =>
      _peek<PolicyOverviewData>('policyRoutingOverview', payload);

  PolicyCheckData? peekPolicyCheck(Map<String, Object?> payload) =>
      _peek<PolicyCheckData>('policyRoutingCheck', payload);

  Future<PolicyOverviewData> policyRoutingOverview(Map<String, Object?> payload) {
    final backend = _backend;
    if (backend is! PolicyRoutingExplain) {
      return Future<PolicyOverviewData>.error(
        PlatformException(code: 'policy_runtime_unsupported'),
      );
    }
    return _request(
      'policyRoutingOverview',
      payload,
      () => backend.policyRoutingOverview(payload),
    );
  }

  Future<PolicyCheckData> policyRoutingCheck(Map<String, Object?> payload) {
    final backend = _backend;
    if (backend is! PolicyRoutingExplain) {
      return Future<PolicyCheckData>.error(
        PlatformException(code: 'policy_runtime_unsupported'),
      );
    }
    return _request(
      'policyRoutingCheck',
      payload,
      () => backend.policyRoutingCheck(payload),
    );
  }

  @override
  Future<RoutingOverviewData> routingOverview({
    required String profile,
    GeoFilePaths files = GeoFilePaths.none,
    bool serverCarriesUdp = true,
  }) => _request(
    'routingOverview',
    routingOverviewPayload(profile: profile, files: files, serverCarriesUdp: serverCarriesUdp),
    () => _backend.routingOverview(profile: profile, files: files, serverCarriesUdp: serverCarriesUdp),
  );

  @override
  Future<RoutingCheckData> routingCheck({
    String? profile,
    GeoFilePaths files = GeoFilePaths.none,
    required String target,
    NetworkRoutes? routes,
  }) => _request(
    'routingCheck',
    routingCheckPayload(profile: profile, files: files, target: target, routes: routes),
    () => _backend.routingCheck(profile: profile, files: files, target: target, routes: routes),
  );

  @override
  Future<RoutingListsData> routingLists([GeoFilePaths files = GeoFilePaths.none]) =>
      _request('routingLists', routingListsPayload(files), () => _backend.routingLists(files));

  @override
  Future<RoutingEntriesData?> routingEntries(GeoFilePaths files, String rule, {int limit = 4}) =>
      _request(
        'routingEntries',
        routingEntriesPayload(files, rule, limit: limit),
        () => _backend.routingEntries(files, rule, limit: limit),
      );

  @override
  Future<RuleMeaning> routingDescribe(String rule, [GeoFilePaths files = GeoFilePaths.none]) =>
      _request('routingDescribe', routingDescribePayload(rule, files), () => _backend.routingDescribe(rule, files));

  @override
  Future<RoutePlanData> routePlan({
    required String platform,
    required List<String> includedRoutes,
    List<String> excludedRoutes = const [],
    bool includeAllNetworks = false,
    bool blockWithoutVpn = false,
    bool hideVpnIcon = false,
    bool keepDiscovery = false,
    bool enforceRoutes = false,
  }) => _request(
    'routePlan',
    routePlanPayload(
      platform: platform,
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      includeAllNetworks: includeAllNetworks,
      blockWithoutVpn: blockWithoutVpn,
      hideVpnIcon: hideVpnIcon,
      keepDiscovery: keepDiscovery,
      enforceRoutes: enforceRoutes,
    ),
    () => _backend.routePlan(
      platform: platform,
      includedRoutes: includedRoutes,
      excludedRoutes: excludedRoutes,
      includeAllNetworks: includeAllNetworks,
      blockWithoutVpn: blockWithoutVpn,
      hideVpnIcon: hideVpnIcon,
      keepDiscovery: keepDiscovery,
      enforceRoutes: enforceRoutes,
    ),
  );

  @override
  Future<DnsDraftData> dnsDraft({
    required Map<String, Object?> profile,
    List<String>? managedListIds,
  }) => _request(
    'dnsDraft',
    dnsDraftPayload(profile: profile, managedListIds: managedListIds),
    () => _backend.dnsDraft(profile: profile, managedListIds: managedListIds),
  );

  @override
  Future<DnsComposeData> dnsCompose(DnsComposeInput input) => _request(
    'dnsCompose',
    input.toMap(),
    () => _backend.dnsCompose(input),
  );

  @override
  Future<RoutingPresetsData> routingPresets() =>
      _request('routingPresets', const {}, _backend.routingPresets, queued: false);

  @override
  Future<RoutingDraftNormalizeData> routingDraftNormalize(Map<String, Object?> profile) => _request(
    'routingDraft',
    routingDraftNormalizePayload(profile),
    () => _backend.routingDraftNormalize(profile),
  ).then((value) => value._clone());

  @override
  Future<RoutingDraftDescribeData> routingDraftDescribe({
    required RoutingDraftState before,
    required RoutingDraftState after,
  }) => _request(
    'routingDraft',
    routingDraftDescribePayload(before: before, after: after),
    () => _backend.routingDraftDescribe(before: before, after: after),
  );

  @override
  Future<RoutingDraftUndoData> routingDraftUndo({
    required RoutingDraftState before,
    required RoutingDraftState after,
    required String changeId,
  }) => _request(
    'routingDraft',
    routingDraftUndoPayload(before: before, after: after, changeId: changeId),
    () => _backend.routingDraftUndo(before: before, after: after, changeId: changeId),
  ).then((value) => value._clone());

  @override
  Future<RoutingDraftMatchPendingData> routingDraftMatchPending({
    required List<PendingResolverRow> previous,
    required List<PendingResolverRow> next,
  }) => _request(
    'routingDraft',
    routingDraftMatchPendingPayload(previous: previous, next: next),
    () => _backend.routingDraftMatchPending(previous: previous, next: next),
  );

  static String _cacheKey(String op, Map<String, Object?> payload) =>
      jsonEncode([op, _canonicalSort(payload)]);

  _CachedExplain? _get(String key) {
    final entry = _cache.remove(key);
    if (entry != null) _cache[key] = entry;
    return entry;
  }

  void _put(String key, _CachedExplain entry) {
    if (capacity <= 0) return;
    _cache.remove(key);
    _cache[key] = entry;
    while (_cache.length > capacity) {
      _cache.remove(_cache.keys.first);
    }
  }

  T? _peek<T>(String op, Map<String, Object?> payload) {
    final entry = _get(_cacheKey(op, payload));
    return entry is _CachedExplainValue ? entry.value as T? : null;
  }

  Future<T> _request<T>(
    String op,
    Map<String, Object?> payload,
    Future<T> Function() run, {
    bool queued = true,
  }) {
    final key = _cacheKey(op, payload);
    final cached = _get(key);
    if (cached case _CachedExplainValue(:final value)) return Future<T>.value(value as T);
    if (cached case _CachedExplainError(:final error, :final stackTrace)) {
      return Future<T>.error(error, stackTrace);
    }
    final existing = _inFlight[key];
    if (existing != null) return existing as Future<T>;

    final completer = Completer<T>();
    final future = completer.future;
    final epoch = _cacheEpoch;
    _inFlight[key] = future;

    void start() {
      if (queued) _running = true;
      Future<T>.sync(run).then(
        (value) {
          if (_cacheEpoch == epoch) {
            _put(key, _CachedExplainValue(value));
            if (identical(_inFlight[key], future)) _inFlight.remove(key);
          }
          if (queued) _finish();
          completer.complete(value);
        },
        onError: (Object error, StackTrace stackTrace) {
          if (_cacheEpoch == epoch) {
            if (error is PlatformException && error.code == 'invalid_routing') {
              _put(key, _CachedExplainError(error, stackTrace));
            }
            if (identical(_inFlight[key], future)) _inFlight.remove(key);
          }
          if (queued) _finish();
          completer.completeError(error, stackTrace);
        },
      );
    }

    if (queued && _running) {
      _queue.addLast(start);
    } else {
      start();
    }
    return future;
  }

  void _finish() {
    if (_queue.isNotEmpty) {
      _queue.removeFirst()();
    } else {
      _running = false;
    }
  }
}

extension _Json on Map<String, Object?> {
  void checkSchema(String label) {
    final version = this['schemaVersion'];
    if (version is! int || version != 1) {
      throw FormatException('Unsupported $label schemaVersion.');
    }
  }
  String str(String k) => this[k] is String ? this[k]! as String : throw FormatException('Expected string: $k');
  String? strOrNull(String k) => this[k] == null ? null : str(k);
  bool flag(String k) => this[k] is bool ? this[k]! as bool : throw FormatException('Expected bool: $k');
  int numInt(String k) => this[k] is int ? this[k]! as int : throw FormatException('Expected int: $k');
  int? intOrNull(String k) => this[k] == null ? null : numInt(k);
  Map<String, Object?> obj(String k) => _asMap(this[k], k);
  Map<String, Object?>? objOrNull(String k) => this[k] == null ? null : _asMap(this[k], k);
  List<Object?> arr(String k) => this[k] is List ? this[k]! as List<Object?> : throw FormatException('Expected list: $k');
  List<Map<String, Object?>> objs(String k) => [for (final item in arr(k)) _asMap(item, '$k[]')];
  List<String> strs(String k) => [
    for (final item in arr(k)) item is String ? item : throw FormatException('Expected string in $k'),
  ];
  T en<T extends Enum>(String k, List<T> values) {
    final value = this[k];
    if (value is String) {
      for (final item in values) {
        if (item.name == value) return item;
      }
    }
    throw FormatException('Invalid $k: $value');
  }
}

Map<String, Object?> _asMap(Object? value, String label) {
  if (value is! Map) throw FormatException('Expected object for $label.');
  final out = <String, Object?>{};
  for (final MapEntry(:key, :value) in value.entries) {
    if (key is! String) throw FormatException('Expected string key in $label.');
    out[key] = value;
  }
  return out;
}

Object? _canonicalSort(Object? value) => switch (value) {
  final Map map => {
    for (final k in map.keys.map((e) => '$e').toList()..sort()) k: _canonicalSort(map[k]),
  },
  final List list => [for (final item in list) _canonicalSort(item)],
  _ => value,
};

List<RuleAction> _routeOrderList(Map<String, Object?> m, String key) {
  final items = [
    for (final raw in m.strs(key))
      RuleAction.values.asNameMap()[raw] ?? (throw FormatException('Invalid $key item: $raw')),
  ];
  if (items.length != 3 || items.toSet().length != 3) {
    throw FormatException('Expected 3 distinct actions in $key.');
  }
  return List<RuleAction>.unmodifiable(items);
}

PolicyTarget? _localTarget(Map<String, Object?> m, String key) =>
    m[key] == null ? null : PolicyTarget.fromMap(_deepMap(m.obj(key), key));

String _sourceDest(Map<String, Object?> m, String key) {
  final value = m.str(key);
  if (!const {'block', 'direct', 'proxy', 'dns'}.contains(value)) {
    throw FormatException('Invalid $key: $value');
  }
  return value;
}

DomainStrategy _domainStrategy(Object? value) => switch (value) {
  'AsIs' => DomainStrategy.asIs,
  'IPIfNonMatch' => DomainStrategy.ipIfNonMatch,
  'IPOnDemand' => DomainStrategy.ipOnDemand,
  _ => throw FormatException('Invalid domainStrategy: $value'),
};

DnsType _dnsType(Object? value) => switch (value) {
  'DoH' => DnsType.doH,
  'DoU' => DnsType.doU,
  _ => throw FormatException('Invalid dnsType: $value'),
};

Map<String, Object?> _deepMap(Map<String, Object?> map, String label) => {
  for (final MapEntry(:key, :value) in map.entries) key: _deepJson(value, '$label.$key'),
};

Object? _deepJson(Object? value, String label) => switch (value) {
  final Map map => <String, Object?>{
    for (final MapEntry(:key, :value) in map.entries)
      key is String
          ? key
          : throw FormatException('Expected string key in $label.'): _deepJson(
        value,
        '$label.$key',
      ),
  },
  final List list => [for (final item in list) _deepJson(item, '$label[]')],
  _ => value,
};

Object? _cloneJson(Object? value) => switch (value) {
  final Map map => <String, dynamic>{
    for (final MapEntry(:key, :value) in map.entries) '$key': _cloneJson(value),
  },
  final List list => [for (final item in list) _cloneJson(item)],
  _ => value,
};

bool _eq(Object? a, Object? b) {
  if (identical(a, b)) return true;
  if (a is List && b is List) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (!_eq(a[i], b[i])) return false;
    }
    return true;
  }
  if (a is Map && b is Map) {
    if (a.length != b.length) return false;
    for (final MapEntry(:key, :value) in a.entries) {
      if (!b.containsKey(key) || !_eq(value, b[key])) return false;
    }
    return true;
  }
  return a == b;
}

int _hash(Object? value) => switch (value) {
  final List list => Object.hashAll([for (final item in list) _hash(item)]),
  final Map map => Object.hashAll([
    for (final key in map.keys.map((e) => '$e').toList()..sort())
      Object.hash(key, _hash(map[key])),
  ]),
  _ => value.hashCode,
};

// --- Policy-aware routing explanation DTOs (`policyVersion: 1`) ---

enum DefaultProxyKind { node, providerProfile }

enum ExplainGroupState { inactive, checking, ready, degraded, blocked }

enum ExplainMemberState { available, active, unavailable }

enum ExplainTargetKind { block, direct, proxy, server, group, unavailable }

enum ExplainChoiceKind { block, direct, proxy, server, groupMember, blocked }

enum ExplainOriginKind { builtin, custom, managed, fallback }

enum PolicyDnsType { doH, doU, tcp }

enum OverlapKind { identicalTextDifferentTarget, shadowed, duplicateSameTarget }

enum SelectorAssetState { read, missing, unread, external }

enum UncheckedReason { unreadGeofile, externalFile, missingManagedList }

enum UncertaintyReason {
  unreadGeofile,
  externalFile,
  missingManagedList,
  addressFirst,
  addressNext,
}

enum DnsResolutionPath {
  fixedHost,
  fakeDns,
  systemThenResolvers,
  pinnedToTarget,
  preliminaryPrimaryRemote,
  resolvers,
  blocked,
}

final class DefaultProxyMeta extends _Value {
  const DefaultProxyMeta({
    this.kind = DefaultProxyKind.node,
    this.label,
    this.sourceLabel,
    this.carriesUdp = true,
  });

  final DefaultProxyKind kind;
  final String? label;
  final String? sourceLabel;
  final bool carriesUdp;

  Map<String, Object?> toMap() => {
    'kind': kind.name,
    if (label != null) 'label': label,
    if (sourceLabel != null) 'sourceLabel': sourceLabel,
    'carriesUdp': carriesUdp,
  };

  @override
  List<Object?> get _props => [kind, label, sourceLabel, carriesUdp];
}

final class ExplainServerMeta extends _Value {
  const ExplainServerMeta({
    required this.subscriptionId,
    required this.nodeId,
    required this.label,
    this.sourceLabel,
    this.hidden = false,
    this.eligibility = 'eligible',
    this.carriesUdp = true,
  });

  final String subscriptionId;
  final String nodeId;
  final String label;
  final String? sourceLabel;
  final bool hidden;
  final String eligibility;
  final bool carriesUdp;

  Map<String, Object?> toMap() => {
    'server': {'subscriptionId': subscriptionId, 'nodeId': nodeId},
    'label': label,
    if (sourceLabel != null) 'sourceLabel': sourceLabel,
    'hidden': hidden,
    'eligibility': eligibility,
    'carriesUdp': carriesUdp,
  };

  @override
  List<Object?> get _props => [
    subscriptionId,
    nodeId,
    label,
    sourceLabel,
    hidden,
    eligibility,
    carriesUdp,
  ];
}

final class RuntimeMemberSnapshot extends _Value {
  const RuntimeMemberSnapshot({
    this.memberId,
    this.slot,
    required this.state,
    this.reason,
    this.latencyMs,
    this.sampleAgeMs,
  });

  final String? memberId;
  final int? slot;
  final ExplainMemberState state;
  final String? reason;
  final int? latencyMs;
  final int? sampleAgeMs;

  Map<String, Object?> toMap() => {
    if (memberId != null) 'memberId': memberId,
    if (slot != null) 'slot': slot,
    'state': state.name,
    if (reason != null) 'reason': reason,
    if (latencyMs != null) 'latencyMs': latencyMs,
    if (sampleAgeMs != null) 'sampleAgeMs': sampleAgeMs,
  };

  @override
  List<Object?> get _props => [memberId, slot, state, reason, latencyMs, sampleAgeMs];
}

final class RuntimeGroupSnapshot extends _Value {
  const RuntimeGroupSnapshot({
    this.groupId,
    this.slot,
    required this.generation,
    required this.state,
    this.activeMemberId,
    this.activeSlot,
    this.reason,
    this.members = const [],
  });

  final String? groupId;
  final int? slot;
  final int generation;
  final ExplainGroupState state;
  final String? activeMemberId;
  final int? activeSlot;
  final String? reason;
  final List<RuntimeMemberSnapshot> members;

  Map<String, Object?> toMap() => {
    if (groupId != null) 'groupId': groupId,
    if (slot != null) 'slot': slot,
    'generation': generation,
    'state': state.name,
    if (activeMemberId != null) 'activeMemberId': activeMemberId,
    if (activeSlot != null) 'activeSlot': activeSlot,
    if (reason != null) 'reason': reason,
    if (members.isNotEmpty) 'members': [for (final m in members) m.toMap()],
  };

  @override
  List<Object?> get _props => [
    groupId,
    slot,
    generation,
    state,
    activeMemberId,
    activeSlot,
    reason,
    members,
  ];
}

final class RuntimeExplainSnapshot extends _Value {
  const RuntimeExplainSnapshot({
    this.version = 1,
    this.revision,
    this.policySequence,
    this.routeGeneration,
    this.usingPreviousConfig = false,
    this.groups = const [],
  });

  final int version;
  final int? revision;
  final int? policySequence;
  final int? routeGeneration;
  final bool usingPreviousConfig;
  final List<RuntimeGroupSnapshot> groups;

  Map<String, Object?> toMap() => {
    'version': version,
    if (revision != null) 'revision': revision,
    if (policySequence != null) 'policySequence': policySequence,
    if (routeGeneration != null) 'routeGeneration': routeGeneration,
    'usingPreviousConfig': usingPreviousConfig,
    if (groups.isNotEmpty) 'groups': [for (final g in groups) g.toMap()],
  };

  @override
  List<Object?> get _props => [
    version,
    revision,
    policySequence,
    routeGeneration,
    usingPreviousConfig,
    groups,
  ];
}

/// Managed domain list state passed to policy-aware explain operations
/// (`native/elarni-domain/src/routing_explain.rs` `ManagedListInput`).
final class ManagedListInput extends _Value {
  const ManagedListInput.ready({required this.domains, this.revision})
    : missing = false;

  const ManagedListInput.missing({this.revision})
    : missing = true,
      domains = const [];

  final bool missing;
  final List<String> domains;
  final String? revision;

  Map<String, Object?> toMap() => missing
      ? {
          'state': 'missing',
          if (revision != null) 'revision': revision,
        }
      : {
          'state': 'ready',
          'domains': domains,
          if (revision != null) 'revision': revision,
        };

  @override
  List<Object?> get _props => [missing, domains, revision];
}

/// Builds a secret-free `policyVersion: 1` payload for `routingOverview`.
Map<String, Object?> policyRoutingOverviewPayload({
  String? profile,
  Map<String, Object?>? policy,
  List<ExplainServerMeta> servers = const [],
  List<Map<String, Object?>> groups = const [],
  Map<String, ManagedListInput> managedLists = const {},
  GeoFilePaths files = GeoFilePaths.none,
  DefaultProxyMeta? defaultProxy,
  bool serverCarriesUdp = true,
  bool systemDnsUnavailable = false,
  RuntimeExplainSnapshot? runtimeSnapshot,
  String? draftRevision,
  String? assetRevision,
}) => {
  'policyVersion': policyExplainVersion,
  if (profile != null) 'profile': profile,
  if (policy != null) 'policy': policy,
  if (servers.isNotEmpty || groups.isNotEmpty)
    'catalog': {
      if (servers.isNotEmpty) 'servers': [for (final s in servers) s.toMap()],
      if (groups.isNotEmpty) 'groups': groups,
    },
  if (managedLists.isNotEmpty)
    'managedLists': {
      for (final MapEntry(:key, :value) in managedLists.entries)
        key: value.toMap(),
    },
  'files': files.toMap(),
  if (defaultProxy != null) 'defaultProxy': defaultProxy.toMap(),
  'serverCarriesUdp': serverCarriesUdp,
  'systemDnsUnavailable': systemDnsUnavailable,
  if (runtimeSnapshot != null) 'runtimeSnapshot': runtimeSnapshot.toMap(),
  if (draftRevision != null) 'draftRevision': draftRevision,
  if (assetRevision != null) 'assetRevision': assetRevision,
};

/// Builds a secret-free `policyVersion: 1` payload for `routingCheck`.
Map<String, Object?> policyRoutingCheckPayload({
  String? profile,
  Map<String, Object?>? policy,
  List<ExplainServerMeta> servers = const [],
  List<Map<String, Object?>> groups = const [],
  Map<String, ManagedListInput> managedLists = const {},
  GeoFilePaths files = GeoFilePaths.none,
  required String target,
  NetworkRoutes? routes,
  DefaultProxyMeta? defaultProxy,
  bool serverCarriesUdp = true,
  bool systemDnsUnavailable = false,
  RuntimeExplainSnapshot? runtimeSnapshot,
  String? draftRevision,
  String? assetRevision,
}) => {
  ...policyRoutingOverviewPayload(
    profile: profile,
    policy: policy,
    servers: servers,
    groups: groups,
    managedLists: managedLists,
    files: files,
    defaultProxy: defaultProxy,
    serverCarriesUdp: serverCarriesUdp,
    systemDnsUnavailable: systemDnsUnavailable,
    runtimeSnapshot: runtimeSnapshot,
    draftRevision: draftRevision,
    assetRevision: assetRevision,
  ),
  'target': target,
  if (routes != null) 'routes': routes.toMap(),
};

final class ExplainOrigin extends _Value {
  const ExplainOrigin({
    required this.kind,
    this.action,
    this.index,
    this.sourceId,
    this.url,
  });

  factory ExplainOrigin.fromMap(Object? raw, {bool allowFallback = false}) {
    final map = _asMap(raw, 'origin');
    final kind = map.en('kind', ExplainOriginKind.values);
    if (kind == ExplainOriginKind.fallback && !allowFallback) {
      throw const FormatException('Unexpected fallback rule origin.');
    }
    return switch (kind) {
      ExplainOriginKind.builtin => ExplainOrigin(
        kind: kind,
        action: map.en('action', RuleAction.values),
        index: map.numInt('index'),
      ),
      ExplainOriginKind.custom => ExplainOrigin(
        kind: kind,
        index: map.numInt('index'),
      ),
      ExplainOriginKind.managed => ExplainOrigin(
        kind: kind,
        sourceId: map.str('sourceId'),
        url: map.strOrNull('url'),
        index: map.numInt('index'),
      ),
      ExplainOriginKind.fallback => const ExplainOrigin(
        kind: ExplainOriginKind.fallback,
      ),
    };
  }

  final ExplainOriginKind kind;
  final RuleAction? action;
  final int? index;
  final String? sourceId;
  final String? url;

  @override
  List<Object?> get _props => [kind, action, index, sourceId, url];
}

final class ExplainGroupMember extends _Value {
  const ExplainGroupMember({
    this.memberId,
    this.slot,
    this.serverSubscriptionId,
    this.serverNodeId,
    this.serverSlot,
    this.label,
    this.sourceLabel,
    this.state,
    this.reason,
    this.latencyMs,
    this.sampleAgeMs,
  });

  factory ExplainGroupMember.fromMap(Object? raw) {
    final map = _asMap(raw, 'ExplainGroupMember');
    final server = map.objOrNull('server');
    return ExplainGroupMember(
      memberId: map.strOrNull('memberId'),
      slot: map.intOrNull('slot'),
      serverSubscriptionId: server?.str('subscriptionId'),
      serverNodeId: server?.str('nodeId'),
      serverSlot: map.intOrNull('serverSlot'),
      label: map.strOrNull('label'),
      sourceLabel: map.strOrNull('sourceLabel'),
      state: map['state'] == null ? null : map.en('state', ExplainMemberState.values),
      reason: map.strOrNull('reason'),
      latencyMs: map.intOrNull('latencyMs'),
      sampleAgeMs: map.intOrNull('sampleAgeMs'),
    );
  }

  final String? memberId;
  final int? slot;
  final String? serverSubscriptionId;
  final String? serverNodeId;
  final int? serverSlot;
  final String? label;
  final String? sourceLabel;
  final ExplainMemberState? state;
  final String? reason;
  final int? latencyMs;
  final int? sampleAgeMs;

  @override
  List<Object?> get _props => [
    memberId,
    slot,
    serverSubscriptionId,
    serverNodeId,
    serverSlot,
    label,
    sourceLabel,
    state,
    reason,
    latencyMs,
    sampleAgeMs,
  ];
}

final class ExplainTarget extends _Value {
  const ExplainTarget({
    required this.kind,
    this.defaultProxyKind,
    this.slot,
    this.serverSubscriptionId,
    this.serverNodeId,
    this.groupId,
    this.name,
    this.label,
    this.sourceLabel,
    this.strategy,
    this.groupState,
    this.available = true,
    this.blocked = false,
    this.reason,
    this.generation,
    this.activeMember,
    this.intendedMember,
    this.members = const [],
    this.memberCount,
  });

  factory ExplainTarget.fromMap(Object? raw, {bool summary = false}) {
    final map = _asMap(raw, 'ExplainTarget');
    final kind = map.en('kind', ExplainTargetKind.values);
    switch (kind) {
      case ExplainTargetKind.block:
        return const ExplainTarget(kind: ExplainTargetKind.block, blocked: true);
      case ExplainTargetKind.direct:
        return const ExplainTarget(kind: ExplainTargetKind.direct);
      case ExplainTargetKind.proxy:
        return ExplainTarget(
          kind: ExplainTargetKind.proxy,
          defaultProxyKind: map.en('defaultProxyKind', DefaultProxyKind.values),
          label: map.strOrNull('label'),
          sourceLabel: map.strOrNull('sourceLabel'),
        );
      case ExplainTargetKind.server:
        final server = map.objOrNull('server');
        return ExplainTarget(
          kind: ExplainTargetKind.server,
          slot: map.intOrNull('slot'),
          serverSubscriptionId: server?.str('subscriptionId'),
          serverNodeId: server?.str('nodeId'),
          label: map.strOrNull('label'),
          sourceLabel: map.strOrNull('sourceLabel'),
          available: map.flag('available'),
          blocked: map.flag('blocked'),
          reason: map.strOrNull('reason'),
        );
      case ExplainTargetKind.group:
        final strategy = map.strOrNull('strategy');
        if (strategy != null &&
            !const {'select', 'fallback', 'url-test'}.contains(strategy)) {
          throw FormatException('Invalid group strategy: $strategy');
        }
        return ExplainTarget(
          kind: ExplainTargetKind.group,
          slot: map.intOrNull('slot'),
          groupId: map.strOrNull('groupId'),
          name: map.strOrNull('name'),
          strategy: strategy,
          groupState: map.en('state', ExplainGroupState.values),
          blocked: map.flag('blocked'),
          reason: map.strOrNull('reason'),
          generation: map.intOrNull('generation'),
          activeMember: summary || map['activeMember'] == null
              ? null
              : ExplainGroupMember.fromMap(map['activeMember']),
          intendedMember: summary || map['intendedMember'] == null
              ? null
              : ExplainGroupMember.fromMap(map['intendedMember']),
          members: summary
              ? const []
              : [for (final m in map.arr('members')) ExplainGroupMember.fromMap(m)],
          memberCount: summary ? map.numInt('memberCount') : null,
        );
      case ExplainTargetKind.unavailable:
        return ExplainTarget(
          kind: ExplainTargetKind.unavailable,
          reason: map.str('reason'),
          blocked: map.flag('blocked'),
        );
    }
  }

  final ExplainTargetKind kind;
  final DefaultProxyKind? defaultProxyKind;
  final int? slot;
  final String? serverSubscriptionId;
  final String? serverNodeId;
  final String? groupId;
  final String? name;
  final String? label;
  final String? sourceLabel;
  final String? strategy;
  final ExplainGroupState? groupState;
  final bool available;
  final bool blocked;
  final String? reason;
  final int? generation;
  final ExplainGroupMember? activeMember;
  final ExplainGroupMember? intendedMember;
  final List<ExplainGroupMember> members;
  final int? memberCount;

  @override
  List<Object?> get _props => [
    kind,
    defaultProxyKind,
    slot,
    serverSubscriptionId,
    serverNodeId,
    groupId,
    name,
    label,
    sourceLabel,
    strategy,
    groupState,
    available,
    blocked,
    reason,
    generation,
    activeMember,
    intendedMember,
    members,
    memberCount,
  ];
}

final class ExplainChoice extends _Value {
  const ExplainChoice({
    required this.kind,
    this.defaultProxyKind,
    this.label,
    this.sourceLabel,
    this.groupSlot,
    this.groupId,
    this.groupName,
    this.member,
    this.reason,
  });

  factory ExplainChoice.fromMap(Object? raw) {
    final map = _asMap(raw, 'ExplainChoice');
    final kind = map.en('kind', ExplainChoiceKind.values);
    return switch (kind) {
      ExplainChoiceKind.block => const ExplainChoice(kind: ExplainChoiceKind.block),
      ExplainChoiceKind.direct => const ExplainChoice(kind: ExplainChoiceKind.direct),
      ExplainChoiceKind.proxy => ExplainChoice(
        kind: ExplainChoiceKind.proxy,
        defaultProxyKind: map.en('defaultProxyKind', DefaultProxyKind.values),
        label: map.strOrNull('label'),
        sourceLabel: map.strOrNull('sourceLabel'),
      ),
      ExplainChoiceKind.server => ExplainChoice(
        kind: ExplainChoiceKind.server,
        label: map.strOrNull('label'),
        sourceLabel: map.strOrNull('sourceLabel'),
      ),
      ExplainChoiceKind.groupMember => ExplainChoice(
        kind: ExplainChoiceKind.groupMember,
        groupSlot: map.intOrNull('groupSlot'),
        groupId: map.strOrNull('groupId'),
        groupName: map.strOrNull('groupName'),
        member: ExplainGroupMember.fromMap(map['member']),
      ),
      ExplainChoiceKind.blocked => ExplainChoice(
        kind: ExplainChoiceKind.blocked,
        reason: map.strOrNull('reason'),
        groupId: map.strOrNull('groupId'),
        groupName: map.strOrNull('groupName'),
      ),
    };
  }

  final ExplainChoiceKind kind;
  final DefaultProxyKind? defaultProxyKind;
  final String? label;
  final String? sourceLabel;
  final int? groupSlot;
  final String? groupId;
  final String? groupName;
  final ExplainGroupMember? member;
  final String? reason;

  @override
  List<Object?> get _props => [
    kind,
    defaultProxyKind,
    label,
    sourceLabel,
    groupSlot,
    groupId,
    groupName,
    member,
    reason,
  ];
}

final class PolicyListView extends _Value {
  const PolicyListView({
    required this.kind,
    required this.code,
    this.attributes = const [],
    required this.state,
    this.count,
  });

  factory PolicyListView.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyListView');
    return PolicyListView(
      kind: map.en('kind', ListKind.values),
      code: map.str('code'),
      attributes: map['attributes'] == null ? const [] : map.strs('attributes'),
      state: map.en('state', SelectorAssetState.values),
      count: map.intOrNull('count'),
    );
  }

  final ListKind kind;
  final String code;
  final List<String> attributes;
  final SelectorAssetState state;
  final int? count;

  @override
  List<Object?> get _props => [kind, code, attributes, state, count];
}

final class PolicyMatcherView extends _Value {
  const PolicyMatcherView({
    required this.text,
    required this.normalized,
    required this.field,
    required this.label,
    this.list,
    required this.inverted,
    required this.plain,
  });

  factory PolicyMatcherView.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyMatcherView');
    return PolicyMatcherView(
      text: map.str('text'),
      normalized: map.str('normalized'),
      field: map.en('field', RuleField.values),
      label: _label(map.obj('label')),
      list: map['list'] == null ? null : PolicyListView.fromMap(map['list']),
      inverted: map.flag('inverted'),
      plain: map.flag('plain'),
    );
  }

  final String text;
  final String normalized;
  final RuleField field;
  final RuleLabel label;
  final PolicyListView? list;
  final bool inverted;
  final bool plain;

  RuleView toRuleView() => (
    text: text,
    field: field,
    label: label,
    list: list == null
        ? null
        : (kind: list!.kind, code: list!.code, count: list!.count),
    inverted: inverted,
    plain: plain,
  );

  @override
  List<Object?> get _props => [text, normalized, field, label, list, inverted, plain];
}

final class PolicyRuleOverview extends _Value {
  const PolicyRuleOverview({
    required this.id,
    required this.origin,
    required this.target,
    required this.matchers,
    required this.matcherCount,
    this.managedStatus,
  });

  factory PolicyRuleOverview.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyRuleOverview');
    return PolicyRuleOverview(
      id: map.str('id'),
      origin: ExplainOrigin.fromMap(map['origin']),
      target: ExplainTarget.fromMap(map['target']),
      matchers: [for (final m in map.arr('matchers')) PolicyMatcherView.fromMap(m)],
      matcherCount: map.numInt('matcherCount'),
      managedStatus: map.strOrNull('managedStatus'),
    );
  }

  final String id;
  final ExplainOrigin origin;
  final ExplainTarget target;
  final List<PolicyMatcherView> matchers;
  final int matcherCount;
  final String? managedStatus;

  @override
  List<Object?> get _props => [id, origin, target, matchers, matcherCount, managedStatus];
}

final class PolicyOverlapExampleView extends _Value {
  const PolicyOverlapExampleView({
    required this.item,
    required this.ruleId,
    required this.origin,
    required this.target,
    required this.matcher,
    required this.normalizedMatcher,
  });

  factory PolicyOverlapExampleView.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyOverlapExampleView');
    return PolicyOverlapExampleView(
      item: map.str('item'),
      ruleId: map.str('ruleId'),
      origin: ExplainOrigin.fromMap(map['origin']),
      target: ExplainTarget.fromMap(map['target'], summary: true),
      matcher: map.str('matcher'),
      normalizedMatcher: map.str('normalizedMatcher'),
    );
  }

  final String item;
  final String ruleId;
  final ExplainOrigin origin;
  final ExplainTarget target;
  final String matcher;
  final String normalizedMatcher;

  @override
  List<Object?> get _props => [item, ruleId, origin, target, matcher, normalizedMatcher];
}

final class PolicyOverlapView extends _Value {
  const PolicyOverlapView({
    required this.ruleId,
    required this.origin,
    required this.target,
    required this.field,
    required this.matcher,
    required this.normalizedMatcher,
    required this.kind,
    required this.identicalMatcher,
    required this.sites,
    required this.taken,
    required this.whole,
    required this.checked,
    required this.complete,
    required this.never,
    required this.examples,
  });

  factory PolicyOverlapView.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyOverlapView');
    return PolicyOverlapView(
      ruleId: map.str('ruleId'),
      origin: ExplainOrigin.fromMap(map['origin']),
      target: ExplainTarget.fromMap(map['target'], summary: true),
      field: map.en('field', RuleField.values),
      matcher: map.str('matcher'),
      normalizedMatcher: map.str('normalizedMatcher'),
      kind: map.en('kind', OverlapKind.values),
      identicalMatcher: map.flag('identicalMatcher'),
      sites: map.flag('sites'),
      taken: map.numInt('taken'),
      whole: map.numInt('whole'),
      checked: map.numInt('checked'),
      complete: map.flag('complete'),
      never: map.flag('never'),
      examples: [for (final e in map.arr('examples')) PolicyOverlapExampleView.fromMap(e)],
    );
  }

  final String ruleId;
  final ExplainOrigin origin;
  final ExplainTarget target;
  final RuleField field;
  final String matcher;
  final String normalizedMatcher;
  final OverlapKind kind;
  final bool identicalMatcher;
  final bool sites;
  final int taken;
  final int whole;
  final int checked;
  final bool complete;
  final bool never;
  final List<PolicyOverlapExampleView> examples;

  @override
  List<Object?> get _props => [
    ruleId,
    origin,
    target,
    field,
    matcher,
    normalizedMatcher,
    kind,
    identicalMatcher,
    sites,
    taken,
    whole,
    checked,
    complete,
    never,
    examples,
  ];
}

final class ExplainDiagnostic extends _Value {
  const ExplainDiagnostic({
    required this.code,
    this.ruleId,
    this.groupId,
    this.sourceId,
    this.domain,
  });

  factory ExplainDiagnostic.fromMap(Object? raw) {
    final map = _asMap(raw, 'ExplainDiagnostic');
    return ExplainDiagnostic(
      code: map.str('code'),
      ruleId: map.strOrNull('ruleId'),
      groupId: map.strOrNull('groupId'),
      sourceId: map.strOrNull('sourceId'),
      domain: map.strOrNull('domain'),
    );
  }

  final String code;
  final String? ruleId;
  final String? groupId;
  final String? sourceId;
  final String? domain;

  @override
  List<Object?> get _props => [code, ruleId, groupId, sourceId, domain];
}

final class RuntimeOverviewMeta extends _Value {
  const RuntimeOverviewMeta({
    this.revision,
    this.policySequence,
    this.routeGeneration,
    required this.usingPreviousConfig,
  });

  factory RuntimeOverviewMeta.fromMap(Object? raw) {
    final map = _asMap(raw, 'RuntimeOverviewMeta');
    return RuntimeOverviewMeta(
      revision: map.intOrNull('revision'),
      policySequence: map.intOrNull('policySequence'),
      routeGeneration: map.intOrNull('routeGeneration'),
      usingPreviousConfig: map.flag('usingPreviousConfig'),
    );
  }

  final int? revision;
  final int? policySequence;
  final int? routeGeneration;
  final bool usingPreviousConfig;

  @override
  List<Object?> get _props => [revision, policySequence, routeGeneration, usingPreviousConfig];
}

final class PolicyResolverView extends _Value {
  const PolicyResolverView({
    required this.type,
    required this.address,
    required this.host,
    this.route,
    required this.forced,
    required this.answers,
    required this.sites,
    required this.lists,
  });

  factory PolicyResolverView.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyResolverView');
    return PolicyResolverView(
      type: _policyDnsType(map['type']),
      address: map.str('address'),
      host: map.str('host'),
      route: map['route'] == null
          ? null
          : ExplainTarget.fromMap(map['route'], summary: true),
      forced: map.flag('forced'),
      answers: map.en('answers', ResolverAnswers.values),
      sites: [for (final s in map.arr('sites')) PolicyMatcherView.fromMap(s)],
      lists: map.strs('lists'),
    );
  }

  final PolicyDnsType type;
  final String address;
  final String host;
  final ExplainTarget? route;
  final bool forced;
  final ResolverAnswers answers;
  final List<PolicyMatcherView> sites;
  final List<String> lists;

  @override
  List<Object?> get _props => [type, address, host, route, forced, answers, sites, lists];
}

final class PolicyDnsOverview extends _Value {
  const PolicyDnsOverview({
    required this.resolvers,
    this.system,
    this.systemSuppressedCount = 0,
    required this.systemDisabledByStrict,
    required this.hosts,
    required this.fakeDns,
    required this.preliminaryLookupPossible,
  });

  factory PolicyDnsOverview.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyDnsOverview');
    final suppressed = map['systemSuppressed'];
    if (suppressed != null && suppressed is! List) {
      throw const FormatException('Expected list: systemSuppressed');
    }
    return PolicyDnsOverview(
      resolvers: [for (final r in map.arr('resolvers')) PolicyResolverView.fromMap(r)],
      system: map.objOrNull('system')?.strs('names'),
      systemSuppressedCount: suppressed is List ? suppressed.length : 0,
      systemDisabledByStrict: map.flag('systemDisabledByStrict'),
      hosts: [for (final h in map.objs('hosts')) _hostView(h)],
      fakeDns: map.flag('fakeDns'),
      preliminaryLookupPossible: map.flag('preliminaryLookupPossible'),
    );
  }

  final List<PolicyResolverView> resolvers;
  final List<String>? system;
  final int systemSuppressedCount;
  final bool systemDisabledByStrict;
  final List<HostView> hosts;
  final bool fakeDns;
  final bool preliminaryLookupPossible;

  @override
  List<Object?> get _props => [
    resolvers,
    system,
    systemSuppressedCount,
    systemDisabledByStrict,
    hosts,
    fakeDns,
    preliminaryLookupPossible,
  ];
}

/// Strictly decoded `policyVersion: 1` `routingOverview` response.
final class PolicyOverviewData extends _Value {
  const PolicyOverviewData({
    required this.policyVersion,
    required this.rules,
    required this.fallback,
    required this.domainStrategy,
    this.networkNote,
    required this.dns,
    required this.overlaps,
    required this.overlapsComplete,
    required this.warnings,
    this.runtime,
    this.draftRevision,
    this.assetRevision,
    required this.cacheKey,
  });

  factory PolicyOverviewData.fromMap(Object? raw) {
    final map = _asMap(raw, 'policyRoutingOverview');
    map.checkSchema('policyRoutingOverview');
    final version = map.numInt('policyVersion');
    if (version != policyExplainVersion) {
      throw FormatException('Unsupported policyRoutingOverview policyVersion: $version');
    }
    return PolicyOverviewData(
      policyVersion: version,
      rules: [for (final r in map.arr('rules')) PolicyRuleOverview.fromMap(r)],
      fallback: ExplainTarget.fromMap(map['fallback']),
      domainStrategy: _domainStrategy(map['domainStrategy']),
      networkNote: map['networkNote'] == null ? null : _domainStrategy(map['networkNote']),
      dns: PolicyDnsOverview.fromMap(map['dns']),
      overlaps: [for (final o in map.arr('overlaps')) PolicyOverlapView.fromMap(o)],
      overlapsComplete: map.flag('overlapsComplete'),
      warnings: [for (final w in map.arr('warnings')) ExplainDiagnostic.fromMap(w)],
      runtime: map['runtime'] == null ? null : RuntimeOverviewMeta.fromMap(map['runtime']),
      draftRevision: map.strOrNull('draftRevision'),
      assetRevision: map.strOrNull('assetRevision'),
      cacheKey: map.str('cacheKey'),
    );
  }

  final int policyVersion;
  final List<PolicyRuleOverview> rules;
  final ExplainTarget fallback;
  final DomainStrategy domainStrategy;
  final DomainStrategy? networkNote;
  final PolicyDnsOverview dns;
  final List<PolicyOverlapView> overlaps;
  final bool overlapsComplete;
  final List<ExplainDiagnostic> warnings;
  final RuntimeOverviewMeta? runtime;
  final String? draftRevision;
  final String? assetRevision;
  final String cacheKey;

  int get ruleCount => rules.fold(0, (sum, r) => sum + r.matcherCount);

  PolicyOverlapView? overlapFor(String ruleId, RuleField field, String normalizedMatcher) {
    for (final o in overlaps) {
      if (o.ruleId == ruleId && o.field == field && o.normalizedMatcher == normalizedMatcher) {
        return o;
      }
    }
    return null;
  }

  @override
  List<Object?> get _props => [
    policyVersion,
    rules,
    fallback,
    domainStrategy,
    networkNote,
    dns,
    overlaps,
    overlapsComplete,
    warnings,
    runtime,
    draftRevision,
    assetRevision,
    cacheKey,
  ];
}

final class PolicyRuleHit extends _Value {
  const PolicyRuleHit({
    required this.ruleId,
    required this.origin,
    required this.target,
    required this.field,
    required this.matcher,
    required this.normalizedMatcher,
  });

  factory PolicyRuleHit.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyRuleHit');
    return PolicyRuleHit(
      ruleId: map.str('ruleId'),
      origin: ExplainOrigin.fromMap(map['origin']),
      target: ExplainTarget.fromMap(map['target']),
      field: map.en('field', RuleField.values),
      matcher: map.str('matcher'),
      normalizedMatcher: map.str('normalizedMatcher'),
    );
  }

  final String ruleId;
  final ExplainOrigin origin;
  final ExplainTarget target;
  final RuleField field;
  final String matcher;
  final String normalizedMatcher;

  @override
  List<Object?> get _props => [ruleId, origin, target, field, matcher, normalizedMatcher];
}

final class PolicyAlternateHit extends _Value {
  const PolicyAlternateHit({
    required this.ruleId,
    required this.origin,
    required this.target,
    required this.field,
    required this.matcher,
    required this.normalizedMatcher,
    required this.kind,
    required this.identicalMatcher,
  });

  factory PolicyAlternateHit.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyAlternateHit');
    return PolicyAlternateHit(
      ruleId: map.str('ruleId'),
      origin: ExplainOrigin.fromMap(map['origin']),
      target: ExplainTarget.fromMap(map['target'], summary: true),
      field: map.en('field', RuleField.values),
      matcher: map.str('matcher'),
      normalizedMatcher: map.str('normalizedMatcher'),
      kind: map.en('kind', OverlapKind.values),
      identicalMatcher: map.flag('identicalMatcher'),
    );
  }

  final String ruleId;
  final ExplainOrigin origin;
  final ExplainTarget target;
  final RuleField field;
  final String matcher;
  final String normalizedMatcher;
  final OverlapKind kind;
  final bool identicalMatcher;

  @override
  List<Object?> get _props => [
    ruleId,
    origin,
    target,
    field,
    matcher,
    normalizedMatcher,
    kind,
    identicalMatcher,
  ];
}

final class UncheckedEntry extends _Value {
  const UncheckedEntry({
    required this.ruleId,
    required this.origin,
    required this.target,
    required this.matcher,
    required this.reason,
  });

  factory UncheckedEntry.fromMap(Object? raw) {
    final map = _asMap(raw, 'UncheckedEntry');
    return UncheckedEntry(
      ruleId: map.str('ruleId'),
      origin: ExplainOrigin.fromMap(map['origin']),
      target: ExplainTarget.fromMap(map['target'], summary: true),
      matcher: map.str('matcher'),
      reason: map.en('reason', UncheckedReason.values),
    );
  }

  final String ruleId;
  final ExplainOrigin origin;
  final ExplainTarget target;
  final String matcher;
  final UncheckedReason reason;

  @override
  List<Object?> get _props => [ruleId, origin, target, matcher, reason];
}

final class PolicyDnsCheckView extends _Value {
  const PolicyDnsCheckView({
    this.fixed,
    this.system,
    required this.systemSuppressed,
    this.systemSuppressedByRuleId,
    required this.systemDisabledByStrict,
    required this.fake,
    required this.resolvers,
    required this.path,
    required this.preliminaryLookup,
    this.pinnedTarget,
    required this.uncertain,
    required this.warnings,
  });

  factory PolicyDnsCheckView.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyDnsCheckView');
    return PolicyDnsCheckView(
      fixed: map.objOrNull('fixed') == null ? null : _hostView(map.obj('fixed')),
      system: map.strOrNull('system'),
      systemSuppressed: map.flag('systemSuppressed'),
      systemSuppressedByRuleId: map.strOrNull('systemSuppressedByRuleId'),
      systemDisabledByStrict: map.flag('systemDisabledByStrict'),
      fake: map.flag('fake'),
      resolvers: [
        for (final item in map.arr('resolvers'))
          item is int ? item : throw const FormatException('Expected int in resolvers'),
      ],
      path: map.en('path', DnsResolutionPath.values),
      preliminaryLookup: map.flag('preliminaryLookup'),
      pinnedTarget: map['pinnedTarget'] == null
          ? null
          : ExplainTarget.fromMap(map['pinnedTarget']),
      uncertain: map.flag('uncertain'),
      warnings: map['warnings'] == null
          ? const []
          : [for (final w in map.arr('warnings')) ExplainDiagnostic.fromMap(w)],
    );
  }

  final HostView? fixed;
  final String? system;
  final bool systemSuppressed;
  final String? systemSuppressedByRuleId;
  final bool systemDisabledByStrict;
  final bool fake;
  final List<int> resolvers;
  final DnsResolutionPath path;
  final bool preliminaryLookup;
  final ExplainTarget? pinnedTarget;
  final bool uncertain;
  final List<ExplainDiagnostic> warnings;

  @override
  List<Object?> get _props => [
    fixed,
    system,
    systemSuppressed,
    systemSuppressedByRuleId,
    systemDisabledByStrict,
    fake,
    resolvers,
    path,
    preliminaryLookup,
    pinnedTarget,
    uncertain,
    warnings,
  ];
}

final class PolicyCheckDecision extends _Value {
  const PolicyCheckDecision({
    required this.target,
    required this.blocked,
    this.blockedReason,
    required this.origin,
    this.actualChoice,
    this.intendedChoice,
    required this.possibleChoices,
  });

  factory PolicyCheckDecision.fromMap(Object? raw) {
    final map = _asMap(raw, 'PolicyCheckDecision');
    return PolicyCheckDecision(
      target: ExplainTarget.fromMap(map['target']),
      blocked: map.flag('blocked'),
      blockedReason: map.strOrNull('blockedReason'),
      origin: ExplainOrigin.fromMap(map['origin'], allowFallback: true),
      actualChoice: map['actualChoice'] == null
          ? null
          : ExplainChoice.fromMap(map['actualChoice']),
      intendedChoice: map['intendedChoice'] == null
          ? null
          : ExplainChoice.fromMap(map['intendedChoice']),
      possibleChoices: [
        for (final c in map.arr('possibleChoices')) ExplainChoice.fromMap(c),
      ],
    );
  }

  final ExplainTarget target;
  final bool blocked;
  final String? blockedReason;
  final ExplainOrigin origin;
  final ExplainChoice? actualChoice;
  final ExplainChoice? intendedChoice;
  final List<ExplainChoice> possibleChoices;

  @override
  List<Object?> get _props => [
    target,
    blocked,
    blockedReason,
    origin,
    actualChoice,
    intendedChoice,
    possibleChoices,
  ];
}

/// Strictly decoded `policyVersion: 1` `routingCheck` response.
final class PolicyCheckData extends _Value {
  const PolicyCheckData({
    required this.policyVersion,
    this.target,
    required this.outsideVpn,
    this.decision,
    this.hit,
    required this.alsoMatch,
    required this.unchecked,
    this.note,
    required this.uncertain,
    required this.uncertaintyReasons,
    this.dns,
    this.runtime,
    this.draftRevision,
    this.assetRevision,
    required this.cacheKey,
  });

  factory PolicyCheckData.fromMap(Object? raw) {
    final map = _asMap(raw, 'policyRoutingCheck');
    map.checkSchema('policyRoutingCheck');
    final version = map.numInt('policyVersion');
    if (version != policyExplainVersion) {
      throw FormatException('Unsupported policyRoutingCheck policyVersion: $version');
    }
    return PolicyCheckData(
      policyVersion: version,
      target: map.objOrNull('target') == null ? null : CheckTarget.fromMap(map.obj('target')),
      outsideVpn: map.flag('outsideVpn'),
      decision: map['decision'] == null
          ? null
          : PolicyCheckDecision.fromMap(map['decision']),
      hit: map['hit'] == null ? null : PolicyRuleHit.fromMap(map['hit']),
      alsoMatch: [for (final a in map.arr('alsoMatch')) PolicyAlternateHit.fromMap(a)],
      unchecked: [for (final u in map.arr('unchecked')) UncheckedEntry.fromMap(u)],
      note: map['note'] == null ? null : map.en('note', CheckNote.values),
      uncertain: map.flag('uncertain'),
      uncertaintyReasons: [
        for (final item in map.arr('uncertaintyReasons'))
          _uncertaintyReason(item),
      ],
      dns: map['dns'] == null ? null : PolicyDnsCheckView.fromMap(map['dns']),
      runtime: map['runtime'] == null ? null : RuntimeOverviewMeta.fromMap(map['runtime']),
      draftRevision: map.strOrNull('draftRevision'),
      assetRevision: map.strOrNull('assetRevision'),
      cacheKey: map.str('cacheKey'),
    );
  }

  final int policyVersion;
  final CheckTarget? target;
  final bool outsideVpn;
  final PolicyCheckDecision? decision;
  final PolicyRuleHit? hit;
  final List<PolicyAlternateHit> alsoMatch;
  final List<UncheckedEntry> unchecked;
  final CheckNote? note;
  final bool uncertain;
  final List<UncertaintyReason> uncertaintyReasons;
  final PolicyDnsCheckView? dns;
  final RuntimeOverviewMeta? runtime;
  final String? draftRevision;
  final String? assetRevision;
  final String cacheKey;

  @override
  List<Object?> get _props => [
    policyVersion,
    target,
    outsideVpn,
    decision,
    hit,
    alsoMatch,
    unchecked,
    note,
    uncertain,
    uncertaintyReasons,
    dns,
    runtime,
    draftRevision,
    assetRevision,
    cacheKey,
  ];
}

PolicyDnsType _policyDnsType(Object? value) => switch (value) {
  'DoH' => PolicyDnsType.doH,
  'DoU' => PolicyDnsType.doU,
  'Tcp' => PolicyDnsType.tcp,
  _ => throw FormatException('Invalid PolicyDnsType: $value'),
};

UncertaintyReason _uncertaintyReason(Object? value) {
  if (value is String) {
    for (final item in UncertaintyReason.values) {
      if (item.name == value) return item;
    }
  }
  throw FormatException('Invalid UncertaintyReason: $value');
}
