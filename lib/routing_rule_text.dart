import 'cidr.dart';
import 'country_names.dart';
import 'platform_services.dart';
import 'routing_explain.dart';
import 'routing_policy.dart';
import 'strings.dart';
import 'tunnel_channel.dart' show TunnelSettings;

/// The group's name, as the interface writes it.
String ruleActionName(RuleAction action) => switch (action) {
  RuleAction.block => l10n.ruleGroupBlock,
  RuleAction.direct => l10n.ruleGroupDirect,
  RuleAction.proxy => l10n.ruleGroupProxy,
};

/// A rule's readable name from its decoded [RuleLabel].
String ruleLabelText(RuleLabel label) => switch (label.kind) {
  RuleLabelKind.private => l10n.localNetwork,
  RuleLabelKind.country => countryName(label.value) ?? label.value,
  RuleLabelKind.tld => l10n.allTldSites(label.value),
  RuleLabelKind.brand ||
  RuleLabelKind.list ||
  RuleLabelKind.site ||
  RuleLabelKind.raw => label.value,
};

/// A rule's readable name as a chip shows it, wrapping inverted geoip lists
/// with [AppLocalizations.routingOutside].
String ruleViewLabel(RuleView rule) {
  final base = ruleLabelText(rule.label);
  return rule.inverted && rule.list != null ? l10n.routingOutside(base) : base;
}

/// A list's size or kind wording ("1,234 sites", "sites", "36,529 networks").
String ruleListSize(ListKind kind, int? count) => switch (kind) {
  ListKind.sites when count != null =>
    l10n.routingSitesCount(count, l10n.routingEntryCount(count)),
  ListKind.networks when count != null =>
    l10n.routingNetworksCount(count, l10n.routingEntryCount(count)),
  ListKind.sites => l10n.routingSitesKind,
  ListKind.networks => l10n.routingNetworksKind,
};

/// What a list rule holds, with its size when read; `null` for non-list rules.
String? ruleViewSize(RuleView rule) =>
    rule.list == null ? null : ruleListSize(rule.list!.kind, rule.list!.count);

/// How a chip shows [rule]: its name, and for a list what it holds.
({String name, String? size}) ruleViewText(RuleView rule) =>
    (name: ruleViewLabel(rule), size: ruleViewSize(rule));

/// How [rule] reads in a line: its name, with a list's size.
String ruleViewName(RuleView rule) => switch (ruleViewText(rule)) {
  (:final name, size: null) => name,
  (:final name, size: final size?) => l10n.routingListLabel(name, size),
};

/// A downloaded domain list by the host it comes from.
String managedListName(String url) {
  final host = Uri.tryParse(url)?.host ?? '';
  return l10n.routingManagedList(host.isEmpty ? url : host);
}

/// How a name meets the network lists, worded from [DomainStrategy].
String networkNoteText(DomainStrategy strategy) => switch (strategy) {
  DomainStrategy.asIs => l10n.routingNetworkAsIs,
  DomainStrategy.ipOnDemand => l10n.routingNetworkOnDemand,
  DomainStrategy.ipIfNonMatch => l10n.routingNetworkIfNoMatch,
};

/// Finds [rule] in [overview], preferring [action]/[field] when given.
RuleView? findRuleView(
  RoutingOverviewData overview,
  String rule, {
  RuleAction? action,
  RuleField? field,
}) {
  if (action != null || field != null) {
    for (final group in overview.groups) {
      if (action != null && group.action != action) continue;
      for (final item in group.rules) {
        if (item.text == rule && (field == null || item.field == field)) return item;
      }
    }
  }
  for (final group in overview.groups) {
    for (final item in group.rules) {
      if (item.text == rule) return item;
    }
  }
  return null;
}

/// Readable label for [rule] looked up from [overview], else [rule].
String overviewRuleLabel(
  RoutingOverviewData? overview,
  String rule, {
  RuleAction? action,
  RuleField? field,
}) {
  final view = overview == null
      ? null
      : findRuleView(overview, rule, action: action, field: field);
  return view == null ? rule : ruleViewLabel(view);
}

/// Readable name (with list size) for [rule]: a managed list by host, a rule
/// looked up from [overview], else [rule].
String overviewRuleName(
  RoutingOverviewData? overview,
  String rule, {
  RuleAction? action,
  RuleField? field,
}) {
  if (RegExp(r'^https?://', caseSensitive: false).hasMatch(rule)) {
    return managedListName(rule);
  }
  final view = overview == null
      ? null
      : findRuleView(overview, rule, action: action, field: field);
  return view == null ? rule : ruleViewName(view);
}

/// What a group checked earlier takes of a rule: heading, then example lines.
/// [ruleNameOf] formats each winning rule (defaults to raw rule text).
({String heading, List<String> lines}) overlapText(
  OverlapView overlap, {
  String Function(RuleAction action, String rule)? ruleNameOf,
}) => (
  heading: overlap.never
      ? l10n.overlapNever
      : overlap.sites
      ? l10n.overlapSites(overlap.taken)
      : l10n.overlapNetworks(overlap.taken),
  lines: [
    for (final ex in overlap.examples)
      l10n.overlapExample(
        ex.item,
        ruleActionName(ex.action),
        ruleNameOf?.call(ex.action, ex.rule) ?? ex.rule,
      ),
    if (overlap.taken > overlap.examples.length)
      l10n.overlapMore(overlap.taken - overlap.examples.length),
  ],
);

/// What a typed or saved rule matches, in words (matches legacy `describeRule`).
String ruleMeaningText(RuleMeaning meaning, {bool includeExamples = true}) =>
    switch (meaning.form) {
      RuleMeaningForm.managedList => l10n.ruleManaged(
        meaning.url ?? '',
        meaning.matchMode == 'exact' ? l10n.exactDomains : l10n.includeSubdomains,
      ),
      RuleMeaningForm.list => _listMeaningText(meaning, includeExamples: includeExamples),
      RuleMeaningForm.extFile => l10n.ruleExtFile(meaning.file ?? ''),
      RuleMeaningForm.notNetwork => l10n.ruleNotNetwork(meaning.network ?? ''),
      RuleMeaningForm.network => l10n.ruleNetwork(meaning.network ?? ''),
      RuleMeaningForm.address => l10n.ruleAddress(meaning.address ?? ''),
      RuleMeaningForm.regexp => l10n.ruleRegexp(meaning.pattern ?? ''),
      RuleMeaningForm.tld => l10n.ruleTld(meaning.tld ?? ''),
      RuleMeaningForm.domain => l10n.ruleDomain(meaning.domain ?? ''),
      RuleMeaningForm.full => l10n.ruleFull(meaning.name ?? ''),
      RuleMeaningForm.keyword => l10n.ruleKeyword(meaning.keyword ?? ''),
      RuleMeaningForm.dotless => l10n.ruleDotless(meaning.value ?? ''),
      RuleMeaningForm.plain => l10n.rulePlain(meaning.text ?? ''),
    };

String _listMeaningText(RuleMeaning meaning, {required bool includeExamples}) {
  final sites = meaning.kind != ListKind.networks;
  final String words;
  switch (meaning.state) {
    case ListState.read:
      final size = ruleListSize(meaning.kind ?? ListKind.sites, meaning.count ?? 0);
      final examples = includeExamples ? meaning.examples.join(', ') : '';
      words = switch ((sites, examples.isEmpty)) {
        (true, false) => l10n.ruleSiteList(size, examples),
        (true, true) => l10n.ruleSiteListSize(size),
        (false, false) => l10n.ruleNetworkList(size, examples),
        (false, true) => l10n.ruleNetworkListSize(size),
      };
    case ListState.missing:
      words = l10n.ruleListMissing(meaning.code ?? '');
    case ListState.unread || null:
      words = sites ? l10n.ruleSiteListNotRead : l10n.ruleNetworkListNotRead;
  }
  return meaning.inverted == true ? '${l10n.ruleOutsideList} $words' : words;
}

/// Summary line for a list rule's details popover from [entries] (matches
/// legacy `ruleSummary`). Returns `null` when unread without a known [kind].
String? ruleEntriesSummary(
  RoutingEntriesData entries, {
  ListKind? kind,
  bool? inverted,
}) {
  final isInverted = inverted ?? entries.inverted;
  if (entries.unread) {
    final effectiveKind = entries.kind ?? kind;
    if (effectiveKind == null) return null;
    final words = effectiveKind == ListKind.networks
        ? l10n.ruleNetworkListNotRead
        : l10n.ruleSiteListNotRead;
    return isInverted ? '${l10n.ruleOutsideList} $words' : words;
  }
  if (entries.missing) {
    final words = l10n.ruleListMissing(entries.code ?? '');
    return isInverted ? '${l10n.ruleOutsideList} $words' : words;
  }
  if (isInverted) return l10n.ruleOutsideList;
  return [...entries.examples, if (entries.count > entries.examples.length) '…'].join(' · ');
}

/// Effective chip-popover meaning: a plain rule stored in a site field
/// (including IP-shaped text such as `192.0.2.1` or `geoip:ru`) always
/// describes a substring site match rather than letting text-only
/// `routingDescribe` classify it as a network rule.
RuleMeaning? chipMeaning(
  String rule,
  RuleField field,
  RuleView? view,
  RuleMeaning? described,
) {
  final text = rule.trim();
  if (view?.plain == true ||
      (field == RuleField.sites && described != null && described.isNetwork)) {
    return RuleMeaning(
      form: RuleMeaningForm.plain,
      text: text,
      suggestion: 'domain:$text',
    );
  }
  return described;
}

const _discoveryRoutes = ['224.0.0.0/4', '255.255.255.255/32', 'ff00::/8'];
const _hideVpnIconRoutes = ['0.0.0.0/8', '::/128'];
const _desktopRequiredV4 = ['198.18.0.0/15', '198.51.100.252/30'];
const _desktopRequiredV6 = ['fc00::/18', 'fd76:6f75:7465::/126'];
const _macosRequiredV4 = ['198.18.0.0/15'];
const _macosRequiredV6 = ['fc00::/18', '2001:2::1/128'];

/// Effective VPN network routes for `routingCheck`, matching Desktop's tunnel
/// route table. Returns `null` outside VPN mode (Windows/Linux with TUN off).
NetworkRoutes? effectiveRoutes(
  TunnelSettings settings, {
  required bool desktopCore,
  required bool linux,
}) {
  if (desktopCore && !settings.xrayTunEnabled) return null;
  final keepDiscovery =
      desktopCore ? settings.blockWithoutVPN : settings.includeAllNetworks;
  final rawExcluded = [
    ...settings.excludedRoutes,
    if (!keepDiscovery) ..._discoveryRoutes,
    if (settings.hideVPNIcon && !linux) ..._hideVpnIconRoutes,
  ];
  final includeAll =
      settings.includeAllNetworks ||
      (desktopCore && settings.blockWithoutVPN) ||
      settings.includedRoutes.toSet().containsAll(const ['0.0.0.0/0', '::/0']);
  final baseIncluded =
      desktopCore && (settings.includeAllNetworks || settings.blockWithoutVPN)
          ? const ['0.0.0.0/0', '::/0']
          : settings.includedRoutes;
  final parsedIncluded = [
    for (final route in baseIncluded)
      if (CidrPrefix.tryParse(route) case final parsed?) parsed,
  ];
  final parsedExcluded = [
    for (final route in rawExcluded)
      if (CidrPrefix.tryParse(route) case final parsed?) parsed,
  ];
  final routesIPv6 = hasUncoveredCidr(
    parsedIncluded.where((prefix) => prefix.isIPv6),
    parsedExcluded,
  );
  final required = [
    ...(desktopCore ? _desktopRequiredV4 : _macosRequiredV4),
    if (routesIPv6) ...(desktopCore ? _desktopRequiredV6 : _macosRequiredV6),
  ];
  final protected = [
    for (final route in required)
      if (CidrPrefix.tryParse(route) case final parsed?) parsed,
  ];
  final excluded = <String>[];
  final seenExcluded = <String>{};
  for (final entry in rawExcluded) {
    final parsed = CidrPrefix.tryParse(entry);
    if (parsed == null || !protected.any(parsed.overlaps)) {
      if (seenExcluded.add(entry)) excluded.add(entry);
      continue;
    }
    for (final kept in subtractCidrs([parsed], protected)) {
      final formatted = kept.format();
      if (seenExcluded.add(formatted)) excluded.add(formatted);
    }
  }
  final included = includeAll
      ? const ['0.0.0.0/0', '::/0']
      : <String>{...settings.includedRoutes, ...required}.toList();
  return NetworkRoutes(
    included: included,
    excluded: excluded,
    includeAll: includeAll,
  );
}

/// What the window says while the running tunnel's System DNS cannot ask the
/// network, for the reason its Windows VPN worker gave
/// (Vendor/libXray/cmd/elarni-core/windows_system_dns.go); null while it can.
String? systemDnsUnavailableText(Object? reason) => switch (reason) {
  'encrypted_protected' => l10n.dnsSystemEncryptedProtected,
  'encrypted_no_native' => l10n.dnsSystemEncryptedNoNative,
  'no_network' => l10n.dnsSystemNoNetwork,
  _ => null,
};

/// How [dns] answers the checked name, told apart from where its connection
/// goes: a fixed address, else System DNS and the resolvers in the order
/// they are asked, named as [view] lists them.
String checkDnsText(DnsCheckView dns, DnsView? view, {required bool systemDnsUnavailable}) {
  if (dns.fixed case final fixed?) {
    return l10n.checkDnsFixed(fixed.address, fixed.name);
  }
  final servers = view?.resolvers ?? const <ResolverView>[];
  final names = [
    for (final index in dns.resolvers)
      index < servers.length
          ? (servers[index].host.isEmpty ? servers[index].address : servers[index].host)
          : l10n.dnsResolverNumber(index + 1),
  ].join(' → ');
  return [
    if (dns.system case final system? when !systemDnsUnavailable)
      l10n.checkDnsSystem(system, names)
    else
      l10n.checkDnsResolvers(names),
    if (dns.fake) l10n.checkDnsFake,
    if (dns.uncertain) l10n.checkDnsUncertain,
  ].join(' ');
}

/// Localized label for a shared policy group selection strategy (Plan §2.6).
String policyStrategyLabel(String strategy) => switch (strategy) {
  'select' => l10n.policyStrategySelect,
  'fallback' => l10n.policyStrategyFallback,
  'url-test' => l10n.policyStrategyUrlTest,
  _ => strategy,
};

/// Localized explanation for an unavailable policy target or blocked group.
String policyUnavailableReasonText(String? reason) => switch (reason) {
  'identityChanged' || 'identity_changed' => l10n.policyReasonIdentityChanged,
  'unsupportedChain' ||
  'unsupported_chain' => l10n.policyReasonUnsupportedChain,
  'excluded' => l10n.policyReasonExcluded,
  _ => l10n.policyReasonMissing,
};

/// Localized explanation for a disabled server choice in the server picker.
String policyEligibilityReason(String eligibility, {bool hidden = false}) {
  if (hidden) return l10n.policyServerDisabledHidden;
  return switch (eligibility) {
    'chained' => l10n.policyServerDisabledChained,
    'ambiguous' => l10n.policyServerDisabledAmbiguous,
    'groupCycle' => l10n.policyErrorGroupCycle,
    'identityChanged' => l10n.policyServerDisabledIdentityChanged,
    _ => l10n.policyServerDisabledIneligible,
  };
}

/// Localized display label for a [PolicyTarget].
String policyTargetLabel(
  PolicyTarget target, {
  Map<ServerRef, String> serverNames = const {},
  Map<String, PolicyGroup> groupsById = const {},
}) => switch (target.kind) {
  'block' => l10n.ruleGroupBlock,
  'direct' => l10n.ruleGroupDirect,
  'proxy' => l10n.policyDefaultProxy,
  'server' => serverNames[target.server] ?? l10n.policyTargetMissingServer,
  'group' =>
    groupsById[target.groupId]?.name ?? l10n.policyTargetMissingGroup,
  'unavailable' => policyUnavailableReasonText(target.reason),
  _ => l10n.policyTargetMissingServer,
};

/// Localized user-facing message for structured policy/catalog domain errors
/// (Plan §3.8, F7 disabled automatic Clash group refusal).
String policyErrorMessage(Object error) {
  if (error is PlatformException) {
    if (isPolicyGroupImportRefusal(error) ||
        isDisabledClashPolicyGroupErrorMessage(error.message)) {
      return l10n.policyErrorAutoGroupImportDisabled;
    }
    return policyErrorCodeMessage(error.code);
  }
  if (error is String && error.isNotEmpty) {
    return policyErrorCodeMessage(error);
  }
  return l10n.policyErrorInvalid;
}

/// Localized message for a stable Plan §3.8 error code.
String policyErrorCodeMessage(String code) => switch (code) {
  'policy_budget_exceeded' => l10n.policyErrorBudgetExceeded,
  'policy_revision_conflict' ||
  'revision_conflict' => l10n.policyErrorRevisionConflict,
  'policy_dns_conflict' => l10n.policyErrorDnsConflict,
  'policy_group_in_use' => l10n.policyErrorGroupInUse,
  'routing_export_not_representable' => l10n.policyErrorExportNotRepresentable,
  'policy_target_chained' => l10n.policyErrorTargetChained,
  'policy_target_ambiguous' => l10n.policyErrorTargetAmbiguous,
  'policy_reference_missing' => l10n.policyErrorReferenceMissing,
  'policy_identity_changed' => l10n.policyErrorIdentityChanged,
  'policy_group_empty' => l10n.policyGroupEmptyError,
  'policy_member_unavailable' => l10n.policyErrorMemberUnavailable,
  'policy_strategy_unsupported' => l10n.policyErrorStrategyUnsupported,
  'policy_group_cycle' => l10n.policyErrorGroupCycle,
  'policy_assets_missing' => l10n.policyErrorAssetsMissing,
  'policy_session_changed' => l10n.policyErrorSessionChanged,
  'policy_runtime_unsupported' ||
  'unsupported_operation' => l10n.policyErrorRuntimeUnsupported,
  'policy_group_import_disabled' => l10n.policyErrorAutoGroupImportDisabled,
  _ => l10n.policyErrorInvalid,
};
